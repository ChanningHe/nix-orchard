#!/bin/sh
# Guest PID-managed runner for nix-orchard external-builders mode.
# Runs inside hosted macOS 27.2 (RestoreRamDisk, zero local /nix/store required).
#
# Modes:
#   (no args)                                          : Boot init -> start orchard-ext-ctl on :7777
#   --warm <nfs_port> <mnt_port> <store_exp> <jobs> <prewarm|-> <roots|->
#          : pre-snapshot /nix/store mount, UBC warm of <prewarm>, and dyld closure
#            pre-warm of the store paths listed in <roots> (one per line)
#   --check: dyld closure self-check, run in the capture guest right before the
#            snapshot (a capture guest resumed after vm.snapshot is unreachable)
#   --run  <nfs_port> <mnt_port> <store_exp> <ctrl_exp>: Mount NFSv3 exports, run .orchard/run.sh, unmount
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export HOME=/private/var/root
export TMPDIR=/private/tmp
export OBJC_DISABLE_INITIALIZE_FORK_SAFETY=YES
export _NIX_TEST_NO_SANDBOX=1
PREWARM_ROOTS=/private/var/run/orchard-prewarm.roots
PREWARM_BUILT=/private/var/run/orchard-prewarm.built

emit_stage() {
  if [ "${ORCHARD_STREAM_LOGS:-0}" = "1" ]; then
    echo "$1" >&3 2>/dev/null || true
  fi
}

mount_store_nfs() {
  _nport="$1"
  _mport="$2"
  _sexp="$3"
  _spec="${_nport}:${_mport}:${_sexp}"
  if [ -f /tmp/.orchard-store-spec ] && [ "$(cat /tmp/.orchard-store-spec 2>/dev/null)" = "$_spec" ]; then
    echo "orchard-ext: reusing pre-mounted /nix/store ($_spec)"
    return 0
  fi
  if [ -f /tmp/.orchard-store-spec ]; then
    /sbin/orchard-mount-nfs --unmount /nix/store 2>/dev/null || true
    rm -f /tmp/.orchard-store-spec
  fi
  _i=0
  while [ "$_i" -lt 25 ]; do
    if /sbin/orchard-mount-nfs --port "$_nport" --mountport "$_mport" \
         --rsize 65536 --wsize 65536 --readahead 16 \
         --acreg 3600 --acdir 3600 --rdirplus \
         "10.77.0.1:${_sexp}" /nix/store; then
      printf '%s\n' "$_spec" > /tmp/.orchard-store-spec
      return 0
    fi
    /bin/sleep 1
    _i=$((_i + 1))
  done
  return 1
}

# XNU does not clear the pages it frees, so the pages the pre-warm's short-lived
# processes used stay non-zero, and every restore copies them into fresh host
# huge pages. XNU hands out its least recently freed pages first, so the
# dirty pages sit at the end of the free queue: two passes, each taking all
# free memory but a reserve, reach them without running memory low. Each pass is a few dd
# processes reading /dev/zero into buffers below the 2 GiB read limit. The
# snapshot stores all-zero blocks as holes, which a restore skips. Failing
# here only costs restore time.
ZERO_RESERVE_MIB=1024
ZERO_CHUNK_MIB=2047
zero_pass() {
  _pages=$(/usr/sbin/sysctl -n vm.page_free_count 2>/dev/null)
  _psize=$(/usr/sbin/sysctl -n vm.pagesize 2>/dev/null)
  case "$_pages" in ''|*[!0-9]*) return 1 ;; esac
  case "$_psize" in ''|*[!0-9]*) return 1 ;; esac
  _free=$(( _pages * _psize / 1048576 ))
  _left=$(( _free - ZERO_RESERVE_MIB ))
  _ok=0
  while [ "$_left" -gt 0 ]; do
    _c=$ZERO_CHUNK_MIB
    [ "$_left" -lt "$_c" ] && _c=$_left
    /bin/dd if=/dev/zero of=/dev/null bs="${_c}m" count=1 2>/dev/null &
    _left=$(( _left - _c ))
  done
  for _p in $(jobs -p); do wait "$_p" || _ok=1; done
  echo "orchard-ext: zeroed $(( _free - ZERO_RESERVE_MIB )) MiB of ${_free} MiB free"
  return "$_ok"
}
scrub_memory() {
  zero_pass && zero_pass || echo "orchard-ext: WARN: zeroing free memory failed"
}

if [ "${1:-}" = "--warm" ]; then
  NFS_PORT="$2"
  MNT_PORT="$3"
  STORE_EXP="$4"
  JOBS="${5:-1}"
  PREWARM="${6:--}"
  ROOTS="${7:--}"
  if ! mount_store_nfs "$NFS_PORT" "$MNT_PORT" "$STORE_EXP"; then
    echo "orchard-ext: warm mount /nix/store failed"
    exit 99
  fi
  if [ "$PREWARM" != "-" ] && [ -e "$PREWARM" ]; then
    echo "orchard-ext: UBC pre-warming $PREWARM"
    /bin/cat "$PREWARM" >/dev/null 2>&1 || true
  fi
  # A failed pre-warm only costs speed: report it and keep the snapshot.
  if [ "$ROOTS" != "-" ] && [ -s "$ROOTS" ]; then
    echo "orchard-ext: dyld closure pre-warm (-j $JOBS)"
    /sbin/dyld-prewarm -j "$JOBS" -l "$PREWARM_BUILT" -f "$ROOTS"
    echo "orchard-prewarm: rc=$?"
    scrub_memory
  fi
  exit 0
fi

if [ "${1:-}" = "--check" ]; then
  exec /sbin/dyld-prewarm -c "$PREWARM_BUILT"
fi

if [ "${1:-}" = "--run" ]; then
  NFS_PORT="$2"
  MNT_PORT="$3"
  STORE_EXP="$4"
  CTRL_EXP="$5"

  emit_stage MOUNTING
  if ! mount_store_nfs "$NFS_PORT" "$MNT_PORT" "$STORE_EXP"; then
    echo "orchard-ext: FATAL: failed to mount /nix/store via NFSv3"
    if [ "${ORCHARD_STREAM_LOGS:-0}" != "1" ]; then
      echo "=== ORCHARD EXTERNAL BUILD DONE rc=99 ==="
    fi
    exit 99
  fi

  CTRL_OK=0
  _i=0
  while [ "$_i" -lt 10 ]; do
    if /sbin/orchard-mount-nfs --port "$NFS_PORT" --mountport "$MNT_PORT" \
         --rsize 65536 --wsize 65536 --acreg 1 --acdir 1 \
         "10.77.0.1:${CTRL_EXP}" /private/var/orchard; then
      CTRL_OK=1
      break
    fi
    /bin/sleep 1
    _i=$((_i + 1))
  done

  if [ "$CTRL_OK" -ne 1 ]; then
    echo "orchard-ext: FATAL: failed to mount /private/var/orchard via NFSv3"
    if [ "${ORCHARD_STREAM_LOGS:-0}" != "1" ]; then
      echo "=== ORCHARD EXTERNAL BUILD DONE rc=98 ==="
    fi
    exit 98
  fi

  CTRL=/private/var/orchard/.orchard
  LOG="$CTRL/build.log"

  # Crash-loop guard
  if [ -f "$CTRL/exit-code" ] || [ -f "$CTRL/started" ]; then
    echo "orchard-ext: refusing to rerun (stale started/exit-code)"
    if [ "${ORCHARD_STREAM_LOGS:-0}" != "1" ]; then
      echo "=== ORCHARD EXTERNAL BUILD DONE rc=97 ==="
    fi
    exit 97
  fi
  : > "$CTRL/started"

  emit_stage STAGING
  # Stage Nix pre-populated build dir (e.g. .attrs.json, .attrs.sh, passAsFile inputs) into local /build
  if [ -d /private/var/orchard/build ]; then
    /bin/cp -Rp /private/var/orchard/build/. /build/ 2>/dev/null || true
  fi

  emit_stage RUNNING
  RC=0
  if [ -f "$CTRL/run.sh" ]; then
    if [ "${ORCHARD_STREAM_LOGS:-0}" = "1" ]; then
      /bin/sh "$CTRL/run.sh" 3>&-
      RC=$?
    else
      echo "orchard-ext: executing build script"
      /bin/sh "$CTRL/run.sh" >"$LOG" 2>&1
      RC=$?
    fi
  else
    if [ "${ORCHARD_STREAM_LOGS:-0}" = "1" ]; then
      echo "orchard-ext: FATAL: missing $CTRL/run.sh"
    else
      echo "orchard-ext: FATAL: missing $CTRL/run.sh" >"$LOG"
    fi
    RC=96
  fi

  emit_stage UNMOUNTING
  echo "$RC" > "$CTRL/exit-code"
  /sbin/orchard-mount-nfs --unmount /private/var/orchard 2>/dev/null || true
  /sbin/orchard-mount-nfs --unmount /nix/store 2>/dev/null || true
  rm -f /tmp/.orchard-store-spec
  if [ "${ORCHARD_STREAM_LOGS:-0}" != "1" ]; then
    echo "=== ORCHARD EXTERNAL BUILD DONE rc=$RC ==="
  fi
  exit "$RC"
fi

# Boot-time init: bring up networking + /build tmpfs, then wait for host trigger on :7777
echo "orchard-ext: starting guest init"
/sbin/orchard-ifconfig lo0 127.0.0.1 255.0.0.0
/sbin/orchard-ifconfig en0 10.77.0.2 255.255.255.0 10.77.0.255

mkdir -p /build /private/tmp /nix/store /private/var/orchard /private/var/run
chmod 1777 /private/tmp /build

# Use native XNU tmpfs for /build when com.apple.filesystems.tmpfs is present in the KC
if [ -x /sbin/mount_tmpfs ] && /sbin/mount_tmpfs -s 2147483648 /build 2>/dev/null; then
  echo "orchard-ext: mounted native XNU tmpfs on /build"
  chmod 1777 /build
fi

exec /sbin/orchard-ext-ctl 7777 /private/etc/orchard-ext-init.sh "$PREWARM_ROOTS"
