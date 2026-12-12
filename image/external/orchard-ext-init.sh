#!/bin/sh
# Guest PID-managed runner for nix-orchard external-builders mode.
# Runs inside hosted macOS 27.2 (RestoreRamDisk); inputs and outputs travel on the
# stream disk (/dev/rmd0), handled by /sbin/orchard-store.
#
# Modes:
#   (no args)                 : Boot init -> start orchard-ext-ctl on :7777
#   --warm <jobs> <roots|->   : mount s2 read-only on /nix/store, dyld closure pre-warm
#                               of the store paths listed in <roots> (one per line),
#                               then scrub free memory
#   --check                   : dyld closure self-check, run in the capture guest right
#                               before the snapshot (a capture guest resumed after
#                               vm.snapshot is unreachable)
#   --fill <nonce>            : fill the store image (s2) from the capture's PUT and
#                               leave it mounted read-only on /nix/store
#   --run <nonce>             : unpack the PUT, run the build script, pack the outputs.
#                               Exit status: orchard-store's 90/91/92/95, else the
#                               build script's
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export HOME=/private/var/root
export TMPDIR=/private/tmp
export OBJC_DISABLE_INITIALIZE_FORK_SAFETY=YES
export _NIX_TEST_NO_SANDBOX=1
PREWARM_ROOTS=/private/var/run/orchard-prewarm.roots
PREWARM_BUILT=/private/var/run/orchard-prewarm.built
RUN_SCRIPT=/private/var/run/orchard/run.sh

emit_stage() {
  echo "$1" >&3 2>/dev/null || true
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
  JOBS="${2:-1}"
  ROOTS="${3:--}"
  # A failed pre-warm only costs speed: report it and keep the snapshot. A store
  # image that does not mount is broken: fail, so the capture keeps the old one.
  if [ "$ROOTS" != "-" ] && [ -s "$ROOTS" ]; then
    if ! /sbin/orchard-store mount; then
      echo "orchard-ext: FATAL: mounting the store image failed"
      exit 1
    fi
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

if [ "${1:-}" = "--fill" ]; then
  exec /sbin/orchard-store fill "$2"
fi

if [ "${1:-}" = "--run" ]; then
  NONCE="$2"

  emit_stage UNPACKING
  /sbin/orchard-store unpack "$NONCE"
  RC=$?
  if [ "$RC" -ne 0 ]; then
    echo "orchard-ext: FATAL: unpacking the stream disk failed (rc=$RC)"
    exit "$RC"
  fi

  emit_stage RUNNING
  /bin/sh "$RUN_SCRIPT" 3>&-
  RC=$?
  if [ "$RC" -ne 0 ]; then
    exit "$RC"
  fi

  emit_stage PACKING
  /sbin/orchard-store pack "$NONCE"
  exit $?
fi

# Boot-time init: bring up networking + /build tmpfs, then wait for host trigger on :7777
echo "orchard-ext: starting guest init"
/sbin/orchard-ifconfig lo0 127.0.0.1 255.0.0.0
/sbin/orchard-ifconfig en0 10.77.0.2 255.255.255.0 10.77.0.255

mkdir -p /build /private/tmp /nix/store /private/var/run
chmod 1777 /private/tmp /build

# Use native XNU tmpfs for /build when com.apple.filesystems.tmpfs is present in the KC
if [ -x /sbin/mount_tmpfs ] && /sbin/mount_tmpfs -s 2147483648 /build 2>/dev/null; then
  echo "orchard-ext: mounted native XNU tmpfs on /build"
  chmod 1777 /build
fi

exec /sbin/orchard-ext-ctl 7777 /private/etc/orchard-ext-init.sh "$PREWARM_ROOTS"
