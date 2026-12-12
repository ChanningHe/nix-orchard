# Pure-Nix build-time Cloud Hypervisor provisioning initramfs for nix-orchard.
#
# Produces an immutable, reproducible compressed newc cpio initramfs
# (`orchard-provision-initrd.cpio.gz`) used by `orchard` to convert an Apple
# RestoreRamDisk APFS container (/dev/vda, ro) into a bootable Journaled HFS+
# thin external-builder root disk (/dev/vdb1, rw) inside a short-lived
# unprivileged KVM helper VM (zero QEMU, zero host root, zero host FUSE).
# The dyld shared cache is installed from the decrypted SystemOS cryptex
# (/dev/vdc, ro) of the same IPSW.
#
# Runtime kernel cmdline parameters parsed by /init:
#   orchard.nopac=<0|1>   (default: 1; when 1, runs rewrite-macho-tree on /dst
#                          and rewrite-dyld-cache on the installed cache)
{ pkgs, guestKernel, guestTools, rewriteMachoTree, rewriteDyldCache }:

let
  modDir = "${guestKernel.modules}/lib/modules/${guestKernel.modDirVersion}/kernel";

  initScript = ''
    #!/bin/sh
    export PATH=/bin

    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
    if [ -c /dev/console ]; then
      exec >/dev/console 2>&1
    elif [ -c /dev/ttyAMA0 ]; then
      exec >/dev/ttyAMA0 2>&1
    fi

    now_ms() {
      read -r up _ < /proc/uptime
      frac=''${up#*.}
      echo $(( ''${up%.*} * 1000 + ''${frac#0} * 10 ))
    }
    T_START=$(now_ms)
    T_STAGE=$T_START
    stage_done() {
      t=$(now_ms)
      echo "orchard-provision: stage=$1 ms=$((t - T_STAGE))"
      T_STAGE=$t
    }

    NOPAC=1
    set -f
    for tok in $(cat /proc/cmdline); do
      case "$tok" in
        orchard.nopac=*)
          NOPAC="''${tok#orchard.nopac=}"
          ;;
      esac
    done
    set +f

    fail() {
      echo "orchard-provision: FATAL: $1"
      dmesg | tail -n 30
      poweroff -f
    }

    insmod /lib/modules/fuse.ko || fail "insmod fuse.ko failed"
    insmod /lib/modules/cdrom.ko 2>/dev/null || true
    insmod /lib/modules/nls_utf8.ko || fail "insmod nls_utf8.ko failed"
    insmod /lib/modules/hfsplus.ko || fail "insmod hfsplus.ko failed"

    i=0
    while [ "$i" -lt 100 ]; do
      if [ -b /dev/vda ] && [ -b /dev/vdb1 ] && [ -b /dev/vdb2 ] && [ -b /dev/vdb3 ] \
         && [ -b /dev/vdc ] && [ -c /dev/fuse ]; then
        break
      fi
      sleep 0.1
      i=$((i + 1))
    done
    [ -b /dev/vda ] || fail "/dev/vda (APFS source) not found"
    [ -b /dev/vdb1 ] || fail "/dev/vdb1 (target HFS+ partition) not found"
    [ -b /dev/vdb2 ] || fail "/dev/vdb2 (store image partition) not found"
    [ -b /dev/vdb3 ] || fail "/dev/vdb3 (scratch partition) not found"
    [ -b /dev/vdc ] || fail "/dev/vdc (SystemOS cryptex) not found"
    [ -c /dev/fuse ] || fail "/dev/fuse not found"
    stage_done wait_devices

    echo "orchard-provision: mounting APFS source (/dev/vda)..."
    /bin/apfs-fuse /dev/vda /src || fail "apfs-fuse mount failed"

    i=0
    while [ "$i" -lt 50 ]; do
      if [ -d /src/System ] || [ -e /src/sbin/launchd ] || [ -d /src/root/System ]; then
        break
      fi
      sleep 0.1
      i=$((i + 1))
    done
    SRC_ROOT=""
    if [ -d /src/System ]; then
      SRC_ROOT="/src"
    elif [ -d /src/root/System ]; then
      SRC_ROOT="/src/root"
    else
      echo "orchard-provision: /src contents:"
      ls -la /src 2>&1 || true
      fail "APFS rootfs missing /System"
    fi
    stage_done mount_src

    echo "orchard-provision: formatting /dev/vdb1 as Journaled HFS+..."
    /bin/mkfs.hfsplus -J -v macOS /dev/vdb1 || fail "mkfs.hfsplus failed"
    mount -t hfsplus -o rw,force /dev/vdb1 /dst || fail "mount hfsplus failed"
    # The store image and the scratch partition are case-sensitive HFSX, like
    # the store, and left empty; the guest's orchard-store mounts them.
    /bin/mkfs.hfsplus -s -v nixstore /dev/vdb2 || fail "mkfs.hfsplus /dev/vdb2 failed"
    /bin/mkfs.hfsplus -s -v scratch /dev/vdb3 || fail "mkfs.hfsplus /dev/vdb3 failed"
    stage_done mkfs

    echo "orchard-provision: copying macOS rootfs from $SRC_ROOT to HFS+..."
    cp -a "$SRC_ROOT/." /dst/ || fail "cp rootfs failed"
    stage_done copy_rootfs

    if [ "$NOPAC" = "1" ]; then
      echo "orchard-provision: rewriting arm64e Mach-O binaries for non-PAC CPU..."
      /bin/rewrite-macho-tree /dst || fail "rewrite-macho-tree failed"
    else
      echo "orchard-provision: skipping PAC rewrite (orchard.nopac=$NOPAC)"
    fi
    stage_done rewrite_macho

    DSC_MAIN=dyld_shared_cache_arm64e
    DSC_DIR=/dst/System/Library/dyld
    CX_DYLD=/cx/root/System/Library/dyld
    echo "orchard-provision: mounting SystemOS cryptex (/dev/vdc)..."
    /bin/apfs-fuse /dev/vdc /cx || fail "apfs-fuse mount of SystemOS failed"
    i=0
    while [ "$i" -lt 50 ] && [ ! -f "$CX_DYLD/$DSC_MAIN" ]; do
      sleep 0.1
      i=$((i + 1))
    done
    if [ ! -f "$CX_DYLD/$DSC_MAIN" ]; then
      ls -la /cx /cx/root 2>&1 || true
      fail "SystemOS cryptex lacks $CX_DYLD/$DSC_MAIN"
    fi
    stage_done mount_systemos

    # The glob skips the .map/.atlas side files. Every subcache named in the
    # main header must be present: rewrite-dyld-cache opens each one and
    # rejects a missing file or a UUID mismatch in both NOPAC modes.
    echo "orchard-provision: installing dyld shared cache..."
    mkdir -p "$DSC_DIR" || fail "mkdir $DSC_DIR failed"
    cp "$CX_DYLD/$DSC_MAIN" "$CX_DYLD/$DSC_MAIN".[0-9]* "$DSC_DIR/" || fail "copy dyld shared cache failed"
    umount /cx || fail "umount /cx failed"
    set -- "$DSC_DIR"/*
    echo "orchard-provision: dyld cache files=$# kib=$(du -sk "$DSC_DIR" | cut -f1)"
    stage_done copy_dsc

    if [ "$NOPAC" = "1" ]; then
      /bin/rewrite-dyld-cache "$DSC_DIR" "$DSC_MAIN" || fail "rewrite-dyld-cache failed"
      stage_done rewrite_dsc
      /bin/rewrite-dyld-cache --verify "$DSC_DIR" "$DSC_MAIN" || fail "rewrite-dyld-cache --verify failed"
      stage_done verify_dsc
    fi

    /bin/rewrite-dyld-cache --check-consistency "$DSC_DIR" "$DSC_MAIN" /dst \
      || fail "dyld shared cache does not match /usr/lib/dyld; refusing to install it"
    # Keep /usr/lib/system/libdispatch.dylib on disk: it is the same build as the
    # cache copy, so dyld still binds the cache version, and it is the only
    # fallback initproc has if dyld ever rejects the cache.
    chmod 0644 "$DSC_DIR"/* || fail "chmod dyld shared cache failed"
    stage_done check_dsc

    echo "orchard-provision: installing external-builder guest tools & LaunchDaemon..."
    mkdir -p /dst/System/Library/LaunchDaemons \
             /dst/sbin \
             /dst/private/etc \
             /dst/private/var/orchard \
             /dst/nix/store \
             /dst/build || fail "mkdir mountpoints failed"

    cp -a /overlay/. /dst/ || fail "cp overlay failed"
    chown -R 0:0 /dst || fail "chown rootfs failed"
    chmod 0755 /dst/sbin/orchard-ifconfig /dst/sbin/orchard-mount-nfs /dst/sbin/orchard-ext-ctl \
               /dst/sbin/dyld-prewarm /dst/sbin/orchard-store \
               /dst/private/etc/orchard-ext-init.sh || fail "chmod guest tools failed"
    chmod 0644 /dst/System/Library/LaunchDaemons/*.plist 2>/dev/null || true
    stage_done install_overlay

    # dyld-27104 loads on-disk closures only when this file exists (it only
    # checks access(F_OK)); the closure directory must pre-exist, dyld never
    # creates it. Closures are written there by the snapshot capture only.
    echo "orchard-provision: enabling dyld on-disk closures (DarwinVariant.plist)..."
    mkdir -p /dst/System/Library/CoreServices /dst/private/var/db/com.apple.dyld/closure \
      || fail "mkdir dyld closure dir failed"
    cp /dyld/DarwinVariant.plist /dst/System/Library/CoreServices/DarwinVariant.plist \
      || fail "install DarwinVariant.plist failed"
    chown 0:0 /dst/System/Library/CoreServices/DarwinVariant.plist \
      /dst/private/var/db/com.apple.dyld /dst/private/var/db/com.apple.dyld/closure \
      || fail "chown dyld closure dir failed"
    chmod 0644 /dst/System/Library/CoreServices/DarwinVariant.plist || fail "chmod DarwinVariant.plist failed"
    chmod 0755 /dst/private/var/db/com.apple.dyld /dst/private/var/db/com.apple.dyld/closure \
      || fail "chmod dyld closure dir failed"
    stage_done dyld_closures

    sync
    umount /dst || fail "umount /dst failed"
    umount /src 2>/dev/null || true
    sync
    stage_done sync
    echo "orchard-provision: stage=total ms=$(($(now_ms) - T_START))"

    echo "=== ORCHARD PROVISION OK ==="
    poweroff -f
  '';
in
pkgs.runCommand "orchard-provision-initrd.cpio.gz" {
  nativeBuildInputs = [
    pkgs.cpio
    pkgs.gzip
    pkgs.xz
    pkgs.zstd
    pkgs.findutils
    pkgs.gnused
    pkgs.gnugrep
    pkgs.coreutils
    pkgs.glibc.bin
    pkgs.patchelf
  ];
} ''
  set -euo pipefail
  ROOT="$PWD/root"
  mkdir -p "$ROOT"/{bin,lib/modules,proc,sys,dev,src,dst,cx,tmp}
  mkdir -p "$ROOT/dyld" "$ROOT/overlay/sbin" \
           "$ROOT/overlay/private/etc" \
           "$ROOT/overlay/System/Library/LaunchDaemons"

  cp "${pkgs.pkgsStatic.busybox}/bin/busybox" "$ROOT/bin/busybox"
  chmod 0755 "$ROOT/bin/busybox"
  for cmd in sh insmod mount umount cp mkdir chown chmod sync ls cat echo dmesg \
             tail sleep poweroff rm test printf kill du cut; do
    ln -s busybox "$ROOT/bin/$cmd"
  done

  copy_elf_with_deps() {
    local src="$1"
    local dst="$2"
    cp "$src" "$dst"
    chmod 0755 "$dst"
    local interp
    interp=$(patchelf --print-interpreter "$src" 2>/dev/null || true)
    if [ -n "$interp" ] && [ -e "$interp" ]; then
      mkdir -p "$ROOT$(dirname "$interp")"
      cp -L "$interp" "$ROOT$interp"
      chmod 0755 "$ROOT$interp"
    fi
    while IFS= read -r lib; do
      [ -z "$lib" ] && continue
      if [ -e "$lib" ]; then
        mkdir -p "$ROOT$(dirname "$lib")"
        cp -L "$lib" "$ROOT$lib"
        chmod 0755 "$ROOT$lib"
      fi
    done < <(ldd "$src" | grep -o '/nix/store/[^ ]*' | sort -u)
  }

  copy_elf_with_deps "${pkgs.apfs-fuse}/bin/apfs-fuse" "$ROOT/bin/apfs-fuse"
  copy_elf_with_deps "${pkgs.fuse3}/bin/fusermount3" "$ROOT/bin/fusermount3"
  copy_elf_with_deps "${pkgs.hfsprogs}/bin/mkfs.hfsplus" "$ROOT/bin/mkfs.hfsplus"
  copy_elf_with_deps "${rewriteMachoTree}/bin/rewrite-macho-tree" "$ROOT/bin/rewrite-macho-tree"
  copy_elf_with_deps "${rewriteDyldCache}/bin/rewrite-dyld-cache" "$ROOT/bin/rewrite-dyld-cache"

  decompress_mod() {
    local rel="$1"
    local name="$2"
    local dst="$ROOT/lib/modules/$name"
    if [ -f "${modDir}/$rel.xz" ]; then
      xz -dc "${modDir}/$rel.xz" > "$dst"
    elif [ -f "${modDir}/$rel.zst" ]; then
      zstd -dc "${modDir}/$rel.zst" > "$dst"
    elif [ -f "${modDir}/$rel" ]; then
      cp "${modDir}/$rel" "$dst"
    else
      echo "ERROR: missing kernel module ${modDir}/$rel{,.xz,.zst}" >&2
      exit 1
    fi
    chmod 0644 "$dst"
  }

  decompress_mod "fs/fuse/fuse.ko" "fuse.ko"
  decompress_mod "drivers/cdrom/cdrom.ko" "cdrom.ko"
  decompress_mod "fs/nls/nls_utf8.ko" "nls_utf8.ko"
  decompress_mod "fs/hfsplus/hfsplus.ko" "hfsplus.ko"

  # Bake external-builder Darwin guest tools & LaunchDaemon into /overlay/
  cp "${guestTools}/bin/orchard-ifconfig" "$ROOT/overlay/sbin/orchard-ifconfig"
  cp "${guestTools}/bin/orchard-mount-nfs" "$ROOT/overlay/sbin/orchard-mount-nfs"
  cp "${guestTools}/bin/orchard-ext-ctl" "$ROOT/overlay/sbin/orchard-ext-ctl"
  cp "${guestTools}/bin/dyld-prewarm" "$ROOT/overlay/sbin/dyld-prewarm"
  cp "${guestTools}/bin/orchard-store" "$ROOT/overlay/sbin/orchard-store"
  # Minimal valid plist: dyld and libsystem_darwin only test for existence.
  cat > "$ROOT/dyld/DarwinVariant.plist" <<'PLIST_EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict/>
</plist>
PLIST_EOF
  cp "${./external/orchard-ext-init.sh}" "$ROOT/overlay/private/etc/orchard-ext-init.sh"
  cp "${./external/com.nix-orchard.external.plist}" \
     "$ROOT/overlay/System/Library/LaunchDaemons/com.nix-orchard.external.plist"

  chmod 0755 "$ROOT/overlay/sbin/orchard-ifconfig" \
             "$ROOT/overlay/sbin/orchard-mount-nfs" \
             "$ROOT/overlay/sbin/orchard-ext-ctl" \
             "$ROOT/overlay/sbin/dyld-prewarm" \
             "$ROOT/overlay/sbin/orchard-store" \
             "$ROOT/overlay/private/etc/orchard-ext-init.sh"
  chmod 0644 "$ROOT/overlay/System/Library/LaunchDaemons/com.nix-orchard.external.plist"

  cat > "$ROOT/init" <<'INIT_EOF'
${initScript}
INIT_EOF
  chmod 0755 "$ROOT/init"
  "$ROOT/bin/busybox" sh -n "$ROOT/init"

  find "$ROOT" -exec touch -h -d @0 {} +
  (
    cd "$ROOT"
    find . -mindepth 1 | sed 's|^\./||' | LC_ALL=C sort | \
      cpio -o -H newc -R 0:0 --reproducible --quiet | \
      gzip -n -9 > "$out"
  )
''
