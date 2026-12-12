# Pure-Nix build-time base guest initramfs for nix-orchard.
#
# Produces an immutable, reproducible compressed newc cpio initramfs
# (`orchard-guest-base-initrd.cpio.gz`) containing:
#   - /bin/busybox (static) + POSIX utility symlinks
#   - /lib/modules/{llc,stp,bridge,fki,xnu}.ko (pre-decompressed at Nix build time)
#   - /lib/firmware/xnu/ (empty directory; runtime concatenates a tiny cpio overlay
#     with lib/firmware/xnu/kc.bin, which Linux unpacks into the same initramfs)
#   - /init (cmdline-driven launcher for fki.ko + xnu.ko + br0 networking)
#
# Runtime kernel cmdline parameters parsed by /init:
#   orchard.fki_mb=<N>        (default: 4096)
#   orchard.xnu_mb=<N>        (default: 3584)
#   orchard.xnu_cpus=<N>      (default: 4)
#   orchard.root_uuid=<UUID>  (required for XNU rootfs mount)
#   orchard.quiet=<0|1>       (default: 1; 0 sets kernel printk=7 & verbose console)
#   orchard.disk=<DEV>        (default: /dev/vda)
#   orchard.stream=1          (external builder: /dev/vdb is the stream disk; xnu.ko opens
#                              it as md0, read-write with O_DIRECT)
#   orchard.bootargs=<ARGS>   ('+' decoded to space, e.g. a=1+b=2)
#   orchard.bootargs_b64=<B64>(base64-encoded bootargs, alternative to orchard.bootargs)
{ pkgs, guestKernel, kmods }:

let
  modDir = "${guestKernel.modules}/lib/modules/${guestKernel.modDirVersion}/kernel";
  extraDir = "${kmods}/lib/modules/${guestKernel.modDirVersion}/extra";

  initScript = ''
    #!/bin/sh
    export PATH=/bin

    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

    FKI_MB=4096
    XNU_MB=3584
    XNU_CPUS=4
    ROOT_UUID=""
    QUIET=1
    DISK="/dev/vda"
    STREAM=0
    BOOTARGS="amfi_get_out_of_my_way=1 cs_enforcement_disable=1 lp-sip0=2050"

    set -f
    for tok in $(cat /proc/cmdline); do
      case "$tok" in
        orchard.fki_mb=*)
          FKI_MB="''${tok#orchard.fki_mb=}"
          ;;
        orchard.xnu_mb=*)
          XNU_MB="''${tok#orchard.xnu_mb=}"
          ;;
        orchard.xnu_cpus=*)
          XNU_CPUS="''${tok#orchard.xnu_cpus=}"
          ;;
        orchard.root_uuid=*)
          ROOT_UUID="''${tok#orchard.root_uuid=}"
          ;;
        orchard.quiet=*)
          QUIET="''${tok#orchard.quiet=}"
          ;;
        orchard.disk=*)
          DISK="''${tok#orchard.disk=}"
          ;;
        orchard.stream=1)
          STREAM=1
          ;;
        orchard.bootargs=*)
          BOOTARGS=$(printf '%s' "''${tok#orchard.bootargs=}" | tr '+' ' ')
          ;;
        orchard.bootargs_b64=*)
          BOOTARGS=$(printf '%s' "''${tok#orchard.bootargs_b64=}" | base64 -d 2>/dev/null || true)
          ;;
      esac
    done
    set +f

    ip link set lo up 2>/dev/null || true
    echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || true
    echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6 2>/dev/null || true

    insmod /lib/modules/llc.ko 2>/dev/null || true
    insmod /lib/modules/stp.ko 2>/dev/null || true
    insmod /lib/modules/bridge.ko 2>/dev/null || true
    ip link add name br0 type bridge 2>/dev/null || brctl addbr br0 2>/dev/null || true
    ip link set eth0 up 2>/dev/null || true
    ip link set eth0 master br0 2>/dev/null || brctl addif br0 eth0 2>/dev/null || true
    ip link set br0 up 2>/dev/null || true

    (
      i=0
      while [ "$i" -lt 3000 ]; do
        if [ -d /sys/class/net/xnu0 ]; then
          ip link set xnu0 up 2>/dev/null || true
          ip link set xnu0 master br0 2>/dev/null || brctl addif br0 xnu0 2>/dev/null || true
          break
        fi
        sleep 0.1
        i=$((i + 1))
      done
    ) &

    insmod /lib/modules/fki.ko reserve_mb="$FKI_MB" || {
      echo "orchard-init: FATAL: insmod fki.ko (reserve_mb=$FKI_MB) failed"
      dmesg | tail -n 30
      poweroff -f
    }

    if [ "$QUIET" = "0" ]; then
      echo 7 > /proc/sys/kernel/printk 2>/dev/null || true
    fi

    # Without O_DIRECT the stream disk reads pages cached in the snapshot and
    # loses writes when the VM stops (md0 has no sync).
    set --
    if [ "$STREAM" = "1" ]; then
      set -- hostdisk=/dev/vdb hostdisk_rw=1 hostdisk_direct=1
    fi
    insmod /lib/modules/xnu.ko \
      image=xnu/kc.bin mode=3 ram_mb="$XNU_MB" cpus="$XNU_CPUS" \
      fb_width=0 fb_height=0 \
      disk="$DISK" root_uuid="$ROOT_UUID" boot_uuid="$ROOT_UUID" \
      quiet_console="$QUIET" \
      "$@" \
      bootargs="\"''${BOOTARGS}\""
    RC=$?
    # Also when quiet: why the run ended (an XNU fault, a halt) is only in
    # pr_info lines the quiet console drops, and the host prints this tail.
    echo "orchard-init: xnu.ko exited with status $RC"
    dmesg | tail -n 40
    poweroff -f
  '';
in
pkgs.runCommand "orchard-guest-base-initrd.cpio.gz" {
  nativeBuildInputs = [
    pkgs.cpio
    pkgs.gzip
    pkgs.xz
    pkgs.zstd
    pkgs.findutils
    pkgs.gnused
    pkgs.coreutils
  ];
} ''
  set -euo pipefail
  ROOT="$PWD/root"
  mkdir -p "$ROOT"/{bin,lib/modules,lib/firmware/xnu,proc,sys,dev,tmp}

  cp "${pkgs.pkgsStatic.busybox}/bin/busybox" "$ROOT/bin/busybox"
  chmod 0755 "$ROOT/bin/busybox"
  for cmd in sh insmod rmmod ls cat mount umount echo dmesg sleep poweroff \
             ip brctl grep tail head sed tr base64 printf; do
    ln -s busybox "$ROOT/bin/$cmd"
  done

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
  }

  decompress_mod "net/llc/llc.ko" "llc.ko"
  decompress_mod "net/802/stp.ko" "stp.ko"
  decompress_mod "net/bridge/bridge.ko" "bridge.ko"
  cp "${extraDir}/fki.ko" "$ROOT/lib/modules/fki.ko"
  cp "${extraDir}/xnu.ko" "$ROOT/lib/modules/xnu.ko"
  # An unknown module parameter is only logged, which would leave the stream
  # disk buffered: refuse an xnu.ko without hostdisk_direct.
  grep -a -q 'parmtype=hostdisk_direct:int' "$ROOT/lib/modules/xnu.ko" || {
    echo "ERROR: xnu.ko lacks the hostdisk_direct parameter (parmtype=hostdisk_direct:int)" >&2
    exit 1
  }

  for ko in llc.ko stp.ko bridge.ko fki.ko xnu.ko; do
    test -s "$ROOT/lib/modules/$ko"
    chmod 0644 "$ROOT/lib/modules/$ko"
  done

  cat > "$ROOT/init" <<'INIT_EOF'
${initScript}
INIT_EOF
  chmod 0755 "$ROOT/init"
  # Validate /init POSIX shell syntax with busybox sh -n at build time
  "$ROOT/bin/busybox" sh -n "$ROOT/init"

  find "$ROOT" -exec touch -h -d @0 {} +
  (
    cd "$ROOT"
    find . -mindepth 1 | sed 's|^\./||' | LC_ALL=C sort | \
      cpio -o -H newc -R 0:0 --reproducible --quiet | \
      gzip -n -9 > "$out"
  )
''
