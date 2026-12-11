#!/usr/bin/env bash
set -euo pipefail

# Build a bootable GPT + Journaled HFS+ macOS root disk image from a prepared
# root directory or tarball without requiring root on the host (uses a short-lived
# KVM helper VM to format HFS+ and unpack with uid/gid 0:0).
#
# Usage:
#   nix-orchard-build-hfs-image <root-dir-or-tar> <output.img> [root-uuid] [size-mib]

SRC="${1:-}"
OUT="${2:-}"
UUID="${3:-11111111-2222-3333-4444-555555555555}"
SIZE_MB="${4:-4096}"

if [ -z "$SRC" ] || [ -z "$OUT" ]; then
  echo "Usage: $0 <root-dir-or-tar> <output.img> [root-uuid] [size-mib]" >&2
  exit 2
fi

: "${GUEST_KERNEL:?Set GUEST_KERNEL=/path/to/linux/Image}"
: "${GUEST_MODS:?Set GUEST_MODS=/path/to/lib/modules/<ver>/kernel}"
: "${BUSYBOX_BIN:?Set BUSYBOX_BIN=/path/to/static/busybox}"
SGDISK="${SGDISK_BIN:-$(command -v sgdisk)}"
MKFS_HFS="${MKFS_HFS_BIN:-$(command -v mkfs.hfsplus)}"

WORK="/tmp/nix-orchard-mkhfs-$$"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/root"/{bin,lib,proc,sys,dev,mnt}

TAR_FILE="$SRC"
if [ -d "$SRC" ]; then
  echo ">>> Archiving $SRC..."
  TAR_FILE="$WORK/rootfs.tar"
  tar --hard-dereference -cf "$TAR_FILE" -C "$SRC" .
fi

echo ">>> Creating ${SIZE_MB} MiB GPT disk image ($OUT, UUID=$UUID)..."
rm -f "$OUT"
truncate -s "${SIZE_MB}M" "$OUT"
"$SGDISK" -o -n 1:2048:0 -t 1:af00 -c 1:macOS -u 1:"$UUID" "$OUT" >/dev/null

cp "$BUSYBOX_BIN" "$WORK/root/bin/busybox"
chmod +x "$WORK/root/bin/busybox"
for c in sh insmod mount umount tar sync ls poweroff sleep mkdir echo dmesg tail chown chmod; do
  ln -s busybox "$WORK/root/bin/$c"
done

cp "$MKFS_HFS" "$WORK/root/bin/mkfs.hfsplus"
while IFS= read -r lib; do
  [ -z "$lib" ] && continue
  mkdir -p "$WORK/root$(dirname "$lib")"
  cp -L "$lib" "$WORK/root$lib"
done < <(ldd "$MKFS_HFS" | grep -o '/nix/store/[^ ]*' | sort -u)

xz -dc "$GUEST_MODS/drivers/cdrom/cdrom.ko.xz" > "$WORK/root/lib/cdrom.ko"
xz -dc "$GUEST_MODS/fs/nls/nls_utf8.ko.xz" > "$WORK/root/lib/nls_utf8.ko"
xz -dc "$GUEST_MODS/fs/hfsplus/hfsplus.ko.xz" > "$WORK/root/lib/hfsplus.ko"

cat > "$WORK/root/init" <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
insmod /lib/cdrom.ko || true
insmod /lib/nls_utf8.ko || true
insmod /lib/hfsplus.ko || { dmesg | tail -n 20; poweroff -f; }
/bin/mkfs.hfsplus -J -v macOS /dev/vda1 || { echo "mkfs.hfsplus failed"; poweroff -f; }
mount -t hfsplus -o rw,force /dev/vda1 /mnt || { echo "mount failed"; dmesg | tail -n 20; poweroff -f; }
tar -xf /dev/vdb -C /mnt || echo "tar rc=$?"
chown -R 0:0 /mnt
chmod 644 /mnt/System/Library/LaunchDaemons/*.plist 2>/dev/null || true
sync
umount /mnt
echo "=== HFS+ IMAGE READY ==="
poweroff -f
EOF
chmod +x "$WORK/root/init"

(cd "$WORK/root" && find . | cpio -o -H newc --quiet | gzip -1 > "$WORK/initrd.cpio.gz")

LOG="$WORK/mkhfs.log"
qemu-system-aarch64 \
  -M virt,gic-version=host -accel kvm -cpu host -smp 4 -m 2048 \
  -display none -serial file:"$LOG" -monitor none \
  -kernel "$GUEST_KERNEL" -initrd "$WORK/initrd.cpio.gz" \
  -drive file="$OUT",format=raw,if=virtio,cache=writeback \
  -drive file="$TAR_FILE",format=raw,if=virtio,readonly=on \
  -append "console=ttyAMA0 rdinit=/init quiet loglevel=3"

grep -q "=== HFS+ IMAGE READY ===" "$LOG" || { tail -n 40 "$LOG" >&2; exit 1; }
echo ">>> Image built successfully: $OUT (UUID=$UUID)"
