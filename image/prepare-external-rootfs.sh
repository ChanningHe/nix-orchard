#!/usr/bin/env bash
set -euo pipefail

# Prepare a thin macOS root directory (e.g. extracted RestoreRamDisk, zero baked-in /nix/store)
# for nix-orchard's experimental Nix 2.32+ `external-builders` + NFSv3 mode:
#  1. Rewrite arm64e Mach-O binaries for ARMv8.2-A (non-PAC) via rewrite-macho-tree
#  2. Install Darwin arm64 Mach-O helpers (orchard-ifconfig, orchard-mount-nfs, orchard-ext-ctl, orchard-store)
#  3. Install external-builder LaunchDaemon & init script
#  4. Create mountpoint directories (/nix/store, /private/var/orchard, /build)
#
# Usage:
#   nix-orchard-prepare-external-rootfs <macos-root-dir> [--skip-rewrite]

ROOT_DIR=""
SKIP_REWRITE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-rewrite) SKIP_REWRITE=1; shift ;;
    -h|--help)
      echo "Usage: $0 <macos-root-dir> [--skip-rewrite]"
      exit 0
      ;;
    *)
      if [ -z "$ROOT_DIR" ]; then
        ROOT_DIR="$1"; shift
      else
        echo "Unexpected argument: $1" >&2; exit 2
      fi
      ;;
  esac
done

if [ -z "$ROOT_DIR" ] || [ ! -d "$ROOT_DIR" ]; then
  echo "Usage: $0 <macos-root-dir> [--skip-rewrite]" >&2
  exit 2
fi

IMAGE_DIR="${ORCHARD_IMAGE_DIR:-$(cd "$(dirname "$0")" && pwd)}"
GUEST_TOOLS_BIN="${ORCHARD_GUEST_TOOLS_BIN:-}"

if [ -z "$GUEST_TOOLS_BIN" ] || [ ! -x "$GUEST_TOOLS_BIN/orchard-ifconfig" ] || [ ! -x "$GUEST_TOOLS_BIN/orchard-mount-nfs" ] || [ ! -x "$GUEST_TOOLS_BIN/orchard-ext-ctl" ] || [ ! -x "$GUEST_TOOLS_BIN/orchard-store" ]; then
  echo "Error: ORCHARD_GUEST_TOOLS_BIN must point to built orchard-ifconfig, orchard-mount-nfs, orchard-ext-ctl, and orchard-store" >&2
  exit 1
fi

if [ "$SKIP_REWRITE" -eq 0 ]; then
  echo ">>> Rewriting arm64e Mach-O binaries in $ROOT_DIR..."
  rewrite-macho-tree "$ROOT_DIR"
fi

echo ">>> Installing external-builder guest tools & LaunchDaemon..."
mkdir -p "$ROOT_DIR/System/Library/LaunchDaemons" \
         "$ROOT_DIR/sbin" \
         "$ROOT_DIR/private/etc" \
         "$ROOT_DIR/private/var/orchard" \
         "$ROOT_DIR/nix/store" \
         "$ROOT_DIR/build"

cp "$GUEST_TOOLS_BIN/orchard-ifconfig" "$ROOT_DIR/sbin/orchard-ifconfig"
cp "$GUEST_TOOLS_BIN/orchard-mount-nfs" "$ROOT_DIR/sbin/orchard-mount-nfs"
cp "$GUEST_TOOLS_BIN/orchard-ext-ctl" "$ROOT_DIR/sbin/orchard-ext-ctl"
cp "$GUEST_TOOLS_BIN/orchard-store" "$ROOT_DIR/sbin/orchard-store"
chmod 755 "$ROOT_DIR/sbin/orchard-ifconfig" \
          "$ROOT_DIR/sbin/orchard-mount-nfs" \
          "$ROOT_DIR/sbin/orchard-ext-ctl" \
          "$ROOT_DIR/sbin/orchard-store"

cp "$IMAGE_DIR/external/orchard-ext-init.sh" "$ROOT_DIR/private/etc/orchard-ext-init.sh"
chmod 755 "$ROOT_DIR/private/etc/orchard-ext-init.sh"

cp "$IMAGE_DIR/external/com.nix-orchard.external.plist" \
   "$ROOT_DIR/System/Library/LaunchDaemons/com.nix-orchard.external.plist"
chmod 644 "$ROOT_DIR/System/Library/LaunchDaemons/com.nix-orchard.external.plist"

echo ">>> Prepared thin external-builder rootfs: $ROOT_DIR"
