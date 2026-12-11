#!/usr/bin/env bash
set -euo pipefail

# Prepare an extracted macOS root directory for nix-orchard:
#  1. Rewrite arm64e Mach-O binaries for ARMv8.2-A (non-PAC) via rewrite-macho-tree
#  2. Install nix-orchard LaunchDaemons (bootstrap, sshd, nix-daemon) and nix.conf
#  3. Install SSH authorized_keys for root and builder
#
# Usage:
#   nix-orchard-prepare-rootfs <macos-root-dir> [--pubkey <id_ed25519.pub>] [--skip-rewrite]

ROOT_DIR=""
PUBKEY=""
SKIP_REWRITE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --pubkey) PUBKEY="$2"; shift 2 ;;
    --skip-rewrite) SKIP_REWRITE=1; shift ;;
    -h|--help)
      echo "Usage: $0 <macos-root-dir> [--pubkey <id_ed25519.pub>] [--skip-rewrite]"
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
  echo "Usage: $0 <macos-root-dir> [--pubkey <id_ed25519.pub>] [--skip-rewrite]" >&2
  exit 2
fi

IMAGE_DIR="${ORCHARD_IMAGE_DIR:-$(cd "$(dirname "$0")" && pwd)}"

if [ "$SKIP_REWRITE" -eq 0 ]; then
  echo ">>> Rewriting arm64e Mach-O binaries in $ROOT_DIR..."
  rewrite-macho-tree "$ROOT_DIR"
fi

echo ">>> Installing nix-orchard LaunchDaemons & configuration..."
mkdir -p "$ROOT_DIR/System/Library/LaunchDaemons" \
         "$ROOT_DIR/private/etc/nix-orchard" \
         "$ROOT_DIR/private/etc/nix"

cp "$IMAGE_DIR/launchd/com.nix-orchard.bootstrap.sh" "$ROOT_DIR/private/etc/nix-orchard/bootstrap.sh"
chmod 755 "$ROOT_DIR/private/etc/nix-orchard/bootstrap.sh"

for plist in com.nix-orchard.bootstrap.plist com.nix-orchard.sshd.plist org.nixos.nix-daemon.plist; do
  cp "$IMAGE_DIR/launchd/$plist" "$ROOT_DIR/System/Library/LaunchDaemons/$plist"
  chmod 644 "$ROOT_DIR/System/Library/LaunchDaemons/$plist"
done

if [ ! -f "$ROOT_DIR/private/etc/nix/nix.conf" ]; then
  cp "$IMAGE_DIR/nix.conf" "$ROOT_DIR/private/etc/nix/nix.conf"
  chmod 644 "$ROOT_DIR/private/etc/nix/nix.conf"
fi

if [ -n "$PUBKEY" ]; then
  if [ ! -f "$PUBKEY" ]; then
    echo "Public key file not found: $PUBKEY" >&2
    exit 1
  fi
  echo ">>> Authorizing SSH key ($PUBKEY) for root and builder..."
  for home_dir in "$ROOT_DIR/private/var/root" "$ROOT_DIR/Users/builder"; do
    mkdir -p "$home_dir/.ssh"
    chmod 700 "$home_dir/.ssh"
    cp "$PUBKEY" "$home_dir/.ssh/authorized_keys"
    chmod 600 "$home_dir/.ssh/authorized_keys"
  done
fi

echo ">>> Prepared nix-orchard rootfs: $ROOT_DIR"
