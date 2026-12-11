#!/usr/bin/env bash
set -euo pipefail

# End-to-end smoke test: dispatch an aarch64-darwin derivation from a Linux host
# to the hosted macOS builder over ssh-ng.
#
# Usage:
#   BUILDER_PORT=2222 BUILDER_KEY=~/.ssh/darwin_builder ./tests/test-remote-build.sh

BUILDER_HOST="${BUILDER_HOST:-127.0.0.1}"
BUILDER_PORT="${BUILDER_PORT:-2222}"
BUILDER_USER="${BUILDER_USER:-builder}"
BUILDER_KEY="${BUILDER_KEY:-}"

STORE_URI="ssh-ng://${BUILDER_USER}@${BUILDER_HOST}:${BUILDER_PORT}"
if [ -n "$BUILDER_KEY" ]; then
  STORE_URI="${STORE_URI}?ssh-key=${BUILDER_KEY}"
fi

echo ">>> Checking builder connectivity ($STORE_URI)..."
nix store ping --store "$STORE_URI"

echo ">>> Building nixpkgs#legacyPackages.aarch64-darwin.hello remotely..."
nix build \
  --builders "${STORE_URI} aarch64-darwin - 4 1 big-parallel" \
  --max-jobs 0 \
  --no-link --print-out-paths \
  nixpkgs#legacyPackages.aarch64-darwin.hello
