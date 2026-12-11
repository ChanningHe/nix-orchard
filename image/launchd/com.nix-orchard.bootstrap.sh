#!/bin/bash
set -euo pipefail

export PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/nix/var/nix/profiles/default/bin

# Set a predictable hostname inside hosted macOS
/bin/hostname nix-orchard 2>/dev/null || true

# Bring up XnuEthernet (en0) via DHCP if not yet configured
if /sbin/ifconfig en0 >/dev/null 2>&1; then
  /sbin/ifconfig en0 up 2>/dev/null || true
  if [ -x /usr/sbin/ipconfig ]; then
    /usr/sbin/ipconfig set en0 DHCP 2>/dev/null || true
  fi
fi

# Generate SSH host keys on first boot if missing
if [ -x /usr/bin/ssh-keygen ]; then
  mkdir -p /etc/ssh
  if [ ! -f /etc/ssh/ssh_host_ed25519_key ]; then
    /usr/bin/ssh-keygen -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key >/dev/null 2>&1 || true
  fi
  if [ ! -f /etc/ssh/ssh_host_rsa_key ]; then
    /usr/bin/ssh-keygen -t rsa -b 3072 -N "" -f /etc/ssh/ssh_host_rsa_key >/dev/null 2>&1 || true
  fi
fi

# Ensure sshd privilege-separation dir exists
mkdir -p /var/empty
chmod 755 /var/empty

# Ensure nix-daemon socket directory exists
mkdir -p /nix/var/nix/daemon-socket
chmod 755 /nix/var/nix/daemon-socket
