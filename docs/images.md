# Images & Provisioning

`nix-orchard` ships **no Apple binaries or macOS images**. Depending on your mode, images are either provisioned automatically on first start or supplied manually.

## Automatic Provisioning (Default, `external-builder` Mode)

When `services.nix-orchard.diskImage` is left unset (`null`) in `external-builder` mode and `acceptAppleLicense = true` is enabled:

1. `orchard daemon` fetches the open-source `apple-kc-kit.tar.gz` (verified by SHA-256), extracting `kc-free.bin` and its sibling `kit.json`.
2. Using the version-matched Apple IPSW URL from `kit.json` (or your `provisioning.ipswUrl` / `provisioning.ipswPath` override), `ipsw` downloads **only** the ~356 MiB `RestoreRamDisk` via HTTP range requests and caches it under `stateDir/cache/`.
3. `orchard` unwraps the ASN.1 `IM4P` header and boots a ~9 s unprivileged Cloud Hypervisor helper VM (zero QEMU, zero host root, zero host FUSE) that mounts the APFS ramdisk, formats a Journaled HFS+ GPT volume, automatically rewrites `arm64e` Mach-O binaries if the host CPU lacks hardware PAC (`paca`), and installs the Darwin guest tools (`orchard-ifconfig`, `orchard-ext-ctl`, `dyld-prewarm`, `orchard-store`).
4. `orchard` auto-detects the GPT partition 1 UUID and automatically captures a warm Cloud Hypervisor snapshot in the background.

If `nix-orchard` updates its guest tools on a future `nixos-rebuild switch`, the thin HFS+ image is rebuilt automatically from the locally cached `RestoreRamDisk` (~9 s, zero re-download) and the warm snapshot is refreshed automatically.

### Offline or Custom Provisioning Sources

```nix
services.nix-orchard = {
  enable = true;
  # Local .ipsw or extracted RestoreRamDisk .dmg/.raw (no Apple CDN download needed):
  provisioning.ipswPath = "/var/lib/nix-orchard/141-12288-175.dmg";
};
```

You can also override `provisioning.ipswUrl`, `provisioning.ramdiskSha256`, `provisioning.imageSizeMiB` (default `10240`), or `provisioning.nopac` (`"auto"` | `"always"` | `"never"`).

## Manual Thin Image (`external-builder`)

If you prefer to pre-build and host a thin image yourself (no `ipsw` or `acceptAppleLicense` required on target hosts):

```bash
# 1. Prepare an extracted macOS root directory (e.g. RestoreRamDisk)
nix run github:ChanningHe/nix-orchard#prepare-external-rootfs -- ./macos-ext-root

# 2. Pack into a bootable GPT + Journaled HFS+ disk image
ROOT_UUID=$(cat /proc/sys/kernel/random/uuid)
nix run github:ChanningHe/nix-orchard#build-hfs-image -- \
  ./macos-ext-root \
  /var/lib/nix-orchard/macos-ext.img \
  "$ROOT_UUID" \
  1536
```

Then set `services.nix-orchard.diskImage = "/var/lib/nix-orchard/macos-ext.img";` (or a remote URL). `rootUuid` is auto-detected from GPT partition 1 and does not need to be set manually.

## Full Builder Image (`ssh-ng` Mode)

In `ssh-ng` mode, macOS runs `sshd` and `nix-daemon` inside the VM and builds against its own local `/nix/store`:

```bash
# Export the auto-generated host SSH public key (if using autoGenerateKey = true)
orchard pubkey > /tmp/orchard.pub

# Prepare an extracted macOS rootfs containing aarch64-darwin Nix + OpenSSH
nix run github:ChanningHe/nix-orchard#prepare-rootfs -- \
  ./macos-builder-root \
  --pubkey /tmp/orchard.pub

# Pack into a bootable GPT + Journaled HFS+ image
nix run github:ChanningHe/nix-orchard#build-hfs-image -- \
  ./macos-builder-root \
  /var/lib/nix-orchard/macos-builder.img \
  "$(cat /proc/sys/kernel/random/uuid)" \
  4096
```

To avoid enlarging the root image for large closures, set `services.nix-orchard.storage.extraStoreDiskSizeGiB` (e.g. `100`) to attach a separate persistent `/nix` store disk.

## Hosting Pre-Built Images Remotely

Both `diskImage` and `kernelCollection` accept a URL with automatic caching under `stateDir`, SHA-256 verification (hex or Nix SRI `sha256-...`), transparent decompression (`zstd`, `xz`, `gzip`, `bzip2`), and optional `extractMember`:

```nix
services.nix-orchard.diskImage = {
  url = "https://artifacts.example.com/macos-ext.img.zst";
  sha256 = "sha256-...";
  # Optional: runtime HTTP headers (e.g. Authorization: Bearer ...) kept out of /nix/store
  headersFile = "/run/secrets/orchard-headers";
};
```

## Warm Snapshots

With `backend = "cloud-hypervisor"`, `lifecycle.snapshot.enable = true`, and `lifecycle.snapshot.autoWarm = true` (all defaults), `orchard daemon` automatically captures and refreshes the warm snapshot in the background whenever the disk image, KernelCollection, guest kernel, CPU/RAM sizing, or `bootArgs` change.

You can also trigger a manual refresh at any time with:

```bash
sudo orchard snapshot
```
