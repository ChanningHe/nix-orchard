# Preparing macOS Images

`nix-orchard` does not ship Apple binaries or macOS images. You provide:

1. A **macOS root disk image** (GPT with a Journaled HFS+ root partition) and its partition UUID (`rootUuid`).
2. An **`xnulinux` KernelCollection** (`kc-free.bin` or `kc-apple.bin`).

`nix-orchard` provides flake apps to rewrite `arm64e` Mach-O binaries for non-PAC ARMv8.2-A CPUs, install the guest startup files, and pack a root directory into a bootable HFS+ image without needing root privileges on the host.

## Option A: Thin Image for `external-builder` (Recommended)

In `external-builder` mode, the host `/nix/store` is mounted directly into macOS over NFSv3 at build time. The macOS image itself needs **zero `/nix/store` paths**, no `sshd`, and no `nix-daemon`. A minimal `RestoreRamDisk` rootfs produces a ~1.25 GiB disk image that never goes stale when nixpkgs updates.

### 1. Prepare the root directory

Extract your macOS rootfs (e.g. a `RestoreRamDisk` tree) into a local directory `./macos-ext-root`, then run:

```bash
nix run github:ChanningHe/nix-orchard#prepare-external-rootfs -- ./macos-ext-root
```

This command:
- Rewrites `arm64e` Mach-O binaries for ARMv8.2-A hosts (`--skip-rewrite` if already rewritten or running on a PAC-capable CPU).
- Installs the cross-compiled Darwin guest tools (`/sbin/orchard-ifconfig`, `/sbin/orchard-mount-nfs`, `/sbin/orchard-ext-ctl`).
- Installs the `com.nix-orchard.external` LaunchDaemon and mountpoint directories (`/nix/store`, `/build`, `/private/var/orchard`).

### 2. Pack into a bootable HFS+ image

```bash
nix run github:ChanningHe/nix-orchard#build-hfs-image -- \
  ./macos-ext-root \
  /var/lib/nix-orchard/macos-ext.img \
  11111111-2222-3333-4444-555555555555 \
  1536
```

Arguments: `<root-dir-or-tar> <output.img> [root-uuid] [size-mib]` (defaults: UUID `11111111-2222-3333-4444-555555555555`, size `4096` MiB). Use the same UUID in `services.nix-orchard.rootUuid`.

> [!NOTE]
> `build-hfs-image` formats HFS+ and unpacks files with `0:0` ownership inside a short-lived local KVM helper VM, so `/dev/kvm` is required but host `root` is not.

## Option B: Builder Image for `ssh-ng` Mode

In `ssh-ng` mode, macOS runs `sshd` and `nix-daemon` inside the VM and builds against its own local `/nix/store`.

### 1. Prepare the root directory

Start from a macOS rootfs containing an `aarch64-darwin` Nix installation and OpenSSH (`sshd`), then run:

```bash
# If nix-orchard is already configured with autoGenerateKey = true, export its key:
orchard pubkey > /tmp/orchard.pub

nix run github:ChanningHe/nix-orchard#prepare-rootfs -- \
  ./macos-builder-root \
  --pubkey /tmp/orchard.pub
```

This rewrites `arm64e` Mach-O binaries (pass `--skip-rewrite` to skip), installs the `nix-orchard` LaunchDaemons (`bootstrap`, `sshd`, `nix-daemon`) and `/private/etc/nix/nix.conf`, and authorizes the SSH public key for `root` and `builder`.

### 2. Pack into a bootable HFS+ image

```bash
nix run github:ChanningHe/nix-orchard#build-hfs-image -- \
  ./macos-builder-root \
  /var/lib/nix-orchard/macos-builder.img \
  11111111-2222-3333-4444-555555555555 \
  4096
```

If you plan to build large closures, set `services.nix-orchard.storage.extraStoreDiskSizeGiB` (e.g. `100`) to attach a separate persistent `/nix` store disk instead of enlarging the root image.

## KernelCollection Notes

- **`kc-free.bin` vs `kc-apple.bin`:** `kc-free.bin` omits Apple's `Sandbox.kext`, so `nix-orchard`'s default `nix.conf` and `external-builder` runner disable Darwin Nix sandboxing (`sandbox = false` / `_NIX_TEST_NO_SANDBOX=1`). Both `kc-free.bin` and `kc-apple.bin` include Apple's native `com.apple.filesystems.nfs` and `tmpfs` needed by `external-builder` mode.
- **Compressed archives:** You can point `kernelCollection` directly at a `.tar.gz` / `.tar.zst` archive with `extractMember`, e.g.:

```nix
services.nix-orchard.kernelCollection = {
  url = "https://artifacts.example.com/apple-kc-kit.tar.gz";
  extractMember = "apple-kc-kit/kc-free.bin";
  sha256 = "sha256-...";
};
```

## Hosting Images Remotely

Both `diskImage` and `kernelCollection` accept a URL with automatic caching under `stateDir`, SHA-256 verification (hex or Nix SRI `sha256-...`), and transparent decompression (`zstd`, `xz`, `gzip`, `bzip2`):

```nix
services.nix-orchard.diskImage = {
  url = "https://artifacts.example.com/macos-ext.img.zst";
  sha256 = "sha256-...";
  # Optional: runtime HTTP headers (e.g. Authorization: Bearer ...) kept out of /nix/store
  headersFile = "/run/secrets/orchard-headers";
};
```

Artifacts are fetched automatically before the daemon starts, or manually with `sudo orchard fetch`.

## Warm Snapshots

Once `nix-orchard.service` is running with `backend = "cloud-hypervisor"` and `lifecycle.snapshot.enable = true`:

```bash
sudo orchard snapshot
```

This cold-boots macOS once until ready, pauses the VM, and saves a sparse memory + CoW disk snapshot under `stateDir`. Subsequent builds restore in ~0.9 s instead of ~7–9 s cold boot.

Re-run `sudo orchard snapshot` whenever you change:
- `diskImage` or `kernelCollection`
- `cpus`, `memoryGiB`, or `advanced.*` memory settings
- `bootArgs` or guest kernel updates (stale snapshots are detected automatically via fingerprint and fall back to cold boot until refreshed)
