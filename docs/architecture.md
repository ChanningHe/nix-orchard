# Architecture & Benchmarks

## How `nix-orchard` Works

```text
Host Nix (aarch64-linux)
  │
  ├─ external-builder mode ──▶ orchard external-build ──┐
  └─ ssh-ng mode ───────────▶ ssh-ng://orchard ─────────┤ (Unix socket / TCP)
                                                        ▼
                                          orchard daemon (non-root)
                                            │  ├─ Async provisioning & auto-warm
                                            │  ├─ Cloud Hypervisor (--seccomp true)
                                            │  ├─ passt (vhost-user networking)
                                            │  └─ unfs3 (read-only /nix/store, external-builder)
                                            ▼
                                    Guest Linux (KVM)
                                      └─ xnulinux-nopac (fki.ko + xnu.ko)
                                           └─ Hosted XNU / macOS (aarch64-darwin)
```

### Key Components

- **Single Rust binary (`orchard`):** One zero-dependency (`std`-only) binary handles the systemd daemon, asynchronous provisioning, Cloud Hypervisor REST control over Unix socket, `passt` and `unfs3` lifecycle with `PR_SET_PDEATHSIG` child cleanup, CoW disk overlays (native `FICLONE` reflink on ZFS/Btrfs/XFS with pure-Rust QCOW2 v3 fallback), GPT UUID auto-detection, and the CLI.
- **Pure-Nix guest & provisioner initrds:** Both the runtime guest Linux initramfs (`fki.ko` + `xnu.ko`) and the Cloud Hypervisor image-provisioning initramfs (`apfs-fuse` + `mkfs.hfsplus` + `rewrite-macho-tree` + Darwin guest tools) are built reproducibly at Nix build time.
- **Zero-privilege automatic image provisioning:** On first startup (when `diskImage = null`), `orchard daemon` binds its control socket and notifies systemd `READY=1` immediately so `nixos-rebuild switch` never blocks. A background thread fetches `kc-free.bin` + `kit.json`, extracts the version-matched ~356 MiB macOS `RestoreRamDisk` via HTTP range requests, unwraps its ASN.1 `IM4P` wrapper, converts APFS → Journaled HFS+ inside a ~9 s Cloud Hypervisor helper VM (zero QEMU, zero host root/FUSE), and automatically captures the initial warm snapshot.
- **ARMv8.2-A non-PAC compatibility:** `xnulinux-nopac` rewrites `arm64e` PAC instructions (automatically triggered when `/proc/cpuinfo` lacks `paca`) and emulates missing ARMv8.3/8.4 EL0 instructions (`FEAT_LRCPC2`, `FEAT_SHA3`, `FEAT_PAuth`) so unmodified upstream Nixpkgs `aarch64-darwin` binaries (`clang`, `nix`, `openssh`, etc.) run on ARMv8.2-A hardware such as Ampere Altra.
- **Event-driven virtual Ethernet:** `xnulinux-nopac` replaces polling inside `XnuEthernet` with an interrupt-driven RX path, avoiding high packet-latency floors without rebuilding the Apple KernelCollection.

## Mode Internals

### `external-builder` Mode (Default)

1. Host Nix invokes `orchard external-build <build.json>` for each `aarch64-darwin` derivation.
2. `orchard external-build` requests a VM slot from `orchard daemon` (waiting automatically if first-time background provisioning is still finishing, and bounded by `externalBuilder.maxConcurrentVms`).
3. An isolated per-derivation VM restores from the warm snapshot (~0.9 s) alongside a dedicated `passt` network process and a per-build `unfs3` server exposing host `/nix/store` read-only and a staging directory read-write.
4. Inside macOS, `orchard-ext-ctl` connects to the host over a length-prefixed binary framed protocol, mounts `/nix/store` via Apple's native `com.apple.filesystems.nfs` (`orchard-mount-nfs`), creates a local `tmpfs` `/build` directory, executes the derivation builder, and streams logs and stage transitions back in real time.
5. On completion, built outputs are copied back to the host staging path for Nix to import into `/nix/store`, and the ephemeral VM, overlay, and temporary processes are immediately destroyed.

#### Why NFSv3 instead of XNU `virtiofs`?

Apple's KernelCollection does not include a `virtio-fs` VFS kext (and macOS has no in-tree FUSE client). Building a custom XNU VFS filesystem driver would require maintaining an out-of-tree kext across XNU releases, whereas Apple ships `com.apple.filesystems.nfs` in every KernelCollection. Combined with event-driven `XnuEthernet`, `passt`, and a local macOS `tmpfs` `/build`, NFSv3 executes unsigned Nixpkgs toolchains directly from the host `/nix/store` with near-local-disk performance and zero XNU kext maintenance.

### `ssh-ng` Mode (`ephemeral` & `persistent`)

- **`persistent`:** Keeps a single hosted macOS VM running continuously under `nix-orchard.service`, forwarding SSH on `networking.sshPort` (or a host TAP interface).
- **`ephemeral`:** `orchard daemon` listens on `networking.sshPort` with zero idle guest RAM. On the first incoming `ssh-ng://` connection, it wakes macOS (via Cloud Hypervisor warm snapshot in ~0.9 s or cold boot in ~6.8 s), proxies all SSH connections while builds run, and destroys the VM and CoW overlay after `lifecycle.idleTimeoutSeconds` of inactivity.

## Benchmarks

Measured on **Ampere Altra Q80-30** (ARMv8.2-A, no hardware PAC, NixOS `aarch64-linux`, ZFS with reflink enabled), **Cloud Hypervisor**, **4 XNU vCPUs / 3.5–4 GiB XNU RAM**:

| Operation | Measured Time |
| :--- | :--- |
| Auto-provision thin HFS+ image from cached `RestoreRamDisk` | ~9.0 s |
| Initial background warm-snapshot capture | ~13 s |
| Cached daemon restart to `ready` | < 1 s |
| Cold boot to macOS userland | ~6.8–9.2 s |
| Warm snapshot restore (`external-builder`) | ~0.88–1.35 s |
| Warm snapshot restore (`ssh-ng` ephemeral) | ~0.92 s |
| End-to-end `hello` (`clang -O2` + run, `external-builder` warm) | ~10.1–10.5 s |
| End-to-end `zlib-1.3.2` (`external-builder` warm, NFSv3 `/nix/store`) | ~46.1 s |
| End-to-end `zlib-1.3.2` (`ssh-ng`, local `virtio-blk` `/nix/store`) | ~34.7 s |
