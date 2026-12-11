# Architecture & Benchmarks

## How `nix-orchard` Works

```text
Host Nix (aarch64-linux)
  │
  ├─ external-builder mode ──▶ orchard external-build ──┐
  └─ ssh-ng mode ───────────▶ ssh-ng://orchard ─────────┤ (Unix socket / TCP)
                                                        ▼
                                          orchard daemon (non-root)
                                            │  ├─ Cloud Hypervisor (--seccomp true)
                                            │  ├─ passt (vhost-user networking)
                                            │  └─ unfs3 (read-only /nix/store, external-builder)
                                            ▼
                                    Guest Linux (KVM)
                                      └─ xnulinux-nopac (fki.ko + xnu.ko)
                                           └─ Hosted XNU / macOS (aarch64-darwin)
```

### Key Components

- **Single Rust binary (`orchard`):** Replaces ad-hoc scripts with one zero-dependency (`std`-only) binary that handles the systemd daemon, Cloud Hypervisor REST control over Unix socket, `passt` and `unfs3` lifecycle with `PR_SET_PDEATHSIG` child cleanup, CoW disk overlays (native `FICLONE` reflink on ZFS/Btrfs/XFS with pure-Rust QCOW2 v3 fallback), and the CLI.
- **Pure-Nix guest initrd:** The guest Linux initramfs (containing `fki.ko` and `xnu.ko` from `xnulinux-nopac`) is built reproducibly at Nix evaluation/build time. Only small runtime overlays (such as the KernelCollection path and boot config) are appended when starting a VM.
- **ARMv8.2-A non-PAC compatibility:** `xnulinux-nopac` rewrites `arm64e` PAC instructions and emulates missing ARMv8.3/8.4 EL0 instructions (`FEAT_LRCPC2`, `FEAT_SHA3`, `FEAT_PAuth`) so unmodified upstream Nixpkgs `aarch64-darwin` binaries (`clang`, `nix`, `openssh`, etc.) run on ARMv8.2-A hardware such as Ampere Altra.
- **Event-driven virtual Ethernet:** `xnulinux-nopac` replaces polling inside `XnuEthernet` with an interrupt-driven RX path, avoiding high packet-latency floors without rebuilding the Apple KernelCollection.

## Mode Internals

### `external-builder` Mode

1. Host Nix invokes `orchard external-build <build.json>` for each `aarch64-darwin` derivation.
2. `orchard external-build` requests a VM slot from `orchard daemon` (bounded by `externalBuilder.maxConcurrentVms`).
3. The daemon starts an isolated per-derivation VM — restoring from the warm snapshot (~0.9 s) when available — along with a dedicated `passt` network process and a per-build `unfs3` server exposing host `/nix/store` read-only and a staging directory read-write.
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
| Cold boot to macOS userland | ~6.8–9.2 s |
| Warm snapshot restore (`external-builder`) | ~0.88–0.93 s |
| Warm snapshot restore (`ssh-ng` ephemeral) | ~0.92 s |
| End-to-end `hello` (`clang -O2` + run, `external-builder` warm) | ~10.5 s |
| End-to-end `zlib-1.3.2` (`external-builder` warm, NFSv3 `/nix/store`) | ~46.1 s |
| End-to-end `zlib-1.3.2` (`ssh-ng`, local `virtio-blk` `/nix/store`) | ~34.7 s |
