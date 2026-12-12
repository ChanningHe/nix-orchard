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
                                            │  └─ per-build stream disk (inputs/outputs as NARs, external-builder)
                                            ▼
                                    Guest Linux (KVM)
                                      └─ xnulinux-nopac (fki.ko + xnu.ko)
                                           └─ Hosted XNU / macOS (aarch64-darwin)
```

### Key Components

- **Single Rust binary (`orchard`):** One zero-dependency (`std`-only) binary handles the systemd daemon, asynchronous provisioning, Cloud Hypervisor REST control over Unix socket, `passt` lifecycle with `PR_SET_PDEATHSIG` child cleanup, CoW disk overlays (native `FICLONE` reflink on ZFS/Btrfs/XFS with pure-Rust QCOW2 v3 fallback), GPT UUID auto-detection, and the CLI.
- **Pure-Nix guest & provisioner initrds:** Both the runtime guest Linux initramfs (`fki.ko` + `xnu.ko`) and the Cloud Hypervisor image-provisioning initramfs (`apfs-fuse` + `mkfs.hfsplus` + `rewrite-macho-tree` + Darwin guest tools) are built reproducibly at Nix build time.
- **Zero-privilege automatic image provisioning:** On first startup (when `diskImage = null`), `orchard daemon` binds its control socket and notifies systemd `READY=1` immediately so `nixos-rebuild switch` never blocks. A background thread fetches `kc-free.bin` + `kit.json`, extracts the version-matched ~356 MiB macOS `RestoreRamDisk` via HTTP range requests, unwraps its ASN.1 `IM4P` wrapper, converts APFS → Journaled HFS+ inside a ~9 s Cloud Hypervisor helper VM (zero QEMU, zero host root/FUSE), and automatically captures the initial warm snapshot.
- **ARMv8.2-A non-PAC compatibility:** `xnulinux-nopac` rewrites `arm64e` PAC instructions (automatically triggered when `/proc/cpuinfo` lacks `paca`) and emulates missing ARMv8.3/8.4 EL0 instructions (`FEAT_LRCPC2`, `FEAT_SHA3`, `FEAT_PAuth`) so unmodified upstream Nixpkgs `aarch64-darwin` binaries (`clang`, `nix`, `openssh`, etc.) run on ARMv8.2-A hardware such as Ampere Altra.
- **Event-driven virtual Ethernet:** `xnulinux-nopac` replaces polling inside `XnuEthernet` with an interrupt-driven RX path, avoiding high packet-latency floors without rebuilding the Apple KernelCollection.

## Mode Internals

### `external-builder` Mode (Default)

1. Host Nix invokes `orchard external-build <build.json>` for each `aarch64-darwin` derivation.
2. `orchard external-build` requests a VM slot from `orchard daemon` (waiting automatically if first-time background provisioning is still finishing, and bounded by `externalBuilder.maxConcurrentVms`).
3. The host writes the derivation's inputs (those missing from the snapshot's store image), its build directory and its build script as NARs to a fresh per-build stream disk. An isolated per-derivation VM restores from the warm snapshot (~0.9 s) inside a private user+net namespace, alongside a dedicated `passt` network process that only forwards the control port.
4. Inside macOS, `orchard-ext-ctl` connects to the host over a length-prefixed binary framed protocol. `orchard-store` verifies the stream (magic, nonce, SHA-256), unpacks the inputs into the store image partition (`disk0s2`) and `/build`, union-mounts the scratch partition (`disk0s3`) on `/nix/store`, executes the derivation builder, and streams logs and stage transitions back in real time.
5. On completion, the guest writes the declared outputs as NARs to the stream disk; the host checks the stream, restores them with `nix-store --restore` into a staging directory and renames them into `/nix/store`. The ephemeral VM, overlay, stream disk and temporary processes are immediately destroyed.

#### dyld closure pre-warming

macOS dyld can load a pre-built `PrebuiltLoaderSet` ("closure") for a program instead of resolving its dylibs at every launch; a configure run starts thousands of short processes, so this matters. dyld-27104 uses on-disk closures only when `/System/Library/CoreServices/DarwinVariant.plist` exists, which provisioning writes (empty plist) together with the root-owned `/private/var/db/com.apple.dyld/closure/`. A side effect: `os_variant_is_darwinos()` returns true inside the guest.

- **Which paths.** Every build reports its `inputPaths` to the daemon in `acquire_slot`; the daemon keeps the last 32 builds in `<stateDir>/prewarm-history.json` (mode `0640`, written only by the daemon). At capture time, paths used by at least 2 of them are kept if they are input-addressed and carry a signature by a key in `trusted-public-keys` (`nix path-info` + `nix store verify --sigs-needed 1`), together with their closures (`nix path-info --recursive`) under the same filter. Locally built and content-addressed paths are never put in the image or pre-warmed; a build gets them in its own stream. When the NARs would exceed 90% of `provisioning.storeImageMiB`, the least used roots are left out whole and a warning is logged.
- **Store image.** The capture writes those paths to its stream disk as an ordinary PUT and boots twice. The first VM unpacks them into the store image partition (`disk0s2`, `orchard-store fill`), remounts it read-only and has the host fsync the disk file (`DKIOCSYNCHRONIZECACHE`), then is discarded: the copies the fill leaves in the guest's page caches would otherwise sit in the snapshot's memory and make every restore slower. The second VM boots from the same disk, mounts the image read-only on `/nix/store`, pre-warms and is snapshotted. `meta.json` lists the names (`store_image`), and a build restored from that snapshot only sends the inputs the list lacks. A snapshot without the list, and a cold boot, send every input.
- **How.** The capture guest then runs `/sbin/dyld-prewarm -j <cpus>` over `bin`, `sbin` and `libexec` of the image's roots. It only launches arm64 Mach-O executables, with `DYLD_JUST_BUILD_CLOSURE=1`, so dyld builds the closure and exits before `main`. Closures are keyed by invocation path and bound to the image's files, which a restored build sees unchanged. Right before the snapshot, a self-check runs one pre-warmed probe (`true --version` when available) with `DYLD_PRINT_LOADERS=1`, and every image it loads must come through `PrebuiltLoader`. `meta.json` and `orchard status` report the counts, timing and self-check result. A failed pre-warm only costs speed: the snapshot is kept and a warning is logged. After pre-warming, the guest fills its free memory with zeros (`dd` from `/dev/zero`), because XNU does not clear freed pages and a restore copies every non-zero block.
- **Isolation.** The capture guest runs programs from the image, so it is isolated like a build: the daemon starts the capture in a child process (`orchard capture-vm`) that enters a private user+net namespace before it starts passt and Cloud Hypervisor. The guest reaches neither the host's loopback nor the network; the snapshot files keep the daemon's owner and group.
- **Refresh.** A fresh install has no history, so its first snapshot has an empty image and no closures. Once at least two warm builds have each sent 256 MiB or more of inputs outside the image, and the hot set holds trusted roots the image lacks, the daemon re-captures after 60 s idle, at most once per 30 min (`external_builder.auto_refresh`). `orchard snapshot` re-captures by hand.
- **Not covered.** Programs started through `DYLD_LIBRARY_PATH` / `DYLD_INSERT_LIBRARIES`, through a directory symlink or a relative path, and binaries produced inside a build load the normal way. That is slower, never wrong.

#### Why a stream disk instead of a shared filesystem?

Apple's KernelCollection has no `virtio-fs` VFS kext and macOS has no in-tree FUSE client, so the guest cannot mount the host's `/nix/store` without a network filesystem. The guest instead reads its inputs from, and writes its outputs to, a block device (`/dev/rmd0`, opened `O_DIRECT` by `xnu.ko`), at about 600 MB/s. The host runs no file server, and the only host state a guest can affect is the outputs the host restores from its stream and that the derivation declared.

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
| End-to-end `zlib-1.3.2` (`external-builder` warm, NFSv3 `/nix/store`, before the stream disk) | ~46.1 s |
| End-to-end `zlib-1.3.2` (`ssh-ng`, local `virtio-blk` `/nix/store`) | ~34.7 s |
