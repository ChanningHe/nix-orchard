# nix-orchard

Run a headless `aarch64-darwin` (macOS) Nix builder on ARM64 Linux hosts with KVM — including ARMv8.2-A CPUs without hardware Pointer Authentication (PAC) such as Ampere Altra, powered by [xnulinux-nopac](https://github.com/ChanningHe/xnulinux-nopac).

- **Single static-style Rust binary (`orchard`)** — zero external crates, zero Python/shell runtime dependencies, non-root `nix-orchard` systemd daemon (`Type=notify`, optional `WatchdogSec`).
- **Lightweight VMM** — defaults to Cloud Hypervisor + `passt` (`vhost-user`), requiring no QEMU at runtime, with automatic reflink (`FICLONE`) or QCOW2 v3 copy-on-write overlays.
- **Two Nix integration modes** — Nix 2.32+ `external-builder` (direct host `/nix/store` sharing over NFSv3, zero store inside macOS) or classic `ssh-ng://` remote builder (persistent or ephemeral on-demand).
- **Sub-second wake** — Cloud Hypervisor warm snapshots restore a ready macOS builder in ~0.9 s with zero idle guest RAM.

## Requirements

- **Host:** `aarch64-linux` (NixOS) with `/dev/kvm` access.
- **Nix:** Nix 2.32+ for `mode = "external-builder"`; any Nix version for `mode = "ssh-ng"`.
- **macOS artifacts (user-supplied):** a prepared HFS+ macOS root disk image and an `xnulinux` KernelCollection (`kc-free.bin` or `kc-apple.bin`). See [docs/images.md](docs/images.md).

## Choosing a Mode

| Mode | Nix version | macOS image | Idle RAM | Wake time (warm) | Best for |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`external-builder`** | Nix 2.32+ | ~1.25 GiB thin image (0 B `/nix/store`) | 0 MiB | ~0.9 s | Clean per-derivation isolation, zero image maintenance, shared host `/nix/store` |
| **`ssh-ng` (`ephemeral`)** | Any | Full builder image (with Nix + `sshd`) | 0 MiB | ~0.9 s | Standard Nix versions, fast local `virtio-blk` builds, on-demand wake & idle sleep |
| **`ssh-ng` (`persistent`)** | Any | Full builder image (with Nix + `sshd`) | Guest RAM | Instant | Continuous CI workloads needing zero wake latency |

## Quick Start

Add `nix-orchard` to your NixOS flake inputs and enable the module.

### Example (`external-builder` mode)

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nix-orchard.url = "github:ChanningHe/nix-orchard";
    nix-orchard.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { nixpkgs, nix-orchard, ... }: {
    nixosConfigurations.my-arm-host = nixpkgs.lib.nixosSystem {
      system = "aarch64-linux";
      modules = [
        nix-orchard.nixosModules.default
        {
          services.nix-orchard = {
            enable = true;
            mode = "external-builder";

            cpus = 8;
            memoryGiB = 8;

            diskImage = "/var/lib/nix-orchard/macos-ext.img";
            kernelCollection = "/var/lib/nix-orchard/kc-free.bin";
            rootUuid = "11111111-2222-3333-4444-555555555555";

            lifecycle.snapshot.enable = true;
            watchdog.enable = true;
          };
        }
      ];
    };
  };
}
```

For classic `ssh-ng://` mode instead, omit `mode = "external-builder"`, set `nix.autoRegisterBuildMachine = true;` (and optionally `lifecycle.mode = "ephemeral";`). See [examples/](examples/) for complete configurations.

### Initialize and Verify

After `nixos-rebuild switch`:

```bash
# 1. Verify KVM, artifacts, reflink/overlay support, and Nix registration
sudo orchard doctor

# 2. Capture a warm snapshot once (~0.9 s restore for subsequent builds)
sudo orchard snapshot

# 3. Run an end-to-end aarch64-darwin build test
orchard test
```

Now build any `aarch64-darwin` package directly from your Linux host:

```bash
nix build nixpkgs#legacyPackages.aarch64-darwin.hello --rebuild
```

## CLI Reference

The `orchard` binary reads `/etc/nix-orchard/config.json` by default (override with `--config <path>` or `ORCHARD_CONFIG`). Commands that talk to `/run/nix-orchard/control.sock` require `sudo` or membership in the `nix-orchard` group.

| Command | Description |
| :--- | :--- |
| `orchard status [--json]` | Show daemon state, active VM(s), and snapshot availability |
| `orchard doctor [--json]` | Check `/dev/kvm`, artifacts, CoW reflink support, snapshot, and Nix config |
| `orchard snapshot` | Capture or refresh the Cloud Hypervisor warm snapshot |
| `orchard test [attr]` | Run an end-to-end `aarch64-darwin` build test |
| `orchard console` | Tail the live XNU / macOS serial console log |
| `orchard fetch [--force]` | Fetch, verify SHA-256, and decompress remote artifacts |
| `orchard sleep [--force]` | Tear down an idle ephemeral VM (`ssh-ng` ephemeral mode) |
| `orchard ssh [args...]` | Open an SSH session or run a command in macOS (`ssh-ng` mode) |
| `orchard ping` | Test SSH and `nix-daemon` reachability (`ssh-ng` mode) |
| `orchard pubkey` | Print the host SSH public key for authorizing in macOS (`ssh-ng` mode) |
| `orchard reset-overlay` | Delete CoW disk overlays for a clean next boot (`ssh-ng` mode) |

## Documentation & Examples

- [Preparing macOS Images](docs/images.md) — building thin `external-builder` or `ssh-ng` HFS+ images, remote artifact hosting, and warm snapshots.
- [Configuration Reference](docs/configuration.md) — all `services.nix-orchard` options, storage, networking, and non-root permissions.
- [Architecture & Benchmarks](docs/architecture.md) — how the stack works under the hood and measured Ampere Altra Q80-30 timings.
- Ready-to-use NixOS examples:
  - [examples/nixos-external-builder.nix](examples/nixos-external-builder.nix)
  - [examples/nixos-ephemeral-snapshot.nix](examples/nixos-ephemeral-snapshot.nix)
  - [examples/nixos-url-image.nix](examples/nixos-url-image.nix)
  - [examples/nixos-local-image.nix](examples/nixos-local-image.nix)

## Legal

This repository contains **no Apple binaries, IPSWs, KernelCollections, or macOS disk images**. You must supply your own legitimately obtained macOS artifacts and comply with applicable software licenses.
