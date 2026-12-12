# nix-orchard

Run a headless `aarch64-darwin` (macOS) Nix builder on ARM64 Linux hosts with KVM — including ARMv8.2-A CPUs without hardware Pointer Authentication (PAC) such as Ampere Altra, powered by [xnulinux-nopac](https://github.com/ChanningHe/xnulinux-nopac).

- **Two-line NixOS setup** — defaults to Nix 2.32+ `external-builder` mode with automatic KernelCollection fetching, automatic thin macOS image provisioning directly from Apple's official CDN, automatic GPT UUID detection, and automatic background warm-snapshot capture.
- **Single zero-dependency Rust binary (`orchard`)** — pure `std`, zero Python/shell runtime wrappers, non-root `nix-orchard` systemd daemon (`Type=notify`, optional `WatchdogSec`).
- **Lightweight VMM** — Cloud Hypervisor + `passt` (`vhost-user`), zero QEMU dependency at runtime, with automatic `FICLONE` reflink or QCOW2 v3 copy-on-write overlays.
- **Sub-second wake & zero idle RAM** — warm Cloud Hypervisor snapshots restore a ready macOS builder in ~0.9 s; inputs and outputs travel as NARs on a per-build stream disk.

## Requirements

- **Host:** `aarch64-linux` (NixOS) with `/dev/kvm`.
- **Nix:** Nix 2.32+ for the default `external-builder` mode; any Nix version for `mode = "ssh-ng"`.

## Quick Start

Add `nix-orchard` to your NixOS flake and enable the module:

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
            acceptAppleLicense = true;
          };
        }
      ];
    };
  };
}
```

Run `nixos-rebuild switch`. The service starts immediately and initializes asynchronously in the background (first start takes ~30–60 s to fetch `kc-free.bin`, extract the ~356 MiB macOS `RestoreRamDisk`, build the thin HFS+ image, and capture the initial warm snapshot; subsequent starts are instant):

```bash
# Watch initialization progress and verify readiness
sudo orchard status
sudo orchard doctor

# Build any aarch64-darwin package directly from Linux
nix build nixpkgs#legacyPackages.aarch64-darwin.hello --rebuild
```

If you start a `nix build` while first-time initialization is still running, `orchard` waits automatically until provisioning finishes and then runs the build.

## Choosing a Mode

| Mode | Nix version | macOS image | Idle RAM | Wake time (warm) | Best for |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`external-builder`** *(default)* | Nix 2.32+ | Auto-provisioned ~1.5 GiB thin image (0 B `/nix/store`) | 0 MiB | ~0.9 s | Zero-config setup, per-derivation isolation, direct host `/nix/store` sharing |
| **`ssh-ng` (`ephemeral`)** | Any | User-supplied builder image (with Nix + `sshd`) | 0 MiB | ~0.9 s | Older Nix versions, local `virtio-blk` builds, on-demand wake & sleep |
| **`ssh-ng` (`persistent`)** | Any | User-supplied builder image (with Nix + `sshd`) | Guest RAM | Instant | Continuous CI workloads needing zero wake latency |

## CLI Reference

`orchard` reads `/etc/nix-orchard/config.json` by default (override with `--config <path>` or `ORCHARD_CONFIG`). Daemon-control commands require `sudo` or membership in the `nix-orchard` group.

| Command | Description |
| :--- | :--- |
| `orchard status [--json]` | Show daemon state, provisioning phase, active VM(s), and snapshot freshness |
| `orchard doctor [--json]` | Check `/dev/kvm`, CPU features, reflink CoW, artifacts, GPT UUID, and Nix config |
| `orchard snapshot` | Manually capture or refresh the Cloud Hypervisor warm snapshot |
| `orchard test [attr]` | Run an end-to-end `aarch64-darwin` build test |
| `orchard console` | Tail the live XNU / macOS serial console log |
| `orchard fetch [--force]` | Synchronously fetch/provision artifacts and rebuild the thin image |
| `orchard sleep [--force]` | Tear down an idle ephemeral VM (`ssh-ng` ephemeral mode) |
| `orchard ssh [args...]` | Open an SSH session or run a command in macOS (`ssh-ng` mode) |
| `orchard ping` | Test SSH and `nix-daemon` reachability (`ssh-ng` mode) |
| `orchard pubkey` | Print the host SSH public key for authorizing in macOS (`ssh-ng` mode) |
| `orchard reset-overlay` | Delete CoW disk overlays for a clean next boot (`ssh-ng` mode) |

## Documentation & Examples

- [Images & Provisioning](docs/images.md) — how automatic provisioning works, offline/custom images, and building `ssh-ng` images.
- [Configuration Reference](docs/configuration.md) — all `services.nix-orchard` options, storage, networking, and non-root permissions.
- [Architecture & Benchmarks](docs/architecture.md) — how the stack works under the hood and measured Ampere Altra Q80-30 timings.
- NixOS examples:
  - [examples/nixos-external-builder.nix](examples/nixos-external-builder.nix)
  - [examples/nixos-ephemeral-snapshot.nix](examples/nixos-ephemeral-snapshot.nix)
  - [examples/nixos-url-image.nix](examples/nixos-url-image.nix)
  - [examples/nixos-local-image.nix](examples/nixos-local-image.nix)

## Legal

This repository contains **no Apple binaries, IPSWs, KernelCollections, or macOS disk images**, and hardcodes no Apple CDN URLs. When `acceptAppleLicense = true` is set for automatic provisioning, your host downloads the version-matched macOS `RestoreRamDisk` directly from Apple's official CDN (using metadata from the open-source `apple-kc-kit`) and caches it locally in `/var/lib/nix-orchard`. You are responsible for complying with applicable software licenses.
