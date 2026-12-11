# Configuration Reference

`nix-orchard` is configured declaratively via the NixOS module `services.nix-orchard`. On rebuild, NixOS generates an immutable `/etc/nix-orchard/config.json` and runs `nix-orchard.service` under a dedicated unprivileged `nix-orchard` user.

## Core Options

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enable` | bool | `false` | Enable the `nix-orchard` service and install the `orchard` CLI |
| `mode` | `"ssh-ng"` \| `"external-builder"` | `"ssh-ng"` | Nix integration mode |
| `backend` | `"cloud-hypervisor"` \| `"qemu"` | `"cloud-hypervisor"` | KVM VMM backend (`external-builder` requires `cloud-hypervisor`) |
| `diskImage` | path, URL, or attrset | *(required)* | macOS HFS+ disk image source |
| `kernelCollection` | path, URL, or attrset | *(required)* | `xnulinux` KernelCollection (`kc-free.bin` or `kc-apple.bin`) |
| `rootUuid` | string | *(required)* | GPT partition UUID of the macOS root volume |
| `cpus` | positive int | `8` | vCPUs dedicated to hosted macOS (KVM adds +2 for host Linux wrapper) |
| `memoryGiB` | positive int | `12` | RAM (GiB) exposed to macOS; CMA/FKI/VM pools are sized automatically |
| `bootArgs` | string | mode-dependent | Extra XNU `boot-args` passed to `xnu.ko` |
| `stateDir` | string | `"/var/lib/nix-orchard"` | Cache for fetched images, overlays, snapshots, and generated SSH keys |
| `consoleLogFile` | string | `"/var/log/nix-orchard/console.log"` | Serial console log path |

### Artifact Source Format (`diskImage` & `kernelCollection`)

Pass either a string (local path or `http(s)://`/`file://` URL) or an attribute set:

```nix
{
  path = null;          # Local file path (mutually exclusive with url)
  url = null;           # Remote http://, https://, or file:// URL
  sha256 = null;        # 64-char hex or Nix SRI "sha256-..." checksum
  compression = "auto"; # "auto" | "none" | "zstd" | "xz" | "gzip" | "bzip2"
  extractMember = null; # Optional tarball member path to extract
  headersFile = null;   # Runtime file with HTTP headers (one per line)
}
```

## `external-builder` Options (`mode = "external-builder"`)

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `externalBuilder.autoRegister` | bool | `true` | Adds `external-builders` experimental feature and registers `orchard` in `nix.settings.external-builders` |
| `externalBuilder.maxConcurrentVms` | positive int | `2` | Maximum concurrent per-derivation macOS VMs |
| `externalBuilder.timeoutSeconds` | positive int | `3600` | Per-derivation build timeout |
| `externalBuilder.restoreMode` | `"auto"` \| `"copy"` \| `"ondemand"` | `"auto"` | Cloud Hypervisor snapshot memory restore strategy |

> [!TIP]
> Keep `lifecycle.snapshot.enable = true` (the default) and run `sudo orchard snapshot` after deploying so each derivation restores in ~0.9 s instead of cold-booting.

## `ssh-ng` Options (`mode = "ssh-ng"`)

### Lifecycle & Warm Snapshots (`lifecycle.*`)

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `lifecycle.mode` | `"persistent"` \| `"ephemeral"` | `"persistent"` | Run continuously, or wake on first SSH connection and tear down when idle |
| `lifecycle.idleTimeoutSeconds` | positive int | `180` | Idle seconds before tearing down an ephemeral VM and wiping its overlay |
| `lifecycle.bootTimeoutSeconds` | positive int | `90` | Maximum seconds to wait for guest `sshd` on wake |
| `lifecycle.internalSshPort` | port | `12222` | Internal loopback port between `orchard daemon` and the VMM |
| `lifecycle.snapshot.enable` | bool | `true` | Use Cloud Hypervisor warm snapshot restore if available |
| `lifecycle.snapshot.memoryRestoreMode` | `"auto"` \| `"ondemand"` \| `"copy"` | `"ondemand"` | Snapshot memory restore mode (`ondemand` falls back to `copy` if `userfaultfd` is restricted) |
| `lifecycle.snapshot.syncClockOnWake` | bool | `true` | Sync macOS wall clock over SSH immediately after snapshot wake |

`lifecycle.mode = "ephemeral"` requires `networking.mode = "user"` and `storage.mode = "overlay"`.

### SSH & Nix Registration (`ssh.*`, `nix.*`)

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `ssh.user` | string | `"builder"` | SSH user inside macOS |
| `ssh.hostAlias` | string | `"orchard"` | Host alias added to `/etc/ssh/ssh_config` |
| `ssh.targetAddress` | string \| null | `null` | Target IP for `networking.mode = "tap"` |
| `ssh.privateKeyFile` | string \| null | `null` | External private key path (e.g. from agenix/sops-nix) |
| `ssh.autoGenerateKey` | bool | `true` | Auto-generate an ed25519 keypair in `stateDir/ssh` when `privateKeyFile = null` |
| `nix.autoRegisterBuildMachine` | bool | `false` | Enable `nix.distributedBuilds` and register `ssh-ng://<hostAlias>` in `nix.buildMachines` |
| `nix.maxJobs` | positive int | `4` | `nix.buildMachines` `maxJobs` |
| `nix.speedFactor` | positive int | `2` | `nix.buildMachines` `speedFactor` |
| `nix.supportedFeatures` | list of string | `[ "big-parallel" ]` | Advertised Nix system features |
| `nix.mandatoryFeatures` | list of string | `[ ]` | Required Nix mandatory features |

## Storage & Networking

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `storage.mode` | `"overlay"` \| `"direct"` | `"overlay"` | `overlay` creates a CoW overlay (reflink raw on ZFS/Btrfs/XFS, QCOW2 v3 fallback); `direct` mounts the base image read-write |
| `storage.cacheMode` | `"writeback"` \| `"writethrough"` \| `"none"` | `"writeback"` | Disk cache mode for `backend = "qemu"` |
| `storage.extraStoreDiskSizeGiB` | positive int \| null | `null` | Attach a persistent `/dev/vdb` disk for `/nix` store data (`ssh-ng` mode) |
| `networking.mode` | `"user"` \| `"tap"` | `"user"` | `user` uses rootless `passt` (or SLIRP on QEMU); `tap` attaches to an existing host TAP interface |
| `networking.sshBindAddress` | string | `"127.0.0.1"` | Bind address for forwarded SSH in `user` mode |
| `networking.sshPort` | port | `2222` | Host port forwarded to guest port 22 |
| `networking.tapInterface` | string | `"tap-orchard"` | Host TAP interface name in `tap` mode |
| `networking.extraHostForwards` | list of string | `[ ]` | Extra port forwards (e.g. `"127.0.0.1/5900:5900"`) |

## Watchdog & Service Supervision

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `watchdog.enable` | bool | `false` | Enables native systemd `WatchdogSec=60s` liveness heartbeats |
| `watchdog.restartOnFailure` | bool | `true` | Sets `Restart=on-failure` on `nix-orchard.service` |

## Permissions (Non-Root Daemon)

`nix-orchard.service` runs as `User = "nix-orchard"`, `Group = "nix-orchard"` with `SupplementaryGroups = [ "kvm" ]` (and `CAP_NET_ADMIN` only when `networking.mode = "tap"`):

- **Secrets:** Files referenced by `diskImage.headersFile`, `kernelCollection.headersFile`, or `ssh.privateKeyFile` (e.g. agenix / sops-nix) must be readable by `nix-orchard` (`owner = "nix-orchard"` or `group = "nix-orchard"` with `0440`).
- **Local images:** Local `diskImage.path` and `kernelCollection.path` files must be readable by `nix-orchard`.
- **CLI access:** `/run/nix-orchard/control.sock` has permissions `0660` (`nix-orchard:nix-orchard`). Run daemon-control commands (`orchard status`, `snapshot`, `sleep`) with `sudo`, or add your user to `users.groups.nix-orchard.members`.

## Advanced Memory Tuning (`advanced.*`)

By default, memory pools are computed automatically from `cpus` and `memoryGiB`:

- `vmVcpus = cpus + 2`
- `xnuRamMiB = memoryGiB * 1024`
- `fkiReserveMiB = xnuRamMiB + 512`
- `cmaMiB = fkiReserveMiB + 512`
- `vmMemoryMiB = cmaMiB + 3328` (when `cmaMiB >= 2560`, reserving 1–4 GiB for guest Linux with CMA at 4 GiB+) or `cmaMiB + 2048`

Override any of these individually under `services.nix-orchard.advanced.{vmVcpus,vmMemoryMiB,cmaMiB,fkiReserveMiB,xnuRamMiB}`. The module enforces `vmVcpus > cpus` and `vmMemoryMiB > cmaMiB > fkiReserveMiB > xnuRamMiB` at evaluation time.

## Standalone CLI Usage

Outside NixOS, or for testing an alternate configuration, pass a custom config file via `--config` or `ORCHARD_CONFIG`:

```bash
orchard --config ./my-orchard.json doctor --json
```
