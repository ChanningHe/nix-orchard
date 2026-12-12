# Configuration Reference

`nix-orchard` is configured declaratively via the NixOS module `services.nix-orchard`. On rebuild, NixOS generates an immutable `/etc/nix-orchard/config.json` and runs `nix-orchard.service` under an unprivileged `nix-orchard` user.

## Core Options

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enable` | bool | `false` | Enable `nix-orchard.service` and install the `orchard` CLI |
| `mode` | `"external-builder"` \| `"ssh-ng"` | `"external-builder"` | Nix integration mode |
| `acceptAppleLicense` | bool | `false` | Acknowledge compliance with Apple's macOS SLA; required only when `diskImage = null` and `provisioning.ipswPath = null` |
| `backend` | `"cloud-hypervisor"` \| `"qemu"` | `"cloud-hypervisor"` | KVM VMM backend (`external-builder` requires `cloud-hypervisor`) |
| `diskImage` | null, path, URL, or attrset | `null` | macOS HFS+ disk image source; `null` enables automatic provisioning in `external-builder` mode |
| `kernelCollection` | path, URL, or attrset | pinned `kc-free.bin` | `xnulinux` KernelCollection; defaults to the SHA-256-verified open-source `apple-kc-kit.tar.gz` release |
| `rootUuid` | string \| null | `null` | Optional GPT partition UUID; when `null`, auto-detected from GPT partition 1 of `diskImage` |
| `cpus` | positive int | `8` | vCPUs dedicated to hosted macOS (KVM adds +2 for the host Linux wrapper) |
| `memoryGiB` | positive int | `12` | RAM (GiB) exposed to macOS; CMA/FKI/VM pools are sized automatically |
| `bootArgs` | string | mode-dependent | Extra XNU `boot-args` passed to `xnu.ko` |
| `stateDir` | string | `"/var/lib/nix-orchard"` | Cache for fetched/provisioned images, overlays, snapshots, and generated SSH keys |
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

## Automatic Provisioning Options (`provisioning.*`)

Used when `mode = "external-builder"` and `diskImage = null`:

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `provisioning.ipswUrl` | string \| null | `null` | Override the Apple IPSW URL (defaults to the version-matched `"ipsw"` URL in `apple-kc-kit`'s `kit.json`) |
| `provisioning.ipswPath` | string \| null | `null` | Local `.ipsw` or extracted `RestoreRamDisk` `.dmg`/`.raw` file for offline provisioning |
| `provisioning.ramdiskSha256` | string \| null | `null` | Optional SHA-256 checksum (hex or Nix SRI) verified on the extracted `RestoreRamDisk` |
| `provisioning.imageSizeMiB` | positive int | `10240` | Size (MiB) of the auto-provisioned thin HFS+ disk image |
| `provisioning.storeImageMiB` | positive int | `32768` | Size (MiB) of the sparse HFSX store image partition (`disk0s2`) |
| `provisioning.scratchMiB` | positive int | `65536` | Size (MiB) of the sparse HFSX scratch partition (`disk0s3`) that receives build outputs |
| `provisioning.nopac` | `"auto"` \| `"always"` \| `"never"` | `"auto"` | Whether to run `rewrite-macho-tree` (`"auto"` checks `/proc/cpuinfo` for `paca`) |

## `external-builder` Options (`mode = "external-builder"`)

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `externalBuilder.autoRegister` | bool | `true` | Adds `external-builders` experimental feature and registers `orchard` in `nix.settings.external-builders` |
| `externalBuilder.maxConcurrentVms` | positive int | `2` | Maximum concurrent per-derivation macOS VMs |
| `externalBuilder.timeoutSeconds` | positive int | `3600` | Per-derivation build timeout |
| `externalBuilder.restoreMode` | `"auto"` \| `"copy"` \| `"ondemand"` | `"auto"` | Cloud Hypervisor snapshot memory restore strategy |
| `externalBuilder.streamDiskMiB` | positive int | `65536` | Size (MiB) of the sparse per-build stream disk; bounds the inputs sent to and the outputs returned from the guest |
| `externalBuilder.autoRefresh` | bool | `true` | Re-capture the warm snapshot after 60 s idle once its store image is stale: at least two warm builds sent ≥ 256 MiB of inputs outside the image and the image would take new trusted hot roots; at most once per 30 min, failed attempts included. The JSON config keys `external_builder.auto_refresh_{miss_mib,min_interval_sec,idle_sec}` tune the three numbers |

## Lifecycle & Warm Snapshots (`lifecycle.*`)

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `lifecycle.mode` | `"persistent"` \| `"ephemeral"` | `"persistent"` | VM lifecycle for `mode = "ssh-ng"` |
| `lifecycle.idleTimeoutSeconds` | positive int | `180` | Idle seconds before tearing down an ephemeral `ssh-ng` VM |
| `lifecycle.bootTimeoutSeconds` | positive int | `90` | Maximum seconds to wait for guest `sshd` on wake (`ssh-ng`) |
| `lifecycle.internalSshPort` | port | `12222` | Internal loopback port between `orchard daemon` and the VMM (`ssh-ng` ephemeral) |
| `lifecycle.snapshot.enable` | bool | `true` | Use Cloud Hypervisor warm snapshot restore when available |
| `lifecycle.snapshot.autoWarm` | bool | `true` | Automatically capture a warm snapshot in the background on daemon startup if missing or stale |
| `lifecycle.snapshot.memoryRestoreMode` | `"auto"` \| `"ondemand"` \| `"copy"` | `"ondemand"` | Snapshot memory restore mode (`ssh-ng` ephemeral; falls back to `copy` if `userfaultfd` is restricted) |
| `lifecycle.snapshot.syncClockOnWake` | bool | `true` | Sync macOS wall clock over SSH immediately after snapshot wake (`ssh-ng` ephemeral) |

## `ssh-ng` Options (`ssh.*`, `nix.*`)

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
| `storage.mode` | `"overlay"` \| `"direct"` | `"overlay"` | `overlay` creates a CoW overlay (`FICLONE` reflink or QCOW2 v3 fallback); `direct` mounts the base image read-write |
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
- **Local files:** Any local `diskImage.path`, `kernelCollection.path`, or `provisioning.ipswPath` must be readable by `nix-orchard`.
- **CLI access:** `/run/nix-orchard/control.sock` has permissions `0660` (`nix-orchard:nix-orchard`). Run daemon-control commands (`orchard status`, `snapshot`, `sleep`) with `sudo`, or add your user to `users.groups.nix-orchard.members`.
- **Build-user access:** Nix runs `external-builders` as the allocated build user (`nixbld1..N`) with only that user's supplementary groups, so in `external-builder` mode the module adds every `nixbldN` to the `nix-orchard` group (control socket + read-only `stateDir`). `nix.settings.auto-allocate-uids` is rejected by an assertion: dynamically allocated uids get no supplementary groups.

## Advanced Memory Tuning (`advanced.*`)

By default, memory pools are computed automatically from `cpus` and `memoryGiB`:

- `vmVcpus = cpus + 2`
- `xnuRamMiB = memoryGiB * 1024`
- `fkiReserveMiB = xnuRamMiB + 512`
- `cmaMiB = fkiReserveMiB + 512`
- `vmMemoryMiB = low + 512 + low / 32` with `low = cmaMiB + 3072` (when `cmaMiB >= 2560`: guest Linux keeps 1–4 GiB, CMA sits at 4 GiB+, and the headroom above it scales with RAM because arm64 allocates the memmap (~RAM/64), initrd and FDT top-down before reserving CMA), otherwise `cmaMiB + 2048`

Override any of these individually under `services.nix-orchard.advanced.{vmVcpus,vmMemoryMiB,cmaMiB,fkiReserveMiB,xnuRamMiB}`. The module enforces `vmVcpus > cpus` and `vmMemoryMiB > cmaMiB > fkiReserveMiB > xnuRamMiB` at evaluation time.

## Standalone CLI Usage

Pass a custom config file via `--config` or `ORCHARD_CONFIG`:

```bash
orchard --config ./my-orchard.json doctor --json
```
