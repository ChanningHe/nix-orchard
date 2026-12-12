{ xnulinux-nopac }:

{ config, lib, pkgs, ... }:

let
  cfg = config.services.nix-orchard;
  system = pkgs.stdenv.hostPlatform.system;
  guestKernel = pkgs.linuxPackages.kernel;
  kmods = xnulinux-nopac.lib.${system}.mkXnulinuxKmods { kernel = guestKernel; };

  orchardPkg = import ../crates/orchard { inherit pkgs; };
  guestTools = import ../guest-tools { inherit pkgs; };
  unfs3Pkg = import ../unfs3 { inherit pkgs; };
  guestBaseInitrd = import ../image/mk-guest-initrd.nix {
    inherit pkgs guestKernel kmods;
  };
  provisionInitrd = import ../image/mk-provision-initrd.nix {
    inherit pkgs guestKernel guestTools;
    rewriteMachoTree = xnulinux-nopac.packages.${system}.rewrite-macho-tree;
    rewriteDyldCache = xnulinux-nopac.packages.${system}.rewrite-dyld-cache;
  };
  autoProvision = cfg.diskImage == null;

  artifactSubmodule = lib.types.submodule {
    options = {
      path = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Local filesystem path to the artifact.";
      };
      url = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Remote URL (http://, https://, file://) to download and cache in stateDir.";
      };
      sha256 = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional SHA-256 checksum (64-char hex or Nix SRI 'sha256-...') verified before decompression.";
      };
      compression = lib.mkOption {
        type = lib.types.enum [ "auto" "none" "zstd" "xz" "gzip" "bzip2" ];
        default = "auto";
        description = "Compression format; 'auto' infers from file/URL extension.";
      };
      extractMember = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional tarball member path to extract (e.g. 'apple-kc-kit/kc-free.bin').";
      };
      headersFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional runtime file containing HTTP headers (one per line, e.g. 'Authorization: Bearer ...') for private URLs.";
      };
    };
  };

  artifactType = lib.types.coercedTo lib.types.str
    (s:
      if lib.hasPrefix "http://" s || lib.hasPrefix "https://" s || lib.hasPrefix "file://" s then
        { url = s; }
      else
        { path = s; }
    )
    artifactSubmodule;

  # Automatic safe memory/CPU sizing derived from high-level cpus & memoryGiB
  xnuCpus = cfg.cpus;
  vmVcpus = if cfg.advanced.vmVcpus != null then cfg.advanced.vmVcpus else (cfg.cpus + 2);
  xnuRamMiB = if cfg.advanced.xnuRamMiB != null then cfg.advanced.xnuRamMiB else (cfg.memoryGiB * 1024);
  fkiReserveMiB = if cfg.advanced.fkiReserveMiB != null then cfg.advanced.fkiReserveMiB else (xnuRamMiB + 512);
  cmaMiB = if cfg.advanced.cmaMiB != null then cfg.advanced.cmaMiB else (fkiReserveMiB + 512);
  # Mirrors Resources::min_vm_memory_mib (config.rs). With CMA pinned at 4G, guest
  # Linux keeps 1G..4G; arm64 allocates the memmap (~RAM/64), initrd and FDT
  # top-down *before* reserving CMA, so headroom above the window scales with RAM.
  minVmMemoryMiB =
    if cmaMiB >= 2560 then
      let low = cmaMiB + 3072; in low + 512 + low / 32
    else cmaMiB + 2048;
  vmMemoryMiB =
    if cfg.advanced.vmMemoryMiB != null then cfg.advanced.vmMemoryMiB
    else minVmMemoryMiB;

  effectiveSshKey =
    if cfg.ssh.privateKeyFile != null then cfg.ssh.privateKeyFile
    else "${cfg.stateDir}/ssh/id_ed25519";

  nixPkg = if config.nix.package != null then config.nix.package else pkgs.nix;

  artifactToJson = src:
    lib.filterAttrs (_: v: v != null) {
      path = src.path;
      url = src.url;
      sha256 = src.sha256;
      compression = src.compression;
      extract_member = src.extractMember;
      headers_file = src.headersFile;
    };

  jsonFormat = pkgs.formats.json { };

  configData = {
    version = 1;
    mode = cfg.mode;
    backend = cfg.backend;
    state_dir = cfg.stateDir;
    runtime_dir = "/run/nix-orchard";
    control_socket = "/run/nix-orchard/control.sock";
    console_log_file = cfg.consoleLogFile;
    disk_image = if cfg.diskImage == null then null else artifactToJson cfg.diskImage;
    kernel_collection = artifactToJson cfg.kernelCollection;
    root_uuid = cfg.rootUuid;
    resources = {
      cpus = xnuCpus;
      vm_vcpus = vmVcpus;
      vm_memory_mib = vmMemoryMiB;
      cma_mib = cmaMiB;
      fki_reserve_mib = fkiReserveMiB;
      xnu_ram_mib = xnuRamMiB;
      boot_args = cfg.bootArgs;
    };
    storage = {
      mode = cfg.storage.mode;
      cache_mode = cfg.storage.cacheMode;
      extra_store_disk_gib =
        if cfg.storage.extraStoreDiskSizeGiB != null then cfg.storage.extraStoreDiskSizeGiB else 0;
    };
    networking = {
      mode = cfg.networking.mode;
      ssh_bind = cfg.networking.sshBindAddress;
      ssh_port = cfg.networking.sshPort;
      tap_interface = cfg.networking.tapInterface;
      extra_host_forwards = cfg.networking.extraHostForwards;
    };
    ssh = {
      user = cfg.ssh.user;
      host_alias = cfg.ssh.hostAlias;
      target_address = cfg.ssh.targetAddress;
      private_key_file = cfg.ssh.privateKeyFile;
      auto_generate_key = cfg.ssh.autoGenerateKey;
    };
    lifecycle = {
      mode = cfg.lifecycle.mode;
      idle_timeout_sec = cfg.lifecycle.idleTimeoutSeconds;
      boot_timeout_sec = cfg.lifecycle.bootTimeoutSeconds;
      internal_ssh_port = cfg.lifecycle.internalSshPort;
      snapshot_enable = cfg.lifecycle.snapshot.enable;
      snapshot_auto_warm = cfg.lifecycle.snapshot.autoWarm;
      restore_mode = cfg.lifecycle.snapshot.memoryRestoreMode;
      sync_clock_on_wake = cfg.lifecycle.snapshot.syncClockOnWake;
    };
    provisioning = {
      enabled = autoProvision;
      ipsw_url = cfg.provisioning.ipswUrl;
      ipsw_path = cfg.provisioning.ipswPath;
      ramdisk_sha256 = cfg.provisioning.ramdiskSha256;
      image_size_mib = cfg.provisioning.imageSizeMiB;
      store_image_mib = cfg.provisioning.storeImageMiB;
      scratch_mib = cfg.provisioning.scratchMiB;
      nopac = cfg.provisioning.nopac;
    };
    external_builder = {
      max_concurrent_vms = cfg.externalBuilder.maxConcurrentVms;
      timeout_sec = cfg.externalBuilder.timeoutSeconds;
      restore_mode = cfg.externalBuilder.restoreMode;
      snapshot_dir = "${cfg.stateDir}/external-snapshot";
      stream_disk_mib = cfg.externalBuilder.streamDiskMiB;
      auto_refresh = cfg.externalBuilder.autoRefresh;
    };
    tools = {
      cloud_hypervisor =
        if cfg.backend == "cloud-hypervisor" then "${pkgs.cloud-hypervisor}/bin/cloud-hypervisor"
        else "cloud-hypervisor";
      passt =
        if cfg.backend == "cloud-hypervisor" then "${pkgs.passt}/bin/passt"
        else "passt";
      unfsd =
        if cfg.mode == "external-builder" then "${unfs3Pkg}/bin/unfsd"
        else "unfsd";
      qemu =
        if cfg.backend == "qemu" then "${pkgs.qemu_kvm}/bin/qemu-system-aarch64"
        else "qemu-system-aarch64";
      ssh = "${pkgs.openssh}/bin/ssh";
      ssh_keygen = "${pkgs.openssh}/bin/ssh-keygen";
      nix = "${nixPkg}/bin/nix";
      nix_store = "${nixPkg}/bin/nix-store";
      curl = "${pkgs.curl}/bin/curl";
      tar = "${pkgs.gnutar}/bin/tar";
      zstd = "${pkgs.zstd}/bin/zstd";
      xz = "${pkgs.xz}/bin/xz";
      gzip = "${pkgs.gzip}/bin/gzip";
      bzip2 = "${pkgs.bzip2}/bin/bzip2";
      ipsw = if autoProvision then "${pkgs.ipsw}/bin/ipsw" else "ipsw";
      sgdisk = if autoProvision then "${pkgs.gptfdisk}/bin/sgdisk" else "sgdisk";
      guest_kernel = "${guestKernel}/Image";
      guest_base_initrd = "${guestBaseInitrd}";
      provision_initrd = if autoProvision then "${provisionInitrd}" else "";
    };
  };

  configFile = jsonFormat.generate "orchard-config.json" configData;
in
{
  options.services.nix-orchard = {
    enable = lib.mkEnableOption "headless aarch64-darwin Nix remote builder via xnulinux-nopac";

    mode = lib.mkOption {
      type = lib.types.enum [ "external-builder" "ssh-ng" ];
      default = "external-builder";
      description = ''
        Builder integration mode:
        - 'external-builder' (default): Nix 2.32+ `external-builders` per-derivation ephemeral VM
          sharing the host `/nix/store` directly via NFSv3 over `passt` + `unfs3` (0 B `/nix/store`
          inside the macOS image, zero SSH/nix-daemon inside macOS, ~0.88 s Cloud Hypervisor
          warm-snapshot restore, and full zero-config auto-provisioning when `diskImage = null`).
        - 'ssh-ng': classic Nix remote builder over SSH (`ssh-ng://orchard`) supporting both
          persistent and ephemeral warm-snapshot lifecycles with local virtio-blk disk speed
          and zero Nix experimental-feature requirements.
      '';
    };

    acceptAppleLicense = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Acknowledge that you will comply with Apple's macOS Software License Agreement.
        Required only when `diskImage = null` (auto-provisioning mode) and no local
        `provisioning.ipswPath` is provided, so `orchard` may download the version-matched
        macOS RestoreRamDisk directly from Apple's official CDN (`updates.cdn-apple.com`).
      '';
    };

    provisioning = {
      ipswUrl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional Apple IPSW URL override for auto-provisioning. When null, reads the version-matched 'ipsw' URL from apple-kc-kit's kit.json.";
      };

      ipswPath = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional local .ipsw or RestoreRamDisk .dmg/.raw path for offline auto-provisioning.";
      };

      ramdiskSha256 = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional SHA-256 checksum (hex or Nix SRI) verified on the extracted RestoreRamDisk.";
      };

      imageSizeMiB = lib.mkOption {
        type = lib.types.ints.positive;
        default = 10240;
        description = "Size (MiB) of the auto-provisioned thin HFS+ macOS root disk image.";
      };

      storeImageMiB = lib.mkOption {
        type = lib.types.ints.positive;
        default = 32768;
        description = "Size (MiB) of the sparse HFSX store image partition (disk0s2) added to the provisioned disk.";
      };

      scratchMiB = lib.mkOption {
        type = lib.types.ints.positive;
        default = 65536;
        description = "Size (MiB) of the sparse HFSX scratch partition (disk0s3) that receives build outputs in the guest.";
      };

      nopac = lib.mkOption {
        type = lib.types.enum [ "auto" "always" "never" ];
        default = "auto";
        description = "Whether auto-provisioning runs rewrite-macho-tree for non-PAC ARMv8.2-A CPUs ('auto' inspects /proc/cpuinfo 'paca').";
      };
    };

    externalBuilder = {
      autoRegister = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Automatically register `nix.settings.external-builders` and enable the `external-builders` experimental feature when mode = 'external-builder'.";
      };

      maxConcurrentVms = lib.mkOption {
        type = lib.types.ints.positive;
        default = 2;
        description = "Maximum concurrent external-builder macOS VMs coordinated by `orchard daemon`.";
      };

      timeoutSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 3600;
        description = "Per-derivation build timeout in seconds for external-builder mode.";
      };

      restoreMode = lib.mkOption {
        type = lib.types.enum [ "auto" "copy" "ondemand" ];
        default = "auto";
        description = "Cloud Hypervisor memory restore mode ('auto' uses ondemand when unprivileged userfaultfd is enabled, else 'copy').";
      };

      streamDiskMiB = lib.mkOption {
        type = lib.types.ints.positive;
        default = 65536;
        description = "Size (MiB) of the sparse per-build stream disk that carries the inputs into the guest and the outputs back; bounds both directions.";
      };

      autoRefresh = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Re-capture the warm snapshot while idle once its store image is stale: at least two warm builds sent 256 MiB or more of inputs outside the image, and the image would take new trusted hot roots. At most once per 30 minutes.";
      };
    };

    backend = lib.mkOption {
      type = lib.types.enum [ "cloud-hypervisor" "qemu" ];
      default = "cloud-hypervisor";
      description = ''
        KVM VMM backend:
        - 'cloud-hypervisor' (default): lightweight Rust VMM with passt vhost-user networking,
          zero QEMU dependency, --seccomp true, native reflink raw io_uring CoW with QCOW2 v3
          overlay fallback, and full XNU crash isolation without host reboot.
        - 'qemu': stripped-down headless QEMU KVM -cpu host wrapper VM (-nodefaults -no-user-config).
      '';
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/nix-orchard";
      description = "Directory storing downloaded base images, overlays, warm snapshots, cached initrds, and generated SSH keys.";
    };

    consoleLogFile = lib.mkOption {
      type = lib.types.str;
      default = "/var/log/nix-orchard/console.log";
      description = "File path for the hosted XNU / macOS serial console log.";
    };

    diskImage = lib.mkOption {
      type = lib.types.nullOr artifactType;
      default = null;
      description = ''
        Optional macOS builder disk image source. When `null` (default in `external-builder` mode),
        `orchard` automatically provisions a thin HFS+ image on first start (requires
        `acceptAppleLicense = true` or a local `provisioning.ipswPath`). Accepts a local path,
        URL, or attrset `{ path / url, sha256, compression, extractMember, headersFile }`.
      '';
      example = {
        url = "https://artifacts.example.com/macos-27.2-builder.img.zst";
        sha256 = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
      };
    };

    kernelCollection = lib.mkOption {
      type = artifactType;
      default = {
        url = "https://github.com/AFK-surf/xnulinux/releases/download/v2026.12.5/apple-kc-kit.tar.gz";
        extractMember = "apple-kc-kit/kc-free.bin";
        sha256 = "026087114c450117f814b37baddbdc035cc40c3f08bb6db668cbd238b0d8e0b7";
      };
      description = ''
        xnulinux kernel collection (`kc-free.bin` or `kc-apple.bin`). Defaults to the open-source
        `kc-free.bin` release from `AFK-surf/xnulinux` (verified by SHA-256). Accepts a local path,
        URL, or attrset (including `extractMember` for tarballs).
      '';
    };

    rootUuid = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional GPT partition UUID of the macOS root volume. When null (default), automatically detected from GPT partition 1 of diskImage.";
    };

    cpus = lib.mkOption {
      type = lib.types.ints.positive;
      default = 8;
      description = "Number of CPUs dedicated to hosted macOS (XNU). KVM wrapper automatically reserves +2 spare host vCPUs.";
    };

    memoryGiB = lib.mkOption {
      type = lib.types.ints.positive;
      default = 12;
      description = "RAM (GiB) exposed to hosted macOS. CMA, FKI, and KVM memory pools are sized automatically.";
    };

    bootArgs = lib.mkOption {
      type = lib.types.str;
      default =
        if cfg.mode == "external-builder" then
          "amfi_get_out_of_my_way=1 cs_enforcement_disable=1 lp-sip0=2050"
        else
          "amfi_get_out_of_my_way=1 lp-sip0=2050";
      defaultText = lib.literalExpression ''
        if config.services.nix-orchard.mode == "external-builder"
        then "amfi_get_out_of_my_way=1 cs_enforcement_disable=1 lp-sip0=2050"
        else "amfi_get_out_of_my_way=1 lp-sip0=2050"
      '';
      description = "Extra XNU boot-args passed to xnu.ko.";
    };

    transparentHugepages = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Back guest RAM with transparent huge pages by setting the host-wide
        `shmem_enabled=advise` and `defrag=defer`. Cloud Hypervisor already
        madvises guest RAM; `defer` keeps page faults from stalling on direct
        compaction. Both settings affect the whole host.
      '';
    };

    storage = {
      mode = lib.mkOption {
        type = lib.types.enum [ "overlay" "direct" ];
        default = "overlay";
        description = ''
          'overlay' creates a CoW overlay (reflink raw or qcow2 v3) on top of the base image
          (keeps base immutable and enables `orchard reset-overlay`). 'direct' mounts diskImage read-write directly.
        '';
      };

      cacheMode = lib.mkOption {
        type = lib.types.enum [ "writeback" "writethrough" "none" ];
        default = "writeback";
        description = "QEMU virtio disk cache mode.";
      };

      extraStoreDiskSizeGiB = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.positive;
        default = null;
        description = "Optional size (GiB) of a separate persistent virtio disk (/dev/vdb) for /nix store data.";
      };
    };

    networking = {
      mode = lib.mkOption {
        type = lib.types.enum [ "user" "tap" ];
        default = "user";
        description = "'user' uses zero-config user-mode networking (passt vhost-user on cloud-hypervisor, SLIRP on qemu) with loopback SSH forwarding. 'tap' attaches to a host TAP interface.";
      };

      sshBindAddress = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1";
        description = "Host address to bind forwarded SSH port when networking.mode = 'user'.";
      };

      sshPort = lib.mkOption {
        type = lib.types.port;
        default = 2222;
        description = "Host TCP port forwarded to macOS sshd (port 22) when networking.mode = 'user'.";
      };

      tapInterface = lib.mkOption {
        type = lib.types.str;
        default = "tap-orchard";
        description = "Existing host TAP interface name when networking.mode = 'tap'.";
      };

      extraHostForwards = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Extra user-mode port forwards (e.g. '127.0.0.1/5900:5900' or QEMU-style 'tcp:127.0.0.1:5900-:5900').";
      };
    };

    ssh = {
      user = lib.mkOption {
        type = lib.types.str;
        default = "builder";
        description = "SSH username inside macOS for Nix remote builds.";
      };

      hostAlias = lib.mkOption {
        type = lib.types.str;
        default = "orchard";
        description = "SSH config host alias installed on the NixOS host (usable via `ssh orchard` and `ssh-ng://orchard`).";
      };

      targetAddress = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Target IP/hostname for SSH when networking.mode = 'tap' (defaults to networking.sshBindAddress in 'user' mode).";
      };

      privateKeyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Path to SSH private key file (e.g. from agenix/sops-nix). If null and autoGenerateKey is true, a keypair is generated in stateDir/ssh.";
      };

      autoGenerateKey = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Automatically generate an ed25519 keypair in stateDir/ssh when privateKeyFile is null.";
      };
    };

    nix = {
      autoRegisterBuildMachine = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Automatically enable nix.distributedBuilds and register this builder in nix.buildMachines for aarch64-darwin.";
      };

      maxJobs = lib.mkOption {
        type = lib.types.ints.positive;
        default = 4;
        description = "Maximum concurrent derivations dispatched to this builder.";
      };

      speedFactor = lib.mkOption {
        type = lib.types.ints.positive;
        default = 2;
        description = "Relative Nix buildMachines speedFactor.";
      };

      supportedFeatures = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ "big-parallel" ];
        description = "Nix system features advertised by this builder.";
      };

      mandatoryFeatures = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Nix mandatory features required to dispatch to this builder.";
      };
    };

    lifecycle = {
      mode = lib.mkOption {
        type = lib.types.enum [ "persistent" "ephemeral" ];
        default = "persistent";
        description = ''
          Builder VM lifecycle:
          - 'persistent' (default): VM runs continuously under nix-orchard.service.
          - 'ephemeral': zero idle guest RAM. `orchard daemon` listens on the SSH port,
            wakes hosted macOS on first ssh-ng:// connection (via Cloud Hypervisor warm snapshot
            restore in ~0.3-0.9s when warmed, or cold boot in ~6.5s), holds the VM alive across
            multi-derivation builds, and destroys the VM + temporary overlay after idleTimeoutSeconds.
        '';
      };

      idleTimeoutSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 180;
        description = "Seconds with zero active SSH connections before tearing down the ephemeral VM and wiping its overlay.";
      };

      bootTimeoutSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 90;
        description = "Maximum seconds for the ephemeral proxy to wait for guest sshd to accept connections.";
      };

      internalSshPort = lib.mkOption {
        type = lib.types.port;
        default = 12222;
        description = "Internal loopback port used between `orchard daemon` and passt/VMM.";
      };

      snapshot = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Use Cloud Hypervisor warm snapshot restore (~0.3-0.9s wake). Automatically falls back to cold boot if no valid snapshot exists yet; create/refresh manually with `orchard snapshot`.";
        };

        autoWarm = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Automatically capture a Cloud Hypervisor warm snapshot in the background on daemon startup when no valid snapshot exists.";
        };

        memoryRestoreMode = lib.mkOption {
          type = lib.types.enum [ "auto" "ondemand" "copy" ];
          default = "ondemand";
          description = "'ondemand' uses userfaultfd lazy paging (~200-400ms wake, automatic fallback to 'copy'); 'copy' eagerly loads sparse snapshot pages (~900ms wake); 'auto' probes host userfaultfd support.";
        };

        syncClockOnWake = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Sync macOS wall clock over SSH immediately after waking from a warm snapshot.";
        };
      };
    };

    watchdog = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable systemd native `WatchdogSec=60s` liveness heartbeats (`sd_notify(WATCHDOG=1)`) on `nix-orchard.service`.";
      };

      interval = lib.mkOption {
        type = lib.types.str;
        default = "3min";
        description = "Deprecated legacy timer interval option (retained for backwards compatibility; systemd `WatchdogSec` supervises liveness natively).";
      };

      restartOnFailure = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Restart `nix-orchard.service` automatically when systemd detects a daemon or watchdog failure.";
      };
    };

    advanced = {
      vmVcpus = lib.mkOption { type = lib.types.nullOr lib.types.ints.positive; default = null; description = "Override KVM VM vCPU count."; };
      vmMemoryMiB = lib.mkOption { type = lib.types.nullOr lib.types.ints.positive; default = null; description = "Override KVM VM RAM (MiB)."; };
      cmaMiB = lib.mkOption { type = lib.types.nullOr lib.types.ints.positive; default = null; description = "Override guest Linux CMA pool (MiB)."; };
      fkiReserveMiB = lib.mkOption { type = lib.types.nullOr lib.types.ints.positive; default = null; description = "Override fki.ko reserve_mb (MiB)."; };
      xnuRamMiB = lib.mkOption { type = lib.types.nullOr lib.types.ints.positive; default = null; description = "Override XNU ram_mb (MiB)."; };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.diskImage == null || ((cfg.diskImage.path != null) != (cfg.diskImage.url != null));
        message = "services.nix-orchard.diskImage: set exactly one of 'path' or 'url' (or leave null for auto-provisioning in external-builder mode).";
      }
      {
        assertion = cfg.diskImage != null || cfg.mode == "external-builder";
        message = "services.nix-orchard.diskImage is required when mode = 'ssh-ng' (automatic provisioning is only supported for mode = 'external-builder').";
      }
      {
        assertion = cfg.diskImage != null || cfg.acceptAppleLicense || cfg.provisioning.ipswPath != null;
        message = ''
          services.nix-orchard: auto-provisioning (diskImage = null) downloads the version-matched macOS RestoreRamDisk directly from Apple's official CDN.
          Set `services.nix-orchard.acceptAppleLicense = true;` to acknowledge compliance with Apple's macOS Software License Agreement,
          or supply your own `services.nix-orchard.diskImage` / `services.nix-orchard.provisioning.ipswPath`.
        '';
      }
      {
        assertion = (cfg.kernelCollection.path != null) != (cfg.kernelCollection.url != null);
        message = "services.nix-orchard.kernelCollection: set exactly one of 'path' or 'url'.";
      }
      {
        assertion = vmVcpus > xnuCpus;
        message = "services.nix-orchard: vmVcpus (${toString vmVcpus}) must be strictly greater than cpus (${toString xnuCpus}).";
      }
      {
        assertion = vmMemoryMiB > cmaMiB && cmaMiB > fkiReserveMiB && fkiReserveMiB > xnuRamMiB;
        message = "services.nix-orchard: memory hierarchy must satisfy vmMemoryMiB > cmaMiB > fkiReserveMiB > xnuRamMiB.";
      }
      {
        assertion = cmaMiB < 2560 || vmMemoryMiB >= minVmMemoryMiB;
        message = "services.nix-orchard: with cmaMiB >= 2560 (placed at 4G+), vmMemoryMiB (${toString vmMemoryMiB}) must be >= ${toString minVmMemoryMiB} (guest memmap/initrd are allocated above the CMA window before it is reserved).";
      }
      {
        assertion = cfg.networking.mode != "tap" || cfg.networking.tapInterface != "";
        message = "services.nix-orchard.networking.tapInterface must be non-empty when networking.mode = 'tap'.";
      }
      {
        assertion = cfg.mode != "external-builder" || !(config.nix.settings.auto-allocate-uids or false);
        message = "services.nix-orchard.mode = 'external-builder' is incompatible with nix.settings.auto-allocate-uids: dynamically allocated build uids get no supplementary groups, so the external builder cannot reach the nix-orchard control socket.";
      }
      {
        assertion = cfg.mode != "external-builder" || cfg.backend == "cloud-hypervisor";
        message = "services.nix-orchard.mode = 'external-builder' requires backend = 'cloud-hypervisor'.";
      }
      {
        assertion = cfg.mode != "ssh-ng" || cfg.lifecycle.mode != "ephemeral" || (cfg.networking.mode == "user" && cfg.storage.mode == "overlay");
        message = "services.nix-orchard.lifecycle.mode = 'ephemeral' requires networking.mode = 'user' and storage.mode = 'overlay'.";
      }
      {
        assertion = cfg.mode != "ssh-ng" || cfg.lifecycle.mode != "ephemeral" || cfg.lifecycle.internalSshPort != cfg.networking.sshPort;
        message = "services.nix-orchard.lifecycle.internalSshPort must differ from networking.sshPort.";
      }
    ];

    warnings =
      lib.optional (cfg.diskImage != null && cfg.diskImage.url != null && cfg.diskImage.sha256 == null)
        "services.nix-orchard.diskImage.url is set without sha256; integrity verification is disabled."
      ++ lib.optional (cfg.kernelCollection.url != null && cfg.kernelCollection.sha256 == null)
        "services.nix-orchard.kernelCollection.url is set without sha256; integrity verification is disabled.";

    users.users = lib.mkMerge [
      {
        nix-orchard = {
          isSystemUser = true;
          group = "nix-orchard";
          home = cfg.stateDir;
          description = "nix-orchard headless macOS builder daemon";
        };
      }
      # Nix execs `external-builders` as the allocated build user (nixbldN) and
      # keeps only that user's supplementary groups. Membership grants the 0660
      # control socket and read-only access to the 0750 stateDir.
      (lib.mkIf (cfg.mode == "external-builder") (
        lib.genAttrs
          (map (n: "nixbld${toString n}") (lib.range 1 config.nix.nrBuildUsers))
          (_: { extraGroups = [ "nix-orchard" ]; })
      ))
    ];
    users.groups.nix-orchard = { };

    environment.etc."nix-orchard/config.json".source = configFile;

    environment.systemPackages = [ orchardPkg ];

    programs.ssh.extraConfig = lib.mkIf (cfg.mode == "ssh-ng") (
      let
        targetHost =
          if cfg.ssh.targetAddress != null then cfg.ssh.targetAddress
          else cfg.networking.sshBindAddress;
        targetPort =
          if cfg.networking.mode == "user" then toString cfg.networking.sshPort
          else "22";
      in
      ''
        Host ${cfg.ssh.hostAlias}
          HostName ${targetHost}
          Port ${targetPort}
          User ${cfg.ssh.user}
          IdentityFile ${effectiveSshKey}
          IdentitiesOnly yes
          StrictHostKeyChecking accept-new
          UserKnownHostsFile ${cfg.stateDir}/ssh/known_hosts
          ${lib.optionalString (cfg.lifecycle.mode == "ephemeral") "ConnectTimeout ${toString cfg.lifecycle.bootTimeoutSeconds}"}
          ServerAliveInterval 15
          ServerAliveCountMax 3
      ''
    );

    systemd.tmpfiles.rules = [
      "d ${cfg.stateDir} 0750 nix-orchard nix-orchard -"
      "d ${builtins.dirOf cfg.consoleLogFile} 0750 nix-orchard nix-orchard -"
    ]
    ++ lib.optionals cfg.transparentHugepages [
      "w /sys/kernel/mm/transparent_hugepage/shmem_enabled - - - - advise"
      "w /sys/kernel/mm/transparent_hugepage/defrag - - - - defer"
    ];

    systemd.services.nix-orchard = {
      description = "nix-orchard aarch64-darwin builder daemon (${cfg.mode}, ${cfg.backend})";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "notify";
        User = "nix-orchard";
        Group = "nix-orchard";
        SupplementaryGroups = [ "kvm" ];
        AmbientCapabilities = lib.mkIf (cfg.networking.mode == "tap") [ "CAP_NET_ADMIN" ];
        CapabilityBoundingSet = lib.mkIf (cfg.networking.mode == "tap") [ "CAP_NET_ADMIN" ];
        ExecStart = "${orchardPkg}/bin/orchard --config /etc/nix-orchard/config.json daemon";
        Restart = if cfg.watchdog.restartOnFailure then "on-failure" else "no";
        RestartSec = "5s";
        WatchdogSec = lib.mkIf cfg.watchdog.enable "60s";
        StateDirectory = "nix-orchard";
        StateDirectoryMode = "0750";
        RuntimeDirectory = "nix-orchard";
        RuntimeDirectoryMode = "0755";
        LogsDirectory = "nix-orchard";
        LogsDirectoryMode = "0750";
      };
    };

    nix.distributedBuilds = lib.mkIf (cfg.mode == "ssh-ng" && cfg.nix.autoRegisterBuildMachine) true;
    nix.buildMachines = lib.mkIf (cfg.mode == "ssh-ng" && cfg.nix.autoRegisterBuildMachine) [
      {
        hostName = cfg.ssh.hostAlias;
        protocol = "ssh-ng";
        sshUser = cfg.ssh.user;
        sshKey = effectiveSshKey;
        systems = [ "aarch64-darwin" ];
        maxJobs = cfg.nix.maxJobs;
        speedFactor = cfg.nix.speedFactor;
        supportedFeatures = cfg.nix.supportedFeatures;
        mandatoryFeatures = cfg.nix.mandatoryFeatures;
      }
    ];

    nix.settings = lib.mkIf (cfg.mode == "external-builder" && cfg.externalBuilder.autoRegister) {
      extra-experimental-features = [ "external-builders" ];
      external-builders = builtins.toJSON [
        {
          systems = [ "aarch64-darwin" ];
          program = "${orchardPkg}/bin/orchard";
          args = [ "--config" "/etc/nix-orchard/config.json" "external-build" ];
        }
      ];
    };
  };
}
