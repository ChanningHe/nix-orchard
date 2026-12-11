# Example NixOS configuration using nix-orchard's Nix 2.32+ `external-builder`
# mode with Cloud Hypervisor warm snapshots (~0.88 s restore), framed guest
# log/stage streaming, and direct host `/nix/store` sharing over NFSv3
# (0 B `/nix/store` inside the macOS image, zero SSH / nix-daemon inside macOS,
# per-derivation VM isolation, non-root systemd Type=notify daemon).
{ ... }:

{
  services.nix-orchard = {
    enable = true;
    mode = "external-builder";
    backend = "cloud-hypervisor";

    cpus = 8;
    memoryGiB = 8;

    # Thin RestoreRamDisk image prepared with `nix run .#prepare-external-rootfs`
    # (contains zero /nix/store paths; never goes stale when nixpkgs updates)
    diskImage = "/var/lib/nix-orchard/macos-ext.img";
    kernelCollection = "/var/lib/nix-orchard/kc-free.bin";
    rootUuid = "11111111-2222-3333-4444-555555555555";

    # Capture once with `orchard snapshot` (~295 MiB sparse snapshot)
    # for ~0.88 s per-derivation VM restore instead of ~7.5 s cold boot
    lifecycle.snapshot.enable = true;

    # Enable systemd native WatchdogSec=60s liveness supervision
    watchdog.enable = true;

    externalBuilder = {
      autoRegister = true;
      maxConcurrentVms = 2;
      restoreMode = "auto";
      timeoutSeconds = 3600;
    };
  };
}
