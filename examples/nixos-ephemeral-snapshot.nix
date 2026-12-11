# Example: Ephemeral on-demand Darwin builder with Cloud Hypervisor warm snapshot
# restore (~0.3-0.9s wake) and automatic idle teardown + overlay wipe (0 MiB idle RAM).
#
# First-time setup after `nixos-rebuild switch`:
#   sudo orchard warm-snapshot   # boots once, freezes matched memory + disk snapshot
#   orchard test                 # wakes in <1s, builds aarch64-darwin pkg, auto-destroys after idle
{ ... }:
{
  services.nix-orchard = {
    enable = true;
    mode = "ssh-ng";
    backend = "cloud-hypervisor";

    cpus = 16;
    memoryGiB = 16;

    diskImage = {
      url = "https://artifacts.example.com/macos-27.2-builder.img.zst";
      sha256 = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    };

    kernelCollection = {
      url = "https://github.com/AFK-surf/xnulinux/releases/download/v2026.12.5/apple-kc-kit.tar.gz";
      extractMember = "apple-kc-kit/kc-free.bin";
      sha256 = "0000000000000000000000000000000000000000000000000000000000000000";
    };

    rootUuid = "11111111-2222-3333-4444-555555555555";

    lifecycle = {
      mode = "ephemeral";
      idleTimeoutSeconds = 180;
      snapshot = {
        enable = true;
        memoryRestoreMode = "ondemand"; # automatic fallback to 'copy'
        syncClockOnWake = true;
      };
    };

    storage = {
      mode = "overlay";
      # Optional: keep downloaded/built /nix/store cache across ephemeral sessions
      extraStoreDiskSizeGiB = 100;
    };

    nix = {
      autoRegisterBuildMachine = true;
      maxJobs = 4;
      speedFactor = 2;
    };
  };
}
