# Example: URL-backed diskImage + kernelCollection with SHA-256 verification,
# qcow2 CoW overlay, persistent /nix store disk, watchdog, and automatic
# nix.buildMachines registration.
{ ... }:
{
  services.nix-orchard = {
    enable = true;
    mode = "ssh-ng";

    cpus = 16;
    memoryGiB = 16;

    diskImage = {
      url = "https://artifacts.example.com/macos-27.2-builder.img.zst";
      sha256 = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
      # Optional: runtime file with HTTP auth headers (never copied into /nix/store)
      # headersFile = "/run/secrets/orchard-s3-headers";
    };

    kernelCollection = {
      url = "https://github.com/AFK-surf/xnulinux/releases/download/v2026.12.5/apple-kc-kit.tar.gz";
      extractMember = "apple-kc-kit/kc-free.bin";
      sha256 = "0000000000000000000000000000000000000000000000000000000000000000";
    };

    rootUuid = "11111111-2222-3333-4444-555555555555";

    storage = {
      mode = "overlay";
      extraStoreDiskSizeGiB = 100;
    };

    networking = {
      mode = "user";
      sshPort = 2222;
    };

    nix = {
      autoRegisterBuildMachine = true;
      maxJobs = 4;
      speedFactor = 2;
    };

    watchdog.enable = true;
  };
}
