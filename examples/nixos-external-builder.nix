# Minimal zero-config NixOS setup using nix-orchard's default `external-builder`
# mode:
# - Automatically fetches the open-source `kc-free.bin` KernelCollection (with SHA-256)
# - Automatically extracts the version-matched macOS RestoreRamDisk (~356 MiB)
#   from Apple's official CDN (using the IPSW URL in `apple-kc-kit`'s `kit.json`)
# - Automatically builds the thin HFS+ root image inside a ~9s unprivileged
#   Cloud Hypervisor helper VM (zero QEMU, zero host root, zero host FUSE)
# - Automatically detects the GPT root partition UUID and captures a warm
#   Cloud Hypervisor snapshot (~0.9s restore) in the background after daemon start
{ ... }:

{
  services.nix-orchard = {
    enable = true;
    acceptAppleLicense = true;

    # Optional tuning (defaults shown):
    # cpus = 8;
    # memoryGiB = 12;
    # watchdog.enable = true;
    # externalBuilder.maxConcurrentVms = 2;
  };
}
