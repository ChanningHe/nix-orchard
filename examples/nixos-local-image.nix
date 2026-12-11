# Example: Local disk image + TAP networking + external SSH key (e.g. agenix/sops-nix)
{ ... }:
{
  services.nix-orchard = {
    enable = true;
    mode = "ssh-ng";

    cpus = 24;
    memoryGiB = 24;

    # String shorthand works for both local paths and http(s):// URLs
    diskImage = "/var/lib/nix-orchard/macos-27.2.img";
    kernelCollection = "/var/lib/nix-orchard/kc-apple.bin";
    rootUuid = "11111111-2222-3333-4444-555555555555";

    storage.mode = "overlay";

    networking = {
      mode = "tap";
      tapInterface = "tap-orchard";
    };

    ssh = {
      user = "builder";
      targetAddress = "192.168.50.20";
      privateKeyFile = "/run/secrets/orchard_ed25519";
      autoGenerateKey = false;
    };

    nix = {
      autoRegisterBuildMachine = true;
      maxJobs = 6;
    };
  };
}
