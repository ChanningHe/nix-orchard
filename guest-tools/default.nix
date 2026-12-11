{ pkgs }:

pkgs.runCommand "nix-orchard-guest-tools" {
  nativeBuildInputs = [
    pkgs.llvmPackages.clang-unwrapped
    pkgs.llvmPackages.lld
    pkgs.ldid
  ];
} ''
  mkdir -p "$out/bin"
  clang -target arm64-apple-macos15 -O2 -Wall -Wextra -ffreestanding -fno-builtin \
    -c ${./orchard-ifconfig.c} -o orchard-ifconfig.o
  ld64.lld -arch arm64 -platform_version macos 15.0 15.0 \
    -execute -o "$out/bin/orchard-ifconfig" orchard-ifconfig.o ${./libSystem.tbd}
  ldid -S${./orchard-ifconfig.entitlements} "$out/bin/orchard-ifconfig"

  clang -target arm64-apple-macos15 -O2 -Wall -Wextra -ffreestanding -fno-builtin \
    -c ${./orchard-mount-nfs.c} -o orchard-mount-nfs.o
  ld64.lld -arch arm64 -platform_version macos 15.0 15.0 \
    -execute -o "$out/bin/orchard-mount-nfs" orchard-mount-nfs.o ${./libSystem.tbd}
  ldid -S "$out/bin/orchard-mount-nfs"

  clang -target arm64-apple-macos15 -O2 -Wall -Wextra -ffreestanding -fno-builtin \
    -c ${./orchard-ext-ctl.c} -o orchard-ext-ctl.o
  ld64.lld -arch arm64 -platform_version macos 15.0 15.0 \
    -execute -o "$out/bin/orchard-ext-ctl" orchard-ext-ctl.o ${./libSystem.tbd}
  ldid -S "$out/bin/orchard-ext-ctl"

  clang -target arm64-apple-macos15 -O2 -Wall -Wextra -Werror -ffreestanding -fno-builtin \
    -c ${./dyld-prewarm.c} -o dyld-prewarm.o
  ld64.lld -arch arm64 -platform_version macos 15.0 15.0 \
    -execute -o "$out/bin/dyld-prewarm" dyld-prewarm.o ${./libSystem.tbd}
  ldid -S "$out/bin/dyld-prewarm"
''
