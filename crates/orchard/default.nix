{ pkgs }:

let
  lib = pkgs.lib;
  fs = lib.fileset;
in
pkgs.stdenv.mkDerivation {
  pname = "orchard";
  version = "0.2.0";

  src = fs.toSource {
    root = ./.;
    fileset = fs.unions [
      ./Cargo.toml
      ./src
    ];
  };

  nativeBuildInputs = [
    pkgs.cargo
    pkgs.rustc
  ];

  doCheck = true;

  configurePhase = ''
    runHook preConfigure
    export CARGO_HOME="$TMPDIR/cargo-home"
    mkdir -p "$CARGO_HOME"
    runHook postConfigure
  '';

  checkPhase = ''
    runHook preCheck
    RUSTFLAGS="-D warnings" cargo test --offline
    runHook postCheck
  '';

  buildPhase = ''
    runHook preBuild
    RUSTFLAGS="-D warnings" cargo build --release --offline
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    install -Dm755 target/release/orchard "$out/bin/orchard"
    runHook postInstall
  '';

  meta = {
    description = "Unified pure-std Rust daemon, external-builder, VMM manager, and CLI for nix-orchard";
    mainProgram = "orchard";
    platforms = [ "aarch64-linux" ];
  };
}
