{ nixpkgs, arch2targets, fenixPkgs, system, rustSrc, version, cargoLock }:
arch: packageName:
let
  crossTarget = arch2targets."${arch}";
  pkgsCross = import nixpkgs {
    inherit system;
    crossSystem.config = crossTarget;
  };
  rustTarget = pkgsCross.stdenv.hostPlatform.rust.cargoShortTarget;
  toolchain = fenixPkgs.combine [
    fenixPkgs.stable.rustc
    fenixPkgs.stable.cargo
    fenixPkgs.targets.${rustTarget}.stable.rust-std
  ];
  rustPlatform = pkgsCross.makeRustPlatform {
    rustc = toolchain;
    cargo = toolchain;
  };
in
rustPlatform.buildRustPackage {
  pname = packageName;
  inherit version cargoLock;
  src = rustSrc;

  cargoBuildFlags = [ "--package" packageName ];

  nativeBuildInputs = [
    pkgsCross.buildPackages.perl # Needed to build vendored OpenSSL.
  ];
  depsBuildBuild = pkgsCross.lib.optionals pkgsCross.stdenv.buildPlatform.isDarwin [
    pkgsCross.buildPackages.libiconv
  ];
  buildInputs = pkgsCross.lib.optionals pkgsCross.stdenv.hostPlatform.isDarwin [
    pkgsCross.libiconv
  ];
  auditable = false; # Avoid cargo-auditable failures.
  doCheck = false; # Disable test as it requires network access.

  CARGO_TARGET_X86_64_APPLE_DARWIN_RUSTFLAGS = "-Clink-args=-L${pkgsCross.libiconv}/lib";
  CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS = "-Clink-args=-L${pkgsCross.libiconv}/lib";

  # Similar to Cargo "strip = true"
  stripAllList = [ "bin" ];
}
