{ nixpkgs, arch2targets, fenixPkgs, system, rustSrc, version, cargoLock }:
arch: packageName:
let
  crossTarget = arch2targets."${arch}";
  pkgsCross =
    # Workaround for <https://github.com/NixOS/nixpkgs/issues/420029#issuecomment-4538396321>
    if system == "aarch64-darwin" && crossTarget == "aarch64-apple-darwin" then
      import nixpkgs
        {
          inherit system;
        }
    else
      import nixpkgs {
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
  ] ++ pkgsCross.lib.optionals pkgsCross.stdenv.buildPlatform.isDarwin [
    pkgsCross.buildPackages.libiconv
  ];
  buildInputs = pkgsCross.lib.optionals pkgsCross.stdenv.hostPlatform.isDarwin [
    pkgsCross.libiconv
  ];
  auditable = false; # Avoid cargo-auditable failures.
  doCheck = false; # Disable test as it requires network access.

  # Similar to Cargo "strip = true"
  stripAllList = [ "bin" ];
}
