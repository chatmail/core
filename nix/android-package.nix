{ nixpkgs, fenixPkgs, system, version, rustSrc, cargoLock }:
arch: packageName:
let
  androidAttrs = {
    armeabi-v7a = {
      crossConfig = "armv7a-unknown-linux-androideabi";
      rustTarget = "armv7-linux-androideabi";
    };
    arm64-v8a = {
      crossConfig = "aarch64-unknown-linux-android";
      rustTarget = "aarch64-linux-android";
    };
    x86 = {
      crossConfig = "i686-unknown-linux-android";
      rustTarget = "i686-linux-android";
    };
    x86_64 = {
      crossConfig = "x86_64-unknown-linux-android";
      rustTarget = "x86_64-linux-android";
    };
  };
  pkgsCross = import nixpkgs {
    inherit system;
    config = {
      allowUnfree = true;
      android_sdk.accept_license = true;
    };
    crossSystem = {
      config = androidAttrs.${arch}.crossConfig;
      androidSdkVersion = "21";
      androidNdkVersion = "27";
      useAndroidPrebuilt = true;
      rust = {
        rustcTarget = androidAttrs.${arch}.rustTarget;
        rustcTargetSpec = androidAttrs.${arch}.rustTarget;
        cargoShortTarget = androidAttrs.${arch}.rustTarget;
      };
    };
  };
  rustTarget = androidAttrs.${arch}.rustTarget;
  toolchain = fenixPkgs.combine [
    fenixPkgs.stable.rustc
    fenixPkgs.stable.cargo
    fenixPkgs.targets.${rustTarget}.stable.rust-std
  ];
  rustPlatform = pkgsCross.makeRustPlatform {
    cargo = toolchain;
    rustc = toolchain;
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
  auditable = false; # Avoid cargo-auditable failures.
  doCheck = false; # Disable test as it requires network access.

  # Similar to Cargo "strip = true"
  stripAllList = [ "bin" ];
}
