{ pkgs, fenixPkgs, version, cargoLock }:
packageName:
let
  pkgsWin64 = pkgs.pkgsCross.mingw-msvcrt-x86_64;
  rustTarget = pkgsWin64.stdenv.hostPlatform.rust.rustcTarget;
  toolchainWin = fenixPkgs.combine [
    fenixPkgs.stable.rustc
    fenixPkgs.stable.cargo
    fenixPkgs.targets.${rustTarget}.stable.rust-std
  ];
  rustPlatform = pkgsWin64.makeRustPlatform {
    rustc = toolchainWin;
    cargo = toolchainWin;
  };
in
rustPlatform.buildRustPackage {
  pname = packageName;
  inherit version cargoLock;
  src = pkgs.lib.cleanSource ../.;
  cargoBuildFlags = [ "--package" packageName ];

  nativeBuildInputs = [
    pkgsWin64.buildPackages.perl # Needed to build vendored OpenSSL.
    pkgsWin64.buildPackages.nasm # aws-lc-sys requires it
  ];
  buildInputs = [
    pkgsWin64.windows.pthreads
  ];
  auditable = false; # Avoid cargo-auditable failures.
  doCheck = false; # Disable test as it requires network access.

  RUSTFLAGS = [
    "-L"
    "native=${pkgsWin64.windows.mcfgthreads}/lib"
    "-L"
    "native=${pkgsWin64.windows.pthreads}/lib"
    "-C"
    "link-arg=-Wl,-Bstatic"
    "-C"
    "link-arg=-lmcfgthread"
    "-C"
    "link-arg=-lssp"
    "-C"
    "link-arg=-Wl,-Bdynamic"
    "-C"
    "link-arg=-lmsvcrt" # open, write, close, required by libssp
    "-C"
    "link-arg=-ladvapi32" # __imp_CryptAcquireContextA
    "-C"
    "link-arg=-lntdll"
    "-C"
    "link-arg=-lkernel32"
  ];

  # Similar to Cargo "strip = true"
  stripAllList = [ "bin" ];
}
