{ pkgs, fenixPkgs, version, cargoLock }:
packageName:
let
  pkgsWin32 = pkgs.pkgsCross.mingw32;
  rustTarget = pkgsWin32.stdenv.hostPlatform.rust.rustcTarget;
  toolchainWin = fenixPkgs.combine [
    fenixPkgs.stable.rustc
    fenixPkgs.stable.cargo
    fenixPkgs.targets.${rustTarget}.stable.rust-std
  ];
  rustPlatform = pkgsWin32.makeRustPlatform {
    rustc = toolchainWin;
    cargo = toolchainWin;
  };

  # Get rid of MCF Gthread library.
  # See <https://github.com/NixOS/nixpkgs/issues/156343>
  # and <https://discourse.nixos.org/t/statically-linked-mingw-binaries/38395>
  # for details.
  #
  # Use DWARF-2 instead of SJLJ for exception handling.
  winCC = pkgsWin32.buildPackages.wrapCC (
    (pkgsWin32.buildPackages.gcc-unwrapped.override
      {
        threadsCross = {
          model = "win32";
          package = null;
        };
      }).overrideAttrs (oldAttr: {
      configureFlags = oldAttr.configureFlags ++ [
        "--disable-sjlj-exceptions"
        "--with-dwarf2"
      ];
    })
  );
  targetCc = "${winCC}/bin/${winCC.targetPrefix}cc";
in
rustPlatform.buildRustPackage {
  pname = packageName;
  inherit version cargoLock;
  src = pkgs.lib.cleanSource ../.;
  cargoBuildFlags = [ "--package" packageName ];

  nativeBuildInputs = [
    pkgsWin32.buildPackages.perl # Needed to build vendored OpenSSL.
    pkgsWin32.buildPackages.nasm # aws-lc-sys requires it
  ];
  buildInputs = [
    pkgsWin32.windows.pthreads
  ];
  depsBuildBuild = [
    winCC
  ];
  auditable = false; # Avoid cargo-auditable failures.
  doCheck = false; # Disable test as it requires network access.

  RUSTFLAGS = [
    "-C"
    "linker=${targetCc}"
    "-L"
    "native=${pkgsWin32.windows.pthreads}/lib"
  ];

  # Similar to Cargo "strip = true"
  stripAllList = [ "bin" ];
}
