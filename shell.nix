{ pkgs ? import <nixpkgs> {} }:

pkgs.mkShell {
  buildInputs = [
    pkgs.libsodium
    pkgs.bun
    pkgs.pkg-config
  ];

  shellHook = ''
    export LD_LIBRARY_PATH="${pkgs.libsodium}/lib:$LD_LIBRARY_PATH"
  '';
}

