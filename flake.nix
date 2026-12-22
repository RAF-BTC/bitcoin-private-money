{
  description = "Bitcoin Private Money — reproducible build and dev environment (Nix)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in {
        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            rustc cargo clippy rustfmt
            python3            # acceptance tests, benchmarks (3.9+)
            nodejs_latest     # snarkjs cross-validation
            git openssl pkg-config jq
          ];
          shellHook = ''
            echo "bitcoin-private-money dev shell"
            rustc --version && cargo --version
            python3 --version && node --version
          '';
        };

        packages.default = pkgs.stdenv.mkDerivation {
          pname = "bitcoin-private-money";
          version = "0.0.1";
          src = ./.;
          nativeBuildInputs = with pkgs; [ rustc cargo openssl pkg-config ];
          buildPhase = ''
            cargo build --locked --release --workspace
          '';
          installPhase = ''
            mkdir -p $out/bin
            for b in target/release/pbit target/release/pbit-relayer; do
              [ -x "$b" ] && cp "$b" $out/bin/ || true
            done
          '';
        };
      });
}
