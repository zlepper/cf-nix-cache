{
  description = "cf-nix-cache: single-tenant Nix binary cache on Cloudflare Workers + R2";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        cf-nix-cache = pkgs.callPackage ./nix/package.nix { };
        default = cf-nix-cache;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            clippy
            rustfmt
            rust-analyzer
            pkg-config
            zstd
            nodejs_22
            openssh
            jq
          ];
          # Lets scripts/lib/devshell.sh detect that it is already inside this shell.
          CF_NIX_CACHE_DEVSHELL = "1";
        };
      });

      nixosModules.default = import ./nix/module.nix { inherit self; };

      checks = forAllSystems (
        pkgs:
        {
          cli = self.packages.${pkgs.stdenv.hostPlatform.system}.cf-nix-cache;
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          module = pkgs.callPackage ./nix/module-test.nix { inherit self; };
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
