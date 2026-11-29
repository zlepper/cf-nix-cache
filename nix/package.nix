{
  lib,
  rustPlatform,
  pkg-config,
  nix,
  zstd,
  aws-lc,
  makeWrapper,
  cacert,
}:

rustPlatform.buildRustPackage {
  pname = "cf-nix-cache";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ../cli;
    fileset = lib.fileset.unions [
      ../cli/Cargo.toml
      ../cli/Cargo.lock
      ../cli/src
    ];
  };

  cargoLock.lockFile = ../cli/Cargo.lock;

  # rustls (aws-lc-sys) and zstd link the nixpkgs system libraries.
  nativeBuildInputs = [
    pkg-config
    makeWrapper
  ];
  buildInputs = [
    zstd
    aws-lc
  ];

  # reqwest refuses to build a client without CA certificates, which the sandbox lacks.
  nativeCheckInputs = [ cacert ];
  preCheck = ''
    export SSL_CERT_FILE=${cacert}/etc/ssl/certs/ca-bundle.crt
  '';

  # The CLI shells out to `nix` and `nix-store`; make sure they resolve even
  # when run from systemd units with a minimal PATH.
  postInstall = ''
    wrapProgram $out/bin/cf-nix-cache --suffix PATH : ${lib.makeBinPath [ nix ]}
  '';

  meta = {
    description = "Client for cf-nix-cache, a single-tenant Nix binary cache on Cloudflare Workers + R2";
    mainProgram = "cf-nix-cache";
    license = lib.licenses.mit;
  };
}
