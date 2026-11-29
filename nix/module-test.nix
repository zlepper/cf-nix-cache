# Evaluates the NixOS module and checks the generated configuration.
# (The full network flow is covered by scripts/e2e.sh against a local Worker.)
{
  self,
  lib,
  runCommand,
  nixos,
}:

let
  system =
    (nixos {
      imports = [ self.nixosModules.default ];
      boot.loader.grub.enable = false;
      fileSystems."/" = {
        device = "none";
        fsType = "tmpfs";
      };
      system.stateVersion = "25.11";
      services.cf-nix-cache = {
        enable = true;
        url = "https://cache.example.com";
        publicKey = "cache.example.com-1:qGWR/JadhMLLjyWBeEn7ufqn5YasOy6sbnq22x+/rCk=";
        autoPush.enable = true;
        autoPush.extraArgs = [ "--logs" ];
        userTokenRefresh.enable = true;
      };
    }).config;

  check = cond: msg: if cond then true else throw "module test failed: ${msg}";
  settings = system.nix.settings;
  login = system.systemd.services.cf-nix-cache-login.serviceConfig.ExecStart;
in
assert check (lib.elem "https://cache.example.com" settings.extra-substituters) "substituter missing";
assert check (lib.elem "cache.example.com-1:qGWR/JadhMLLjyWBeEn7ufqn5YasOy6sbnq22x+/rCk=" settings.extra-trusted-public-keys) "public key missing";
assert check (settings.netrc-file == "/etc/nix/netrc") "netrc-file not set";
assert check (lib.hasInfix "--netrc /etc/nix/netrc" login) "login does not write netrc";
assert check (lib.hasInfix "--no-agent" login) "daemon login must not use an agent";
assert check (lib.hasInfix "/etc/ssh/ssh_host_ed25519_key" login) "login does not use the host key";
assert check (settings ? post-build-hook) "post-build-hook missing";
assert check (system.systemd.paths.cf-nix-cache-push.pathConfig.DirectoryNotEmpty == "/var/lib/cf-nix-cache/queue") "push path unit";
assert check (system.systemd.timers.cf-nix-cache-login.timerConfig.Persistent) "login timer not persistent";
assert check (lib.hasInfix "--refresh-within 43200" system.systemd.user.services.cf-nix-cache-token.serviceConfig.ExecStart) "user refresh";
runCommand "cf-nix-cache-module-test" { } "touch $out"
