# Evaluates the NixOS module and checks the generated configuration.
# (The full network flow is covered by scripts/e2e.sh against a local Worker.)
{
  self,
  lib,
  runCommand,
  nixos,
}:

let
  eval =
    autoPush:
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
        autoPush = {
          enable = true;
          extraArgs = [ "--logs" ];
        }
        // autoPush;
        userTokenRefresh.enable = true;
      };
    }).config;

  system = eval { };
  allBuilds = eval { scope = "all-builds"; };

  check = cond: msg: if cond then true else throw "module test failed: ${msg}";
  settings = system.nix.settings;
  login = system.systemd.services.cf-nix-cache-login.serviceConfig.ExecStart;
  cli = lib.findFirst (p: p.name == "cf-nix-cache-cli") null system.environment.systemPackages;
in
assert check (cli != null) "CLI not on PATH";
assert check (builtins.match ".*--set-default CF_NIX_CACHE_URL '?https://cache.example.com'?\n.*" cli.buildCommand != null) "CLI on PATH must default to the cache URL";
assert check (lib.elem "https://cache.example.com" settings.extra-substituters) "substituter missing";
assert check (lib.elem "cache.example.com-1:qGWR/JadhMLLjyWBeEn7ufqn5YasOy6sbnq22x+/rCk=" settings.extra-trusted-public-keys) "public key missing";
assert check (settings.netrc-file == "/etc/nix/netrc") "netrc-file not set";
assert check (lib.hasInfix "--netrc /etc/nix/netrc" login) "login does not write netrc";
assert check (lib.hasInfix "--no-agent" login) "daemon login must not use an agent";
assert check (lib.hasInfix "--key /var/lib/cf-nix-cache/ssh_host_ed25519_key" login) "without sshd, login must use the generated key";
assert check (system.systemd.services.cf-nix-cache-keygen.unitConfig.ConditionPathExists == "!/var/lib/cf-nix-cache/ssh_host_ed25519_key") "keygen unit";
assert check (lib.elem "cf-nix-cache-keygen.service" system.systemd.services.cf-nix-cache-login.after) "login must run after keygen";
assert check (!lib.elem "multi-user.target" system.systemd.services.cf-nix-cache-login.wantedBy) "login must be started by its timer only";
assert check (!(settings ? post-build-hook)) "default scope must not push every build";
assert check (lib.hasInfix "$systemConfig" system.system.activationScripts.cf-nix-cache-push.text) "default scope must queue the activated system";
assert check (allBuilds.nix.settings ? post-build-hook) "all-builds scope needs the post-build-hook";
assert check (!(allBuilds.system.activationScripts ? cf-nix-cache-push)) "all-builds scope must not queue the system";
assert check (allBuilds.systemd.paths.cf-nix-cache-push.pathConfig.DirectoryNotEmpty == "/var/lib/cf-nix-cache/queue") "all-builds push path unit";
assert check (system.systemd.paths.cf-nix-cache-push.pathConfig.DirectoryNotEmpty == "/var/lib/cf-nix-cache/queue") "push path unit";
assert check (system.systemd.timers.cf-nix-cache-login.timerConfig.Persistent) "login timer not persistent";
assert check (system.systemd.timers.cf-nix-cache-login.timerConfig.OnCalendar == "*-*-* 00/12:00:00") "login timer must follow the wall clock";
assert check (!(system.systemd.timers.cf-nix-cache-login.timerConfig ? OnUnitActiveSec)) "login timer must not count only time awake";
assert check (lib.hasInfix "--refresh-within 43200" system.systemd.user.services.cf-nix-cache-token.serviceConfig.ExecStart) "user refresh";
runCommand "cf-nix-cache-module-test" { } "touch $out"
