{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.cf-nix-cache;
  inherit (lib)
    mkEnableOption
    mkIf
    mkMerge
    mkOption
    types
    escapeShellArgs
    ;

  stateDir = "/var/lib/cf-nix-cache";
  queueDir = "${stateDir}/queue";
  retryDir = "${stateDir}/retry";
  exe = lib.getExe cfg.package;
  # The CLI on PATH, pointed at this cache. A wrapper rather than environment.variables: NixOS
  # applies those only at login, so a session that predates the module (and every terminal it
  # opens) would lack them. --url and CF_NIX_CACHE_URL still override it.
  cli =
    pkgs.runCommand "cf-nix-cache-cli"
      {
        nativeBuildInputs = [ pkgs.makeWrapper ];
        meta.mainProgram = "cf-nix-cache";
      }
      ''
        makeWrapper ${exe} $out/bin/cf-nix-cache --set-default CF_NIX_CACHE_URL ${lib.escapeShellArg cfg.url}
      '';
  keygenUnit = lib.optional cfg.generateHostKey "cf-nix-cache-keygen.service";
  base = [
    exe
    "--url"
    cfg.url
  ];

  # Atomically drops `paths` (shell words) into the spool directory the push service watches.
  # Never fails: callers (nix-daemon, activation) must not be affected by the cache.
  enqueue = paths: ''
    {
      tmp="$(${pkgs.coreutils}/bin/mktemp ${queueDir}/.incoming.XXXXXX)" &&
      printf '%s\n' ${paths} > "$tmp" &&
      ${pkgs.coreutils}/bin/mv "$tmp" "${queueDir}/$(${pkgs.coreutils}/bin/date +%s%N)-$$"
    } 2>/dev/null || true
  '';

  # Runs inside nix-daemon after every build. It must never fail or block the build,
  # so it only drops the output paths into a spool directory.
  postBuildHook = pkgs.writeShellScript "cf-nix-cache-post-build-hook" ''
    set -f
    [ -n "''${OUT_PATHS:-}" ] || exit 0
    ${enqueue "$OUT_PATHS"}
    exit 0
  '';

  pushQueue = pkgs.writeShellScript "cf-nix-cache-push-queue" ''
    set -uo pipefail
    shopt -s nullglob
    # Let a burst of builds settle into one push.
    sleep 5
    batch=(${queueDir}/[0-9]*)
    [ ''${#batch[@]} -eq 0 ] && exit 0
    if cat "''${batch[@]}" | ${
      escapeShellArgs (
        base
        ++ [
          "push"
          "--stdin"
          "--key"
          cfg.hostKey
          "--no-agent"
        ]
        ++ cfg.autoPush.extraArgs
      )
    }; then
      rm -f "''${batch[@]}"
    else
      # Park the batch; the retry timer re-queues it. Avoids a tight failure loop when offline.
      mv -f "''${batch[@]}" ${retryDir}/
      exit 1
    fi
  '';
in
{
  imports = [
    (lib.mkRemovedOptionModule [ "services" "cf-nix-cache" "refreshInterval" ] ''
      Use services.cf-nix-cache.refreshSchedule, a systemd calendar expression (e.g. "*-*-* 00/6:00:00").
      The old interval counted only time awake, so a machine that was mostly suspended let its token expire.
    '')
  ];

  options.services.cf-nix-cache = {
    enable = mkEnableOption "the cf-nix-cache binary cache as a substituter";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.cf-nix-cache;
      defaultText = lib.literalExpression "cf-nix-cache.packages.\${system}.cf-nix-cache";
      description = "The cf-nix-cache CLI package.";
    };

    url = mkOption {
      type = types.str;
      example = "https://cache.example.com";
      description = "Base URL of the cache Worker.";
    };

    publicKey = mkOption {
      type = types.str;
      example = "cache.example.com-1:qGWR/JadhMLLjyWBeEn7ufqn5YasOy6sbnq22x+/rCk=";
      description = "The cache's narinfo signing public key (`cf-nix-cache --url <url> info`).";
    };

    hostKey = mkOption {
      type = types.path;
      default =
        if config.services.openssh.enable then
          "/etc/ssh/ssh_host_ed25519_key"
        else
          "${stateDir}/ssh_host_ed25519_key";
      defaultText = lib.literalExpression ''
        if config.services.openssh.enable then "/etc/ssh/ssh_host_ed25519_key"
        else "${stateDir}/ssh_host_ed25519_key"
      '';
      description = ''
        SSH private key this machine authenticates with. Enroll its public half once with
        `cf-nix-cache keys add --role read|push --name <host> "$(cat <hostKey>.pub)"`.
      '';
    };

    generateHostKey = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Generate an ed25519 key at `hostKey` if none exists, so machines without sshd
        (and therefore without SSH host keys) can authenticate too.
      '';
    };

    netrcFile = mkOption {
      type = types.str;
      default = "/etc/nix/netrc";
      description = ''
        netrc file nix-daemon reads credentials from. Only this cache's entry is rewritten;
        other entries are preserved. Must match `nix.settings.netrc-file`.
      '';
    };

    refreshSchedule = mkOption {
      type = types.str;
      default = "*-*-* 00/12:00:00";
      example = "hourly";
      description = ''
        When to refresh the read token, as a systemd calendar expression (see systemd.time(7)).
        Tokens are valid for 7 days by default. The schedule follows the wall clock, so a run
        missed while the machine was suspended or off happens on resume or at the next boot.
      '';
    };

    autoPush = {
      enable = mkEnableOption ''
        pushing locally built paths to the cache in the background, signed with the host key
        (requires the host key to be enrolled with the `push` role); see `autoPush.scope`
      '';
      scope = mkOption {
        type = types.enum [
          "system"
          "all-builds"
        ];
        default = "system";
        description = ''
          What gets pushed. `system`: the closure of each NixOS system that is activated
          (on switch/test and at boot), so dev shells and other ad-hoc builds stay local.
          `all-builds`: every path nix-daemon builds, via a post-build-hook.
          Either way, paths available upstream or already cached are skipped.
        '';
      };
      extraArgs = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "--logs" ];
        description = "Extra arguments for `cf-nix-cache push`.";
      };
    };

    userTokenRefresh = {
      enable = mkEnableOption ''
        a per-user timer that keeps a push token fresh using your SSH agent
        (e.g. 1Password) while it is unlocked; failures are silent
      '';
      agentSocket = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "%h/.1password/agent.sock";
        description = "SSH agent socket for the user service. Null uses the session's SSH_AUTH_SOCK.";
      };
    };
  };

  config = mkIf cfg.enable (mkMerge [
    {
      assertions = [
        {
          assertion = config.nix.settings.netrc-file == cfg.netrcFile;
          message = ''
            services.cf-nix-cache.netrcFile (${cfg.netrcFile}) must equal nix.settings.netrc-file
            (${toString config.nix.settings.netrc-file}). Set services.cf-nix-cache.netrcFile to your
            existing netrc file; only this cache's entry in it is managed.
          '';
        }
      ];

      nix.settings = {
        extra-substituters = [ cfg.url ];
        extra-trusted-public-keys = [ cfg.publicKey ];
        netrc-file = lib.mkDefault cfg.netrcFile;
      };

      environment.systemPackages = [ cli ];

      systemd.tmpfiles.rules = [ "d ${stateDir} 0700 root root -" ];

      systemd.services.cf-nix-cache-keygen = mkIf cfg.generateHostKey {
        description = "Generate the cf-nix-cache host key";
        unitConfig.ConditionPathExists = "!${cfg.hostKey}";
        path = [ pkgs.openssh ];
        serviceConfig.Type = "oneshot";
        script = ''
          dir=${lib.escapeShellArg (dirOf cfg.hostKey)}
          [ -d "$dir" ] || install -d -m 0700 "$dir"
          ssh-keygen -q -t ed25519 -N "" -C "cf-nix-cache@${config.networking.hostName}" \
            -f ${lib.escapeShellArg cfg.hostKey}
        '';
      };

      # Started by its timer (at boot, then on refreshSchedule)
      # rather than by multi-user.target: a machine whose key is not enrolled yet, or that is
      # offline, must not make `nixos-rebuild switch` report a failed unit.
      # A failed refresh leaves the previous (still valid) token in place.
      systemd.services.cf-nix-cache-login = {
        description = "Refresh cf-nix-cache read token for nix-daemon";
        wants = [ "network-online.target" ] ++ keygenUnit;
        after = [ "network-online.target" ] ++ keygenUnit;
        serviceConfig = {
          Type = "oneshot";
          ExecStart = escapeShellArgs (
            base
            ++ [
              "login"
              "--scope"
              "read"
              "--key"
              cfg.hostKey
              "--no-agent"
              "--no-cache"
              "--netrc"
              cfg.netrcFile
            ]
          );
          PrivateTmp = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          ReadWritePaths = [ (dirOf cfg.netrcFile) ];
          NoNewPrivileges = true;
        };
      };

      systemd.timers.cf-nix-cache-login = {
        wantedBy = [ "timers.target" ];
        # Wall-clock schedule, not OnUnitActiveSec: that counts only time awake, so a laptop
        # that is mostly suspended went weeks between refreshes and its 7-day token expired.
        # A calendar elapse missed during suspend fires on resume; Persistent covers power-off.
        timerConfig = {
          OnBootSec = "2min";
          OnCalendar = cfg.refreshSchedule;
          Persistent = true;
          RandomizedDelaySec = "10min";
        };
      };
    }

    (mkIf (cfg.autoPush.enable && cfg.autoPush.scope == "all-builds") {
      nix.settings.post-build-hook = postBuildHook;
    })

    # Activation runs on switch/test and at every boot. Re-queueing an already cached system
    # costs one /missing call, which also counts as a use for GC.
    (mkIf (cfg.autoPush.enable && cfg.autoPush.scope == "system") {
      system.activationScripts.cf-nix-cache-push.text = ''
        ${pkgs.coreutils}/bin/mkdir -p -m 0700 ${queueDir} 2>/dev/null || true
        ${enqueue "\"$systemConfig\""}
      '';
    })

    (mkIf cfg.autoPush.enable {
      systemd.tmpfiles.rules = [
        "d ${queueDir} 0700 root root -"
        "d ${retryDir} 0700 root root -"
      ];

      systemd.paths.cf-nix-cache-push = {
        wantedBy = [ "paths.target" ];
        pathConfig.DirectoryNotEmpty = queueDir;
      };

      systemd.services.cf-nix-cache-push = {
        description = "Push locally built paths to cf-nix-cache";
        wants = [ "network-online.target" ] ++ keygenUnit;
        after = [ "network-online.target" ] ++ keygenUnit;
        environment.CF_NIX_CACHE_STATE_DIR = stateDir;
        serviceConfig = {
          Type = "oneshot";
          ExecStart = pushQueue;
          PrivateTmp = true;
          Nice = 10;
          IOSchedulingClass = "idle";
        };
      };

      systemd.services.cf-nix-cache-push-retry = {
        description = "Re-queue failed cf-nix-cache pushes";
        serviceConfig = {
          Type = "oneshot";
          ExecStart = pkgs.writeShellScript "cf-nix-cache-requeue" ''
            shopt -s nullglob
            for f in ${retryDir}/*; do mv -f "$f" ${queueDir}/; done
          '';
        };
      };

      systemd.timers.cf-nix-cache-push-retry = {
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnUnitActiveSec = "30min";
          OnBootSec = "5min";
        };
      };
    })

    (mkIf cfg.userTokenRefresh.enable {
      systemd.user.services.cf-nix-cache-token = {
        description = "Keep a cf-nix-cache push token fresh while the SSH agent is unlocked";
        environment = lib.optionalAttrs (cfg.userTokenRefresh.agentSocket != null) {
          SSH_AUTH_SOCK = cfg.userTokenRefresh.agentSocket;
        };
        serviceConfig = {
          Type = "oneshot";
          # Refresh once less than 12h of the 24h token remain; a locked agent just means "try later".
          ExecStart = "-${
            escapeShellArgs (
              base
              ++ [
                "login"
                "--scope"
                "push"
                "--no-host-key"
                "--refresh-within"
                "43200"
                "--agent-timeout"
                "15"
              ]
            )
          }";
        };
      };
      systemd.user.timers.cf-nix-cache-token = {
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnStartupSec = "1min";
          OnUnitActiveSec = "1h";
          Persistent = true;
        };
      };
    })
  ]);
}
