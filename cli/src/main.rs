mod api;
mod auth;
mod chunk;
mod netrc;
mod nix32;
mod plan;
mod push;
mod roots;
mod store;
mod upstream;

use std::io::BufRead;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::api::Api;
use crate::auth::{AuthOptions, Authenticator};

#[derive(Parser)]
#[command(name = "cf-nix-cache", version, about = "Push to and authenticate against a cf-nix-cache binary cache")]
struct Cli {
    /// Cache URL, e.g. https://cache.example.com
    #[arg(long, env = "CF_NIX_CACHE_URL", global = true)]
    url: Option<String>,

    /// More output (-v: debug, -vv: trace)
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Clone)]
struct CredentialArgs {
    /// Private key file(s) to sign with (e.g. /etc/ssh/ssh_host_ed25519_key). Tried before the agent.
    #[arg(long = "key", value_name = "PATH")]
    keys: Vec<PathBuf>,

    /// Don't use the SSH agent (SSH_AUTH_SOCK).
    #[arg(long)]
    no_agent: bool,

    /// Max seconds to wait for the agent to sign (covers e.g. a 1Password approval prompt).
    #[arg(long, default_value_t = 60)]
    agent_timeout: u64,

    /// Host key to fall back to when readable.
    #[arg(long, default_value = auth::DEFAULT_HOST_KEY)]
    host_key: PathBuf,

    /// Don't fall back to the host key.
    #[arg(long)]
    no_host_key: bool,

    /// Don't read or write the token cache.
    #[arg(long)]
    no_cache: bool,

    /// Get a new token when the cached one has less than this many seconds left.
    /// A background timer can set this high so a locked agent gets many chances before expiry.
    #[arg(long, default_value_t = auth::REFRESH_MARGIN)]
    refresh_within: u64,
}

impl CredentialArgs {
    fn options(&self) -> AuthOptions {
        AuthOptions {
            keys: self.keys.clone(),
            use_agent: !self.no_agent,
            agent_timeout: Duration::from_secs(self.agent_timeout),
            host_key: (!self.no_host_key).then(|| self.host_key.clone()),
            use_cache: !self.no_cache,
            refresh_margin: self.refresh_within,
        }
    }
}

#[derive(Clone, Copy, ValueEnum, PartialEq)]
enum ScopeArg {
    Read,
    Push,
    Admin,
}

impl ScopeArg {
    fn expand(self) -> Vec<String> {
        match self {
            ScopeArg::Read => vec!["read".into()],
            ScopeArg::Push => vec!["read".into(), "push".into()],
            ScopeArg::Admin => vec!["read".into(), "push".into(), "admin".into()],
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Role {
    Read,
    Push,
}

#[derive(Subcommand)]
enum Command {
    /// Obtain a token (optionally writing it to a netrc file for nix-daemon).
    Login {
        #[arg(long, value_enum, default_value = "read")]
        scope: ScopeArg,
        /// Write/replace this cache's entry in the given netrc file (e.g. /etc/nix/netrc).
        #[arg(long)]
        netrc: Option<PathBuf>,
        /// Print the token to stdout.
        #[arg(long)]
        print: bool,
        #[command(flatten)]
        creds: CredentialArgs,
    },
    /// Push store paths (and their closures) to the cache.
    Push {
        /// Store paths or installables (e.g. .#nixosConfigurations.host.config.system.build.toplevel)
        paths: Vec<String>,
        /// Also read paths from stdin, one per line (paths that no longer exist are skipped).
        #[arg(long)]
        stdin: bool,
        /// Pin the given roots under this name so GC keeps their closure.
        #[arg(long)]
        pin: Option<String>,
        /// NARs in flight at once (compressed on disk or uploading).
        #[arg(long, short, default_value_t = 16)]
        jobs: usize,
        /// NARs dumped and compressed at once (CPU-bound). Defaults to the number of CPUs.
        #[arg(long)]
        compress_jobs: Option<usize>,
        /// Skip paths present in these caches (repeatable).
        #[arg(long = "upstream", default_value = upstream::DEFAULT_UPSTREAM)]
        upstreams: Vec<String>,
        /// Push everything, even paths available upstream.
        #[arg(long)]
        no_upstream_filter: bool,
        /// Also upload build logs (for `nix log`).
        #[arg(long)]
        logs: bool,
        /// zstd compression level.
        #[arg(long, default_value_t = 6)]
        zstd_level: i32,
        /// Directory for temporary compressed NARs.
        #[arg(long, env = "TMPDIR")]
        tmpdir: Option<PathBuf>,
        #[command(flatten)]
        creds: CredentialArgs,
    },
    /// Work out what CI has to build: walks each derivation's graph through trivial
    /// (preferLocalBuild) derivations and stops at packages already cached here or upstream.
    /// Prints JSON: {"build": [drv...], "roots": {name: [store paths]}}.
    Plan {
        /// Derivations as `[NAME=]/nix/store/...drv` (or installables, resolved with nix).
        #[arg(required = true)]
        targets: Vec<String>,
        /// Upstream caches whose packages need no building (repeatable).
        #[arg(long = "upstream", default_value = upstream::DEFAULT_UPSTREAM)]
        upstreams: Vec<String>,
        /// Ignore upstream caches.
        #[arg(long)]
        no_upstream_filter: bool,
        #[command(flatten)]
        creds: CredentialArgs,
    },
    /// Pin store paths through one synthetic store path that references them all (GC keeps its
    /// closure; `nix-store -r` on it prefetches everything). Fails, leaving the pin unchanged,
    /// unless every path is in the cache.
    PinRoots {
        name: String,
        paths: Vec<String>,
        /// Also read paths from stdin, whitespace-separated.
        #[arg(long)]
        stdin: bool,
        #[command(flatten)]
        creds: CredentialArgs,
    },
    /// Show the cache's public key and settings (no auth needed).
    Info,
    /// Show the identity and scopes of the current token.
    Whoami {
        #[command(flatten)]
        creds: CredentialArgs,
    },
    /// Pin store paths under a name.
    Pin {
        name: String,
        paths: Vec<String>,
        #[command(flatten)]
        creds: CredentialArgs,
    },
    /// Remove a pin.
    Unpin {
        name: String,
        #[command(flatten)]
        creds: CredentialArgs,
    },
    /// List pins.
    Pins {
        #[command(flatten)]
        creds: CredentialArgs,
    },
    /// Manage enrolled SSH keys (admin).
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
        #[command(flatten)]
        creds: CredentialArgs,
    },
    /// Run (or preview) garbage collection (admin).
    Gc {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        retention_days: Option<u32>,
        #[command(flatten)]
        creds: CredentialArgs,
    },
    /// Cache statistics (admin).
    Stats {
        #[command(flatten)]
        creds: CredentialArgs,
    },
    /// Recent audit log entries (admin).
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[command(flatten)]
        creds: CredentialArgs,
    },
}

#[derive(Subcommand)]
enum KeysCommand {
    /// Enroll a public key (e.g. a machine's /etc/ssh/ssh_host_ed25519_key.pub).
    Add {
        /// Public key line or path to a .pub file
        public_key: String,
        #[arg(long, value_enum)]
        role: Role,
        #[arg(long)]
        name: String,
    },
    List,
    Remove {
        /// SHA256:... fingerprint
        fingerprint: String,
    },
}

fn print_json(v: &serde_json::Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

async fn authed(url: &str, creds: &CredentialArgs, scope: ScopeArg) -> Result<Api> {
    let api = Api::new(url)?;
    let token = Authenticator::new(&api, url, creds.options()).token(&scope.expand()).await?;
    Ok(api.with_token(token.token))
}

fn read_stdin_paths() -> Result<Vec<String>> {
    let mut out = Vec::new();
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        for p in line.split_whitespace() {
            if std::path::Path::new(p).exists() {
                out.push(p.to_string());
            } else {
                tracing::warn!("skipping {p}: no longer exists");
            }
        }
    }
    Ok(out)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let filter = match cli.verbose {
        0 => "cf_nix_cache=info",
        1 => "cf_nix_cache=debug",
        _ => "trace",
    };
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("CF_NIX_CACHE_LOG").unwrap_or_else(|_| filter.into()))
        .with_writer(std::io::stderr)
        .with_target(false)
        .without_time()
        .init();

    let url = cli.url.clone().context("cache URL required: pass --url or set CF_NIX_CACHE_URL")?;

    match cli.command {
        Command::Login { scope, netrc, print, creds } => {
            let api = Api::new(&url)?;
            let auth = Authenticator::new(&api, &url, creds.options());
            let token = auth.token(&scope.expand()).await?;
            if let Some(path) = netrc {
                netrc::write(&path, &api.host(), &token.token)?;
                eprintln!("wrote credentials for {} to {}", api.host(), path.display());
            }
            if print {
                println!("{}", token.token);
            }
            let remaining = token.exp.saturating_sub(auth::now());
            eprintln!("token for {} [{}] valid for {}h", token.subject, token.scopes.join(","), remaining / 3600);
        }
        Command::Push { mut paths, stdin, pin, jobs, compress_jobs, upstreams, no_upstream_filter, logs, zstd_level, tmpdir, creds } => {
            if stdin {
                paths.extend(read_stdin_paths()?);
            }
            if paths.is_empty() {
                if stdin {
                    return Ok(());
                }
                bail!("nothing to push");
            }
            let api = authed(&url, &creds, ScopeArg::Push).await?;
            let opts = push::PushOptions {
                jobs,
                compress_jobs: compress_jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get())),
                upstreams: if no_upstream_filter { vec![] } else { upstreams },
                pin,
                logs,
                zstd_level,
                tmpdir,
            };
            push::push(&api, &paths, &opts).await?;
        }
        Command::Plan { targets, upstreams, no_upstream_filter, creds } => {
            let mut parsed = Vec::new();
            for t in &targets {
                parsed.push(plan::parse_target(t).await?);
            }
            let api = authed(&url, &creds, ScopeArg::Read).await?;
            let upstreams = if no_upstream_filter { vec![] } else { upstreams };
            print_json(&serde_json::to_value(plan::plan(&api, &upstreams, &parsed).await?)?)?;
        }
        Command::PinRoots { name, mut paths, stdin, creds } => {
            if stdin {
                let mut input = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)?;
                paths.extend(input.split_whitespace().map(String::from));
            }
            let api = authed(&url, &creds, ScopeArg::Push).await?;
            println!("{}", roots::pin_roots(&api, &name, &paths).await?);
        }
        Command::Info => print_json(&Api::new(&url)?.info().await?)?,
        Command::Whoami { creds } => print_json(&authed(&url, &creds, ScopeArg::Read).await?.whoami().await?)?,
        Command::Pin { name, paths, creds } => {
            let api = authed(&url, &creds, ScopeArg::Push).await?;
            let roots = store::resolve(&paths).await?;
            print_json(&api.set_pin(&name, &roots).await?)?;
        }
        Command::Unpin { name, creds } => print_json(&authed(&url, &creds, ScopeArg::Push).await?.delete_pin(&name).await?)?,
        Command::Pins { creds } => print_json(&authed(&url, &creds, ScopeArg::Read).await?.list_pins().await?)?,
        Command::Keys { command, creds } => {
            let api = authed(&url, &creds, ScopeArg::Admin).await?;
            match command {
                KeysCommand::Add { public_key, role, name } => {
                    let key = match std::fs::read_to_string(&public_key) {
                        Ok(contents) => contents.trim().to_string(),
                        Err(_) => public_key,
                    };
                    let role = match role {
                        Role::Read => "read",
                        Role::Push => "push",
                    };
                    print_json(&api.add_key(&key, role, &name).await?)?;
                }
                KeysCommand::List => print_json(&api.list_keys().await?)?,
                KeysCommand::Remove { fingerprint } => print_json(&api.remove_key(&fingerprint).await?)?,
            }
        }
        Command::Gc { dry_run, retention_days, creds } => {
            print_json(&authed(&url, &creds, ScopeArg::Admin).await?.gc(dry_run, retention_days).await?)?
        }
        Command::Stats { creds } => print_json(&authed(&url, &creds, ScopeArg::Admin).await?.stats().await?)?,
        Command::Audit { limit, creds } => print_json(&authed(&url, &creds, ScopeArg::Admin).await?.audit(limit).await?)?,
    }
    Ok(())
}
