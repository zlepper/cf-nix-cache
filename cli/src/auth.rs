//! Obtaining cache tokens.
//!
//! Credential chain (first success wins):
//!   1. `CF_NIX_CACHE_TOKEN` environment variable
//!   2. a cached token with the needed scopes and > 1h of validity left
//!   3. GitHub Actions OIDC (when running in Actions with `id-token: write`)
//!   4. explicitly configured key files (`--key`)
//!   5. keys in the SSH agent (e.g. 1Password), each signing attempt bounded by a timeout
//!   6. the host key, if readable
//!   7. a cached token that is still valid, even if close to expiry
//!
//! A locked or absent agent never aborts the chain; it just falls through.

use std::collections::HashSet;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};

use crate::api::{Api, TokenResponse, status_of};

pub const NAMESPACE: &str = "cf-nix-cache";
pub const AUTH_VERSION: &str = "cf-nix-cache-auth-v1";
pub const DEFAULT_HOST_KEY: &str = "/etc/ssh/ssh_host_ed25519_key";
/// By default, refresh a cached token once it has less than this much life left.
pub const REFRESH_MARGIN: u64 = 3600;
/// Never use a cached token with less than this much life left.
const MIN_VALIDITY: u64 = 60;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn random_hex(bytes: usize) -> Result<String> {
    use std::io::Read;
    let mut buf = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(crate::nix32::hex_encode(&buf))
}

pub fn hostname() -> String {
    let raw = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_default();
    raw.trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect()
}

/// The message signed to obtain a token (see worker/src/auth/ssh-login.ts).
pub fn auth_message(origin: &str, scopes: &[String], timestamp: u64, nonce: &str, host: &str) -> String {
    format!(
        "{AUTH_VERSION}\norigin={origin}\nscope={}\ntimestamp={timestamp}\nnonce={nonce}\nhost={host}",
        scopes.join(",")
    )
}

// ---------------------------------------------------------------- signing

pub fn sign_with_key_file(path: &Path, message: &str) -> Result<String> {
    let key = PrivateKey::read_openssh_file(path).with_context(|| format!("reading {}", path.display()))?;
    if key.is_encrypted() {
        bail!("{} is passphrase-protected; load it into your SSH agent instead", path.display());
    }
    let sig = key.sign(NAMESPACE, HashAlg::Sha512, message.as_bytes())?;
    Ok(sig.to_pem(LineEnding::LF)?)
}

fn agent_client(socket: &Path, timeout: Duration) -> Result<ssh_agent_client_rs::Client> {
    let stream = UnixStream::connect(socket).with_context(|| format!("connecting to SSH agent at {}", socket.display()))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(ssh_agent_client_rs::Client::with_read_write(Box::new(stream)))
}

/// Keys the agent offers, filtered to types the Worker can verify.
pub fn agent_identities(socket: &Path, timeout: Duration) -> Result<Vec<PublicKey>> {
    let identities = agent_client(socket, timeout)?.list_all_identities().map_err(|e| anyhow!("listing agent keys: {e}"))?;
    Ok(identities
        .into_iter()
        .filter_map(|i| match i {
            ssh_agent_client_rs::Identity::PublicKey(pk) => Some(pk.into_owned()),
            _ => None,
        })
        .filter(|pk| matches!(pk.algorithm(), ssh_key::Algorithm::Ed25519 | ssh_key::Algorithm::Rsa { .. } | ssh_key::Algorithm::Ecdsa { curve: ssh_key::EcdsaCurve::NistP256 }))
        .collect())
}

/// Sign via the agent. Blocks for at most `timeout` (e.g. while 1Password asks for approval).
pub fn sign_with_agent(socket: &Path, key: &PublicKey, message: &str, timeout: Duration) -> Result<String> {
    let data = SshSig::signed_data(NAMESPACE, HashAlg::Sha512, message.as_bytes())?;
    let signature = agent_client(socket, timeout)?
        .sign(key, &data)
        .map_err(|e| anyhow!("agent refused or timed out signing (locked?): {e}"))?;
    let sig = SshSig::new(key.key_data().clone(), NAMESPACE, HashAlg::Sha512, signature)?;
    Ok(sig.to_pem(LineEnding::LF)?)
}

// ---------------------------------------------------------------- token cache

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CachedToken {
    pub url: String,
    pub token: String,
    pub scopes: Vec<String>,
    pub exp: u64,
    pub subject: String,
}

impl CachedToken {
    fn covers(&self, url: &str, scopes: &[String]) -> bool {
        self.url == url && scopes.iter().all(|s| self.scopes.contains(s))
    }
}

pub struct TokenCache {
    path: PathBuf,
}

impl TokenCache {
    pub fn default_path() -> PathBuf {
        if let Ok(dir) = std::env::var("CF_NIX_CACHE_STATE_DIR") {
            return PathBuf::from(dir).join("tokens.json");
        }
        let base = std::env::var("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into())).join(".local/state"));
        base.join("cf-nix-cache/tokens.json")
    }

    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn load(&self) -> Vec<CachedToken> {
        std::fs::read(&self.path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    /// Best valid token for `url` covering `scopes`, if it has at least `min_validity` seconds left.
    pub fn find(&self, url: &str, scopes: &[String], min_validity: u64) -> Option<CachedToken> {
        let cutoff = now() + min_validity;
        self.load().into_iter().filter(|t| t.covers(url, scopes) && t.exp > cutoff).max_by_key(|t| t.exp)
    }

    /// Store a token, dropping expired ones and any older token with the same URL and scopes.
    /// A token never displaces a longer-lived one. Written atomically with mode 0600.
    pub fn store(&self, token: CachedToken) -> Result<()> {
        let now = now();
        let mut tokens: Vec<CachedToken> = self.load().into_iter().filter(|t| t.exp > now).collect();
        let superseded = |t: &CachedToken| t.url == token.url && t.scopes == token.scopes && t.exp >= token.exp;
        if token.exp <= now || tokens.iter().any(superseded) {
            return Ok(());
        }
        tokens.retain(|t| !(t.url == token.url && t.scopes == token.scopes));
        tokens.push(token);
        write_private_atomic(&self.path, &serde_json::to_vec_pretty(&tokens)?)
    }
}

/// Write `data` to `path` via a temp file + rename, readable only by the owner.
pub fn write_private_atomic(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().context("path has no parent directory")?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{}.tmp-{}", path.file_name().unwrap_or_default().to_string_lossy(), std::process::id()));
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

// ---------------------------------------------------------------- GitHub Actions

pub fn in_github_actions() -> bool {
    std::env::var_os("ACTIONS_ID_TOKEN_REQUEST_URL").is_some() && std::env::var_os("ACTIONS_ID_TOKEN_REQUEST_TOKEN").is_some()
}

async fn github_oidc_token(api: &Api, audience: &str) -> Result<String> {
    let url = std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL")?;
    let bearer = std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN")?;
    let mut url = reqwest::Url::parse(&url)?;
    url.query_pairs_mut().append_pair("audience", audience);
    #[derive(Deserialize)]
    struct Resp {
        value: String,
    }
    let res = api.http().get(url).bearer_auth(bearer).send().await?.error_for_status()?;
    Ok(res.json::<Resp>().await?.value)
}

// ---------------------------------------------------------------- the chain

#[derive(Debug, Clone)]
pub struct AuthOptions {
    pub keys: Vec<PathBuf>,
    pub use_agent: bool,
    pub agent_timeout: Duration,
    pub host_key: Option<PathBuf>,
    pub use_cache: bool,
    /// Refresh cached tokens with less than this many seconds left.
    pub refresh_margin: u64,
}

pub struct Authenticator<'a> {
    api: &'a Api,
    url: String,
    opts: AuthOptions,
    cache: TokenCache,
}

impl<'a> Authenticator<'a> {
    pub fn new(api: &'a Api, url: &str, opts: AuthOptions) -> Self {
        Self { api, url: url.to_string(), opts, cache: TokenCache::new(TokenCache::default_path()) }
    }


    fn to_cached(&self, r: &TokenResponse) -> CachedToken {
        CachedToken { url: self.url.clone(), token: r.token.clone(), scopes: r.scopes.clone(), exp: r.exp, subject: r.subject.clone() }
    }

    async fn ssh_login(&self, scopes: &[String], sign: impl FnOnce(&str) -> Result<String> + Send + 'static) -> Result<TokenResponse> {
        let message = auth_message(&self.api.origin(), scopes, now(), &random_hex(16)?, &hostname());
        let msg = message.clone();
        let signature = tokio::task::spawn_blocking(move || sign(&msg)).await??;
        self.api.login_ssh(&message, &signature).await
    }

    /// Obtain a fresh token without consulting the cache. Returns the attempts' errors on failure.
    pub async fn fresh_token(&self, scopes: &[String]) -> std::result::Result<TokenResponse, Vec<String>> {
        let mut errors = Vec::new();

        if in_github_actions() && scopes.iter().all(|s| s == "read" || s == "push") {
            let r = async {
                let jwt = github_oidc_token(self.api, &self.api.origin()).await?;
                self.api.login_github_oidc(&jwt, scopes).await
            }
            .await;
            match r {
                Ok(t) if scopes.iter().all(|s| t.scopes.contains(s)) => return Ok(t),
                Ok(t) => errors.push(format!("GitHub OIDC: only granted [{}] (pull_request or non-push ref?)", t.scopes.join(","))),
                Err(e) => errors.push(format!("GitHub OIDC: {e:#}")),
            }
        }

        let mut tried: HashSet<String> = HashSet::new();
        for key in &self.opts.keys {
            let path = key.clone();
            match self.ssh_login(scopes, move |m| sign_with_key_file(&path, m)).await {
                Ok(t) => return Ok(t),
                Err(e) => errors.push(format!("key {}: {e:#}", key.display())),
            }
            if let Ok(pk) = PublicKey::read_openssh_file(&key.with_extension("pub")) {
                tried.insert(pk.fingerprint(HashAlg::Sha256).to_string());
            }
        }

        if self.opts.use_agent {
            if let Some(socket) = std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from) {
                let timeout = self.opts.agent_timeout;
                let sock = socket.clone();
                let ids = tokio::task::spawn_blocking(move || agent_identities(&sock, Duration::from_secs(10).min(timeout))).await;
                match ids {
                    Ok(Ok(ids)) => {
                        for pk in ids {
                            let fp = pk.fingerprint(HashAlg::Sha256).to_string();
                            if !tried.insert(fp.clone()) {
                                continue;
                            }
                            let sock = socket.clone();
                            let key = pk.clone();
                            match self.ssh_login(scopes, move |m| sign_with_agent(&sock, &key, m, timeout)).await {
                                Ok(t) => return Ok(t),
                                Err(e) => {
                                    let unauthorized = matches!(status_of(&e).map(|s| s.as_u16()), Some(401 | 403));
                                    errors.push(format!("agent key {fp}: {e:#}"));
                                    if !unauthorized {
                                        break; // agent locked / timed out: don't prompt again for every key
                                    }
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => errors.push(format!("SSH agent: {e:#}")),
                    Err(e) => errors.push(format!("SSH agent: {e}")),
                }
            }
        }

        if let Some(host_key) = &self.opts.host_key {
            if !self.opts.keys.contains(host_key) && std::fs::File::open(host_key).is_ok() {
                let path = host_key.clone();
                match self.ssh_login(scopes, move |m| sign_with_key_file(&path, m)).await {
                    Ok(t) => return Ok(t),
                    Err(e) => errors.push(format!("host key {}: {e:#}", host_key.display())),
                }
            }
        }

        if errors.is_empty() {
            errors.push("no credentials available (no agent, no readable key, not in GitHub Actions)".into());
        }
        Err(errors)
    }

    /// Run the full chain and return a token with `scopes`.
    pub async fn token(&self, scopes: &[String]) -> Result<CachedToken> {
        if let Ok(t) = std::env::var("CF_NIX_CACHE_TOKEN") {
            return Ok(CachedToken { url: self.url.clone(), token: t, scopes: scopes.to_vec(), exp: u64::MAX, subject: "env".into() });
        }
        if self.opts.use_cache {
            if let Some(t) = self.cache.find(&self.url, scopes, self.opts.refresh_margin) {
                return Ok(t);
            }
        }
        match self.fresh_token(scopes).await {
            Ok(r) => {
                let cached = self.to_cached(&r);
                if self.opts.use_cache {
                    if let Err(e) = self.cache.store(cached.clone()) {
                        tracing::warn!("could not cache token: {e:#}");
                    }
                }
                Ok(cached)
            }
            Err(errors) => {
                if self.opts.use_cache {
                    if let Some(t) = self.cache.find(&self.url, scopes, MIN_VALIDITY) {
                        tracing::warn!("could not refresh token, using cached one valid for {}s", t.exp - now());
                        return Ok(t);
                    }
                }
                bail!("could not obtain a '{}' token:\n  - {}", scopes.join(","), errors.join("\n  - "))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_message_layout_matches_worker() {
        let m = auth_message("https://cache.example", &["read".into(), "push".into()], 1700000000, "00ff", "laptop");
        assert_eq!(m, "cf-nix-cache-auth-v1\norigin=https://cache.example\nscope=read,push\ntimestamp=1700000000\nnonce=00ff\nhost=laptop");
    }

    #[test]
    fn signs_with_key_file_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_ed25519");
        let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, ssh_key::Algorithm::Ed25519).unwrap();
        key.write_openssh_file(&path, LineEnding::LF).unwrap();
        let pem = sign_with_key_file(&path, "hello").unwrap();
        let sig = SshSig::from_pem(pem).unwrap();
        key.public_key().verify(NAMESPACE, b"hello", &sig).unwrap();
        assert!(key.public_key().verify(NAMESPACE, b"other", &sig).is_err());
    }

    #[test]
    fn token_cache_selects_covering_unexpired_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let cache = TokenCache::new(dir.path().join("sub/tokens.json"));
        let url = "https://cache.example/";
        let t = |token: &str, scopes: &[&str], exp: u64| CachedToken {
            url: url.into(),
            token: token.into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            exp,
            subject: "s".into(),
        };
        cache.store(t("read-only", &["read"], now() + 7200)).unwrap();
        cache.store(t("push", &["read", "push"], now() + 600)).unwrap();
        cache.store(t("expired", &["read", "push"], now() - 1)).unwrap();

        let read: Vec<String> = vec!["read".into()];
        let push: Vec<String> = vec!["read".into(), "push".into()];
        assert_eq!(cache.find(url, &read, REFRESH_MARGIN).unwrap().token, "read-only");
        assert!(cache.find(url, &push, REFRESH_MARGIN).is_none(), "push token is inside the refresh margin");
        assert_eq!(cache.find(url, &push, MIN_VALIDITY).unwrap().token, "push");
        assert!(cache.find("https://other/", &read, 0).is_none());
        assert!(cache.load().iter().all(|t| t.token != "expired"), "expired tokens are pruned on store");

        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("sub/tokens.json")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn agent_errors_are_bounded_not_hanging() {
        // A socket path that doesn't exist must fail fast rather than block.
        let start = std::time::Instant::now();
        let err = agent_identities(Path::new("/nonexistent/agent.sock"), Duration::from_secs(5)).unwrap_err();
        assert!(format!("{err:#}").contains("connecting to SSH agent"));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn agent_that_never_answers_times_out() {
        // Simulates a locked agent: accepts the connection but never replies.
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let _server = std::thread::spawn(move || {
            let (_conn, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_secs(5));
        });
        let start = std::time::Instant::now();
        assert!(agent_identities(&sock, Duration::from_millis(300)).is_err());
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
