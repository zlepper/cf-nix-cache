//! Typed client for the cf-nix-cache Worker API.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use reqwest::{Method, RequestBuilder, Response, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::chunk::Chunk;

const RETRIES: u32 = 4;
/// Used when the cache doesn't advertise maxChunksPerNar.
const DEFAULT_MAX_CHUNKS: usize = 500;

#[derive(Clone)]
pub struct Api {
    base: Url,
    http: reqwest::Client,
    token: Option<String>,
}

/// An HTTP error response from the Worker.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    pub details: Option<Value>,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.status)?;
        if let Some(d) = &self.details {
            write!(f, ": {d}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ApiError {}

pub fn status_of(err: &anyhow::Error) -> Option<StatusCode> {
    err.downcast_ref::<ApiError>().map(|e| e.status)
}

#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub token: String,
    pub exp: u64,
    pub scopes: Vec<String>,
    pub subject: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadResult {
    pub status: String,
    #[serde(default)]
    pub upload_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadedPart {
    pub part_number: u32,
    pub etag: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitPath {
    pub store_path: String,
    pub nar_hash: String,
    pub nar_size: u64,
    pub references: Vec<String>,
    pub deriver: Option<String>,
    pub ca: Option<String>,
    /// Chunk hashes, in order.
    pub chunks: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitResult {
    pub committed: Vec<String>,
}

fn is_transient(status: StatusCode) -> bool {
    status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::REQUEST_TIMEOUT
}

impl Api {
    pub fn new(base: &str) -> Result<Self> {
        let mut base = Url::parse(base).with_context(|| format!("invalid cache URL '{base}'"))?;
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        let http = reqwest::Client::builder()
            .user_agent(concat!("cf-nix-cache/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self { base, http, token: None })
    }

    pub fn with_token(&self, token: String) -> Self {
        Self { token: Some(token), ..self.clone() }
    }

    /// "scheme://host[:port]", exactly as the Worker derives it from the request URL.
    pub fn origin(&self) -> String {
        self.base.origin().ascii_serialization()
    }

    pub fn host(&self) -> String {
        self.base.host_str().unwrap_or_default().to_string()
    }

    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    fn request(&self, method: Method, path: &str) -> Result<RequestBuilder> {
        let url = self.base.join(path.trim_start_matches('/'))?;
        let mut req = self.http.request(method, url);
        if let Some(t) = &self.token {
            req = req.bearer_auth(t);
        }
        Ok(req)
    }

    async fn check(res: Response) -> Result<Response> {
        let status = res.status();
        if status.is_success() {
            return Ok(res);
        }
        let text = res.text().await.unwrap_or_default();
        let parsed: Option<Value> = serde_json::from_str(&text).ok();
        let message = parsed
            .as_ref()
            .and_then(|v| v.get("error"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| text.trim().to_string());
        let details = parsed.and_then(|v| v.get("details").cloned());
        Err(ApiError { status, message, details }.into())
    }

    /// Send a request built by `build`, retrying transient failures with backoff.
    /// `build` is called once per attempt so bodies can be recreated.
    pub async fn send<F, Fut>(&self, what: &str, build: F) -> Result<Response>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<RequestBuilder>>,
    {
        let mut delay = Duration::from_secs(1);
        for attempt in 1..=RETRIES {
            let result = match build().await?.send().await {
                Ok(res) => Self::check(res).await,
                Err(e) => Err(anyhow!(e).context(format!("{what}: request failed"))),
            };
            match result {
                Ok(res) => return Ok(res),
                Err(e) => {
                    let transient = match status_of(&e) {
                        Some(s) => is_transient(s),
                        None => e.downcast_ref::<ApiError>().is_none(),
                    };
                    if !transient || attempt == RETRIES {
                        return Err(e.context(what.to_string()));
                    }
                    tracing::warn!("{what}: attempt {attempt} failed ({e:#}); retrying in {delay:?}");
                    tokio::time::sleep(delay).await;
                    delay *= 2;
                }
            }
        }
        unreachable!()
    }

    async fn json<T: DeserializeOwned>(&self, what: &str, method: Method, path: &str, body: Option<Value>) -> Result<T> {
        let res = self
            .send(what, || {
                let body = body.clone();
                let method = method.clone();
                async move {
                    let req = self.request(method, path)?;
                    Ok(match body {
                        Some(b) => req.json(&b),
                        None => req,
                    })
                }
            })
            .await?;
        res.json().await.with_context(|| format!("{what}: invalid response"))
    }

    // ---------------------------------------------------------------- auth

    pub async fn info(&self) -> Result<Value> {
        self.json("fetching cache info", Method::GET, "api/v1/info", None).await
    }

    pub async fn login_ssh(&self, message: &str, signature: &str) -> Result<TokenResponse> {
        // No retries for auth failures (4xx); transient errors still retry.
        self.json(
            "SSH login",
            Method::POST,
            "api/v1/auth/ssh",
            Some(json!({ "message": message, "signature": signature })),
        )
        .await
    }

    pub async fn login_github_oidc(&self, token: &str, scopes: &[String]) -> Result<TokenResponse> {
        self.json(
            "GitHub OIDC login",
            Method::POST,
            "api/v1/auth/github-oidc",
            Some(json!({ "token": token, "scopes": scopes })),
        )
        .await
    }

    pub async fn whoami(&self) -> Result<Value> {
        self.json("whoami", Method::GET, "api/v1/whoami", None).await
    }

    // ---------------------------------------------------------------- push

    pub async fn missing(&self, hashes: &[String]) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct Missing {
            missing: Vec<String>,
        }
        let r: Missing = self
            .json("querying missing paths", Method::POST, "api/v1/missing", Some(json!({ "hashes": hashes })))
            .await?;
        Ok(r.missing)
    }

    /// The most chunks the cache accepts for one NAR.
    pub async fn max_chunks_per_nar(&self) -> Result<usize> {
        let info = self.info().await?;
        Ok(info.get("maxChunksPerNar").and_then(Value::as_u64).map_or(DEFAULT_MAX_CHUNKS, |n| n as usize))
    }

    /// Which of these chunk hashes the cache doesn't have yet.
    pub async fn missing_chunks(&self, hashes: &[String]) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct Missing {
            missing: Vec<String>,
        }
        let r: Missing = self
            .json("querying missing chunks", Method::POST, "api/v1/chunks/missing", Some(json!({ "hashes": hashes })))
            .await?;
        Ok(r.missing)
    }

    /// Upload one chunk, whose compressed frame is at `chunk.offset` in `file`, in one request.
    pub async fn put_chunk(&self, chunk: &Chunk, compression: &str, file: &std::path::Path) -> Result<UploadResult> {
        let path = format!("api/v1/chunk/{}?size={}&compression={compression}", chunk.hash, chunk.size);
        let res = self
            .send("uploading chunk", || {
                let path = path.clone();
                async move {
                    let data = read_range(file, chunk.offset, chunk.file_size).await?;
                    Ok(self
                        .request(Method::PUT, &path)?
                        .header(reqwest::header::CONTENT_LENGTH, data.len())
                        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                        .header("X-File-Sha256", &chunk.file_hash)
                        .body(data))
                }
            })
            .await?;
        Ok(res.json().await?)
    }

    pub async fn create_upload(&self, chunk_hash: &str) -> Result<UploadResult> {
        let path = format!("api/v1/chunk/{chunk_hash}/uploads");
        self.json("starting multipart upload", Method::POST, &path, None).await
    }

    /// Upload bytes `offset..offset+len` of the spooled file as one part. Each attempt
    /// re-reads the range, so retries don't keep an extra copy in memory.
    pub async fn upload_part(
        &self,
        chunk_hash: &str,
        upload_id: &str,
        part: u32,
        file: &std::path::Path,
        offset: u64,
        len: u64,
    ) -> Result<UploadedPart> {
        let path = format!("api/v1/chunk/{chunk_hash}/uploads/{}/parts/{part}", encode_path_segment(upload_id));
        let res = self
            .send("uploading part", || {
                let path = path.clone();
                async move {
                    let data = read_range(file, offset, len).await?;
                    Ok(self
                        .request(Method::PUT, &path)?
                        .header(reqwest::header::CONTENT_LENGTH, data.len())
                        .body(data))
                }
            })
            .await?;
        Ok(res.json().await?)
    }

    pub async fn complete_upload(
        &self,
        chunk: &Chunk,
        upload_id: &str,
        compression: &str,
        parts: &[UploadedPart],
    ) -> Result<UploadResult> {
        let path = format!("api/v1/chunk/{}/uploads/{}/complete", chunk.hash, encode_path_segment(upload_id));
        self.json(
            "completing multipart upload",
            Method::POST,
            &path,
            Some(json!({ "parts": parts, "compression": compression, "fileSize": chunk.file_size, "size": chunk.size })),
        )
        .await
    }

    pub async fn abort_upload(&self, chunk_hash: &str, upload_id: &str) -> Result<()> {
        let path = format!("api/v1/chunk/{chunk_hash}/uploads/{}", encode_path_segment(upload_id));
        self.send("aborting upload", || async { self.request(Method::DELETE, &path) }).await?;
        Ok(())
    }

    pub async fn commit(&self, paths: &[CommitPath], upstream_refs: &[String]) -> Result<CommitResult> {
        self.json(
            "committing narinfos",
            Method::POST,
            "api/v1/commit",
            Some(json!({ "paths": paths, "upstreamRefs": upstream_refs })),
        )
        .await
    }

    pub async fn put_log(&self, drv_basename: &str, log: Vec<u8>) -> Result<()> {
        let path = format!("api/v1/log/{drv_basename}");
        self.send("uploading build log", || {
            let log = log.clone();
            let path = path.clone();
            async move {
                Ok(self
                    .request(Method::PUT, &path)?
                    .header(reqwest::header::CONTENT_LENGTH, log.len())
                    .body(log))
            }
        })
        .await?;
        Ok(())
    }

    // ---------------------------------------------------------------- pins & admin

    pub async fn set_pin(&self, name: &str, store_paths: &[String]) -> Result<Value> {
        self.json("pinning", Method::PUT, &format!("api/v1/pins/{name}"), Some(json!({ "storePaths": store_paths })))
            .await
    }

    pub async fn delete_pin(&self, name: &str) -> Result<Value> {
        self.json("unpinning", Method::DELETE, &format!("api/v1/pins/{name}"), None).await
    }

    pub async fn list_pins(&self) -> Result<Value> {
        self.json("listing pins", Method::GET, "api/v1/pins", None).await
    }

    pub async fn add_key(&self, public_key: &str, role: &str, name: &str) -> Result<Value> {
        self.json(
            "enrolling key",
            Method::POST,
            "api/v1/admin/keys",
            Some(json!({ "publicKey": public_key, "role": role, "name": name })),
        )
        .await
    }

    pub async fn list_keys(&self) -> Result<Value> {
        self.json("listing keys", Method::GET, "api/v1/admin/keys", None).await
    }

    pub async fn remove_key(&self, fingerprint: &str) -> Result<Value> {
        let mut url = self.base.join("api/v1/admin/keys")?;
        url.query_pairs_mut().append_pair("fingerprint", fingerprint);
        let rel = format!("api/v1/admin/keys?{}", url.query().unwrap_or_default());
        self.json("removing key", Method::DELETE, &rel, None).await
    }

    pub async fn gc(&self, dry_run: bool, retention_days: Option<u32>) -> Result<Value> {
        if dry_run {
            let path = match retention_days {
                Some(d) => format!("api/v1/admin/gc?retentionDays={d}"),
                None => "api/v1/admin/gc".into(),
            };
            self.json("gc dry run", Method::GET, &path, None).await
        } else {
            let body = match retention_days {
                Some(d) => json!({ "retentionDays": d }),
                None => json!({}),
            };
            self.json("gc", Method::POST, "api/v1/admin/gc", Some(body)).await
        }
    }

    pub async fn stats(&self) -> Result<Value> {
        self.json("stats", Method::GET, "api/v1/admin/stats", None).await
    }

    pub async fn audit(&self, limit: u32) -> Result<Value> {
        self.json("audit log", Method::GET, &format!("api/v1/admin/audit?limit={limit}"), None).await
    }
}

/// Bytes `offset..offset+len` of a file.
async fn read_range(file: &std::path::Path, offset: u64, len: u64) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut f = tokio::fs::File::open(file).await?;
    f.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut data = Vec::with_capacity(len as usize);
    f.take(len).read_to_end(&mut data).await?;
    if data.len() as u64 != len {
        anyhow::bail!("{} is shorter than expected", file.display());
    }
    Ok(data)
}

/// Percent-encode a value for use as a single URL path segment.
fn encode_path_segment(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}


