//! Skip paths that public caches (cache.nixos.org by default) already serve.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::Result;
use reqwest::StatusCode;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub const DEFAULT_UPSTREAM: &str = "https://cache.nixos.org";
const CONCURRENCY: usize = 32;

/// Return the subset of `hashes` for which some upstream has a narinfo.
/// Errors (timeouts, 5xx) count as "not upstream": pushing too much is safe, too little is not.
pub async fn present_upstream(http: &reqwest::Client, upstreams: &[String], hashes: &[String]) -> Result<HashSet<String>> {
    let sem = Arc::new(Semaphore::new(CONCURRENCY));
    let upstreams: Arc<Vec<String>> = Arc::new(upstreams.iter().map(|u| u.trim_end_matches('/').to_string()).collect());
    let mut set = JoinSet::new();
    for hash in hashes {
        let (http, sem, upstreams, hash) = (http.clone(), sem.clone(), upstreams.clone(), hash.clone());
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            for upstream in upstreams.iter() {
                let res = http.head(format!("{upstream}/{hash}.narinfo")).send().await;
                match res {
                    Ok(r) if r.status() == StatusCode::OK => return Some(hash),
                    Ok(_) => {}
                    Err(e) => tracing::debug!("upstream check {upstream}/{hash}: {e}"),
                }
            }
            None
        });
    }
    let mut found = HashSet::new();
    while let Some(r) = set.join_next().await {
        if let Some(h) = r? {
            found.insert(h);
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// Minimal HTTP server: 200 for hashes in `known`, 404 otherwise; one request per connection.
    fn serve(known: &'static [&'static str]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let path = line.split_whitespace().nth(1).unwrap_or("");
                let ok = known.iter().any(|h| path == format!("/{h}.narinfo"));
                let status = if ok { "200 OK" } else { "404 Not Found" };
                let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn finds_hashes_on_any_upstream() {
        let a = serve(&["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]);
        let b = serve(&["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]);
        let hashes: Vec<String> =
            ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "cccccccccccccccccccccccccccccccc"].map(String::from).to_vec();
        let found = present_upstream(&reqwest::Client::new(), &[a, b], &hashes).await.unwrap();
        assert_eq!(found, HashSet::from(["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(), "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()]));
    }

    #[tokio::test]
    async fn unreachable_upstream_means_not_present() {
        let hashes = vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()];
        let found = present_upstream(&reqwest::Client::new(), &["http://127.0.0.1:9".into()], &hashes).await.unwrap();
        assert!(found.is_empty());
    }
}
