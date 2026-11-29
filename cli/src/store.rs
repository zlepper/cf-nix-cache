//! Talking to the local Nix store via the `nix` / `nix-store` CLIs.

use std::collections::BTreeMap;
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// The 32-character nix32 hash part of a store path (or basename).
pub fn store_hash(path: &str) -> Result<&str> {
    let base = path.strip_prefix("/nix/store/").unwrap_or(path);
    let valid = base.len() > 33
        && base.as_bytes()[32] == b'-'
        && base[..32].bytes().all(|c| crate::nix32::ALPHABET.contains(&c));
    if !valid {
        bail!("not a store path: {path}");
    }
    Ok(&base[..32])
}

pub fn basename(path: &str) -> &str {
    path.strip_prefix("/nix/store/").unwrap_or(path)
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PathInfo {
    #[serde(default)]
    pub path: String,
    pub nar_hash: String,
    pub nar_size: u64,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub deriver: Option<String>,
    #[serde(default)]
    pub ca: Option<String>,
}

/// Parse `nix path-info --json` output: either the modern `{path: info}` object
/// or the pre-2.19 `[{path, ...}]` array.
pub fn parse_path_info(json: &str) -> Result<Vec<PathInfo>> {
    let value: serde_json::Value = serde_json::from_str(json).context("parsing nix path-info output")?;
    let mut out = Vec::new();
    match value {
        serde_json::Value::Object(map) => {
            for (path, info) in map {
                if info.is_null() {
                    bail!("path is not valid in the local store: {path}");
                }
                let mut info: PathInfo = serde_json::from_value(info).with_context(|| format!("path-info for {path}"))?;
                info.path = path;
                out.push(info);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                let info: PathInfo = serde_json::from_value(item).context("path-info entry")?;
                if info.path.is_empty() {
                    bail!("path-info entry without path");
                }
                out.push(info);
            }
        }
        _ => bail!("unexpected nix path-info output"),
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

async fn run_with_stdin(mut cmd: Command, stdin: String) -> Result<std::process::Output> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to run nix (is it on PATH?)")?;
    let mut pipe = child.stdin.take().expect("stdin piped");
    let writer = tokio::spawn(async move {
        pipe.write_all(stdin.as_bytes()).await?;
        pipe.shutdown().await
    });
    let output = child.wait_with_output().await?;
    writer.await??;
    Ok(output)
}

async fn nix_path_info(installables: &[String], recursive: bool, json_flags: &[&str]) -> Result<std::process::Output> {
    let mut cmd = Command::new("nix");
    cmd.args(["--extra-experimental-features", "nix-command", "path-info", "--stdin"]);
    cmd.args(json_flags);
    if recursive {
        cmd.arg("--recursive");
    }
    run_with_stdin(cmd, installables.join("\n") + "\n").await
}

/// Path info for `installables` (store paths or flake refs), optionally with their closure.
pub async fn path_info(installables: &[String], recursive: bool) -> Result<Vec<PathInfo>> {
    let mut output = nix_path_info(installables, recursive, &["--json", "--json-format", "1"]).await?;
    if !output.status.success() && String::from_utf8_lossy(&output.stderr).contains("json-format") {
        // Nix older than the --json-format flag.
        output = nix_path_info(installables, recursive, &["--json"]).await?;
    }
    if !output.status.success() {
        bail!("nix path-info failed:\n{}", String::from_utf8_lossy(&output.stderr).trim());
    }
    parse_path_info(&String::from_utf8(output.stdout)?)
}

/// The store paths `installables` resolve to (no closure).
pub async fn resolve(installables: &[String]) -> Result<Vec<String>> {
    Ok(path_info(installables, false).await?.into_iter().map(|p| p.path).collect())
}

/// Spawn `nix-store --dump <path>`; the caller reads the NAR from stdout.
pub fn dump_nar(path: &str) -> Result<std::process::Child> {
    std::process::Command::new("nix-store")
        .args(["--dump", path])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to run nix-store --dump")
}

/// A derivation, as far as planning needs it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Derivation {
    /// Output name -> store path (None for floating content-addressed outputs).
    pub outputs: BTreeMap<String, Option<String>>,
    /// Input derivation -> the outputs of it that are used.
    pub input_drvs: BTreeMap<String, Vec<String>>,
    /// `preferLocalBuild`: a trivial builder (writeText, buildEnv, runCommandLocal, the NixOS
    /// toplevel, ...) that is cheaper to build than to download.
    pub prefer_local_build: bool,
}

fn full_store_path(p: &str) -> String {
    if p.starts_with('/') { p.to_string() } else { format!("/nix/store/{p}") }
}

fn is_true(v: Option<&serde_json::Value>) -> bool {
    matches!(v, Some(serde_json::Value::Bool(true))) || matches!(v, Some(serde_json::Value::String(s)) if s == "1")
}

/// Parse `nix derivation show` output: Nix >= 2.33's `{"version": 4, "derivations": {basename: ...}}`
/// with `inputs.drvs` and `structuredAttrs`, or the older `{path: ...}` with `inputDrvs`, where
/// structured attrs are a JSON string in `env.__json`.
pub fn parse_derivations(json: &str) -> Result<BTreeMap<String, Derivation>> {
    let value: serde_json::Value = serde_json::from_str(json).context("parsing nix derivation show output")?;
    let map = match value.get("derivations") {
        Some(d) => d.as_object(),
        None => value.as_object(),
    }
    .context("unexpected nix derivation show output")?;
    let mut out = BTreeMap::new();
    for (path, drv) in map {
        let outputs = drv
            .get("outputs")
            .and_then(|o| o.as_object())
            .map(|o| o.iter().map(|(name, v)| (name.clone(), v.get("path").and_then(|p| p.as_str()).map(full_store_path))).collect())
            .unwrap_or_default();
        let inputs = drv.get("inputs").and_then(|i| i.get("drvs")).or_else(|| drv.get("inputDrvs")).and_then(|i| i.as_object());
        let input_drvs = inputs
            .map(|i| {
                i.iter()
                    .map(|(p, v)| {
                        // `["out"]` (old) or `{"outputs": ["out"], "dynamicOutputs": {}}`.
                        let outs = v.get("outputs").unwrap_or(v);
                        let outs = outs.as_array().map(|a| a.iter().filter_map(|o| o.as_str().map(String::from)).collect()).unwrap_or_default();
                        (full_store_path(p), outs)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let env = drv.get("env");
        let structured = drv.get("structuredAttrs").cloned().or_else(|| {
            env.and_then(|e| e.get("__json")).and_then(|j| j.as_str()).and_then(|j| serde_json::from_str(j).ok())
        });
        let prefer_local_build = is_true(env.and_then(|e| e.get("preferLocalBuild")))
            || is_true(structured.as_ref().and_then(|s| s.get("preferLocalBuild")));
        out.insert(full_store_path(path), Derivation { outputs, input_drvs, prefer_local_build });
    }
    Ok(out)
}

/// Read derivations from the local store (they exist once the expression has been evaluated).
pub async fn derivations(drvs: &[String]) -> Result<BTreeMap<String, Derivation>> {
    let mut out = BTreeMap::new();
    for chunk in drvs.chunks(500) {
        let output = Command::new("nix")
            .args(["--extra-experimental-features", "nix-command", "derivation", "show"])
            .args(chunk)
            .stdin(Stdio::null())
            .output()
            .await
            .context("failed to run nix derivation show")?;
        if !output.status.success() {
            bail!("nix derivation show failed:\n{}", String::from_utf8_lossy(&output.stderr).trim());
        }
        out.extend(parse_derivations(&String::from_utf8(output.stdout)?)?);
    }
    Ok(out)
}

/// The build log of a derivation, if the local store has one.
pub async fn build_log(drv: &str) -> Option<Vec<u8>> {
    let output = Command::new("nix")
        .args(["--extra-experimental-features", "nix-command", "log", drv])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    (output.status.success() && !output.stdout.is_empty()).then_some(output.stdout)
}

/// Order paths so every path comes after the paths it references (within the set).
pub fn topo_sort(paths: &[PathInfo]) -> Vec<PathInfo> {
    let index: BTreeMap<&str, &PathInfo> = paths.iter().map(|p| (p.path.as_str(), p)).collect();
    let mut done = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(paths.len());
    // Iterative DFS post-order; store paths cannot form cycles other than self-references.
    for start in index.keys() {
        let mut stack = vec![(*start, false)];
        while let Some((path, expanded)) = stack.pop() {
            if done.contains(path) {
                continue;
            }
            if expanded {
                done.insert(path);
                out.push(index[path].clone());
                continue;
            }
            stack.push((path, true));
            for r in &index[path].references {
                if r != path && index.contains_key(r.as_str()) && !done.contains(r.as_str()) {
                    stack.push((r.as_str(), false));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODERN: &str = r#"{"/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3":{"ca":null,"deriver":"/nix/store/cndmmlpr0267zpnciq9m084bw62ynpsx-hello-2.12.3.drv","narHash":"sha256-gG8SbMRQKS9S2XR3XTd6HmbAfKUCBwawoGWXH0mR5XA=","narSize":279592,"references":["/nix/store/754mnxiiif3q5jm5qvczm0a0d50bp9zf-glibc-2.44-57","/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3"],"registrationTime":1795941778,"signatures":[],"storeDir":"/nix/store","ultimate":false,"version":1}}"#;

    #[test]
    fn parses_modern_path_info() {
        let infos = parse_path_info(MODERN).unwrap();
        assert_eq!(infos.len(), 1);
        let p = &infos[0];
        assert_eq!(p.path, "/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello-2.12.3");
        assert_eq!(p.nar_size, 279592);
        assert_eq!(p.references.len(), 2);
        assert_eq!(p.deriver.as_deref(), Some("/nix/store/cndmmlpr0267zpnciq9m084bw62ynpsx-hello-2.12.3.drv"));
        assert_eq!(p.ca, None);
    }

    #[test]
    fn parses_legacy_array_path_info() {
        let legacy = r#"[{"path":"/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello","narHash":"sha256:0w75j54iz5v5l2q0c1q2lmyc0rhyg8vmsxvlv592yaahqin14vw0","narSize":1,"references":[]}]"#;
        let infos = parse_path_info(legacy).unwrap();
        assert_eq!(infos[0].path, "/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello");
    }

    #[test]
    fn rejects_invalid_paths_in_output() {
        assert!(parse_path_info(r#"{"/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-x":null}"#).is_err());
    }

    #[test]
    fn extracts_store_hashes() {
        assert_eq!(store_hash("/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1g-hello").unwrap(), "dcg4mi1h810kl0q5skk995b8nb2idg1g");
        assert!(store_hash("/nix/store/short-hello").is_err());
        assert!(store_hash("/nix/store/dcg4mi1h810kl0q5skk995b8nb2idg1e-hello").is_err());
    }

    fn info(path: &str, refs: &[&str]) -> PathInfo {
        PathInfo {
            path: path.into(),
            nar_hash: String::new(),
            nar_size: 1,
            references: refs.iter().map(|s| s.to_string()).collect(),
            deriver: None,
            ca: None,
        }
    }

    #[test]
    fn topo_sort_puts_dependencies_first() {
        let paths = vec![
            info("a", &["a", "b", "c"]),
            info("b", &["c", "outside-the-set"]),
            info("c", &["c"]),
            info("d", &[]),
        ];
        let order: Vec<String> = topo_sort(&paths).into_iter().map(|p| p.path).collect();
        let pos = |p: &str| order.iter().position(|x| x == p).unwrap();
        assert_eq!(order.len(), 4);
        assert!(pos("c") < pos("b"));
        assert!(pos("b") < pos("a"));
    }

    #[test]
    fn parses_derivation_show_v4() {
        // Trimmed from Nix 2.35 output for a NixOS toplevel.
        let json = r#"{"version":4,"derivations":{
          "gsnq184ppmwjbkyqnym3s8min3s55009-nixos-system.drv":{
            "env":{"out":"/nix/store/glw28l3w3wm94nv6pc3x0qxgd1qdi3ps-nixos-system"},
            "inputs":{"drvs":{"5c9g00v8bsa7nh8hy7jc0akirfxp04i4-jq-1.8.2.drv":{"dynamicOutputs":{},"outputs":["bin"]}},"srcs":[]},
            "outputs":{"out":{"path":"glw28l3w3wm94nv6pc3x0qxgd1qdi3ps-nixos-system"}},
            "structuredAttrs":{"preferLocalBuild":true,"allowSubstitutes":false}},
          "4316m4l2zipyb3y0d270sgacm8kk5dm4-etc.drv":{
            "env":{"preferLocalBuild":"1"},"inputs":{"drvs":{},"srcs":[]},
            "outputs":{"out":{"path":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-etc"}}},
          "5c9g00v8bsa7nh8hy7jc0akirfxp04i4-jq-1.8.2.drv":{
            "env":{},"inputs":{"drvs":{},"srcs":[]},
            "outputs":{"bin":{"path":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-jq-1.8.2-bin"},"ca":{}}}}}"#;
        let drvs = parse_derivations(json).unwrap();
        let top = &drvs["/nix/store/gsnq184ppmwjbkyqnym3s8min3s55009-nixos-system.drv"];
        assert!(top.prefer_local_build);
        assert_eq!(top.outputs["out"].as_deref(), Some("/nix/store/glw28l3w3wm94nv6pc3x0qxgd1qdi3ps-nixos-system"));
        assert_eq!(top.input_drvs["/nix/store/5c9g00v8bsa7nh8hy7jc0akirfxp04i4-jq-1.8.2.drv"], vec!["bin".to_string()]);
        assert!(drvs["/nix/store/4316m4l2zipyb3y0d270sgacm8kk5dm4-etc.drv"].prefer_local_build);
        let jq = &drvs["/nix/store/5c9g00v8bsa7nh8hy7jc0akirfxp04i4-jq-1.8.2.drv"];
        assert!(!jq.prefer_local_build);
        assert_eq!(jq.outputs["ca"], None, "floating content-addressed output");
    }

    #[test]
    fn parses_derivation_show_legacy() {
        let json = r#"{"/nix/store/gsnq184ppmwjbkyqnym3s8min3s55009-top.drv":{
            "env":{"__json":"{\"preferLocalBuild\":true}"},
            "inputDrvs":{"/nix/store/5c9g00v8bsa7nh8hy7jc0akirfxp04i4-jq.drv":["out"]},
            "outputs":{"out":{"path":"/nix/store/glw28l3w3wm94nv6pc3x0qxgd1qdi3ps-top"}}}}"#;
        let drvs = parse_derivations(json).unwrap();
        let top = &drvs["/nix/store/gsnq184ppmwjbkyqnym3s8min3s55009-top.drv"];
        assert!(top.prefer_local_build);
        assert_eq!(top.input_drvs["/nix/store/5c9g00v8bsa7nh8hy7jc0akirfxp04i4-jq.drv"], vec!["out".to_string()]);
    }
}
