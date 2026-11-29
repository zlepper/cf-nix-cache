//! Maintain our entry in a netrc file (what Nix uses for substituter credentials)
//! without disturbing other entries.

use std::path::Path;

use anyhow::{Result, bail};

pub const LOGIN: &str = "cf-nix-cache";

/// Return `existing` with the entry for `machine` replaced (or added).
/// Entries are re-emitted one per line; `macdef` blocks are refused rather than mangled.
pub fn upsert(existing: &str, machine: &str, password: &str) -> Result<String> {
    let tokens: Vec<&str> = existing.split_whitespace().collect();
    if tokens.contains(&"macdef") {
        bail!("netrc contains a macdef block; refusing to rewrite it");
    }
    let mut entries: Vec<Vec<&str>> = Vec::new();
    for tok in tokens {
        if tok == "machine" || tok == "default" || entries.is_empty() {
            entries.push(Vec::new());
        }
        entries.last_mut().unwrap().push(tok);
    }
    let mut out = String::new();
    for entry in entries {
        let is_ours = entry.len() >= 2 && entry[0] == "machine" && entry[1] == machine;
        if !is_ours {
            out.push_str(&entry.join(" "));
            out.push('\n');
        }
    }
    out.push_str(&format!("machine {machine} login {LOGIN} password {password}\n"));
    Ok(out)
}

pub fn write(path: &Path, machine: &str, password: &str) -> Result<()> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let updated = upsert(&existing, machine, password)?;
    crate::auth::write_private_atomic(path, updated.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_entry_to_empty_file() {
        assert_eq!(upsert("", "cache.example", "tok").unwrap(), "machine cache.example login cf-nix-cache password tok\n");
    }

    #[test]
    fn replaces_only_our_entry() {
        let existing = "machine other.example\n  login me\n  password secret\nmachine cache.example login cf-nix-cache password old\ndefault login anon password x\n";
        let out = upsert(existing, "cache.example", "new").unwrap();
        assert_eq!(
            out,
            "machine other.example login me password secret\ndefault login anon password x\nmachine cache.example login cf-nix-cache password new\n"
        );
    }

    #[test]
    fn refuses_macdef() {
        assert!(upsert("macdef init\ncd /\n\n", "cache.example", "t").is_err());
    }

    #[test]
    fn write_is_atomic_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netrc");
        std::fs::write(&path, "machine keep.example login a password b\n").unwrap();
        write(&path, "cache.example", "t1").unwrap();
        write(&path, "cache.example", "t2").unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content, "machine keep.example login a password b\nmachine cache.example login cf-nix-cache password t2\n");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
