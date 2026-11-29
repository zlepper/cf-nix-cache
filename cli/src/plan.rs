//! `plan`: decide what CI actually has to build.
//!
//! Each target's derivation graph is walked from the top through *trivial* derivations
//! (`preferLocalBuild`: the NixOS toplevel, `etc`, `system-path`, unit files, writeText, ...).
//! The walk stops at the first real package on every branch:
//!
//! - if its outputs are in this cache or upstream, nothing below it needs to be looked at
//!   (a committed path's whole closure is guaranteed to be cached);
//! - otherwise it has to be built; `nix build <drv>^*` then fetches only that derivation's inputs.
//!
//! Trivial derivations are never built or pushed: Nix doesn't substitute them anyway
//! (`allowSubstitutes = false`), so every machine builds them locally in seconds.
//!
//! Each target's *roots* are the real packages where the walk stopped and which live in this
//! cache (or will, once built): together their closures are everything the cache holds for it.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::api::Api;
use crate::store::{self, Derivation};

#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub name: String,
    pub drv: String,
}

#[derive(Debug, Default, Serialize, PartialEq)]
pub struct Plan {
    /// Derivations to build (`nix build <drv>^*`).
    pub build: Vec<String>,
    /// Per target: store paths that are, or after building will be, in this cache.
    pub roots: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    pub stats: PlanStats,
}

#[derive(Debug, Default, PartialEq)]
pub struct PlanStats {
    pub trivial: usize,
    pub cached: usize,
    pub upstream: usize,
}

/// Where the outputs of real packages are available.
#[derive(Debug, Default)]
pub struct Presence {
    pub cached: HashSet<String>,
    pub upstream: HashSet<String>,
}

/// `[NAME=]/nix/store/....drv`; installables (`.#foo`) are resolved with `nix path-info --derivation`.
pub async fn parse_target(arg: &str) -> Result<Target> {
    let (name, what) = match arg.split_once('=') {
        Some((n, w)) if !n.is_empty() && !n.contains('/') => (Some(n.to_string()), w),
        _ => (None, arg),
    };
    let drv = if what.ends_with(".drv") {
        what.to_string()
    } else {
        let output = tokio::process::Command::new("nix")
            .args(["--extra-experimental-features", "nix-command flakes", "path-info", "--derivation", what])
            .output()
            .await
            .context("failed to run nix path-info --derivation")?;
        if !output.status.success() {
            bail!("resolving {what}:\n{}", String::from_utf8_lossy(&output.stderr).trim());
        }
        String::from_utf8(output.stdout)?.trim().to_string()
    };
    store::store_hash(&drv).with_context(|| format!("not a derivation: {drv}"))?;
    let name = name.unwrap_or_else(|| store::basename(&drv)[33..].trim_end_matches(".drv").to_string());
    Ok(Target { name, drv })
}

/// The real packages reachable from `root` through trivial derivations only, with the
/// outputs that are used. A non-trivial root is itself the only package (all outputs).
pub fn reach(drvs: &BTreeMap<String, Derivation>, root: &str) -> (BTreeMap<String, BTreeSet<String>>, BTreeSet<String>) {
    let mut packages: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut trivial = BTreeSet::new();
    let all_outputs = |d: &str| drvs.get(d).map(|d| d.outputs.keys().cloned().collect()).unwrap_or_default();
    let mut stack: Vec<(String, BTreeSet<String>)> = vec![(root.to_string(), all_outputs(root))];
    while let Some((path, outputs)) = stack.pop() {
        let Some(drv) = drvs.get(&path) else { continue };
        if drv.prefer_local_build {
            if trivial.insert(path) {
                for (input, outs) in &drv.input_drvs {
                    stack.push((input.clone(), outs.iter().cloned().collect()));
                }
            }
        } else {
            packages.entry(path).or_default().extend(outputs);
        }
    }
    (packages, trivial)
}

/// Turn each target's reachable packages into the build list and roots.
pub fn decide(drvs: &BTreeMap<String, Derivation>, reached: &BTreeMap<String, BTreeMap<String, BTreeSet<String>>>, presence: &Presence) -> Plan {
    let mut plan = Plan::default();
    let mut build = BTreeSet::new();
    let (mut cached, mut upstream) = (BTreeSet::new(), BTreeSet::new());
    for (target, packages) in reached {
        let mut roots = BTreeSet::new();
        for (drv, outputs) in packages {
            let paths: Vec<Option<&String>> = outputs.iter().map(|o| drvs[drv].outputs.get(o).and_then(|p| p.as_ref())).collect();
            let available = paths.iter().all(|p| p.is_some_and(|p| presence.cached.contains(p) || presence.upstream.contains(p)));
            let ours = paths.iter().flatten().filter(|p| !presence.upstream.contains(p.as_str())).map(|p| (*p).clone());
            if available {
                if paths.iter().flatten().all(|p| presence.upstream.contains(*p)) {
                    upstream.insert(drv);
                } else {
                    cached.insert(drv);
                }
            } else {
                build.insert(drv.clone());
            }
            roots.extend(ours);
        }
        plan.roots.insert(target.clone(), roots.into_iter().collect());
    }
    plan.build = build.into_iter().collect();
    plan.stats.cached = cached.len();
    plan.stats.upstream = upstream.len();
    plan
}

pub async fn plan(api: &Api, upstreams: &[String], targets: &[Target]) -> Result<Plan> {
    // Read the derivation graph level by level, descending only into trivial derivations.
    let mut drvs: BTreeMap<String, Derivation> = BTreeMap::new();
    let mut frontier: Vec<String> = targets.iter().map(|t| t.drv.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    while !frontier.is_empty() {
        let fetched = store::derivations(&frontier).await?;
        let mut next = BTreeSet::new();
        for d in fetched.values().filter(|d| d.prefer_local_build) {
            next.extend(d.input_drvs.keys().filter(|i| !drvs.contains_key(*i) && !fetched.contains_key(*i)).cloned());
        }
        drvs.extend(fetched);
        frontier = next.into_iter().collect();
    }

    let mut reached = BTreeMap::new();
    let mut trivial = BTreeSet::new();
    for t in targets {
        if !drvs.contains_key(&t.drv) {
            bail!("{} is not a derivation in the local store", t.drv);
        }
        let (packages, t_trivial) = reach(&drvs, &t.drv);
        trivial.extend(t_trivial);
        reached.insert(t.name.clone(), packages);
    }

    // Where are the packages' outputs? This cache first, then the upstream caches.
    let mut paths: BTreeSet<String> = BTreeSet::new();
    for packages in reached.values() {
        for (drv, outputs) in packages {
            paths.extend(outputs.iter().filter_map(|o| drvs[drv].outputs.get(o).cloned().flatten()));
        }
    }
    let by_hash: BTreeMap<String, String> =
        paths.iter().map(|p| Ok((store::store_hash(p)?.to_string(), p.clone()))).collect::<Result<_>>()?;
    let hashes: Vec<String> = by_hash.keys().cloned().collect();
    let mut missing = HashSet::new();
    for chunk in hashes.chunks(1000) {
        missing.extend(api.missing(chunk).await?);
    }
    let mut presence = Presence {
        cached: by_hash.iter().filter(|(h, _)| !missing.contains(*h)).map(|(_, p)| p.clone()).collect(),
        upstream: HashSet::new(),
    };
    if !upstreams.is_empty() {
        let not_here: Vec<String> = missing.iter().cloned().collect();
        let found = crate::upstream::present_upstream(api.http(), upstreams, &not_here).await?;
        presence.upstream = found.iter().filter_map(|h| by_hash.get(h).cloned()).collect();
    }

    let mut plan = decide(&drvs, &reached, &presence);
    plan.stats.trivial = trivial.len();
    tracing::info!(
        "{} trivial derivations skipped; packages: {} in this cache, {} upstream, {} to build",
        plan.stats.trivial,
        plan.stats.cached,
        plan.stats.upstream,
        plan.build.len()
    );
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drv(outputs: &[(&str, &str)], inputs: &[(&str, &[&str])], trivial: bool) -> Derivation {
        Derivation {
            outputs: outputs.iter().map(|(n, p)| (n.to_string(), Some(format!("/nix/store/{p}")))).collect(),
            input_drvs: inputs.iter().map(|(d, o)| (format!("/nix/store/{d}"), o.iter().map(|s| s.to_string()).collect())).collect(),
            prefer_local_build: trivial,
        }
    }

    fn s(p: &str) -> String {
        format!("/nix/store/{p}")
    }

    /// top (trivial) -> system-path (trivial) -> {app (ours, cached), lib (upstream), new (nowhere)}
    ///               -> etc (trivial) -> app
    /// new -> deep (nowhere): only `new` is listed; nix builds `deep` as its dependency.
    fn graph() -> BTreeMap<String, Derivation> {
        BTreeMap::from([
            (s("top.drv"), drv(&[("out", "top")], &[("sp.drv", &["out"]), ("etc.drv", &["out"])], true)),
            (s("sp.drv"), drv(&[("out", "sp")], &[("app.drv", &["out"]), ("lib.drv", &["out", "dev"]), ("new.drv", &["bin"])], true)),
            (s("etc.drv"), drv(&[("out", "etc")], &[("app.drv", &["out"])], true)),
            (s("app.drv"), drv(&[("out", "app")], &[], false)),
            (s("lib.drv"), drv(&[("out", "lib"), ("dev", "lib-dev")], &[], false)),
            (s("new.drv"), drv(&[("bin", "new-bin"), ("out", "new")], &[("deep.drv", &["out"])], false)),
        ])
    }

    #[test]
    fn walks_trivial_derivations_and_stops_at_packages() {
        let (packages, trivial) = reach(&graph(), &s("top.drv"));
        assert_eq!(trivial, BTreeSet::from([s("top.drv"), s("sp.drv"), s("etc.drv")]));
        assert_eq!(
            packages,
            BTreeMap::from([
                (s("app.drv"), BTreeSet::from(["out".to_string()])),
                (s("lib.drv"), BTreeSet::from(["out".to_string(), "dev".to_string()])),
                (s("new.drv"), BTreeSet::from(["bin".to_string()])),
            ])
        );
    }

    #[test]
    fn builds_only_missing_packages_and_roots_what_lives_here() {
        let drvs = graph();
        let reached = BTreeMap::from([("host".to_string(), reach(&drvs, &s("top.drv")).0)]);
        let presence = Presence {
            cached: HashSet::from([s("app")]),
            upstream: HashSet::from([s("lib"), s("lib-dev")]),
        };
        let plan = decide(&drvs, &reached, &presence);
        assert_eq!(plan.build, vec![s("new.drv")]);
        // Upstream outputs are not ours to keep; new's needed output will be pushed after the build.
        assert_eq!(plan.roots["host"], vec![s("app"), s("new-bin")]);
        assert_eq!((plan.stats.cached, plan.stats.upstream), (1, 1));
    }

    #[test]
    fn a_package_with_one_missing_output_is_built() {
        let drvs = graph();
        let reached = BTreeMap::from([("host".to_string(), reach(&drvs, &s("top.drv")).0)]);
        let presence = Presence {
            cached: HashSet::from([s("app"), s("lib"), s("new-bin")]), // lib's dev output is nowhere
            upstream: HashSet::new(),
        };
        assert_eq!(decide(&drvs, &reached, &presence).build, vec![s("lib.drv")]);
    }

    #[test]
    fn everything_available_means_nothing_to_build() {
        let drvs = graph();
        let reached = BTreeMap::from([("host".to_string(), reach(&drvs, &s("top.drv")).0)]);
        let presence = Presence {
            cached: HashSet::from([s("app"), s("new-bin")]),
            upstream: HashSet::from([s("lib"), s("lib-dev")]),
        };
        let plan = decide(&drvs, &reached, &presence);
        assert!(plan.build.is_empty());
        assert_eq!(plan.roots["host"], vec![s("app"), s("new-bin")]);
    }

    #[test]
    fn a_package_target_is_its_own_root() {
        let (packages, trivial) = reach(&graph(), &s("new.drv"));
        assert!(trivial.is_empty());
        assert_eq!(packages[&s("new.drv")], BTreeSet::from(["bin".to_string(), "out".to_string()]));
    }
}
