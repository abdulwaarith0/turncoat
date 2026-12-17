//! npm lockfiles (`package-lock.json` v2 and v3): which installed packages changed between two
//! of them.
//!
//! The lockfile lists every installed package by its `node_modules` path. A package can be
//! installed at several versions at once (nested copies), so changes are found per name: each
//! version that appears is paired with a version that went away, preferring the one installed
//! at the same path.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::Error;

/// Lockfiles larger than this are refused.
pub const MAX_LOCKFILE_BYTES: usize = 256 << 20;

/// One installed package, as the lockfile records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockEntry {
    /// Install location, e.g. `node_modules/a/node_modules/b`.
    pub path: String,
    /// Package name on the registry (differs from the folder name for `npm:` aliases).
    pub name: String,
    /// Folder name under `node_modules`.
    pub alias: String,
    pub version: String,
    pub resolved: Option<String>,
    pub integrity: Option<String>,
    /// Installed only for development (`npm ci --omit=dev` skips it).
    pub dev: bool,
}

impl LockEntry {
    /// Where the package comes from when it is not the registry: a git repository, a local
    /// path or a tarball URL. Registry tarball URLs have the form `<registry>/<name>/-/<file>`;
    /// mirrors of the registry keep that form, so they count as the registry too.
    pub fn non_registry_source(&self) -> Option<&str> {
        let resolved = self.resolved.as_deref()?;
        let is_registry = (resolved.starts_with("https://") || resolved.starts_with("http://"))
            && resolved.contains("/-/");
        (!is_registry).then_some(resolved)
    }
}

/// Read the installed packages of a `package-lock.json` (or `npm-shrinkwrap.json`), v2 or v3.
/// Skipped: the root project, workspace folders and links to them, and bundled dependencies
/// (they ship inside their parent's tarball, so the parent's diff covers them).
pub fn parse_package_lock(bytes: &[u8]) -> Result<Vec<LockEntry>, Error> {
    if bytes.len() > MAX_LOCKFILE_BYTES {
        return Err(Error::LimitExceeded(format!(
            "lockfile is larger than {MAX_LOCKFILE_BYTES} bytes"
        )));
    }
    let doc: Value = serde_json::from_slice(bytes)
        .map_err(|e| Error::BadManifest(format!("lockfile is not valid JSON: {e}")))?;
    let Some(packages) = doc.get("packages").and_then(Value::as_object) else {
        return Err(Error::BadManifest(
            match doc.get("lockfileVersion").and_then(Value::as_u64) {
                Some(1) => "lockfile version 1 (npm 6) is not supported; running `npm install` \
                            with npm 7 or later upgrades it"
                    .into(),
                _ => "no `packages` section: not a package-lock.json v2 or v3".into(),
            },
        ));
    };
    let mut out = Vec::new();
    for (path, entry) in packages {
        let Some(at) = path.rfind("node_modules/") else {
            continue; // the root project or a workspace folder
        };
        let flag = |key: &str| entry.get(key).and_then(Value::as_bool).unwrap_or(false);
        if flag("link") || flag("inBundle") {
            continue;
        }
        let Some(version) = entry.get("version").and_then(Value::as_str) else {
            continue;
        };
        let alias = &path[at + "node_modules/".len()..];
        let text = |key: &str| entry.get(key).and_then(Value::as_str).map(str::to_string);
        out.push(LockEntry {
            path: path.clone(),
            name: text("name").unwrap_or_else(|| alias.to_string()),
            alias: alias.to_string(),
            version: version.to_string(),
            resolved: text("resolved"),
            integrity: text("integrity"),
            dev: flag("dev"),
        });
    }
    Ok(out)
}

/// How one package changed between two lockfiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockChange {
    pub name: String,
    /// `None`: newly installed.
    pub old: Option<LockEntry>,
    /// `None`: no longer installed.
    pub new: Option<LockEntry>,
    /// Every install location of the new version (of the old one, if removed).
    pub paths: Vec<String>,
}

impl LockChange {
    /// Same version on both sides, but the lockfile now expects different contents.
    pub fn integrity_changed(&self) -> bool {
        match (&self.old, &self.new) {
            (Some(o), Some(n)) => o.version == n.version,
            _ => false,
        }
    }
}

/// Every package whose installed versions differ between `old` and `new`, plus versions whose
/// recorded integrity changed. Sorted by name, then new version.
pub fn changes(old: &[LockEntry], new: &[LockEntry]) -> Vec<LockChange> {
    type ByVersion<'a> = BTreeMap<&'a str, Vec<&'a LockEntry>>;
    fn group(entries: &[LockEntry]) -> BTreeMap<&str, ByVersion<'_>> {
        let mut out: BTreeMap<&str, ByVersion> = BTreeMap::new();
        for e in entries {
            out.entry(&e.name)
                .or_default()
                .entry(&e.version)
                .or_default()
                .push(e);
        }
        out
    }
    let old_by = group(old);
    let new_by = group(new);
    let names: BTreeSet<&str> = old_by.keys().chain(new_by.keys()).copied().collect();
    let empty = ByVersion::new();
    let mut out = Vec::new();
    for name in names {
        let ov = old_by.get(name).unwrap_or(&empty);
        let nv = new_by.get(name).unwrap_or(&empty);
        let paths = |entries: &[&LockEntry]| entries.iter().map(|e| e.path.clone()).collect();

        // Same version kept, but different expected contents.
        for (version, news) in nv {
            if let Some(olds) = ov.get(version)
                && let (Some(a), Some(b)) = (olds[0].integrity.as_ref(), news[0].integrity.as_ref())
                && integrity_conflict(a, b)
            {
                out.push(LockChange {
                    name: name.to_string(),
                    old: Some(olds[0].clone()),
                    new: Some(news[0].clone()),
                    paths: paths(news),
                });
            }
        }

        let mut removed: Vec<&str> = ov
            .keys()
            .filter(|v| !nv.contains_key(*v))
            .copied()
            .collect();
        for (version, news) in nv.iter().filter(|(v, _)| !ov.contains_key(*v)) {
            let same_path = removed
                .iter()
                .position(|r| ov[r].iter().any(|o| news.iter().any(|n| n.path == o.path)));
            let from_removed = same_path
                .or_else(|| {
                    closest_below(&removed, version)
                        .and_then(|b| removed.iter().position(|r| *r == b))
                })
                .or_else(|| (!removed.is_empty()).then_some(0));
            let old_version = match from_removed {
                Some(i) => Some(removed.remove(i)),
                // A further copy of a package that stays installed: compare with the closest
                // version already there.
                None => {
                    let kept: Vec<&str> = ov.keys().copied().collect();
                    closest_below(&kept, version).or_else(|| kept.first().copied())
                }
            };
            out.push(LockChange {
                name: name.to_string(),
                old: old_version.map(|v| ov[v][0].clone()),
                new: Some(news[0].clone()),
                paths: paths(news),
            });
        }
        for version in removed {
            out.push(LockChange {
                name: name.to_string(),
                old: Some(ov[version][0].clone()),
                new: None,
                paths: paths(&ov[version]),
            });
        }
    }
    out
}

/// True when two integrity strings (`sha512-...`, possibly several separated by spaces) record a
/// digest with the same algorithm and none of those digests agree. No algorithm in common is
/// not a conflict: npm rewrites old `sha1-` entries as `sha512-` for the same contents.
pub fn integrity_conflict(a: &str, b: &str) -> bool {
    fn hashes(s: &str) -> Vec<(String, &str)> {
        s.split_whitespace()
            .filter_map(|h| h.split_once('-'))
            .map(|(alg, digest)| (alg.to_ascii_lowercase(), digest))
            .collect()
    }
    let b = hashes(b);
    let mut shared = false;
    for (alg, digest) in hashes(a) {
        for (other_alg, other) in &b {
            if *other_alg == alg {
                if *other == digest {
                    return false;
                }
                shared = true;
            }
        }
    }
    shared
}

/// The highest of `versions` below `version`.
fn closest_below<'a>(versions: &[&'a str], version: &str) -> Option<&'a str> {
    versions
        .iter()
        .filter(|v| version_key(v) < version_key(version))
        .max_by_key(|v| version_key(v))
        .copied()
}

/// Orders versions by their numeric parts; good enough to pick the closest earlier version.
fn version_key(v: &str) -> (Vec<u64>, bool, String) {
    let (core, pre) = v.split_once('-').unwrap_or((v, ""));
    let nums = core.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    // A release sorts after its prereleases.
    (nums, pre.is_empty(), pre.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock(packages: &str) -> Vec<LockEntry> {
        parse_package_lock(
            format!(
                r#"{{"lockfileVersion": 3, "packages": {{"": {{"name": "app"}}, {packages}}}}}"#
            )
            .as_bytes(),
        )
        .unwrap()
    }

    fn reg(name: &str, version: &str) -> String {
        format!(
            r#""resolved": "https://registry.npmjs.org/{name}/-/{name}-{version}.tgz", "integrity": "sha512-{name}{version}""#
        )
    }

    #[test]
    fn reads_installed_packages() {
        let entries = lock(&format!(
            r#""node_modules/a": {{"version": "1.0.0", {}}},
               "node_modules/a/node_modules/b": {{"version": "2.0.0", "dev": true}},
               "node_modules/alias": {{"name": "real", "version": "3.0.0"}},
               "node_modules/ws": {{"resolved": "packages/ws", "link": true}},
               "packages/ws": {{"version": "0.0.1"}},
               "node_modules/a/node_modules/c": {{"version": "1.0.0", "inBundle": true}},
               "node_modules/g": {{"version": "1.0.0", "resolved": "git+ssh://git@github.com/x/g.git#abc"}}"#,
            reg("a", "1.0.0")
        ));
        let got: Vec<(&str, &str, &str, bool)> = entries
            .iter()
            .map(|e| (e.path.as_str(), e.name.as_str(), e.version.as_str(), e.dev))
            .collect();
        assert_eq!(
            got,
            [
                ("node_modules/a", "a", "1.0.0", false),
                ("node_modules/a/node_modules/b", "b", "2.0.0", true),
                ("node_modules/alias", "real", "3.0.0", false),
                ("node_modules/g", "g", "1.0.0", false),
            ]
        );
        assert_eq!(entries[2].alias, "alias");
        assert_eq!(entries[0].non_registry_source(), None);
        assert_eq!(entries[1].non_registry_source(), None); // no `resolved`: registry default
        assert_eq!(
            entries[3].non_registry_source(),
            Some("git+ssh://git@github.com/x/g.git#abc")
        );
    }

    #[test]
    fn refuses_other_formats() {
        let e = parse_package_lock(br#"{"lockfileVersion": 1, "dependencies": {}}"#).unwrap_err();
        assert!(e.to_string().contains("npm 6"), "{e}");
        assert!(parse_package_lock(b"{}").is_err());
        assert!(parse_package_lock(b"not json").is_err());
    }

    fn summary(old: &[LockEntry], new: &[LockEntry]) -> Vec<String> {
        changes(old, new)
            .iter()
            .map(|c| {
                format!(
                    "{} {} -> {} {}",
                    c.name,
                    c.old.as_ref().map_or("none", |e| e.version.as_str()),
                    c.new.as_ref().map_or("none", |e| e.version.as_str()),
                    c.paths.join(",")
                )
            })
            .collect()
    }

    #[test]
    fn pairs_versions() {
        let old = lock(&format!(
            r#""node_modules/up": {{"version": "1.0.0", {}}},
               "node_modules/same": {{"version": "1.0.0", {}}},
               "node_modules/gone": {{"version": "1.0.0"}},
               "node_modules/multi": {{"version": "1.0.0"}},
               "node_modules/x/node_modules/multi": {{"version": "2.0.0"}},
               "node_modules/kept": {{"version": "4.17.20"}}"#,
            reg("up", "1.0.0"),
            reg("same", "1.0.0")
        ));
        let new = lock(&format!(
            r#""node_modules/up": {{"version": "1.0.1", {}}},
               "node_modules/same": {{"version": "1.0.0", {}}},
               "node_modules/added": {{"version": "0.1.0"}},
               "node_modules/multi": {{"version": "1.5.0"}},
               "node_modules/x/node_modules/multi": {{"version": "2.1.0"}},
               "node_modules/kept": {{"version": "4.17.20"}},
               "node_modules/y/node_modules/kept": {{"version": "4.17.21"}}"#,
            reg("up", "1.0.1"),
            reg("same", "1.0.0")
        ));
        assert_eq!(
            summary(&old, &new),
            [
                "added none -> 0.1.0 node_modules/added",
                "gone 1.0.0 -> none node_modules/gone",
                "kept 4.17.20 -> 4.17.21 node_modules/y/node_modules/kept",
                "multi 1.0.0 -> 1.5.0 node_modules/multi",
                "multi 2.0.0 -> 2.1.0 node_modules/x/node_modules/multi",
                "up 1.0.0 -> 1.0.1 node_modules/up",
            ]
        );
    }

    #[test]
    fn pairs_by_path_before_version_order() {
        // The nested copy moved from 2.0.0 to 0.9.0 and the top-level one from 1.0.0 to 3.0.0:
        // closest-version pairing would mix them up.
        let old = lock(
            r#""node_modules/m": {"version": "1.0.0"},
               "node_modules/x/node_modules/m": {"version": "2.0.0"}"#,
        );
        let new = lock(
            r#""node_modules/m": {"version": "3.0.0"},
               "node_modules/x/node_modules/m": {"version": "0.9.0"}"#,
        );
        assert_eq!(
            summary(&old, &new),
            [
                "m 2.0.0 -> 0.9.0 node_modules/x/node_modules/m",
                "m 1.0.0 -> 3.0.0 node_modules/m",
            ]
        );
    }

    #[test]
    fn integrity_change_on_the_same_version() {
        let old = lock(r#""node_modules/t": {"version": "1.0.0", "integrity": "sha512-AAA"}"#);
        let new = lock(r#""node_modules/t": {"version": "1.0.0", "integrity": "sha512-BBB"}"#);
        let c = changes(&old, &new);
        assert_eq!(c.len(), 1);
        assert!(c[0].integrity_changed());
        // npm upgrading an old `sha1-` entry to `sha512-` is not a change of contents.
        let sha1 = lock(r#""node_modules/t": {"version": "1.0.0", "integrity": "sha1-AAA"}"#);
        assert!(changes(&sha1, &new).is_empty());
        // No integrity recorded on one side: nothing to compare.
        let bare = lock(r#""node_modules/t": {"version": "1.0.0"}"#);
        assert!(changes(&bare, &new).is_empty());
    }

    #[test]
    fn version_order() {
        let mut vs = ["1.10.0", "1.2.0", "1.2.0-beta.1", "0.9.9", "1.2.0-alpha"];
        vs.sort_by_key(|v| version_key(v));
        assert_eq!(
            vs,
            ["0.9.9", "1.2.0-alpha", "1.2.0-beta.1", "1.2.0", "1.10.0"]
        );
    }
}
