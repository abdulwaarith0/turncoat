//! crates.io ecosystem model: which code runs automatically, and when.
//!
//! A crate's code runs at three moments:
//!
//! - T0, when it is compiled: its build script (`build.rs`, or `package.build`) runs on the
//!   building machine, and a proc-macro crate's library runs inside the compiler wherever one
//!   of its macros is used. Either one is reached by depending on the crate, with nothing called.
//! - T1, when a program that links it starts: `#[ctor]` functions and `.init_array` statics
//!   (the Rust analyzer marks the rest of a library's code as deferred).
//! - T2, when called: everything else, including the crate's binaries (`src/main.rs`,
//!   `src/bin/`), which run when someone runs the command `cargo install` put on their path.
//!   Cargo never builds a dependency's binaries, so for a crate used as a dependency their code
//!   never runs at all.
//!
//! `mod` declarations and `include!` spread a tier from the crate roots to the files they pull
//! in, as imports do in the other ecosystems.

use std::collections::{BTreeMap, BTreeSet};

use crate::Error;
use crate::model::Tier;
use crate::npm::Entry;
use crate::rust::{INCLUDE_PREFIX, MOD_PREFIX, PATH_PREFIX};
use crate::tree::FileTree;

pub const VIA_BUILD_SCRIPT: &str = "build script (runs when the crate is compiled)";
pub const VIA_PROC_MACRO: &str = "proc-macro (runs in the compiler wherever its macros are used)";
pub const VIA_LIBRARY: &str = "library";
pub const VIA_BINARY: &str = "binary (runs when the installed command is run)";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Crate {
    pub name: String,
    pub version: String,
    /// The build script, if the crate has one.
    pub build: Option<String>,
    pub proc_macro: bool,
    /// The library root, if the crate has a library.
    pub lib: Option<String>,
    /// Roots of the crate's binaries, as Cargo finds them: `[[bin]]` targets, and unless
    /// `autobins = false`, `src/main.rs`, `src/bin/*.rs` and `src/bin/*/main.rs`.
    pub bins: Vec<String>,
    /// The native library the crate links (`package.links`).
    pub links: Option<String>,
    /// Name -> (table, requirement as written), for every dependency table, target-specific
    /// ones included.
    pub dependencies: BTreeMap<String, (String, String)>,
    /// The same dependencies, parsed.
    pub deps: BTreeMap<String, Dependency>,
    /// Who the crate says it is, lowercase: name, keywords, repository, homepage and
    /// documentation (not the description: its everyday words would match any host).
    pub about: String,
}

/// One dependency of a crate, by the name of the crate it pulls in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dependency {
    /// The table it is in: `dependencies`, `target.'cfg(unix)'.build-dependencies`, ...
    pub field: String,
    /// The version requirement, if any.
    pub version: Option<String>,
    /// Where it comes from when not crates.io: `git = <url>`, `path = <dir>`, `registry = <r>`.
    pub source: Option<String>,
}

impl Dependency {
    /// Only used to test or build examples: never compiled into a dependent's build.
    pub fn dev_only(&self) -> bool {
        self.field.ends_with("dev-dependencies")
    }
}

/// Dependency tables of a manifest, and of each `[target.'cfg(..)']` section.
const DEP_TABLES: &[&str] = &["dependencies", "build-dependencies", "dev-dependencies"];

pub fn detect(tree: &FileTree) -> Result<Crate, Error> {
    let bytes = tree
        .get("Cargo.toml")
        .ok_or_else(|| Error::BadManifest("no Cargo.toml at the crate root".into()))?;
    let manifest: toml::Table = toml::from_str(&String::from_utf8_lossy(bytes))
        .map_err(|e| Error::BadManifest(format!("Cargo.toml: {e}")))?;
    let package = manifest
        .get("package")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| Error::BadManifest("Cargo.toml has no [package]".into()))?;
    let string =
        |t: &toml::Table, key: &str| t.get(key).and_then(toml::Value::as_str).map(str::to_string);
    let name = string(package, "name")
        .ok_or_else(|| Error::BadManifest("Cargo.toml has no package.name".into()))?;
    let version = string(package, "version").unwrap_or_else(|| "0.0.0".into());

    // `build = false` turns the script off; `autobuild = false` stops `build.rs` being found.
    let build = match package.get("build") {
        Some(toml::Value::String(path)) => Some(normalize(path)),
        Some(toml::Value::Boolean(false)) => None,
        _ => {
            let auto = package.get("autobuild").and_then(toml::Value::as_bool) != Some(false);
            (auto && tree.contains("build.rs")).then(|| "build.rs".to_string())
        }
    };
    let lib_table = manifest.get("lib").and_then(toml::Value::as_table);
    let proc_macro = lib_table.is_some_and(|l| {
        ["proc-macro", "proc_macro"]
            .iter()
            .any(|k| l.get(*k).and_then(toml::Value::as_bool) == Some(true))
    });
    let lib = lib_table
        .and_then(|l| string(l, "path"))
        .map(|p| normalize(&p))
        .or_else(|| {
            tree.contains("src/lib.rs")
                .then(|| "src/lib.rs".to_string())
        });

    let bins = binaries(&manifest, package, &name, tree);

    let mut dependencies = BTreeMap::new();
    let mut deps = BTreeMap::new();
    let mut tables: Vec<(String, &toml::Table)> = DEP_TABLES
        .iter()
        .filter_map(|t| Some((t.to_string(), manifest.get(*t)?.as_table()?)))
        .collect();
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for (cfg, section) in targets {
            for t in DEP_TABLES {
                if let Some(table) = section.get(*t).and_then(toml::Value::as_table) {
                    tables.push((format!("target.'{cfg}'.{t}"), table));
                }
            }
        }
    }
    for (field, table) in tables {
        for (key, spec) in table {
            // `foo = { package = "bar" }` depends on the crate `bar`.
            let real = spec
                .as_table()
                .and_then(|t| string(t, "package"))
                .unwrap_or_else(|| key.clone());
            // A crate in several tables counts once, in the first (normal before build before
            // dev); a later table only fills in what the first lacked.
            dependencies
                .entry(real.clone())
                .or_insert_with(|| (field.clone(), requirement(spec)));
            deps.entry(real).or_insert_with(|| dependency(&field, spec));
        }
    }

    Ok(Crate {
        name,
        version,
        build,
        proc_macro,
        lib,
        bins,
        links: string(package, "links"),
        dependencies,
        deps,
        about: about(package),
    })
}

/// Binary roots, by Cargo's target rules. A `[[bin]]` without `path` is `src/bin/<name>.rs`,
/// `src/bin/<name>/main.rs`, or `src/main.rs` when named after the package. Manifests packed
/// by recent Cargo list every target and set `autobins = false`; older ones rely on discovery.
fn binaries(
    manifest: &toml::Table,
    package: &toml::Table,
    name: &str,
    tree: &FileTree,
) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    let tables = manifest
        .get("bin")
        .and_then(toml::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(toml::Value::as_table)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for bin in tables {
        let path = bin.get("path").and_then(toml::Value::as_str).map(normalize);
        let bin_name = bin.get("name").and_then(toml::Value::as_str);
        let found = path.or_else(|| {
            let n = bin_name?;
            [
                format!("src/bin/{n}.rs"),
                format!("src/bin/{n}/main.rs"),
                if n == name {
                    "src/main.rs".into()
                } else {
                    String::new()
                },
            ]
            .into_iter()
            .find(|c| tree.contains(c))
        });
        out.extend(found.filter(|p| tree.contains(p)));
    }
    if package.get("autobins").and_then(toml::Value::as_bool) != Some(false) {
        for (path, _) in tree.iter() {
            let auto = path == "src/main.rs"
                || path.strip_prefix("src/bin/").is_some_and(|rest| {
                    (rest.ends_with(".rs") && !rest.contains('/'))
                        || rest
                            .strip_suffix("/main.rs")
                            .is_some_and(|dir| !dir.contains('/'))
                });
            if auto {
                out.insert(path.to_string());
            }
        }
    }
    out.into_iter().collect()
}

/// Whether every entry point that reaches a file is one of the crate's binaries.
pub fn only_binaries(reached_from: &[String]) -> bool {
    !reached_from.is_empty() && reached_from.iter().all(|v| v == VIA_BINARY)
}

fn about(package: &toml::Table) -> String {
    let mut parts: Vec<String> = ["name", "repository", "homepage", "documentation"]
        .iter()
        .filter_map(|k| package.get(*k).and_then(toml::Value::as_str))
        .map(str::to_string)
        .collect();
    if let Some(keywords) = package.get("keywords").and_then(toml::Value::as_array) {
        parts.extend(
            keywords
                .iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_string),
        );
    }
    parts.join(" ").to_ascii_lowercase()
}

fn dependency(field: &str, spec: &toml::Value) -> Dependency {
    let get = |key: &str| {
        spec.as_table()
            .and_then(|t| t.get(key))
            .and_then(toml::Value::as_str)
            .map(str::to_string)
    };
    let source = ["git", "path", "registry"]
        .iter()
        .find_map(|k| get(k).map(|v| format!("{k} = {v}")));
    Dependency {
        field: field.to_string(),
        version: spec.as_str().map(str::to_string).or_else(|| get("version")),
        source,
    }
}

/// A dependency's requirement as one line: `1.0`, `git = https://..`, `path = ../x`.
fn requirement(spec: &toml::Value) -> String {
    match spec {
        toml::Value::String(v) => v.clone(),
        toml::Value::Table(t) => {
            let mut parts = Vec::new();
            for key in ["version", "git", "branch", "tag", "rev", "path", "registry"] {
                if let Some(v) = t.get(key).and_then(toml::Value::as_str) {
                    parts.push(if key == "version" {
                        v.to_string()
                    } else {
                        format!("{key} = {v}")
                    });
                }
            }
            if t.get("optional").and_then(toml::Value::as_bool) == Some(true) {
                parts.push("optional".into());
            }
            parts.join(", ")
        }
        _ => String::new(),
    }
}

/// A Rust file under a directory Cargo builds only for the crate's own development:
/// integration tests, examples and benchmarks.
pub fn is_dev_target(path: &str) -> bool {
    path.ends_with(".rs")
        && ["tests/", "examples/", "benches/"]
            .iter()
            .any(|d| path.starts_with(d))
}

/// The crate roots that run automatically, with their tier.
pub fn entry_tiers(krate: &Crate, tree: &FileTree) -> BTreeMap<String, Entry> {
    let mut map: BTreeMap<String, Entry> = BTreeMap::new();
    let mut mark = |path: &str, tier: Tier, via: &str| {
        if !tree.contains(path) {
            return;
        }
        let e = map.entry(path.to_string()).or_insert(Entry {
            tier,
            reached_from: BTreeSet::new(),
        });
        e.tier = e.tier.min(tier);
        e.reached_from.insert(via.to_string());
    };
    if let Some(build) = &krate.build {
        mark(build, Tier::Install, VIA_BUILD_SCRIPT);
    }
    if let Some(lib) = &krate.lib {
        if krate.proc_macro {
            mark(lib, Tier::Install, VIA_PROC_MACRO);
        } else {
            mark(lib, Tier::Import, VIA_LIBRARY);
        }
    }
    for bin in &krate.bins {
        mark(bin, Tier::Call, VIA_BINARY);
    }
    map
}

/// The file an import of `file` names (see [`crate::rust`] for the spec forms).
pub fn resolve(file: &str, spec: &str, tree: &FileTree) -> Vec<String> {
    let dir = file.rsplit_once('/').map_or("", |(d, _)| d);
    let candidates = if let Some(module) = spec.strip_prefix(MOD_PREFIX) {
        // `mod x;` in a crate root or a `mod.rs` sits beside it; in `a.rs`, under `a/`.
        let stem = file.rsplit('/').next().unwrap_or(file);
        let base = match stem {
            "lib.rs" | "main.rs" | "mod.rs" | "build.rs" => dir.to_string(),
            _ => join(dir, stem.strip_suffix(".rs").unwrap_or(stem)),
        };
        vec![
            join(&base, &format!("{module}.rs")),
            join(&base, &format!("{module}/mod.rs")),
        ]
    } else if let Some(path) = spec
        .strip_prefix(PATH_PREFIX)
        .or_else(|| spec.strip_prefix(INCLUDE_PREFIX))
    {
        vec![join(dir, path)]
    } else {
        Vec::new()
    };
    candidates
        .into_iter()
        .map(|c| normalize(&c))
        .find(|c| tree.contains(c))
        .into_iter()
        .collect()
}

fn join(dir: &str, rest: &str) -> String {
    if dir.is_empty() {
        rest.to_string()
    } else {
        format!("{dir}/{rest}")
    }
}

/// `./a/../b.rs` as `b.rs`, with forward slashes.
fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::names_host;

    fn tree(files: &[(&str, &str)]) -> FileTree {
        let mut t = FileTree::new();
        for (p, c) in files {
            t.insert(*p, c.as_bytes().to_vec());
        }
        t
    }

    #[test]
    fn build_script_proc_macro_and_dependencies() {
        let t = tree(&[
            (
                "Cargo.toml",
                r#"
[package]
name = "demo"
version = "1.2.3"
links = "z"

[lib]
proc-macro = true

[dependencies]
syn = "2"
renamed = { package = "real-name", version = "0.1", optional = true }

[build-dependencies]
cc = { version = "1" }

[target.'cfg(windows)'.dependencies]
winapi = "0.3"
"#,
            ),
            ("build.rs", "fn main() {}"),
            ("src/lib.rs", ""),
        ]);
        let c = detect(&t).unwrap();
        assert_eq!(
            (c.name.as_str(), c.version.as_str(), c.links.as_deref()),
            ("demo", "1.2.3", Some("z"))
        );
        assert_eq!(c.build.as_deref(), Some("build.rs"));
        assert!(c.proc_macro);
        let deps: Vec<String> = c
            .dependencies
            .iter()
            .map(|(n, (f, r))| format!("{n} {f} {r}"))
            .collect();
        assert_eq!(
            deps,
            [
                "cc build-dependencies 1",
                "real-name dependencies 0.1, optional",
                "syn dependencies 2",
                "winapi target.'cfg(windows)'.dependencies 0.3",
            ]
        );
        let parsed = &c.deps["winapi"];
        assert_eq!(
            (
                parsed.version.as_deref(),
                parsed.source.as_deref(),
                parsed.dev_only()
            ),
            (Some("0.3"), None, false)
        );
        let entries = entry_tiers(&c, &t);
        assert_eq!(entries["build.rs"].tier, Tier::Install);
        assert_eq!(entries["src/lib.rs"].tier, Tier::Install);
    }

    #[test]
    fn build_script_switches() {
        let manifest = |extra: &str| {
            tree(&[
                (
                    "Cargo.toml",
                    &format!("[package]\nname = \"x\"\nversion = \"0.1.0\"\n{extra}\n"),
                ),
                ("build.rs", ""),
                ("tools/gen.rs", ""),
                ("src/lib.rs", ""),
            ])
        };
        let build = |extra: &str| detect(&manifest(extra)).unwrap().build;
        assert_eq!(build("").as_deref(), Some("build.rs"));
        assert_eq!(build("build = false"), None);
        assert_eq!(build("autobuild = false"), None);
        assert_eq!(
            build("build = \"./tools/gen.rs\"").as_deref(),
            Some("tools/gen.rs")
        );
        let c = detect(&manifest("")).unwrap();
        assert_eq!(
            entry_tiers(&c, &manifest(""))["src/lib.rs"].tier,
            Tier::Import
        );
    }

    #[test]
    fn binaries_as_cargo_finds_them() {
        let bins = |toml: &str, files: &[&str]| {
            let mut t = FileTree::new();
            t.insert(
                "Cargo.toml",
                format!("[package]\nname = \"tool\"\nversion = \"1.0.0\"\n{toml}\n"),
            );
            for f in files {
                t.insert(*f, "fn main() {}");
            }
            let c = detect(&t).unwrap();
            let entries = entry_tiers(&c, &t);
            for b in &c.bins {
                assert_eq!(entries[b].tier, Tier::Call);
                assert!(entries[b].reached_from.contains(VIA_BINARY));
            }
            c.bins
        };
        let files = [
            "src/main.rs",
            "src/lib.rs",
            "src/bin/a.rs",
            "src/bin/b/main.rs",
            "src/bin/b/util.rs",
            "src/bin/c/d/main.rs",
        ];
        assert_eq!(
            bins("", &files),
            ["src/bin/a.rs", "src/bin/b/main.rs", "src/main.rs"]
        );
        // A published manifest: discovery off, every target listed.
        assert_eq!(
            bins(
                "autobins = false\n\n[[bin]]\nname = \"tool\"\npath = \"src/main.rs\"\n\n[[bin]]\nname = \"b\"",
                &files
            ),
            ["src/bin/b/main.rs", "src/main.rs"]
        );
        assert!(bins("autobins = false", &files).is_empty());
        // A listed path that isn't in the package is no target.
        assert!(
            bins(
                "autobins = false\n[[bin]]\nname = \"x\"\npath = \"gone.rs\"",
                &files
            )
            .is_empty()
        );
        assert!(only_binaries(&[VIA_BINARY.to_string()]));
        assert!(!only_binaries(&[
            VIA_BINARY.to_string(),
            VIA_LIBRARY.to_string()
        ]));
        assert!(!only_binaries(&[]));
    }

    #[test]
    fn hosts_a_manifest_names() {
        let with = |toml: &str| {
            let mut t = FileTree::new();
            t.insert("Cargo.toml", toml);
            detect(&t).unwrap()
        };
        let bugsnag = with(
            "[package]\nname = \"bugsnag\"\nversion = \"0.2.1\"\nrepository = \"https://github.com/superscale/bugsnag-rs\"\n",
        );
        assert!(names_host(&bugsnag.about, "notify.bugsnag.com"));
        let oauth = with(
            "[package]\nname = \"yup-oauth2\"\nversion = \"12.1.2\"\nkeywords = [\"google\", \"oauth\"]\n",
        );
        assert!(names_host(&oauth.about, "accounts.google.com"));
        assert!(names_host(&oauth.about, "oauth2.googleapis.com"));
        // A copied logger posting to a host it has nothing to do with; generic labels and
        // link words don't count.
        let logger = with(
            "[package]\nname = \"faster_log\"\nversion = \"1.7.8\"\nrepository = \"https://github.com/rbatis/fast_log\"\nkeywords = [\"log\", \"async\"]\n",
        );
        assert!(!names_host(
            &logger.about,
            "mainnet.solana-rpc-pool.workers.dev"
        ));
        assert!(!names_host(&logger.about, "api.github.com"));
        assert!(!names_host(&logger.about, "rust-telemetry.example"));
    }

    #[test]
    fn modules_resolve_like_rustc() {
        let t = tree(&[
            ("src/lib.rs", ""),
            ("src/a.rs", ""),
            ("src/a/b.rs", ""),
            ("src/c/mod.rs", ""),
            ("src/gen/out.rs", ""),
            ("build.rs", ""),
            ("build/helper.rs", ""),
        ]);
        assert_eq!(resolve("src/lib.rs", "mod:a", &t), ["src/a.rs"]);
        assert_eq!(resolve("src/a.rs", "mod:b", &t), ["src/a/b.rs"]);
        assert_eq!(resolve("src/lib.rs", "mod:c", &t), ["src/c/mod.rs"]);
        assert_eq!(
            resolve("src/lib.rs", "path:gen/out.rs", &t),
            ["src/gen/out.rs"]
        );
        assert_eq!(
            resolve("src/a/b.rs", "include:../../build.rs", &t),
            ["build.rs"]
        );
        assert_eq!(
            resolve("build.rs", "mod:build/helper", &t),
            ["build/helper.rs"]
        );
        assert!(resolve("src/lib.rs", "mod:missing", &t).is_empty());
    }
}
