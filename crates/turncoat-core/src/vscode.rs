//! VS Code extension model: which code runs, and when.
//!
//! A `.vsix` is a zip holding `extension.vsixmanifest` and the extension under `extension/`;
//! an installed extension (`~/.vscode/extensions/<publisher>.<name>-<version>`) is that folder
//! alone. VS Code runs no install scripts. An extension's code is its `main` file (in the
//! desktop extension host, with Node's full API) and its `browser` file (in a web worker, for
//! vscode.dev and the like), loaded when the extension activates: when VS Code starts, for
//! `*` and `onStartupFinished`, or when the user does something the extension handles
//! (opens a file of its language, runs one of its commands, opens a folder with a file it
//! looks for). The one script VS Code runs by itself is `vscode:uninstall`, with Node, after the
//! extension is uninstalled.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::Error;
use crate::model::Tier;
use crate::npm::{Entry, Hook, resolve_file, resolve_relative};
use crate::tree::FileTree;

/// Activation events that load the extension every time VS Code starts.
pub const STARTUP_EVENTS: &[&str] = &["*", "onStartupFinished"];

/// The script VS Code runs with Node after the extension is uninstalled.
pub const UNINSTALL_HOOK: &str = "vscode:uninstall";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extension {
    /// `main`: the file the desktop extension host loads on activation.
    pub main: Option<String>,
    /// `browser`: the file the web extension host loads on activation.
    pub browser: Option<String>,
    /// `activationEvents`, as listed.
    pub activation: Vec<String>,
    /// `extensionDependencies`: extensions VS Code installs and enables with this one.
    pub extension_dependencies: Vec<String>,
    /// `extensionPack`: extensions VS Code installs along with this one.
    pub extension_pack: Vec<String>,
}

impl Extension {
    /// Does the extension run any code at all? Themes, grammars, snippets, keymaps and
    /// language configurations are declarations VS Code reads.
    pub fn runs_code(&self) -> bool {
        self.main.is_some() || self.browser.is_some()
    }

    /// The first activation event that loads the extension whenever VS Code starts.
    pub fn startup_event(&self) -> Option<&str> {
        self.activation
            .iter()
            .map(String::as_str)
            .find(|e| STARTUP_EVENTS.contains(e))
    }
}

#[derive(Debug, Clone)]
pub struct Manifest {
    /// `publisher.name`, as VS Code and the registries name the extension.
    pub id: String,
    pub version: String,
    pub extension: Extension,
    /// `scripts["vscode:uninstall"]`.
    pub uninstall: Option<String>,
    /// The npm packages the extension bundles: name -> (field, range).
    pub dependencies: BTreeMap<String, (String, String)>,
    /// Who the extension says it is, lowercase: id, display name, keywords and links.
    pub about: String,
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

impl Manifest {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let v: Value = serde_json::from_slice(bytes)
            .map_err(|e| Error::BadManifest(format!("package.json: {e}")))?;
        let str_field = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        let name = str_field("name").unwrap_or_default();
        let id = match str_field("publisher") {
            Some(p) if !p.is_empty() => format!("{p}.{name}"),
            _ => name.clone(),
        };
        let uninstall = v
            .get("scripts")
            .and_then(|s| s.get(UNINSTALL_HOOK))
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut dependencies = BTreeMap::new();
        for field in ["optionalDependencies", "dependencies"] {
            if let Some(map) = v.get(field).and_then(Value::as_object) {
                for (k, r) in map {
                    if let Some(r) = r.as_str() {
                        dependencies.insert(k.clone(), (field.to_string(), r.to_string()));
                    }
                }
            }
        }
        let mut about = vec![id.to_ascii_lowercase()];
        for key in ["displayName", "homepage"] {
            if let Some(s) = str_field(key) {
                about.push(s.to_ascii_lowercase());
            }
        }
        for key in ["repository", "bugs"] {
            match v.get(key) {
                Some(Value::String(s)) => about.push(s.to_ascii_lowercase()),
                Some(Value::Object(o)) => {
                    if let Some(u) = o.get("url").and_then(Value::as_str) {
                        about.push(u.to_ascii_lowercase());
                    }
                }
                _ => {}
            }
        }
        about.extend(
            strings(v.get("keywords"))
                .iter()
                .map(|k| k.to_ascii_lowercase()),
        );
        Ok(Manifest {
            id,
            version: str_field("version").unwrap_or_default(),
            extension: Extension {
                main: str_field("main").filter(|m| !m.is_empty()),
                browser: str_field("browser").filter(|m| !m.is_empty()),
                activation: strings(v.get("activationEvents")),
                extension_dependencies: strings(v.get("extensionDependencies")),
                extension_pack: strings(v.get("extensionPack")),
            },
            uninstall,
            dependencies,
            about: about.join(" "),
        })
    }

    pub fn hooks(&self) -> Vec<Hook> {
        self.uninstall
            .iter()
            .map(|command| Hook {
                name: UNINSTALL_HOOK.into(),
                command: command.clone(),
                implicit: false,
                git_only: false,
            })
            .collect()
    }
}

/// Is this `package.json` a VS Code extension's? It names a publisher and the VS Code versions
/// it supports, and contributes or runs something. Libraries for extensions
/// (`vscode-languageclient`) declare `engines.vscode` too, but contribute nothing and name no
/// activation events.
pub fn is_extension_manifest(bytes: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    v.get("engines").and_then(|e| e.get("vscode")).is_some()
        && v.get("publisher").and_then(Value::as_str).is_some()
        && (v.get("contributes").is_some() || v.get("activationEvents").is_some())
}

/// Where the extension sits in an unpacked tree: `extension/` in a `.vsix`, the root for an
/// installed extension's folder. `None` when the tree is not a VS Code extension.
pub fn extension_root(tree: &FileTree) -> Option<&'static str> {
    let vsix = tree.contains("extension.vsixmanifest") || tree.contains("[Content_Types].xml");
    if vsix && tree.contains("extension/package.json") {
        return Some("extension/");
    }
    let manifest = tree.get("package.json")?;
    (tree.contains(".vsixmanifest") || is_extension_manifest(manifest)).then_some("")
}

/// How the activation reads in "reached from": when VS Code starts, or when used.
pub fn activation_label(field: &str, extension: &Extension) -> String {
    match extension.startup_event() {
        Some(event) => format!("{field} (activates when VS Code starts: `{event}`)"),
        None => format!("{field} (activates on use)"),
    }
}

/// Files that run, with the tier and the entry points that reach them: `main` and `browser`
/// on activation, the uninstall script's files as VS Code runs it unasked.
pub fn entry_tiers(manifest: &Manifest, tree: &FileTree) -> BTreeMap<String, Entry> {
    let mut map: BTreeMap<String, Entry> = BTreeMap::new();
    let mut mark = |path: String, tier: Tier, via: String| {
        let e = map.entry(path).or_insert(Entry {
            tier,
            reached_from: BTreeSet::new(),
        });
        e.tier = e.tier.min(tier);
        e.reached_from.insert(via);
    };
    for hook in manifest.hooks() {
        for path in crate::npm::command_targets(&hook.command, tree) {
            mark(path, Tier::Install, hook.name.clone());
        }
    }
    let ext = &manifest.extension;
    for (field, target) in [("main", &ext.main), ("browser", &ext.browser)] {
        if let Some(path) = target.as_deref().and_then(|t| resolve_file(t, tree)) {
            mark(path, Tier::Import, activation_label(field, ext));
        }
    }
    map
}

/// Resolve what `importer` loads: in-extension paths as Node would, and bare names into the
/// `node_modules` the extension bundles (nearest folder first, as Node searches). Builtins
/// (`fs`, `vscode`) resolve to nothing.
pub fn resolve(importer: &str, spec: &str, tree: &FileTree) -> Option<String> {
    if let Some(found) = resolve_relative(importer, spec, tree) {
        return Some(found);
    }
    if spec.starts_with('.') || spec.starts_with('/') || spec.contains(':') {
        return None;
    }
    let mut parts = spec.splitn(3, '/');
    let first = parts.next()?;
    let (package, sub) = if first.starts_with('@') {
        let name = parts.next()?;
        (format!("{first}/{name}"), parts.next())
    } else {
        let rest: Vec<&str> = parts.collect();
        (
            first.to_string(),
            (!rest.is_empty()).then(|| spec[first.len() + 1..].as_ref()),
        )
    };
    let mut dir = importer.rsplit_once('/').map(|(d, _)| d);
    loop {
        let base = match dir {
            Some(d) if !d.is_empty() => format!("{d}/node_modules/{package}"),
            _ => format!("node_modules/{package}"),
        };
        if tree.has_dir(&base) {
            return match sub {
                Some(sub) => resolve_file(&format!("{base}/{sub}"), tree),
                None => package_main(&base, tree),
            };
        }
        match dir {
            Some(d) if !d.is_empty() => dir = d.rsplit_once('/').map(|(p, _)| p).or(Some("")),
            _ => return None,
        }
    }
}

/// A bundled package's entry: its `main`, else `index.js`.
fn package_main(base: &str, tree: &FileTree) -> Option<String> {
    let main = tree
        .get(&format!("{base}/package.json"))
        .and_then(|b| serde_json::from_slice::<Value>(b).ok())
        .and_then(|v| v.get("main").and_then(Value::as_str).map(str::to_string));
    main.and_then(|m| resolve_file(&format!("{base}/{m}"), tree))
        .or_else(|| resolve_file(&format!("{base}/index"), tree))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> FileTree {
        let mut t = FileTree::new();
        for (p, b) in files {
            t.insert(*p, b.as_bytes().to_vec());
        }
        t
    }

    const MANIFEST: &str = r#"{"name": "x", "publisher": "acme", "version": "1.0.0",
        "engines": {"vscode": "^1.90.0"}, "main": "./out/extension.js",
        "activationEvents": ["onStartupFinished"], "contributes": {},
        "extensionDependencies": ["acme.core"], "extensionPack": ["acme.extra"],
        "scripts": {"vscode:uninstall": "node ./out/uninstall.js", "build": "tsc"}}"#;

    #[test]
    fn manifest_and_entries() {
        let m = Manifest::parse(MANIFEST.as_bytes()).unwrap();
        assert_eq!(m.id, "acme.x");
        assert_eq!(m.extension.startup_event(), Some("onStartupFinished"));
        assert_eq!(m.extension.extension_dependencies, ["acme.core"]);
        assert_eq!(m.extension.extension_pack, ["acme.extra"]);
        let t = tree(&[
            ("package.json", MANIFEST),
            ("out/extension.js", ""),
            ("out/uninstall.js", ""),
        ]);
        let entries = entry_tiers(&m, &t);
        assert_eq!(entries["out/extension.js"].tier, Tier::Import);
        assert_eq!(
            entries["out/extension.js"].reached_from,
            BTreeSet::from(["main (activates when VS Code starts: `onStartupFinished`)".into()])
        );
        assert_eq!(entries["out/uninstall.js"].tier, Tier::Install);
    }

    #[test]
    fn recognizing_extensions() {
        let vsix = tree(&[
            ("extension.vsixmanifest", "<x/>"),
            ("extension/package.json", MANIFEST),
        ]);
        assert_eq!(extension_root(&vsix), Some("extension/"));
        assert_eq!(
            extension_root(&tree(&[("package.json", MANIFEST)])),
            Some("")
        );
        // A library for extensions declares the engine but contributes nothing.
        let library = r#"{"name": "vscode-languageclient", "publisher": "Microsoft",
            "engines": {"vscode": "^1.82.0"}, "main": "./lib/main.js"}"#;
        assert_eq!(extension_root(&tree(&[("package.json", library)])), None);
        assert_eq!(extension_root(&tree(&[("package.json", "{}")])), None);
    }

    #[test]
    fn bundled_node_modules() {
        let t = tree(&[
            ("out/extension.js", ""),
            ("node_modules/a/package.json", r#"{"main": "lib/a.js"}"#),
            ("node_modules/a/lib/a.js", ""),
            ("node_modules/a/lib/sub.js", ""),
            ("node_modules/@s/b/index.js", ""),
            ("node_modules/a/node_modules/c/index.js", ""),
            ("node_modules/c/index.js", ""),
        ]);
        assert_eq!(
            resolve("out/extension.js", "a", &t).as_deref(),
            Some("node_modules/a/lib/a.js")
        );
        assert_eq!(
            resolve("out/extension.js", "a/lib/sub", &t).as_deref(),
            Some("node_modules/a/lib/sub.js")
        );
        assert_eq!(
            resolve("out/extension.js", "@s/b", &t).as_deref(),
            Some("node_modules/@s/b/index.js")
        );
        // The nearest copy wins.
        assert_eq!(
            resolve("node_modules/a/lib/a.js", "c", &t).as_deref(),
            Some("node_modules/a/node_modules/c/index.js")
        );
        assert_eq!(
            resolve("out/extension.js", "c", &t).as_deref(),
            Some("node_modules/c/index.js")
        );
        for builtin in ["fs", "vscode", "node:child_process", "missing"] {
            assert_eq!(resolve("out/extension.js", builtin, &t), None, "{builtin}");
        }
    }
}
