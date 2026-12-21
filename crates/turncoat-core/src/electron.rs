//! Electron apps: the code an Electron app runs, from its `app.asar` (see [`crate::asar`]) or
//! an unpacked `resources/app/` folder.
//!
//! The main process starts at the app's `package.json` `main` with all of Node's powers, and
//! what it loads runs as the app starts (T1), callbacks for `app.whenReady()` included; what a
//! window asks for over IPC runs when it asks (see [`crate::js::Host::ELECTRON`]). A preload
//! script runs in every window as it opens (T1). Pages and the rest of the bundle are T2.
//! Packages the app bundles sit in its `node_modules` and resolve as Node would.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::model::Tier;
use crate::tree::FileTree;

/// What turncoat records about an Electron app beyond its files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct App {
    /// The name the app shows (`productName`).
    pub product_name: Option<String>,
    /// Files whose archive entry records a SHA-256.
    pub with_integrity: usize,
    /// Files whose bytes don't match the SHA-256 recorded when the archive was packed.
    pub integrity_mismatch: Vec<String>,
    /// Window settings that weaken what a page can do, by setting (see [`WEAKENING`]), with the
    /// first place each is set in the app's own code: (file, line, the line).
    pub weakened: BTreeMap<&'static str, (String, u32, String)>,
}

/// `webPreferences` that loosen what a page in a window can reach, and the value that does it:
/// (setting, value, what it lets a page do).
pub const WEAKENING: &[(&str, bool, &str)] = &[
    (
        "nodeIntegration",
        true,
        "pages it shows can use Node.js, and so run programs and read files",
    ),
    (
        "nodeIntegrationInSubFrames",
        true,
        "frames inside its pages can use Node.js",
    ),
    (
        "nodeIntegrationInWorker",
        true,
        "web workers in its pages can use Node.js",
    ),
    (
        "contextIsolation",
        false,
        "pages share one JavaScript context with the preload script and its Node.js access",
    ),
    ("sandbox", false, "pages run outside Chromium's sandbox"),
    (
        "webSecurity",
        false,
        "the same-origin policy is off: pages can read any site and load local files",
    ),
    (
        "allowRunningInsecureContent",
        true,
        "HTTPS pages can run scripts loaded over plain HTTP",
    ),
];

/// Where the main process starts: `main`, else `index.js`, as Electron resolves it.
pub fn main_entry(main: Option<&str>, tree: &FileTree) -> Option<String> {
    let main = main.unwrap_or("index.js");
    crate::npm::resolve_file(main, tree).or_else(|| crate::npm::resolve_file("index", tree))
}

/// The name the app shows, from `package.json`.
pub fn product_name(manifest: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(manifest)
        .ok()?
        .get("productName")?
        .as_str()
        .map(str::to_string)
}

fn own(path: &str) -> bool {
    !path.split('/').any(|d| d == "node_modules")
}

/// Files that run as the app starts: the main process's entry, and preload scripts (the app's
/// own JavaScript files named for it), which run in each window as it opens.
pub fn entry_tiers(
    main: Option<&str>,
    tree: &FileTree,
) -> BTreeMap<String, (Tier, BTreeSet<String>)> {
    let mut map: BTreeMap<String, (Tier, BTreeSet<String>)> = BTreeMap::new();
    if let Some(entry) = main_entry(main, tree) {
        map.entry(entry)
            .or_insert((Tier::Import, BTreeSet::new()))
            .1
            .insert("main (runs when the app starts)".into());
    }
    for path in tree.paths() {
        let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        if own(path) && crate::js::is_js_path(path) && name.contains("preload") {
            map.entry(path.to_string())
                .or_insert((Tier::Import, BTreeSet::new()))
                .1
                .insert("preload (runs in each window as it opens)".into());
        }
    }
    map
}

/// The weakening settings set in the app's own code (not its bundled packages, whose docs and
/// tests mention them): the first place each is set.
pub fn weakened(tree: &FileTree) -> BTreeMap<&'static str, (String, u32, String)> {
    let mut out = BTreeMap::new();
    for (path, bytes) in tree.iter() {
        if !own(path) || !(crate::js::is_js_path(path) || path.ends_with(".html")) {
            continue;
        }
        let source = String::from_utf8_lossy(bytes);
        for &(key, value, _) in WEAKENING {
            if out.contains_key(key) {
                continue;
            }
            if let Some(at) = setting_at(&source, key, value) {
                let line = source[..at].matches('\n').count() as u32 + 1;
                let text = source[..at].rsplit('\n').next().unwrap_or("").len();
                let start = at - text.min(60);
                let snippet: String = source[start..]
                    .lines()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take(160)
                    .collect();
                out.insert(key, (path.to_string(), line, snippet.trim().to_string()));
            }
        }
    }
    out
}

/// Where `key` is set to `value` in source: `key: true`, `"key": true`, minified `key:!0`.
fn setting_at(source: &str, key: &str, value: bool) -> Option<usize> {
    let literals: &[&str] = if value {
        &["true", "!0"]
    } else {
        &["false", "!1"]
    };
    for (at, _) in source.match_indices(key) {
        let before = source[..at].chars().next_back();
        if before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$') {
            continue;
        }
        let rest = source[at + key.len()..].trim_start_matches(['"', '\'']);
        let Some(rest) = rest.trim_start().strip_prefix(':') else {
            continue;
        };
        let rest = rest.trim_start();
        if literals.iter().any(|l| {
            rest.strip_prefix(l)
                .is_some_and(|after| !after.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
        }) {
            return Some(at);
        }
    }
    None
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

    #[test]
    fn entries() {
        let t = tree(&[
            ("dist/main.js", ""),
            ("dist/preload.js", ""),
            ("dist/renderer.js", ""),
            ("node_modules/x/preload.js", ""),
        ]);
        let e = entry_tiers(Some("dist/main.js"), &t);
        assert_eq!(
            e.keys().collect::<Vec<_>>(),
            ["dist/main.js", "dist/preload.js"]
        );
        assert_eq!(
            main_entry(None, &tree(&[("index.js", "")])).as_deref(),
            Some("index.js")
        );
    }

    #[test]
    fn weakening_settings() {
        let t = tree(&[
            (
                "main.js",
                "new BrowserWindow({ webPreferences: { nodeIntegration: true,\n contextIsolation:false } })",
            ),
            ("min.js", "x={webSecurity:!1,sandbox:!0}"),
            (
                "other.js",
                "const disableNodeIntegration = true; nodeIntegrationX: true",
            ),
            (
                "node_modules/lib/doc.js",
                "allowRunningInsecureContent: true",
            ),
        ]);
        let w = weakened(&t);
        assert_eq!(
            w.keys().copied().collect::<Vec<_>>(),
            ["contextIsolation", "nodeIntegration", "webSecurity"]
        );
        assert_eq!(w["contextIsolation"].1, 2);
        assert_eq!(w["webSecurity"].0, "min.js");
    }
}
