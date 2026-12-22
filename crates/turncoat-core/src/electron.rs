//! Electron apps: the code an Electron app runs, from its `app.asar` (see [`crate::asar`]) or
//! an unpacked `resources/app/` folder.
//!
//! The main process starts at the app's `package.json` `main` with all of Node's powers, and
//! what it loads runs as the app starts (T1), callbacks for `app.whenReady()` included; what a
//! window asks for over IPC runs when it asks (see [`crate::js::Host::ELECTRON`]). A preload
//! script runs in every window as it opens (T1). Pages and the rest of the bundle are T2.
//! Packages the app bundles sit in its `node_modules` and resolve as Node would.
//!
//! Beside the code, an app's executable carries its fuses (switches built into Electron, such as
//! whether it can run as plain Node.js) and, on macOS and Windows, the hash of its archive's
//! index that Electron checks when the integrity fuse is on.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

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
    /// SHA-256 of each archive's index, by archive name (`app.asar`).
    pub headers: BTreeMap<String, String>,
    /// The index hashes the app records for Electron to check, by archive name, and where
    /// they're recorded (`Info.plist`, the executable's name).
    pub embedded: BTreeMap<String, String>,
    pub embedded_in: Option<String>,
    /// The executable's fuse wire, one byte per fuse (`'0'` off, `'1'` on, `'r'` removed), and
    /// the file it was read from; empty when no executable was found.
    pub fuses: Vec<u8>,
    pub fuse_file: Option<String>,
    /// The Electron version the executable was built from (`Chrome/... Electron/45.8.2`).
    pub electron_version: Option<String>,
    /// SHA-256 of each V8 snapshot Electron loads before any of the app's code
    /// (`v8_context_snapshot.bin`, `snapshot_blob.bin`), by file name.
    pub snapshots: BTreeMap<String, String>,
    /// The snapshots the app built from its own code (see [`built_by_app`]).
    pub app_snapshots: BTreeSet<String>,
}

/// Electron's fuses that protect an app, by their place on the wire (`@electron/fuses`'
/// `FuseV1Options`): (place, name, the state that weakens it, what that lets happen).
pub const FUSES: &[(usize, &str, u8, &str)] = &[
    (
        0,
        "RunAsNode",
        b'1',
        "the executable runs scripts as plain Node.js when ELECTRON_RUN_AS_NODE is set, so other programs can borrow it and its signature",
    ),
    (
        1,
        "EnableCookieEncryption",
        b'0',
        "cookies are stored on disk unencrypted",
    ),
    (
        2,
        "EnableNodeOptionsEnvironmentVariable",
        b'1',
        "the NODE_OPTIONS variable can make it load other code as it starts",
    ),
    (
        3,
        "EnableNodeCliInspectArguments",
        b'1',
        "`--inspect` arguments can attach a debugger and run code in it",
    ),
    (
        4,
        "EnableEmbeddedAsarIntegrityValidation",
        b'0',
        "it no longer checks its archive against the hash built into it",
    ),
    (
        5,
        "OnlyLoadAppFromAsar",
        b'0',
        "it runs app code found outside its archive, so a folder placed beside it is loaded instead",
    ),
    (
        7,
        "GrantFileProtocolExtraPrivileges",
        b'1',
        "pages loaded from `file://` get privileges beyond a web page's",
    ),
];

/// The fuse wire's marker, followed by a version byte, a length byte and the wire.
const FUSE_SENTINEL: &[u8] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
/// Where Electron Packager and electron-builder put a Windows app's archive hash: the
/// `INTEGRITY`/`ELECTRONASAR` resource, compact JSON.
const WINDOWS_INTEGRITY: &[u8] = br#"[{"file":""#;

/// What an executable says: its fuse wire, and the archive hashes a Windows executable records
/// (by archive name, `app.asar`).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Executable {
    pub fuses: Option<Vec<u8>>,
    pub hashes: BTreeMap<String, String>,
    pub version: Option<String>,
}

/// Read an executable in chunks for its fuse wire, recorded archive hashes and Electron version;
/// it may be hundreds of megabytes, and is never held whole.
pub fn scan_executable(r: &mut dyn Read) -> std::io::Result<Executable> {
    const OVERLAP: usize = 4096;
    let mut found = Executable::default();
    let mut buf: Vec<u8> = Vec::with_capacity((1 << 20) + OVERLAP);
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        let n = r.read(&mut chunk)?;
        let done = n == 0;
        buf.extend_from_slice(&chunk[..n]);
        if found.fuses.is_none()
            && let Some(at) = find(&buf, FUSE_SENTINEL)
        {
            let wire = at + FUSE_SENTINEL.len();
            if let (Some(&1), Some(&len)) = (buf.get(wire), buf.get(wire + 1))
                && let Some(bytes) = buf.get(wire + 2..wire + 2 + len as usize)
            {
                found.fuses = Some(bytes.to_vec());
            }
        }
        if found.hashes.is_empty() {
            let mut from = 0;
            while let Some(at) = find(&buf[from..], WINDOWS_INTEGRITY) {
                let start = from + at;
                let end = buf[start..buf.len().min(start + OVERLAP)]
                    .windows(2)
                    .position(|w| w == b"}]")
                    .map(|e| start + e + 2);
                if let Some(end) = end {
                    found.hashes = windows_hashes(&buf[start..end]);
                    if !found.hashes.is_empty() {
                        break;
                    }
                }
                from = start + 1;
            }
        }
        if found.version.is_none() {
            found.version = electron_version(&buf);
        }
        if done || (found.fuses.is_some() && !found.hashes.is_empty() && found.version.is_some()) {
            break;
        }
        let keep = buf.len().saturating_sub(OVERLAP);
        buf.drain(..keep);
    }
    Ok(found)
}

/// The version in the user agent Electron builds into its executable:
/// `Chrome/156.0.8078.159 Electron/45.8.2`, ended by a NUL.
fn electron_version(buf: &[u8]) -> Option<String> {
    const UA: &[u8] = b" Electron/";
    let mut from = 0;
    while let Some(at) = find(&buf[from..], UA) {
        let start = from + at;
        from = start + 1;
        if !buf[start.saturating_sub(48)..start]
            .windows(7)
            .any(|w| w == b"Chrome/")
        {
            continue;
        }
        let rest = &buf[start + UA.len()..buf.len().min(start + UA.len() + 40)];
        let Some(end) = rest.iter().position(|&b| b == 0) else {
            continue;
        };
        let version = &rest[..end];
        let ok = version.first().is_some_and(u8::is_ascii_digit)
            && version.iter().filter(|&&b| b == b'.').count() >= 2
            && version
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if ok {
            return Some(String::from_utf8_lossy(version).into_owned());
        }
    }
    None
}

/// Whether a file beside Electron is one of its V8 snapshots.
pub fn is_snapshot(name: &str) -> bool {
    name.ends_with(".bin") && name.contains("snapshot")
}

/// Whether a V8 snapshot was built by the app from its own code with `electron-link`, as Hyper
/// does to start faster: its loader's names stay in the snapshot. Electron's own snapshots hold
/// none of them.
pub fn built_by_app(snapshot: &[u8]) -> bool {
    [b"snapshotAuxiliaryData".as_slice(), b"snapshotResult"]
        .iter()
        .all(|name| find(snapshot, name).is_some())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// `[{"file":"resources\\app.asar","alg":"SHA256","value":"..."}]`, by archive name.
fn windows_hashes(json: &[u8]) -> BTreeMap<String, String> {
    let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(json) else {
        return BTreeMap::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let file = item.get("file")?.as_str()?;
            let alg = item.get("alg")?.as_str()?;
            let value = item.get("value")?.as_str()?;
            alg.eq_ignore_ascii_case("sha256").then(|| {
                let name = file.rsplit(['\\', '/']).next().unwrap_or(file);
                (name.to_string(), value.to_ascii_lowercase())
            })
        })
        .collect()
}

/// The archive hashes a macOS app records in its `Info.plist` (`ElectronAsarIntegrity`), by
/// archive name. XML property lists only.
pub fn plist_hashes(plist: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(at) = plist.find("<key>ElectronAsarIntegrity</key>") else {
        return out;
    };
    let rest = &plist[at..];
    let Some(mut body) = rest.find("<dict>").map(|d| &rest[d + 6..]) else {
        return out;
    };
    // One `<key>Resources/x.asar</key><dict>...</dict>` per archive.
    while let Some(k) = body.find("<key>") {
        let Some(end) = body[k..].find("</key>") else {
            break;
        };
        let key = &body[k + 5..k + end];
        let after = &body[k + end + 6..];
        if !key.ends_with(".asar") {
            break;
        }
        let Some(close) = after.find("</dict>") else {
            break;
        };
        let inner = &after[..close];
        if let Some(h) = inner.find("<key>hash</key>") {
            let value = inner[h + 15..]
                .split("<string>")
                .nth(1)
                .and_then(|v| v.split("</string>").next())
                .map(|v| v.trim().to_ascii_lowercase());
            if let Some(value) = value {
                let name = key.rsplit('/').next().unwrap_or(key);
                out.insert(name.to_string(), value);
            }
        }
        body = &after[close + 7..];
    }
    out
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
/// own JavaScript files named for it), which run in each window as it opens. `archives` are
/// the other archives the app loads, read into the tree under their names (`obsidian.asar/`):
/// each one's `main` runs as the app starts too.
pub fn entry_tiers(
    main: Option<&str>,
    tree: &FileTree,
    archives: &[String],
) -> BTreeMap<String, (Tier, BTreeSet<String>)> {
    let mut map: BTreeMap<String, (Tier, BTreeSet<String>)> = BTreeMap::new();
    if let Some(entry) = main_entry(main, tree) {
        map.entry(entry)
            .or_insert((Tier::Import, BTreeSet::new()))
            .1
            .insert("main (runs when the app starts)".into());
    }
    for name in archives {
        let sub = tree.subtree(&format!("{name}/"));
        let main = sub
            .get("package.json")
            .and_then(|m| serde_json::from_slice::<Value>(m).ok())
            .and_then(|m| m.get("main")?.as_str().map(str::to_string));
        if let Some(entry) = main_entry(main.as_deref(), &sub) {
            map.entry(format!("{name}/{entry}"))
                .or_insert((Tier::Import, BTreeSet::new()))
                .1
                .insert(format!("main of {name}, which the app loads as it starts"));
        }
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

    #[test]
    fn executables() {
        // The wire far into a large file, past a chunk boundary, and a Windows app's hash.
        let mut exe = vec![0u8; (1 << 20) - 10];
        exe.extend_from_slice(FUSE_SENTINEL);
        exe.extend_from_slice(&[1, 4]);
        exe.extend_from_slice(b"0110");
        exe.extend_from_slice(&[0; 5000]);
        exe.extend_from_slice(
            br#"[{"file":"resources\\app.asar","alg":"SHA256","value":"ABCDEF"}]"#,
        );
        exe.extend_from_slice(&[0; 100]);
        // The format string comes first, then the user agent with the version.
        exe.extend_from_slice(b"Electron v45.8.2\0%s/%s Chrome/%s Electron/45.8.2\0");
        exe.extend_from_slice(b"Chrome/156.0.8078.159 Electron/45.8.2\0");
        let found = scan_executable(&mut std::io::Cursor::new(exe)).unwrap();
        assert_eq!(found.fuses.as_deref(), Some(&b"0110"[..]));
        assert_eq!(found.version.as_deref(), Some("45.8.2"));
        // Not a version: no Chrome before it, or not ended.
        assert_eq!(electron_version(b"x Electron/1.2.3\0"), None);
        assert_eq!(electron_version(b"Chrome/1 Electron/%s\0"), None);
        assert_eq!(
            found.hashes.get("app.asar").map(String::as_str),
            Some("abcdef")
        );
        let none = scan_executable(&mut std::io::Cursor::new(vec![7u8; 3000])).unwrap();
        assert_eq!(none, Executable::default());
    }

    #[test]
    fn info_plist() {
        let plist = r#"<plist><dict>
            <key>CFBundleName</key><string>App</string>
            <key>ElectronAsarIntegrity</key>
            <dict>
              <key>Resources/app.asar</key>
              <dict><key>algorithm</key><string>SHA256</string>
                <key>hash</key><string>AB12</string></dict>
              <key>Resources/other.asar</key>
              <dict><key>algorithm</key><string>SHA256</string>
                <key>hash</key><string>cd34</string></dict>
            </dict>
            <key>LSMinimumSystemVersion</key><string>11</string>
        </dict></plist>"#;
        let hashes = plist_hashes(plist);
        assert_eq!(hashes.len(), 2);
        assert_eq!(hashes["app.asar"], "ab12");
        assert_eq!(hashes["other.asar"], "cd34");
        assert!(plist_hashes("<plist><dict></dict></plist>").is_empty());
    }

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
        let e = entry_tiers(Some("dist/main.js"), &t, &[]);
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
