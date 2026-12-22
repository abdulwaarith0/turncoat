//! Electron's `.asar` archives: the app's code, as Electron reads it.
//!
//! An `.asar` is a header and the files' bytes, uncompressed. The header is two Chromium pickles:
//! the first holds the size of the second, the second holds a JSON string, the index:
//!
//! ```text
//! u32 4 | u32 header size | u32 payload size | i32 JSON length | JSON (padded to 4) | files...
//! ```
//!
//! The index is a tree of `{"files": {...}}` folders; a file is `{"offset": "123", "size": 45}`,
//! its bytes at `8 + header size + offset`. A file marked `"unpacked": true` isn't in the
//! archive: it lies beside it in `app.asar.unpacked/` (native modules, programs to start).
//! `@electron/asar` 3.1 and later record each file's SHA-256 (`"integrity"`); Electron itself
//! checks only the header's hash, and only where the app embeds it (an Electron fuse).

use std::io::{Read, Seek, SeekFrom};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::Error;
use crate::tree::{FileTree, Fnv1a, Limits, Oversized, normalize};

/// How many files an app's archive may list: apps bundle whole `node_modules` trees, and only
/// the files kept count against memory.
pub const MAX_FILES: usize = 200_000;

/// An `.asar` read into a tree.
#[derive(Debug, Default)]
pub struct Archive {
    pub tree: FileTree,
    /// SHA-256 of the header's JSON, what Electron's ASAR integrity check compares.
    pub header_sha256: String,
    /// Files whose index records a SHA-256.
    pub with_integrity: usize,
    /// Files whose bytes don't match the SHA-256 the index records: changed after packing.
    pub integrity_mismatch: Vec<String>,
    /// Files marked unpacked that aren't beside the archive.
    pub unpacked_missing: Vec<String>,
}

/// Whether `bytes` start like an `.asar`: the size pickle, then a header whose JSON opens with
/// `{`.
pub fn is_asar(bytes: &[u8]) -> bool {
    bytes.len() >= 17 && bytes[..4] == [4, 0, 0, 0] && bytes[16] == b'{'
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    let b: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b) as usize)
}

/// The raw JSON index of an `.asar` and its header size, read without its files.
fn index_json<R: Read + Seek>(source: &mut R) -> Result<(Vec<u8>, usize), Error> {
    let bad = |what: &str| Error::BadArchive(format!("not a readable .asar: {what}"));
    let io = |e: std::io::Error| bad(&e.to_string());
    let len = source.seek(SeekFrom::End(0)).map_err(io)?;
    source.seek(SeekFrom::Start(0)).map_err(io)?;
    let mut head = [0u8; 17];
    if len < 17 || source.read_exact(&mut head).is_err() || !is_asar(&head) {
        return Err(bad("no asar header"));
    }
    let header_size = u32_at(&head, 4).ok_or_else(|| bad("truncated"))?;
    let json_len = u32_at(&head, 12).ok_or_else(|| bad("truncated"))?;
    if 8 + json_len > header_size || 16 + json_len as u64 > len {
        return Err(bad("header runs past the file"));
    }
    let mut json = vec![0u8; json_len];
    source.seek(SeekFrom::Start(16)).map_err(io)?;
    source.read_exact(&mut json).map_err(io)?;
    Ok((json, header_size))
}

/// The SHA-256 of `bytes`, in hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// The SHA-256 of an `.asar`'s index, the hash Electron checks, read without its files.
pub fn header_sha256<R: Read + Seek>(source: &mut R) -> Result<String, Error> {
    Ok(hex(&Sha256::digest(&index_json(source)?.0)))
}

/// Read an `.asar` held in memory. `unpacked` returns the bytes of a file stored beside the
/// archive, by its path in the archive (`None` when it isn't there).
pub fn read(
    bytes: &[u8],
    unpacked: &dyn Fn(&str) -> Option<Box<dyn Read>>,
    limits: Limits,
) -> Result<Archive, Error> {
    read_from(&mut std::io::Cursor::new(bytes), unpacked, limits)
}

/// Read an `.asar` from a file or any other seekable source, one file at a time: a file larger
/// than `limits.max_file_bytes` is hashed in chunks and never held whole, so an archive of any
/// size takes no more memory than the files turncoat keeps.
pub fn read_from<R: Read + Seek>(
    source: &mut R,
    unpacked: &dyn Fn(&str) -> Option<Box<dyn Read>>,
    limits: Limits,
) -> Result<Archive, Error> {
    let bad = |what: &str| Error::BadArchive(format!("not a readable .asar: {what}"));
    let io = |e: std::io::Error| bad(&e.to_string());
    let (json, header_size) = index_json(source)?;
    let len = source.seek(SeekFrom::End(0)).map_err(io)?;
    let index: Value =
        serde_json::from_slice(&json).map_err(|e| bad(&format!("header JSON: {e}")))?;
    let data = 8 + header_size as u64;
    let mut archive = Archive {
        header_sha256: hex(&Sha256::digest(&json)),
        ..Archive::default()
    };
    let mut entries = Vec::new();
    collect(&index, "", &mut entries, 0)?;
    if entries.len() > limits.max_files {
        return Err(Error::LimitExceeded(format!(
            "more than {} files",
            limits.max_files
        )));
    }
    let mut total: u64 = 0;
    for (path, entry) in entries {
        let want = entry
            .get("integrity")
            .and_then(|i| i.get("hash"))
            .and_then(Value::as_str);
        let is_unpacked = entry.get("unpacked").and_then(Value::as_bool) == Some(true);
        let taken = if is_unpacked {
            // Its size is known once read; `take` stops keeping it past the limit.
            match unpacked(&path) {
                Some(mut r) => take(&mut r, 0, &path, limits).map_err(io)?,
                None => {
                    archive.unpacked_missing.push(path);
                    continue;
                }
            }
        } else {
            let size = entry.get("size").and_then(Value::as_u64).unwrap_or(0);
            let offset = match entry.get("offset") {
                Some(Value::String(s)) => s.parse::<u64>().ok(),
                Some(Value::Number(n)) => n.as_u64(),
                _ => None,
            }
            .ok_or_else(|| bad(&format!("{path} has no offset")))?;
            let start = data
                .checked_add(offset)
                .ok_or_else(|| bad("offset overflows"))?;
            if start.checked_add(size).is_none_or(|end| end > len) {
                return Err(bad(&format!("{path} runs past the end of the archive")));
            }
            source.seek(SeekFrom::Start(start)).map_err(io)?;
            let taken = take(&mut (&mut *source).take(size), size, &path, limits).map_err(io)?;
            if taken.size != size {
                return Err(bad(&format!("{path} runs past the end of the archive")));
            }
            taken
        };
        // Files beside the archive aren't compared: builds rebuild and sign them after packing
        // (native modules), and Electron reads them without checking.
        if let Some(want) = want.filter(|_| !is_unpacked) {
            archive.with_integrity += 1;
            if !taken.sha256.eq_ignore_ascii_case(want) {
                archive.integrity_mismatch.push(path.clone());
            }
        }
        let Some(content) = taken.content else {
            let over = Oversized {
                size: taken.size,
                hash: taken.fnv,
                native: taken.native,
            };
            archive.tree.insert_oversized(path, over);
            continue;
        };
        total += content.len() as u64;
        if total > limits.max_total_bytes {
            return Err(Error::LimitExceeded(format!(
                "more than {} bytes of files",
                limits.max_total_bytes
            )));
        }
        archive.tree.insert(path, content);
    }
    Ok(archive)
}

/// One file read from an archive: its hashes always, its bytes only when worth keeping.
struct Taken {
    size: u64,
    sha256: String,
    fnv: u64,
    native: Option<&'static str>,
    content: Option<Vec<u8>>,
}

/// Read one file in chunks. Its bytes are kept unless it is larger than the per-file limit,
/// native code (a program or library, known by its first bytes) or an asset ([`by_hash_only`]):
/// those are known by size and hash, and never held whole.
fn take(r: &mut dyn Read, size: u64, path: &str, limits: Limits) -> std::io::Result<Taken> {
    let (mut sha, mut fnv) = (Sha256::new(), Fnv1a::default());
    let mut keep = size <= limits.max_file_bytes && !by_hash_only(path);
    let (mut kept, mut total, mut native) = (Vec::new(), 0u64, None);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if total == 0 {
            native = crate::diff::native_format(chunk);
            keep &= native.is_none();
        }
        sha.update(chunk);
        fnv.update(chunk);
        total += n as u64;
        if keep && total > limits.max_file_bytes {
            keep = false;
            kept = Vec::new();
        }
        if keep {
            kept.extend_from_slice(chunk);
        }
    }
    Ok(Taken {
        size: total,
        sha256: hex(&sha.finalize()),
        fnv: fnv.finish(),
        native,
        content: keep.then_some(kept),
    })
}

/// Files an app carries that are never code (images, fonts, media, source maps, docs): known
/// by size and hash, so an app's hundreds of megabytes of assets aren't held in memory.
fn by_hash_only(path: &str) -> bool {
    const EXTENSIONS: &[&str] = &[
        "png", "jpg", "jpeg", "gif", "webp", "avif", "ico", "icns", "bmp", "tiff", "woff", "woff2",
        "ttf", "otf", "eot", "mp3", "mp4", "m4a", "ogg", "oga", "wav", "webm", "flac", "map", "md",
        "markdown",
    ];
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty() && EXTENSIONS.iter().any(|e| ext.eq_ignore_ascii_case(e))
    })
}

/// Files in the index, depth first: `(path, entry)`. Links are skipped.
fn collect<'v>(
    dir: &'v Value,
    prefix: &str,
    out: &mut Vec<(String, &'v Value)>,
    depth: usize,
) -> Result<(), Error> {
    if depth > 64 {
        return Err(Error::BadArchive("asar folders nested too deep".into()));
    }
    let Some(files) = dir.get("files").and_then(Value::as_object) else {
        return Ok(());
    };
    for (name, entry) in files {
        let Some(path) = normalize(&format!("{prefix}{name}")).filter(|p| !p.is_empty()) else {
            continue;
        };
        if entry.get("files").is_some() {
            collect(entry, &format!("{path}/"), out, depth + 1)?;
        } else if entry.get("link").is_none() {
            out.push((path, entry));
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Build an `.asar` the way `@electron/asar` does, for tests and fixtures: `(path, bytes)`
/// pairs, with each file's SHA-256 when `integrity` is set. Paths ending in `!unpacked` are
/// recorded as unpacked (without the suffix) and their bytes left out.
pub fn pack(files: &[(&str, &[u8])], integrity: bool) -> Vec<u8> {
    let mut root = serde_json::Map::new();
    let mut data = Vec::new();
    for (raw, content) in files {
        let (path, unpacked) = match raw.strip_suffix("!unpacked") {
            Some(p) => (p, true),
            None => (*raw, false),
        };
        let mut entry = serde_json::Map::new();
        entry.insert("size".into(), Value::from(content.len()));
        if unpacked {
            entry.insert("unpacked".into(), Value::Bool(true));
        } else {
            entry.insert("offset".into(), Value::String(data.len().to_string()));
            data.extend_from_slice(content);
        }
        if integrity {
            let hash = hex(&Sha256::digest(content));
            entry.insert(
                "integrity".into(),
                serde_json::json!({"algorithm": "SHA256", "hash": hash,
                    "blockSize": 4_194_304, "blocks": [hash]}),
            );
        }
        let mut dir = &mut root;
        let parts: Vec<&str> = path.split('/').collect();
        for part in &parts[..parts.len() - 1] {
            let next = dir
                .entry(part.to_string())
                .or_insert_with(|| serde_json::json!({"files": {}}));
            dir = next["files"].as_object_mut().expect("a folder");
        }
        dir.insert(parts[parts.len() - 1].to_string(), Value::Object(entry));
    }
    let json = serde_json::to_vec(&serde_json::json!({ "files": root })).expect("JSON");
    let padded = json.len().div_ceil(4) * 4;
    let header_size = 8 + padded;
    let mut out = Vec::new();
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&(header_size as u32).to_le_bytes());
    out.extend_from_slice(&((header_size - 4) as u32).to_le_bytes());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(&json);
    out.resize(8 + header_size, 0);
    out.extend_from_slice(&data);
    out
}

/// Where an Electron app keeps its code, in an unpacked app (a folder, or a release archive's
/// files): `resources/app.asar` (Windows, Linux), `Contents/Resources/app.asar` (macOS), or an
/// unpacked `resources/app/` folder. Searched a few levels down, for an archive's top folder.
pub fn app_paths<'p>(paths: impl Iterator<Item = &'p str>) -> Option<String> {
    let mut best: Option<String> = None;
    for p in paths {
        let found = if let Some(dir) = p.strip_suffix("app.asar") {
            (dir.is_empty() || dir.ends_with("resources/") || dir.ends_with("Resources/"))
                .then(|| p.to_string())
        } else if let Some(dir) = p.strip_suffix("app/package.json") {
            (dir.ends_with("resources/") || dir.ends_with("Resources/"))
                .then(|| format!("{dir}app/"))
        } else {
            None
        };
        if let Some(f) = found.filter(|f| f.matches('/').count() <= 5) {
            // An archive wins over a folder; the shallowest wins between equals.
            let rank = |s: &str| (!s.ends_with(".asar"), s.matches('/').count());
            if best.as_deref().is_none_or(|b| rank(&f) < rank(b)) {
                best = Some(f);
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let bytes = pack(
            &[
                ("package.json", br#"{"name":"app","main":"main.js"}"#),
                ("main.js", b"require('./lib/x')"),
                ("lib/x.js", b"module.exports = 1"),
                ("native/addon.node!unpacked", b"\x7fELF\x02\x01"),
                ("lib/worker.js!unpacked", b"run()"),
            ],
            true,
        );
        assert!(is_asar(&bytes));
        // The addon was rebuilt after packing: different bytes, not a mismatch.
        let unpacked = |p: &str| {
            let b: &[u8] = match p {
                "native/addon.node" => b"\x7fELF\x02\x01rebuilt",
                "lib/worker.js" => b"run()",
                _ => return None,
            };
            Some(Box::new(std::io::Cursor::new(b.to_vec())) as Box<dyn Read>)
        };
        let a = read(&bytes, &unpacked, Limits::default()).unwrap();
        assert_eq!(
            a.tree.paths().collect::<Vec<_>>(),
            ["lib/worker.js", "lib/x.js", "main.js", "package.json"]
        );
        // Native code is known by its format, size and hash, not held.
        let (path, over) = a.tree.oversized().next().unwrap();
        assert_eq!(
            (path, over.native),
            ("native/addon.node", Some("ELF executable"))
        );
        assert_eq!(a.tree.get("lib/x.js"), Some(&b"module.exports = 1"[..]));
        assert_eq!(a.with_integrity, 3);
        assert!(a.integrity_mismatch.is_empty());
        assert_eq!(a.header_sha256.len(), 64);
    }

    #[test]
    fn a_file_changed_after_packing() {
        let mut bytes = pack(&[("main.js", b"console.log(1)")], true);
        let n = bytes.len();
        bytes[n - 2] = b'2';
        let a = read(&bytes, &|_| None, Limits::default()).unwrap();
        assert_eq!(a.integrity_mismatch, ["main.js"]);
        // Without integrity, nothing to compare.
        let a = read(
            &pack(&[("main.js", b"x")], false),
            &|_| None,
            Limits::default(),
        )
        .unwrap();
        assert_eq!((a.with_integrity, a.integrity_mismatch.len()), (0, 0));
    }

    #[test]
    fn large_files_stream_past() {
        // Larger than the per-file limit: hashed in chunks, kept as size and hash only, and
        // still checked against the index.
        let big = vec![b'a'; (3 << 20) + 5];
        let limits = Limits {
            max_file_bytes: 1 << 20,
            ..Limits::default()
        };
        let bytes = pack(&[("big.bin", &big), ("main.js", b"x")], true);
        let a = read_from(&mut std::io::Cursor::new(&bytes), &|_| None, limits).unwrap();
        assert_eq!(a.tree.paths().collect::<Vec<_>>(), ["main.js"]);
        let (path, over) = a.tree.oversized().next().unwrap();
        assert_eq!((path, over.size), ("big.bin", big.len() as u64));
        assert_eq!(over.hash, Fnv1a::hash(&big));
        assert_eq!((a.with_integrity, a.integrity_mismatch.len()), (2, 0));
        let mut changed = bytes.clone();
        let at = changed.len() - 10;
        changed[at] = b'b';
        let a = read_from(&mut std::io::Cursor::new(&changed), &|_| None, limits).unwrap();
        assert_eq!(a.integrity_mismatch, ["big.bin"]);
    }

    #[test]
    fn assets_are_known_by_hash() {
        let bytes = pack(
            &[("img/logo.png", b"PNG"), ("main.js", b"x"), (".md", b"y")],
            true,
        );
        let a = read(&bytes, &|_| None, Limits::default()).unwrap();
        assert_eq!(a.tree.paths().collect::<Vec<_>>(), [".md", "main.js"]);
        assert_eq!(
            a.tree.oversized().map(|(p, _)| p).collect::<Vec<_>>(),
            ["img/logo.png"]
        );
        assert_eq!((a.with_integrity, a.integrity_mismatch.len()), (3, 0));
    }

    #[test]
    fn hostile_headers() {
        assert!(read(b"not an asar at all....", &|_| None, Limits::default()).is_err());
        let mut bytes = pack(&[("main.js", b"x")], false);
        bytes.truncate(bytes.len() - 1);
        assert!(read(&bytes, &|_| None, Limits::default()).is_err());
        // A path escaping the archive is dropped, not followed.
        let bytes = pack(&[("../evil.js", b"x"), ("ok.js", b"y")], false);
        let a = read(&bytes, &|_| None, Limits::default()).unwrap();
        assert_eq!(a.tree.paths().collect::<Vec<_>>(), ["ok.js"]);
    }

    #[test]
    fn finding_the_app() {
        let find = |ps: &[&str]| app_paths(ps.iter().copied());
        assert_eq!(
            find(&[
                "MyApp-linux-x64/resources/app.asar",
                "MyApp-linux-x64/myapp"
            ])
            .as_deref(),
            Some("MyApp-linux-x64/resources/app.asar")
        );
        assert_eq!(
            find(&["My.app/Contents/Resources/app.asar"]).as_deref(),
            Some("My.app/Contents/Resources/app.asar")
        );
        assert_eq!(
            find(&["resources/app/package.json", "resources/app/main.js"]).as_deref(),
            Some("resources/app/")
        );
        assert_eq!(
            find(&["lib/app.asar.js", "node_modules/x/app/package.json"]),
            None
        );
    }
}
