//! An in-memory snapshot of a package's files.
//!
//! Loading never follows symlinks and enforces size limits, because the input is untrusted.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::Error;

/// Limits that keep a hostile package from exhausting memory.
///
/// A file above `max_file_bytes` is not an error: it is recorded by size and hash only (see
/// [`FileTree::oversized`]) so it still shows up as added or changed.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_files: 50_000,
            max_file_bytes: 64 << 20,
            max_total_bytes: 512 << 20,
        }
    }
}

/// A file too large to load: known by size and content hash only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Oversized {
    pub size: u64,
    pub hash: u64,
    /// The native executable format its first bytes show, when known (see
    /// `diff::native_format`).
    pub native: Option<&'static str>,
}

/// Files keyed by `/`-separated path relative to the package root.
#[derive(Debug, Default, Clone)]
pub struct FileTree {
    files: BTreeMap<String, Vec<u8>>,
    oversized: BTreeMap<String, Oversized>,
}

/// 64-bit FNV-1a, usable incrementally so large files can be hashed without loading them.
#[derive(Debug, Clone, Copy)]
pub struct Fnv1a(u64);

impl Default for Fnv1a {
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Fnv1a {
    pub fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
    }

    pub fn finish(self) -> u64 {
        self.0
    }

    pub fn hash(bytes: &[u8]) -> u64 {
        let mut h = Self::default();
        h.update(bytes);
        h.finish()
    }

    /// Hash everything `reader` yields, in fixed-size chunks.
    pub fn hash_reader(mut reader: impl std::io::Read) -> std::io::Result<(u64, u64)> {
        let mut h = Self::default();
        let mut buf = vec![0u8; 1 << 16];
        let mut size = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                return Ok((size, h.finish()));
            }
            size += n as u64;
            h.update(&buf[..n]);
        }
    }
}

impl FileTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: impl Into<String>, bytes: impl Into<Vec<u8>>) {
        self.files.insert(path.into(), bytes.into());
    }

    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).map(Vec::as_slice)
    }

    /// Whether the package has this file, loaded or oversized.
    pub fn contains(&self, path: &str) -> bool {
        self.files.contains_key(path) || self.oversized.contains_key(path)
    }

    /// Whether any loaded file lies under `dir/`.
    pub fn has_dir(&self, dir: &str) -> bool {
        let prefix = format!("{dir}/");
        self.files
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix))
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.files.iter().map(|(k, v)| (k.as_str(), v.as_slice()))
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn insert_oversized(&mut self, path: impl Into<String>, file: Oversized) {
        let path = path.into();
        self.files.remove(&path);
        self.oversized.insert(path, file);
    }

    /// The files under `prefix` (which ends in `/`), with the prefix taken off their paths.
    pub fn subtree(&self, prefix: &str) -> FileTree {
        let mut out = FileTree::new();
        for (k, v) in &self.files {
            if let Some(rest) = k.strip_prefix(prefix).filter(|r| !r.is_empty()) {
                out.files.insert(rest.to_string(), v.clone());
            }
        }
        for (k, v) in &self.oversized {
            if let Some(rest) = k.strip_prefix(prefix).filter(|r| !r.is_empty()) {
                out.oversized.insert(rest.to_string(), *v);
            }
        }
        out
    }

    /// Files above the size limit, not loaded.
    pub fn oversized(&self) -> impl Iterator<Item = (&str, Oversized)> {
        self.oversized.iter().map(|(k, v)| (k.as_str(), *v))
    }

    /// Number of files, loaded or oversized.
    pub fn file_count(&self) -> usize {
        self.files.len() + self.oversized.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Load a directory. Symlinks are skipped, `.git` is ignored.
    pub fn load_dir(root: &Path, limits: Limits) -> Result<Self, Error> {
        let meta = fs::metadata(root).map_err(|e| Error::io(root, e))?;
        if !meta.is_dir() {
            return Err(Error::NotADirectory(root.to_path_buf()));
        }
        let mut tree = FileTree::new();
        let mut total: u64 = 0;
        let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = fs::read_dir(&dir).map_err(|e| Error::io(&dir, e))?;
            for entry in entries {
                let entry = entry.map_err(|e| Error::io(&dir, e))?;
                let path = entry.path();
                // symlink_metadata: never follow links out of the package.
                let meta = fs::symlink_metadata(&path).map_err(|e| Error::io(&path, e))?;
                let ft = meta.file_type();
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    if entry.file_name() != ".git" {
                        stack.push(path);
                    }
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                if tree.file_count() >= limits.max_files {
                    return Err(Error::LimitExceeded(format!(
                        "more than {} files",
                        limits.max_files
                    )));
                }
                if meta.len() > limits.max_file_bytes {
                    let file = fs::File::open(&path).map_err(|e| Error::io(&path, e))?;
                    let (size, hash) = Fnv1a::hash_reader(file).map_err(|e| Error::io(&path, e))?;
                    tree.insert_oversized(
                        relative_key(root, &path),
                        Oversized {
                            size,
                            hash,
                            native: None,
                        },
                    );
                    continue;
                }
                total += meta.len();
                if total > limits.max_total_bytes {
                    return Err(Error::LimitExceeded(format!(
                        "package is larger than {} bytes",
                        limits.max_total_bytes
                    )));
                }
                let bytes = fs::read(&path).map_err(|e| Error::io(&path, e))?;
                tree.insert(relative_key(root, &path), bytes);
            }
        }
        Ok(tree)
    }
}

fn relative_key(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Normalize a package-relative path: drop `./`, resolve `..` inside the package, use `/`.
/// Returns `None` if the path escapes the package root.
pub fn normalize(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            p => parts.push(p),
        }
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_dir_records_oversized_files() {
        let dir = std::env::temp_dir().join(format!("turncoat-oversize-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("lib")).unwrap();
        fs::write(dir.join("lib/big.js"), vec![b'a'; 4096]).unwrap();
        fs::write(dir.join("small.js"), b"x").unwrap();
        let limits = Limits {
            max_file_bytes: 1024,
            ..Limits::default()
        };
        let tree = FileTree::load_dir(&dir, limits).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(tree.paths().collect::<Vec<_>>(), vec!["small.js"]);
        let big: Vec<_> = tree.oversized().collect();
        assert_eq!(
            big,
            vec![(
                "lib/big.js",
                Oversized {
                    size: 4096,
                    hash: Fnv1a::hash(&[b'a'; 4096]),
                    native: None,
                }
            )]
        );
        assert_eq!(tree.file_count(), 2);
    }

    #[test]
    fn normalize_paths() {
        assert_eq!(normalize("./lib/a.js").as_deref(), Some("lib/a.js"));
        assert_eq!(normalize("lib/../b.js").as_deref(), Some("b.js"));
        assert_eq!(normalize("lib\\x.js").as_deref(), Some("lib/x.js"));
        assert_eq!(normalize("../escape.js"), None);
    }
}
