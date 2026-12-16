//! An in-memory snapshot of a package's files.
//!
//! Loading never follows symlinks and enforces size limits, because the input is untrusted.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::Error;

/// Limits that keep a hostile package from exhausting memory.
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

/// Files keyed by `/`-separated path relative to the package root.
#[derive(Debug, Default, Clone)]
pub struct FileTree {
    files: BTreeMap<String, Vec<u8>>,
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

    pub fn contains(&self, path: &str) -> bool {
        self.files.contains_key(path)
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
                if tree.len() >= limits.max_files {
                    return Err(Error::LimitExceeded(format!(
                        "more than {} files",
                        limits.max_files
                    )));
                }
                if meta.len() > limits.max_file_bytes {
                    return Err(Error::LimitExceeded(format!(
                        "{} is larger than {} bytes",
                        path.display(),
                        limits.max_file_bytes
                    )));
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
    fn normalize_paths() {
        assert_eq!(normalize("./lib/a.js").as_deref(), Some("lib/a.js"));
        assert_eq!(normalize("lib/../b.js").as_deref(), Some("b.js"));
        assert_eq!(normalize("lib\\x.js").as_deref(), Some("lib/x.js"));
        assert_eq!(normalize("../escape.js"), None);
    }
}
