//! turncoat-core: a behavior diff engine for dependency updates.
//!
//! Given two versions of a package, turncoat reports what the new version does that the old one
//! didn't, and how automatically that code runs (install time, import time, or on call).
//! It never executes the code it analyzes.

use std::path::{Path, PathBuf};

pub mod diff;
pub mod graph;
pub mod js;
pub mod model;
pub mod npm;
pub mod tree;

pub use model::{Capability, Change, Finding, Report, Severity, Tier};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{0} is not a directory")]
    NotADirectory(PathBuf),
    #[error("limit exceeded: {0}")]
    LimitExceeded(String),
    #[error("invalid manifest: {0}")]
    BadManifest(String),
}

impl Error {
    pub(crate) fn io(path: &Path, source: std::io::Error) -> Self {
        Error::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

/// Diff two unpacked npm packages on disk.
pub fn diff_npm_dirs(old: &Path, new: &Path) -> Result<Report, Error> {
    let limits = tree::Limits::default();
    let old = diff::analyze_npm(&tree::FileTree::load_dir(old, limits)?)?;
    let new = diff::analyze_npm(&tree::FileTree::load_dir(new, limits)?)?;
    Ok(diff::diff_npm(&old, &new))
}
