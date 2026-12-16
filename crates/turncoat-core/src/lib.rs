//! turncoat-core: a behavior diff engine for dependency updates.
//!
//! Given two versions of a package, turncoat reports what the new version does that the old one
//! didn't, and how automatically that code runs (install time, import time, or on call).
//! It never executes the code it analyzes.

use std::path::{Path, PathBuf};

pub mod diff;
pub mod fetch;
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
    #[error("invalid package spec: {0}")]
    BadSpec(String),
    #[error("network: {0}")]
    Network(String),
    #[error("integrity check failed: {0}")]
    Integrity(String),
    #[error("not in the offline cache: {0}")]
    NotCached(String),
    #[error("bad archive: {0}")]
    BadArchive(String),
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
    diff_npm(
        &Source::Dir(old.to_path_buf()),
        &Source::Dir(new.to_path_buf()),
        &Options::default(),
    )
}

/// Where a package version comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// An unpacked package directory.
    Dir(PathBuf),
    /// A published version, fetched from the npm registry.
    Npm(fetch::Spec),
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Download cache. `None` disables caching.
    pub cache: Option<PathBuf>,
    /// Use only the cache; never touch the network.
    pub offline: bool,
}

/// Diff two npm package versions from any mix of sources.
pub fn diff_npm(old: &Source, new: &Source, options: &Options) -> Result<Report, Error> {
    let registry = fetch::Registry::new(options.cache.clone(), options.offline);
    let old = load_npm(old, &registry)?;
    let new = load_npm(new, &registry)?;
    Ok(diff::diff_npm(&old, &new))
}

fn load_npm(source: &Source, registry: &fetch::Registry) -> Result<diff::PackageAnalysis, Error> {
    let limits = tree::Limits::default();
    match source {
        Source::Dir(path) => diff::analyze_npm(&tree::FileTree::load_dir(path, limits)?),
        Source::Npm(spec) => {
            let (meta, tree) = registry.fetch(spec, limits)?;
            let info = diff::RegistryInfo {
                publisher: meta.publisher,
                provenance: meta.provenance,
            };
            diff::analyze_npm_with(&tree, Some(info))
        }
    }
}
