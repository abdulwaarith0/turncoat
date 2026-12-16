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
    /// Download each dependency the new version adds and report what it runs on install.
    pub new_dependencies: bool,
}

/// At most this many new dependencies are inspected per diff; the rest are listed as skipped.
pub const MAX_NEW_DEPENDENCIES: usize = 25;

/// Diff two npm package versions from any mix of sources.
pub fn diff_npm(old: &Source, new: &Source, options: &Options) -> Result<Report, Error> {
    let registry = fetch::Registry::new(options.cache.clone(), options.offline);
    let old = load_npm(old, &registry)?;
    let new = load_npm(new, &registry)?;
    let mut report = diff::diff_npm(&old, &new);
    if options.new_dependencies {
        report
            .findings
            .extend(inspect_new_dependencies(&old, &new, &registry));
        diff::sort_findings(&mut report.findings);
    }
    Ok(report)
}

/// Findings for every registry dependency `new` adds over `old` (see
/// [`diff::new_dependency_findings`]). A dependency that can't be fetched gets a LOW finding
/// saying why, instead of failing the whole diff.
fn inspect_new_dependencies(
    old: &diff::PackageAnalysis,
    new: &diff::PackageAnalysis,
    registry: &fetch::Registry,
) -> Vec<Finding> {
    let added: Vec<(&str, &str, &str)> = new
        .dependencies
        .iter()
        .filter(|(name, _)| !old.dependencies.contains_key(*name))
        .filter_map(|(name, (_, spec))| {
            npm::registry_request(name, spec).map(|(real, range)| (name.as_str(), real, range))
        })
        .collect();
    let mut out = Vec::new();
    for (i, &(name, real, range)) in added.iter().enumerate() {
        if i == MAX_NEW_DEPENDENCIES {
            let rest = added.len() - i;
            out.push(diff::dependency_not_inspected(
                &added[i..]
                    .iter()
                    .map(|(n, _, _)| *n)
                    .collect::<Vec<_>>()
                    .join("`, `"),
                &format!("{rest} more new dependencies than the limit of {MAX_NEW_DEPENDENCIES}"),
            ));
            break;
        }
        match inspect_dependency(registry, real, range) {
            Ok(Inspected::Package(dep)) => out.extend(diff::new_dependency_findings(name, &dep)),
            Ok(Inspected::TakenDown) => out.push(diff::dependency_taken_down(name, real)),
            Err(e) => out.push(diff::dependency_not_inspected(
                name,
                &match e {
                    Error::BadSpec(m) => m,
                    other => other.to_string(),
                },
            )),
        }
    }
    out
}

enum Inspected {
    Package(diff::PackageAnalysis),
    /// npm replaced every version with its security placeholder.
    TakenDown,
}

fn inspect_dependency(
    registry: &fetch::Registry,
    name: &str,
    range: &str,
) -> Result<Inspected, Error> {
    let packument = registry.packument(name)?;
    if packument.taken_down() {
        return Ok(Inspected::TakenDown);
    }
    let meta = packument.resolve(range).ok_or_else(|| {
        Error::BadSpec(if packument.versions.is_empty() {
            format!("the registry lists no versions of {name} (all were unpublished or removed)")
        } else {
            format!("no published version of {name} matches `{range}`")
        })
    })?;
    let tree = fetch::unpack_tgz(&registry.tarball(meta)?, tree::Limits::default())?;
    diff::analyze_npm(&tree).map(Inspected::Package)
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
