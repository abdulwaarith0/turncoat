//! turncoat-core: a behavior diff engine for dependency updates.
//!
//! Given two versions of a package, turncoat reports what the new version does that the old one
//! didn't, and how automatically that code runs (install time, import time, or on call).
//! It never executes the code it analyzes.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

pub mod diff;
pub mod fetch;
pub mod graph;
pub mod js;
pub mod lockfile;
pub mod model;
pub mod npm;
pub mod pypi;
pub mod pypi_index;
pub mod python;
pub mod tree;

pub use model::{Capability, Change, Finding, LockPackage, LockReport, Report, Severity, Tier};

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
    /// A package archive on disk: an npm tarball, a wheel, or an sdist (`.tar.gz` or `.zip`).
    File(PathBuf),
    /// A published version, fetched from the npm registry.
    Npm(fetch::Spec),
    /// A published release, fetched from PyPI.
    Pypi(pypi_index::PypiSpec),
}

/// Archives larger than this are refused before reading.
const MAX_ARCHIVE_BYTES: u64 = 256 << 20;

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

/// Diff two versions of a package, from any mix of sources. The ecosystem comes from the
/// sources: a registry spec names it; a directory or archive is recognized by its contents
/// (`package.json` for npm; a wheel's METADATA, `PKG-INFO`, `setup.py` or `pyproject.toml` for
/// PyPI).
pub fn diff(old: &Source, new: &Source, options: &Options) -> Result<Report, Error> {
    let registry = fetch::Registry::new(options.cache.clone(), options.offline);
    let index = pypi_index::Index::new(options.cache.clone(), options.offline);
    let mut extra = Vec::new();
    let (old, new) = match (old, new) {
        // Compare the same kind of file for both releases when they have one.
        (Source::Pypi(o), Source::Pypi(n)) if o.kind.is_none() && n.kind.is_none() => {
            let (ro, rn) = (index.release(&o.spec)?, index.release(&n.spec)?);
            let (fo, fnew) = pypi_index::choose(&ro, &rn);
            if ro.has_wheel() && !rn.has_wheel() && !rn.files.is_empty() {
                extra.push(diff::wheel_dropped());
            }
            (
                load_release_file(&index, &ro, fo)?,
                load_release_file(&index, &rn, fnew)?,
            )
        }
        // A local wheel or sdist against a release: compare a file of the same kind.
        (Source::Pypi(spec), local) if spec.kind.is_none() => {
            let new = load(local, &registry, &index, None)?;
            let kind = new.pypi.as_ref().map(|d| d.kind);
            (load(old, &registry, &index, kind)?, new)
        }
        (local, Source::Pypi(spec)) if spec.kind.is_none() => {
            let old = load(local, &registry, &index, None)?;
            let kind = old.pypi.as_ref().map(|d| d.kind);
            (old, load(new, &registry, &index, kind)?)
        }
        _ => (
            load(old, &registry, &index, None)?,
            load(new, &registry, &index, None)?,
        ),
    };
    if old.ecosystem != new.ecosystem {
        return Err(Error::BadSpec(format!(
            "can't compare a {} package with a {} package",
            old.ecosystem.id(),
            new.ecosystem.id()
        )));
    }
    let mut report = diff::diff(&old, &new);
    report.findings.extend(extra);
    if options.new_dependencies && new.ecosystem == diff::Ecosystem::Npm {
        report
            .findings
            .extend(inspect_new_dependencies(&old, &new, &registry));
    }
    diff::sort_findings(&mut report.findings);
    Ok(report)
}

/// Diff two npm package versions from any mix of sources (see [`diff`]).
pub fn diff_npm(old: &Source, new: &Source, options: &Options) -> Result<Report, Error> {
    diff(old, new, options)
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
    Package(Box<diff::PackageAnalysis>),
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
    diff::analyze_npm(&tree).map(|p| Inspected::Package(Box::new(p)))
}

/// `kind`: for a PyPI release without an explicit kind, which kind of file to prefer.
fn load(
    source: &Source,
    registry: &fetch::Registry,
    index: &pypi_index::Index,
    kind: Option<pypi::Kind>,
) -> Result<diff::PackageAnalysis, Error> {
    match source {
        Source::Dir(path) => {
            analyze_tree(&tree::FileTree::load_dir(path, tree::Limits::default())?)
        }
        Source::File(path) => {
            let len = std::fs::metadata(path)
                .map_err(|e| Error::io(path, e))?
                .len();
            if len > MAX_ARCHIVE_BYTES {
                return Err(Error::LimitExceeded(format!(
                    "{} is larger than {MAX_ARCHIVE_BYTES} bytes",
                    path.display()
                )));
            }
            let bytes = std::fs::read(path).map_err(|e| Error::io(path, e))?;
            analyze_tree(&fetch::unpack_archive(&bytes, tree::Limits::default())?)
        }
        Source::Npm(spec) => load_registry(spec, registry).map(|(_, analysis)| analysis),
        Source::Pypi(spec) => {
            let release = index.release(&spec.spec)?;
            let file = match spec.kind.or(kind) {
                Some(k) => {
                    let found = release.of_kind(k);
                    if found.is_none() && spec.kind.is_some() {
                        return Err(Error::BadSpec(format!(
                            "{} has no {} on PyPI",
                            spec.spec,
                            k.label()
                        )));
                    }
                    found.or_else(|| release.best())
                }
                None => release.best(),
            };
            load_release_file(index, &release, file)
        }
    }
}

/// Analyze an unpacked package of either ecosystem, recognized by its files.
pub fn analyze_tree(tree: &tree::FileTree) -> Result<diff::PackageAnalysis, Error> {
    let wheel = tree.paths().any(|p| {
        p.strip_suffix("/METADATA")
            .is_some_and(|d| d.ends_with(".dist-info") && !d.contains('/'))
    });
    if wheel || tree.contains("PKG-INFO") {
        diff::analyze_pypi(tree)
    } else if tree.contains("package.json") {
        diff::analyze_npm(tree)
    } else if tree.contains("setup.py") || tree.contains("pyproject.toml") {
        diff::analyze_pypi(tree)
    } else {
        Err(Error::BadManifest(
            "no package.json, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root"
                .into(),
        ))
    }
}

fn load_release_file(
    index: &pypi_index::Index,
    release: &pypi_index::Release,
    file: Option<&pypi_index::ReleaseFile>,
) -> Result<diff::PackageAnalysis, Error> {
    let file = file.ok_or_else(|| {
        Error::BadSpec(format!(
            "{} {} has no wheel or sdist on PyPI",
            release.name, release.version
        ))
    })?;
    let bytes = index.download(file)?;
    diff::analyze_pypi(&fetch::unpack_archive(&bytes, tree::Limits::default())?)
}

/// A published version, with its registry metadata.
fn load_registry(
    spec: &fetch::Spec,
    registry: &fetch::Registry,
) -> Result<(fetch::VersionMeta, diff::PackageAnalysis), Error> {
    let (meta, tree) = registry.fetch(spec, tree::Limits::default())?;
    let info = diff::RegistryInfo {
        publisher: meta.publisher.clone(),
        provenance: meta.provenance,
    };
    let analysis = diff::analyze_npm_with(&tree, Some(info))?;
    Ok((meta, analysis))
}

/// Diff two npm lockfiles (`package-lock.json` v2/v3): every package that was updated gets a
/// full behavior diff, every newly installed package is checked for what it runs on install
/// (as new dependencies are in [`diff_npm`]), and every changed entry's recorded integrity is
/// checked against the registry. `lockfile` names the file in findings. Up to `jobs` packages
/// are inspected at a time.
pub fn diff_npm_lockfiles(
    old: &[u8],
    new: &[u8],
    lockfile: &str,
    options: &Options,
    jobs: usize,
) -> Result<LockReport, Error> {
    let side = |which: &str, bytes: &[u8]| {
        lockfile::parse_package_lock(bytes).map_err(|e| match e {
            Error::BadManifest(m) => Error::BadManifest(format!("{which} lockfile: {m}")),
            other => other,
        })
    };
    let old = side("old", old)?;
    let new = side("new", new)?;
    let changes = lockfile::changes(&old, &new);
    let registry = fetch::Registry::new(options.cache.clone(), options.offline);

    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<Option<LockPackage>>> = Mutex::new(vec![None; changes.len()]);
    std::thread::scope(|scope| {
        for _ in 0..jobs.clamp(1, changes.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(change) = changes.get(i) else { break };
                    let package = inspect_lock_change(change, &registry, lockfile);
                    done.lock().unwrap_or_else(|e| e.into_inner())[i] = Some(package);
                }
            });
        }
    });
    let mut packages: Vec<LockPackage> = done
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .into_iter()
        .flatten()
        .collect();
    packages.sort_by(|a, b| {
        b.max_severity()
            .cmp(&a.max_severity())
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.new.cmp(&b.new))
    });
    Ok(LockReport {
        ecosystem: "npm",
        lockfile: lockfile.to_string(),
        packages,
    })
}

fn inspect_lock_change(
    change: &lockfile::LockChange,
    registry: &fetch::Registry,
    lockfile: &str,
) -> LockPackage {
    let (old, new) = (change.old.as_ref(), change.new.as_ref());
    let mut package = LockPackage {
        name: change.name.clone(),
        old: old.map(|e| e.version.clone()),
        new: new.map(|e| e.version.clone()),
        change: match (old, new) {
            (None, _) => Change::Added,
            (_, None) => Change::Removed,
            _ => Change::Changed,
        },
        paths: change.paths.clone(),
        dev: new.or(old).is_some_and(|e| e.dev),
        files: None,
        findings: Vec::new(),
    };
    let Some(new) = new else {
        return package;
    };
    let finding = |rule: &str, severity: Severity, message: String| Finding {
        rule: rule.into(),
        severity,
        change: Change::Changed,
        message,
        tier: Some(Tier::Install),
        file: Some(lockfile.to_string()),
        line: None,
        snippet: None,
        reached_from: Vec::new(),
        via: Vec::new(),
    };
    let label = format!("`{}@{}`", new.name, new.version);
    if change.integrity_changed() {
        package.findings.push(finding(
            "lockfile.integrity.changed",
            Severity::High,
            format!(
                "{label} keeps its version, but the lockfile now expects different contents \
                 (integrity was {}, now {})",
                old.and_then(|e| e.integrity.as_deref()).unwrap_or("none"),
                new.integrity.as_deref().unwrap_or("none")
            ),
        ));
    }
    if let Some(source) = new.non_registry_source() {
        package.findings.push(finding(
            "lockfile.package.not-inspected",
            Severity::Low,
            format!("{label} is installed from `{source}`, not the registry; not inspected"),
        ));
        return package;
    }

    let spec = fetch::Spec {
        name: new.name.clone(),
        version: new.version.clone(),
    };
    let (meta, new_analysis) = match load_registry(&spec, registry) {
        Ok(loaded) => loaded,
        Err(e) => {
            package
                .findings
                .push(match missing_from_registry(&e, &new.name, registry) {
                    Some(why) => finding(
                        "lockfile.package.missing",
                        Severity::High,
                        format!("{label} is pinned by the lockfile but {why}"),
                    ),
                    None => finding(
                        "lockfile.package.not-inspected",
                        Severity::Low,
                        format!("{label} was not inspected: {}", reason(e)),
                    ),
                });
            diff::sort_findings(&mut package.findings);
            return package;
        }
    };
    if integrity_mismatch(new.integrity.as_deref(), meta.integrity.as_deref()) {
        package.findings.push(finding(
            "lockfile.integrity.mismatch",
            Severity::High,
            format!(
                "The lockfile expects different contents for {label} than the registry serves \
                 (lockfile {}, registry {}); what was analyzed is the registry's copy",
                new.integrity.as_deref().unwrap_or("none"),
                meta.integrity.as_deref().unwrap_or("none")
            ),
        ));
    }

    // A version that was already installed (new contents only): the integrity findings say it.
    let previous = old.filter(|o| o.version != new.version);
    let old_analysis = match previous {
        Some(o) if o.non_registry_source().is_none() => {
            let spec = fetch::Spec {
                name: o.name.clone(),
                version: o.version.clone(),
            };
            match load_registry(&spec, registry) {
                Ok((_, analysis)) => Some(analysis),
                Err(e) => {
                    package.findings.push(finding(
                        "lockfile.package.not-inspected",
                        Severity::Low,
                        format!(
                            "`{}@{}` could not be fetched ({}); {label} is checked like a new \
                             package (what it runs on install)",
                            o.name,
                            o.version,
                            reason(e)
                        ),
                    ));
                    None
                }
            }
        }
        _ => None,
    };
    match old_analysis {
        Some(old_analysis) => {
            let report = diff::diff_npm(&old_analysis, &new_analysis);
            package.files = Some(report.files);
            package.findings.extend(report.findings);
        }
        None if old.is_some_and(|o| o.version == new.version) => {}
        None => {
            let installed = format!("{}/", new.path);
            let generic = format!("node_modules/{}/", new.alias);
            package.findings.extend(
                diff::new_dependency_findings(&new.alias, &new_analysis)
                    .into_iter()
                    .map(|mut f| {
                        f.file = f.file.map(|p| p.replacen(&generic, &installed, 1));
                        f
                    }),
            );
        }
    }
    diff::sort_findings(&mut package.findings);
    package
}

/// Why a pinned version is gone from the registry, if that is what `e` means.
fn missing_from_registry(e: &Error, name: &str, registry: &fetch::Registry) -> Option<String> {
    if !matches!(e, Error::BadSpec(m) if m.contains("is not on the registry")) {
        return None;
    }
    Some(match registry.packument(name) {
        Ok(p) if p.taken_down() => "npm has taken the package down: every version was replaced \
             with the `0.0.1-security` placeholder npm publishes for malicious packages"
            .into(),
        _ => "the registry no longer serves that version (npm removes versions it finds \
              malicious; authors can unpublish within 72 hours)"
            .into(),
    })
}

/// An error as a short reason, without the "invalid package spec:" prefix.
fn reason(e: Error) -> String {
    match e {
        Error::BadSpec(m) => m,
        other => other.to_string(),
    }
}

/// True when the lockfile and the registry disagree about a version's contents (see
/// [`lockfile::integrity_conflict`]). Either side missing: nothing to compare.
fn integrity_mismatch(lock: Option<&str>, registry: Option<&str>) -> bool {
    match (lock, registry) {
        (Some(lock), Some(registry)) => lockfile::integrity_conflict(lock, registry),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integrity_comparison() {
        let reg = Some("sha512-AAA");
        assert!(!integrity_mismatch(Some("sha512-AAA"), reg));
        assert!(integrity_mismatch(Some("sha512-BBB"), reg));
        // Nothing to compare: a side missing, or no algorithm in common.
        assert!(!integrity_mismatch(None, reg));
        assert!(!integrity_mismatch(Some("sha512-BBB"), None));
        assert!(!integrity_mismatch(Some("sha1-BBB"), reg));
        // Several digests: one agreeing digest is enough.
        assert!(!integrity_mismatch(
            Some("sha1-X sha512-AAA"),
            Some("sha512-AAA sha1-Y")
        ));
        assert!(integrity_mismatch(Some("SHA512-BBB"), reg));
    }
}
