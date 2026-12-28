//! turncoat-core: a behavior diff engine for dependency updates.
//!
//! Given two versions of a package, turncoat reports what the new version does that the old one
//! didn't, and how automatically that code runs (install time, import time, or on call).
//! It never executes the code it analyzes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

pub mod asar;
pub mod cargo;
pub mod cargolock;
pub mod crates_index;
pub mod diff;
pub mod electron;
pub mod fetch;
pub mod graph;
pub mod installer;
pub mod js;
pub mod lockfile;
pub mod mcp;
pub mod model;
pub mod npm;
pub mod openvsx;
pub mod pylock;
pub mod pypi;
pub mod pypi_index;
pub mod python;
pub mod rust;
pub mod sevenz;
pub mod skill;
pub mod tree;
pub mod vscode;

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
    /// A published version, fetched from crates.io.
    Crates(fetch::Spec),
    /// A published VS Code extension version (`publisher.name`), fetched from Open VSX.
    OpenVsx(fetch::Spec),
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
    diff::remembering(|| diff_sources(old, new, options))
}

fn diff_sources(old: &Source, new: &Source, options: &Options) -> Result<Report, Error> {
    let (old_source, new_source) = (old, new);
    let registry = fetch::Registry::new(options.cache.clone(), options.offline);
    let index = pypi_index::Index::new(options.cache.clone(), options.offline);
    let crates = crates_index::Index::new(options.cache.clone(), options.offline);
    let openvsx = openvsx::Registry::new(options.cache.clone(), options.offline);
    let mut extra = Vec::new();
    let (old, new) = match (old, new) {
        // Compare the same kind of file for both releases when they have one.
        (Source::Pypi(o), Source::Pypi(n)) if o.kind.is_none() && n.kind.is_none() => {
            let (ro, rn) = (index.release(&o.spec)?, index.release(&n.spec)?);
            let (fo, fnew) = pypi_index::choose(&ro, &rn);
            if ro.has_wheel() && !rn.has_wheel() && !rn.files.is_empty() {
                extra.push(diff::wheel_dropped());
            }
            let mut old = load_release_file(&index, &ro, fo)?;
            let mut new = load_release_file(&index, &rn, fnew)?;
            // Who attested each compared file. A lookup that fails on either side (offline
            // without it in the cache, say) says nothing, so neither side is set.
            if let (Some(fo), Some(fnew)) = (fo, fnew)
                && let (Ok(po), Ok(pn)) = (index.provenance(&ro, fo), index.provenance(&rn, fnew))
            {
                let info = |p| diff::RegistryInfo {
                    trusted_publisher: p,
                    ..Default::default()
                };
                old.registry = Some(info(po));
                new.registry = Some(info(pn));
            }
            (old, new)
        }
        // A local wheel or sdist against a release: compare a file of the same kind.
        (Source::Pypi(spec), local) if spec.kind.is_none() => {
            let new = load(local, &registry, &index, &crates, &openvsx, None)?;
            let kind = new.pypi.as_ref().map(|d| d.kind);
            (load(old, &registry, &index, &crates, &openvsx, kind)?, new)
        }
        (local, Source::Pypi(spec)) if spec.kind.is_none() => {
            let old = load(local, &registry, &index, &crates, &openvsx, None)?;
            let kind = old.pypi.as_ref().map(|d| d.kind);
            (old, load(new, &registry, &index, &crates, &openvsx, kind)?)
        }
        _ => (
            load(old, &registry, &index, &crates, &openvsx, None)?,
            load(new, &registry, &index, &crates, &openvsx, None)?,
        ),
    };
    // An npm package whose package.json reads like a VS Code extension's (some extensions are
    // published to npm too): against its npm release, it is an npm package.
    use diff::Ecosystem::{Npm, Vscode};
    let (old, new) = match (old.ecosystem, new.ecosystem) {
        (Npm, Vscode) if is_local(new_source) => (old, analyze_npm_source(new_source)?),
        (Vscode, Npm) if is_local(old_source) => (analyze_npm_source(old_source)?, new),
        _ => (old, new),
    };
    if old.ecosystem != new.ecosystem {
        return Err(Error::BadSpec(format!(
            "can't compare a {} package with a {} package",
            old.ecosystem.id(),
            new.ecosystem.id()
        )));
    }
    // A crate published by another account than the last version: has it published this
    // crate before?
    let publisher =
        |a: &diff::PackageAnalysis| a.registry.as_ref().and_then(|r| r.publisher.clone());
    let mut new = new;
    if let Source::Crates(spec) = new_source
        && let (Some(op), Some(np)) = (publisher(&old), publisher(&new))
        && op != np
        && let Ok(earlier) = crates.earlier_publishers(spec)
        && let Some(info) = new.registry.as_mut()
    {
        info.earlier_publishers = Some(earlier);
    }
    let mut report = diff::diff(&old, &new);
    report.findings.extend(extra);
    if options.new_dependencies {
        let found = match new.ecosystem {
            diff::Ecosystem::Npm => inspect_new_dependencies(&old, &new, &registry),
            diff::Ecosystem::Pypi => {
                // Dependency ages are measured from the day the new release was published, or
                // from today for a local package.
                let day = match new_source {
                    Source::Pypi(spec) => {
                        index.release(&spec.spec).ok().and_then(|r| r.upload_day())
                    }
                    _ => None,
                }
                .unwrap_or_else(today);
                inspect_new_pypi_dependencies(&old, &new, &index, day)
            }
            diff::Ecosystem::Crates => {
                // Ages count from the day the new version was published, or from today.
                let day = match new_source {
                    Source::Crates(spec) => crates
                        .version(spec)
                        .ok()
                        .and_then(|e| e.pubtime)
                        .and_then(|t| pypi_index::iso_day(&t)),
                    _ => None,
                }
                .unwrap_or_else(today);
                inspect_new_crate_dependencies(&old, &new, &crates, day)
            }
            // An extension bundles its npm packages: their code is in the diff already.
            // An app bundles its packages too.
            diff::Ecosystem::Vscode | diff::Ecosystem::Skill | diff::Ecosystem::Electron => {
                Vec::new()
            }
        };
        report.findings.extend(found);
    }
    diff::sort_findings(&mut report.findings);
    Ok(report)
}

/// What one package runs as it arrives, as if it were a new dependency (see
/// [`diff::pypi_arrival_findings`] and [`diff::npm_arrival_findings`]): to vet a package before
/// adding it. For a PyPI release the project's age counts: one first published less than
/// [`diff::YOUNG_DEPENDENCY_DAYS`] days ago (or of unknown age, such as a local file) keeps
/// full severity, and so does every project when `strict` is set. The report's old version is
/// empty.
pub fn inspect(source: &Source, options: &Options, strict: bool) -> Result<Report, Error> {
    let registry = fetch::Registry::new(options.cache.clone(), options.offline);
    let index = pypi_index::Index::new(options.cache.clone(), options.offline);
    let crates = crates_index::Index::new(options.cache.clone(), options.offline);
    let openvsx = openvsx::Registry::new(options.cache.clone(), options.offline);
    // The file pip would install: any wheel before the sdist (`#sdist` still picks the sdist).
    let kind = match source {
        Source::Pypi(spec) if spec.kind.is_none() => index
            .release(&spec.spec)?
            .installed()
            .and_then(|f| f.kind()),
        _ => None,
    };
    let package = load(source, &registry, &index, &crates, &openvsx, kind)?;
    let findings = match package.ecosystem {
        // A package being vetted is one the project would load: its import-time code counts.
        diff::Ecosystem::Npm => {
            let unknown = diff::npm_arrival_findings(&package, None, true);
            let age = match source {
                _ if strict => None,
                Source::Npm(spec) if age_matters(&unknown) => {
                    npm_age(&registry, &spec.name, &spec.version, today())
                }
                _ => None,
            };
            match age {
                Some(_) => diff::npm_arrival_findings(&package, age, true),
                None => unknown,
            }
        }
        diff::Ecosystem::Pypi => {
            let age = match source {
                _ if strict => None,
                Source::Pypi(spec) => index
                    .project(&spec.spec.name)
                    .ok()
                    .and_then(|p| p.first_upload_day())
                    .map(|first| today() - first),
                _ => None,
            };
            diff::pypi_arrival_findings(&package, age)
        }
        diff::Ecosystem::Crates => {
            let age = match source {
                _ if strict => None,
                Source::Crates(spec) => crate_age(&crates, &spec.name, today()),
                _ => None,
            };
            // A crate with no library is used only by installing its command.
            let binaries = package.cargo.as_ref().is_some_and(|c| c.lib.is_none());
            diff::crate_arrival_findings(&package, age, binaries)
        }
        // An extension's activation code runs as soon as it is used, like a loaded package.
        diff::Ecosystem::Vscode | diff::Ecosystem::Skill => {
            diff::npm_arrival_findings(&package, None, true)
        }
        // An app is an application: what it does as it starts is what it is for, and it has no
        // publication date to call it young. Inspected as an established package: HIGH only
        // for an attack's shape (a drop box, a download it runs, hidden code, files changed
        // after packing).
        diff::Ecosystem::Electron => diff::npm_arrival_findings(&package, Some(i64::MAX), true),
    };
    let mut findings = findings;
    diff::sort_findings(&mut findings);
    Ok(Report {
        ecosystem: package.ecosystem.id(),
        old: model::PackageId {
            name: package.id.name.clone(),
            version: String::new(),
        },
        new: package.id.clone(),
        files: model::FileStats {
            added: package.files.len(),
            ..Default::default()
        },
        findings,
    })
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
    // Ages count from the day the new version was published, or from today for a local
    // package; looked up only when an age changes a finding.
    let parent_day = std::cell::OnceCell::new();
    let day = || {
        *parent_day.get_or_init(|| {
            new.registry
                .as_ref()
                .and_then(|_| registry.publish_days(&new.id.name, &new.id.version).ok())
                .and_then(|days| days.get(&new.id.version).copied())
                .unwrap_or_else(today)
        })
    };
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
            Ok(Inspected::Package(dep)) => {
                let loaded = diff::loads_at_start(new, &BTreeSet::from([name.to_string()]));
                out.extend(npm_dependency_findings(registry, name, &dep, loaded, day));
            }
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

/// [`diff::new_dependency_findings`] of an npm package, its age looked up only when it changes
/// a finding (`day`: the day ages count from).
fn npm_dependency_findings(
    registry: &fetch::Registry,
    name: &str,
    dep: &diff::PackageAnalysis,
    loaded: bool,
    day: impl FnOnce() -> i64,
) -> Vec<Finding> {
    let unknown = diff::new_dependency_findings(name, dep, None, loaded);
    if !age_matters(&unknown) {
        return unknown;
    }
    match npm_age(registry, &dep.id.name, &dep.id.version, day()) {
        Some(age) => diff::new_dependency_findings(name, dep, Some(age), loaded),
        None => unknown,
    }
}

/// Whether an npm package's age could lower one of its arrival findings: those past install
/// time are capped by age (see [`diff::npm_arrival_findings`]).
fn age_matters(findings: &[Finding]) -> bool {
    findings
        .iter()
        .any(|f| f.tier != Some(Tier::Install) && f.severity >= Severity::Medium)
}

/// How many days before `day` an npm package was first published; `None` when the registry
/// can't say (offline without the dates cached, or a mirror without them).
fn npm_age(registry: &fetch::Registry, name: &str, version: &str, day: i64) -> Option<i64> {
    let days = registry.publish_days(name, version).ok()?;
    let first = days.get("created").copied().or_else(|| {
        days.iter()
            .filter(|(k, _)| *k != "modified")
            .map(|(_, d)| *d)
            .min()
    })?;
    Some(day - first)
}

/// Findings for every PyPI requirement `new` adds over `old` that pip installs from the index
/// (not optional extras, not direct URLs, which are flagged on their own): what the release pip
/// would pick runs when it is installed or, for an sdist, built (see
/// [`diff::new_pypi_dependency_findings`]). A requirement PyPI has no project for is flagged:
/// PyPI deletes malware, and an unclaimed name can be registered by anyone.
fn inspect_new_pypi_dependencies(
    old: &diff::PackageAnalysis,
    new: &diff::PackageAnalysis,
    index: &pypi_index::Index,
    release_day: i64,
) -> Vec<Finding> {
    let meta_file = match new.pypi.as_ref().map(|d| d.kind) {
        Some(pypi::Kind::Sdist) => "PKG-INFO",
        _ => "METADATA",
    };
    let added: Vec<(&str, pypi::Requirement, String)> = new
        .dependencies
        .iter()
        .filter(|(name, _)| !old.dependencies.contains_key(*name))
        .filter_map(|(name, (field, req))| {
            pypi::Requirement::parse(req)
                .filter(|r| r.url.is_none() && r.extra.is_none())
                .map(|r| (name.as_str(), r, format!("{field}: {req}")))
        })
        .collect();
    let mut out = Vec::new();
    for (i, (name, req, snippet)) in added.iter().enumerate() {
        if i == MAX_NEW_DEPENDENCIES {
            let rest = added.len() - i;
            out.push(diff::pypi_dependency_not_inspected(
                &added[i..]
                    .iter()
                    .map(|(n, _, _)| *n)
                    .collect::<Vec<_>>()
                    .join("`, `"),
                &format!("{rest} more new dependencies than the limit of {MAX_NEW_DEPENDENCIES}"),
                meta_file,
            ));
            break;
        }
        match inspect_pypi_dependency(index, name, &req.specifier) {
            Ok((dep, first_day)) => {
                // What an import of it starts with, minus the parent's own modules.
                let own = diff::python_top_modules(new);
                let modules: BTreeSet<String> = diff::python_top_modules(&dep)
                    .into_iter()
                    .filter(|m| !own.contains(m))
                    .collect();
                let loaded = diff::loads_at_start(new, &modules);
                out.extend(diff::new_pypi_dependency_findings(
                    &dep,
                    first_day.map(|d| release_day - d),
                    loaded,
                ))
            }
            Err(Error::BadSpec(m)) if m.ends_with("is not on PyPI") => {
                out.push(diff::pypi_dependency_missing(
                    name,
                    meta_file,
                    Some(snippet.clone()),
                ));
            }
            Err(e) => out.push(diff::pypi_dependency_not_inspected(
                name,
                &reason(e),
                meta_file,
            )),
        }
    }
    out
}

fn inspect_pypi_dependency(
    index: &pypi_index::Index,
    name: &str,
    specifier: &str,
) -> Result<(diff::PackageAnalysis, Option<i64>), Error> {
    let project = index.project(name)?;
    let shown = if specifier.is_empty() {
        "any version".to_string()
    } else {
        format!("`{specifier}`")
    };
    let release = project
        .resolve(specifier)
        .map_err(|e| Error::BadSpec(format!("can't read the version specifier: {e}")))?
        .ok_or_else(|| Error::BadSpec(format!("no release of {name} on PyPI matches {shown}")))?;
    let file = release.installed().ok_or_else(|| {
        Error::BadSpec(format!(
            "{name} {} has no wheel or sdist on PyPI",
            release.version
        ))
    })?;
    let bytes = index.download(file)?;
    let dep = diff::analyze_pypi(&fetch::unpack_archive(&bytes, tree::Limits::default())?)?;
    Ok((dep, project.first_upload_day()))
}

/// Every crate the new version starts depending on (dev-dependencies aside, since they are
/// never built for a dependent): its build script and proc-macro checked as
/// [`diff::new_crate_dependency_findings`] does, its name against popular crates, and a name
/// crates.io doesn't have flagged.
fn inspect_new_crate_dependencies(
    old: &diff::PackageAnalysis,
    new: &diff::PackageAnalysis,
    crates: &crates_index::Index,
    release_day: i64,
) -> Vec<Finding> {
    let (Some(o), Some(n)) = (&old.cargo, &new.cargo) else {
        return Vec::new();
    };
    // Crates the new version's startup code calls into (`evm_units::f()` in a `#[ctor]`).
    let started: BTreeSet<String> = new
        .files
        .values()
        .filter(|info| info.tier <= Tier::Import)
        .filter_map(|info| info.analysis.as_ref())
        .flat_map(|a| a.startup_calls.iter().cloned())
        .collect();
    let added: Vec<(&String, &cargo::Dependency)> = n
        .deps
        .iter()
        .filter(|(name, d)| !o.deps.contains_key(*name) && !d.dev_only() && d.source.is_none())
        .collect();
    let mut out = Vec::new();
    for (i, (name, dep)) in added.iter().enumerate() {
        if i == MAX_NEW_DEPENDENCIES {
            let rest: Vec<&str> = added[i..].iter().map(|(n, _)| n.as_str()).collect();
            out.push(diff::crate_dependency_not_inspected(
                &rest.join("`, `"),
                &format!(
                    "{} more new dependencies than the limit of {MAX_NEW_DEPENDENCIES}",
                    rest.len()
                ),
            ));
            break;
        }
        let requirement = dep.version.as_deref().unwrap_or("*");
        let snippet = Some(format!("{}: {name} {requirement}", dep.field));
        let found = crates.versions(name, false).and_then(|entries| {
            let age = crate_age_of(&entries, release_day);
            let entry = crates.resolve(name, requirement)?.ok_or_else(|| {
                Error::BadSpec(format!(
                    "no version of {name} on crates.io matches `{requirement}`"
                ))
            })?;
            let bytes = crates.download(&entry)?;
            let analysis =
                diff::analyze_crate(&fetch::unpack_archive(&bytes, tree::Limits::default())?)?;
            Ok((analysis, age))
        });
        match found {
            Ok((analysis, age)) => {
                let young = age.is_none_or(|d| d < diff::YOUNG_DEPENDENCY_DAYS);
                if young && let Some(popular) = crates_index::look_alike(name) {
                    out.push(diff::crate_dependency_look_alike(
                        name,
                        popular,
                        snippet.clone(),
                    ));
                }
                let called = started.contains(&name.replace('-', "_"));
                out.extend(diff::new_crate_dependency_findings(&analysis, age, called));
            }
            Err(Error::BadSpec(m)) if m.ends_with("is not on crates.io") => {
                out.push(diff::crate_dependency_missing(name, snippet));
            }
            Err(e) => out.push(diff::crate_dependency_not_inspected(name, &reason(e))),
        }
    }
    out
}

/// How many days before `day` a crate was first published; `None` when unknown. A crate
/// published before the index recorded publish times counts as long established.
fn crate_age(crates: &crates_index::Index, name: &str, day: i64) -> Option<i64> {
    crate_age_of(&crates.versions(name, false).ok()?, day)
}

fn crate_age_of(entries: &[crates_index::IndexEntry], day: i64) -> Option<i64> {
    match crates_index::first_published_day(entries)? {
        Some(first) => Some(day - first),
        None => Some(i64::from(i32::MAX)),
    }
}

/// Today, in days since 1970-01-01.
fn today() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| (d.as_secs() / 86_400) as i64)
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
fn is_local(source: &Source) -> bool {
    matches!(source, Source::Dir(_) | Source::File(_))
}

/// The files of a directory or archive.
fn local_tree(source: &Source) -> Result<tree::FileTree, Error> {
    match source {
        Source::Dir(path) => tree::FileTree::load_dir(path, tree::Limits::default()),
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
            fetch::unpack_archive(&bytes, tree::Limits::default())
        }
        _ => Err(Error::BadSpec("not a directory or archive".into())),
    }
}

/// A local package: a folder or archive of any ecosystem, or an Electron app (an `.asar`, or an
/// app's folder holding one).
fn analyze_local(source: &Source) -> Result<diff::PackageAnalysis, Error> {
    match source {
        Source::File(path) => {
            if starts_as_asar(path)? {
                return analyze_app(path);
            }
            if may_be_installer(path)? {
                return analyze_installer(path);
            }
            let bytes = read_archive_file(path)?;
            analyze_tree(&fetch::unpack_archive(&bytes, tree::Limits::default())?)
        }
        Source::Dir(path) => match electron_in_dir(path) {
            // An app's folder is mostly Electron itself; only its code is read.
            Some(app) => analyze_app(&app),
            None => analyze_tree(&local_tree(source)?),
        },
        _ => Err(Error::BadSpec("not a directory or archive".into())),
    }
}

fn read_archive_file(path: &Path) -> Result<Vec<u8>, Error> {
    let len = std::fs::metadata(path)
        .map_err(|e| Error::io(path, e))?
        .len();
    if len > MAX_ARCHIVE_BYTES {
        return Err(Error::LimitExceeded(format!(
            "{} is larger than {MAX_ARCHIVE_BYTES} bytes",
            path.display()
        )));
    }
    std::fs::read(path).map_err(|e| Error::io(path, e))
}

/// Files an `.asar` keeps beside it, in `<archive>.unpacked/`: regular files only, never
/// through a link.
fn beside(archive: &Path) -> impl Fn(&str) -> Option<Box<dyn std::io::Read>> {
    let mut dir = archive.as_os_str().to_owned();
    dir.push(".unpacked");
    let dir = PathBuf::from(dir);
    move |rel: &str| {
        let mut path = dir.clone();
        for part in rel.split('/') {
            path.push(part);
            if std::fs::symlink_metadata(&path)
                .ok()?
                .file_type()
                .is_symlink()
            {
                return None;
            }
        }
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let file = std::fs::File::open(&path).ok()?;
        Some(Box::new(std::io::BufReader::new(file)) as Box<dyn std::io::Read>)
    }
}

fn asar_limits() -> tree::Limits {
    tree::Limits {
        max_files: asar::MAX_FILES,
        ..tree::Limits::default()
    }
}

/// Whether the file at `path` starts like an `.asar`.
fn starts_as_asar(path: &Path) -> Result<bool, Error> {
    use std::io::Read;
    let mut head = Vec::with_capacity(17);
    std::fs::File::open(path)
        .and_then(|f| f.take(17).read_to_end(&mut head))
        .map_err(|e| Error::io(path, e))?;
    Ok(asar::is_asar(&head))
}

/// Whether the file at `path` starts like a Windows program or a 7z archive.
fn may_be_installer(path: &Path) -> Result<bool, Error> {
    use std::io::Read;
    let mut head = Vec::with_capacity(6);
    std::fs::File::open(path)
        .and_then(|f| f.take(6).read_to_end(&mut head))
        .map_err(|e| Error::io(path, e))?;
    Ok(installer::may_be_installer(&head))
}

/// An Electron app's Windows installer, or a `.7z` of the app: its files are copied out to a
/// temporary folder, read as an app's folder, and removed (see [`installer`]).
fn analyze_installer(path: &Path) -> Result<diff::PackageAnalysis, Error> {
    let dir = installer::TempDir::new().map_err(|e| Error::io(&std::env::temp_dir(), e))?;
    installer::extract_app(path, dir.path())?;
    let app = electron_in_dir(dir.path())
        .ok_or_else(|| Error::BadArchive(format!("{}: no Electron app in it", path.display())))?;
    analyze_app(&app)
}

/// An `.asar` on disk, read a file at a time (apps' archives run to hundreds of megabytes).
fn read_asar_file(path: &Path) -> Result<asar::Archive, Error> {
    let file = std::fs::File::open(path).map_err(|e| Error::io(path, e))?;
    asar::read_from(
        &mut std::io::BufReader::new(file),
        &beside(path),
        asar_limits(),
    )
}

/// Archives in `resources/` that are Electron's own, not the app's.
const ELECTRON_ARCHIVES: &[&str] = &["default_app.asar", "electron.asar"];

/// An Electron app on disk, from its code: an `.asar` or an unpacked `resources/app/` folder.
/// Read with it: the other archives beside it that the app's code names (Obsidian's
/// `app.asar` loads `obsidian.asar`), each under its name, and what the app's executable
/// records (its fuses, the archive hashes Electron checks). A macOS universal app's `app.asar`
/// only picks `app-x64.asar` or `app-arm64.asar` by the Mac's processor: the app read is
/// `app-x64.asar` (or `app-arm64.asar` when it is the only one).
fn analyze_app(code: &Path) -> Result<diff::PackageAnalysis, Error> {
    let resources = code.parent().unwrap_or(Path::new("."));
    let mut headers = BTreeMap::new();
    let mut code = code.to_path_buf();
    if code.file_name().is_some_and(|n| n == "app.asar")
        && let Some(arch) = UNIVERSAL_ARCHIVES
            .iter()
            .map(|n| resources.join(n))
            .find(|p| regular_file(p))
    {
        headers.insert("app.asar".to_string(), archive_header(&code)?);
        code = arch;
    }
    let main_name = code
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (mut tree, mut with_integrity, mut mismatch) = if code.is_file() {
        let a = read_asar_file(&code)?;
        headers.insert(main_name.clone(), a.header_sha256);
        (a.tree, a.with_integrity, a.integrity_mismatch)
    } else {
        let tree = tree::FileTree::load_dir(&code, tree::Limits::default())?;
        (tree, 0, Vec::new())
    };
    let mut archives = Vec::new();
    for name in other_archives(resources, &main_name) {
        if !names(&tree, &name) {
            continue;
        }
        let a = read_asar_file(&resources.join(&name))?;
        headers.insert(name.clone(), a.header_sha256);
        with_integrity += a.with_integrity;
        mismatch.extend(a.integrity_mismatch.iter().map(|p| format!("{name}/{p}")));
        for (path, bytes) in a.tree.iter() {
            tree.insert(format!("{name}/{path}"), bytes.to_vec());
        }
        for (path, over) in a.tree.oversized() {
            tree.insert_oversized(format!("{name}/{path}"), over);
        }
        archives.push(name);
    }
    let mut analysis = diff::analyze_electron(&tree, with_integrity, mismatch, &archives)?;
    if let Some(app) = analysis.electron.as_mut() {
        read_executable(resources, app);
        // Every archive the executable records a hash for is checked, read or not (a universal
        // app's other processor's archive).
        for archive in app.embedded.keys() {
            let path = resources.join(archive);
            if !headers.contains_key(archive)
                && !archive.contains(['/', '\\'])
                && regular_file(&path)
                && let Ok(hash) = archive_header(&path)
            {
                headers.insert(archive.clone(), hash);
            }
        }
        app.headers = headers;
    }
    Ok(analysis)
}

/// The per-processor archives of a macOS universal app, the one read first.
const UNIVERSAL_ARCHIVES: &[&str] = &["app-x64.asar", "app-arm64.asar"];

/// Whether `path` is a regular file, not through a link.
fn regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

/// The SHA-256 of an archive's index, read without its files.
fn archive_header(path: &Path) -> Result<String, Error> {
    let file = std::fs::File::open(path).map_err(|e| Error::io(path, e))?;
    asar::header_sha256(&mut std::io::BufReader::new(file))
}

/// The `.asar` files in `resources/` other than the app's main one and Electron's own: regular
/// files only, never through a link.
fn other_archives(resources: &Path, main: &str) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(resources) else {
        return Vec::new();
    };
    let mut out: Vec<String> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| {
            n.ends_with(".asar")
                && n != main
                && n != "app.asar"
                && !ELECTRON_ARCHIVES.contains(&n.as_str())
                && !UNIVERSAL_ARCHIVES.contains(&n.as_str())
        })
        .collect();
    out.sort();
    out
}

/// Whether the app's code names `file`: a JavaScript, JSON or HTML file mentions it.
fn names(tree: &tree::FileTree, file: &str) -> bool {
    tree.iter().any(|(path, bytes)| {
        (js::is_js_path(path) || path.ends_with(".json") || path.ends_with(".html"))
            && bytes.windows(file.len()).any(|w| w == file.as_bytes())
    })
}

/// What an app's executable records, found from its `resources/` folder: the fuse wire, and
/// the archive hashes Electron checks (macOS: `Contents/Info.plist`, the fuses in `Electron
/// Framework`; Windows and Linux: the executable beside `resources/`, the hashes in a Windows
/// one). Never through a link; nothing is run.
fn read_executable(resources: &Path, app: &mut electron::App) {
    let regular = |p: &Path| {
        std::fs::symlink_metadata(p)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len())
    };
    let mut candidates: Vec<(u64, PathBuf)> = Vec::new();
    let contents = resources
        .parent()
        .filter(|c| c.file_name().is_some_and(|n| n == "Contents"));
    if let Some(contents) = contents.filter(|_| resources.ends_with("Resources")) {
        if let Some(plist) = regular(&contents.join("Info.plist"))
            .filter(|len| *len <= 4 << 20)
            .and_then(|_| std::fs::read_to_string(contents.join("Info.plist")).ok())
        {
            let hashes = electron::plist_hashes(&plist);
            if !hashes.is_empty() {
                app.embedded = hashes;
                app.embedded_in = Some("Info.plist".into());
            }
        }
        let framework = contents.join("Frameworks/Electron Framework.framework");
        for p in [
            framework.join("Versions/A/Electron Framework"),
            framework.join("Electron Framework"),
        ] {
            if let Some(len) = regular(&p) {
                candidates.push((len, p));
                break;
            }
        }
    } else if let Some(root) = resources.parent()
        && let Ok(entries) = std::fs::read_dir(root)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(len) = regular(&path).filter(|len| *len >= 1 << 20) else {
                continue;
            };
            let mut head = Vec::with_capacity(4096);
            let native = std::fs::File::open(&path)
                .and_then(|f| {
                    std::io::Read::read_to_end(&mut std::io::Read::take(f, 4096), &mut head)
                })
                .is_ok()
                && diff::native_format(&head).is_some();
            if native {
                candidates.push((len, path));
            }
        }
        // Electron is the largest program beside its resources.
        candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    }
    for (_, path) in candidates.into_iter().take(3) {
        let Ok(file) = std::fs::File::open(&path) else {
            continue;
        };
        let Ok(found) = electron::scan_executable(&mut std::io::BufReader::new(file)) else {
            continue;
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if app.embedded.is_empty() && !found.hashes.is_empty() {
            app.embedded = found.hashes;
            app.embedded_in = Some(name.clone());
        }
        if app.electron_version.is_none() {
            app.electron_version = found.version;
        }
        if let Some(fuses) = found.fuses {
            app.fuses = fuses;
            app.fuse_file = Some(name);
            break;
        }
    }
    // Electron's V8 snapshots: beside the executable, or in the framework's resources on macOS.
    let snapshots = match contents.filter(|_| resources.ends_with("Resources")) {
        Some(contents) => {
            contents.join("Frameworks/Electron Framework.framework/Versions/A/Resources")
        }
        None => resources.parent().unwrap_or(Path::new(".")).to_path_buf(),
    };
    if let Ok(entries) = std::fs::read_dir(&snapshots) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if !electron::is_snapshot(&name) || regular(&path).is_none_or(|len| len > 64 << 20) {
                continue;
            }
            if let Ok(bytes) = std::fs::read(&path) {
                if electron::built_by_app(&bytes) {
                    app.app_snapshots.insert(name.clone());
                }
                app.snapshots.insert(name, asar::sha256_hex(&bytes));
            }
        }
    }
}

fn analyze_asar(
    bytes: &[u8],
    unpacked: &dyn Fn(&str) -> Option<Box<dyn std::io::Read>>,
) -> Result<diff::PackageAnalysis, Error> {
    let archive = asar::read(bytes, unpacked, asar_limits())?;
    diff::analyze_electron(
        &archive.tree,
        archive.with_integrity,
        archive.integrity_mismatch,
        &[],
    )
}

/// Where an Electron app's code is in a folder (see [`asar::app_paths`]): its `app.asar`, or its
/// unpacked `resources/app/`. Looked for a few levels down, never through links or into
/// `node_modules`.
fn electron_in_dir(root: &Path) -> Option<PathBuf> {
    let mut found: Vec<String> = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new(), 0usize)];
    let mut seen = 0usize;
    while let Some((dir, rel, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > 20_000 {
                return None;
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = format!("{rel}{name}");
            if kind.is_dir() && depth < 4 && name != "node_modules" && name != ".git" {
                stack.push((entry.path(), format!("{path}/"), depth + 1));
            } else if kind.is_file() && (name == "app.asar" || path.ends_with("app/package.json")) {
                found.push(path);
            }
        }
    }
    // A package of any other kind with a stray `app.asar` stays that kind.
    if [
        "package.json",
        "Cargo.toml",
        "PKG-INFO",
        "setup.py",
        "pyproject.toml",
    ]
    .iter()
    .any(|m| root.join(m).is_file())
    {
        return None;
    }
    let at = asar::app_paths(found.iter().map(String::as_str))?;
    Some(root.join(at.trim_end_matches('/')))
}

/// A local package read as npm, whatever its package.json looks like.
fn analyze_npm_source(source: &Source) -> Result<diff::PackageAnalysis, Error> {
    diff::analyze_npm(&local_tree(source)?)
}

fn load(
    source: &Source,
    registry: &fetch::Registry,
    index: &pypi_index::Index,
    crates: &crates_index::Index,
    openvsx: &openvsx::Registry,
    kind: Option<pypi::Kind>,
) -> Result<diff::PackageAnalysis, Error> {
    match source {
        Source::Crates(spec) => load_crate(crates, spec),
        Source::OpenVsx(spec) => load_openvsx(openvsx, spec),
        Source::Dir(_) | Source::File(_) => analyze_local(source),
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

/// Analyze an unpacked package of any ecosystem, recognized by its files.
pub fn analyze_tree(tree: &tree::FileTree) -> Result<diff::PackageAnalysis, Error> {
    // A release archive of an Electron app: its code is in `resources/app.asar`.
    if !tree.contains("package.json")
        && let Some(at) = asar::app_paths(tree.paths().chain(tree.oversized().map(|(p, _)| p)))
    {
        if let Some(dir) = at.strip_suffix('/') {
            return diff::analyze_electron(&tree.subtree(&format!("{dir}/")), 0, Vec::new(), &[]);
        }
        let bytes = tree.get(&at).ok_or_else(|| {
            Error::LimitExceeded(format!(
                "{at} is too large to read inside an archive: unpack the archive and give turncoat the app's folder or its app.asar"
            ))
        })?;
        let unpacked = |rel: &str| {
            tree.get(&format!("{at}.unpacked/{rel}"))
                .map(|b| Box::new(std::io::Cursor::new(b.to_vec())) as Box<dyn std::io::Read>)
        };
        return analyze_asar(bytes, &unpacked);
    }
    match vscode::extension_root(tree) {
        Some("") => return diff::analyze_vscode(tree, None),
        Some(root) => return diff::analyze_vscode(&tree.subtree(root), None),
        None => {}
    }
    if skill::is_skill_tree(tree) {
        // A published npm package can be a plugin too: npm installs it, so npm's rules apply.
        return if tree.contains("package.json") && skill::is_plugin(tree) {
            diff::analyze_npm(tree)
        } else {
            diff::analyze_skill(tree)
        };
    }
    let wheel = tree.paths().any(|p| {
        p.strip_suffix("/METADATA")
            .is_some_and(|d| d.ends_with(".dist-info") && !d.contains('/'))
    });
    // `cargo package` adds `Cargo.toml.orig`: a published crate, whatever else it ships.
    let published_crate = tree.contains("Cargo.toml") && tree.contains("Cargo.toml.orig");
    if wheel || tree.contains("PKG-INFO") {
        diff::analyze_pypi(tree)
    } else if published_crate || (tree.contains("Cargo.toml") && !tree.contains("package.json")) {
        diff::analyze_crate(tree)
    } else if tree.contains("package.json") {
        diff::analyze_npm(tree)
    } else if tree.contains("setup.py") || tree.contains("pyproject.toml") {
        diff::analyze_pypi(tree)
    } else {
        Err(Error::BadManifest(
            "no package.json, Cargo.toml, wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root"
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

/// A published crate version, with who published it when crates.io says (a failed lookup
/// leaves it unknown rather than failing the diff).
fn load_crate(
    crates: &crates_index::Index,
    spec: &fetch::Spec,
) -> Result<diff::PackageAnalysis, Error> {
    let entry = crates.version(spec)?;
    let bytes = crates.download(&entry)?;
    let mut analysis =
        diff::analyze_crate(&fetch::unpack_archive(&bytes, tree::Limits::default())?)?;
    if let Ok(publication) = crates.publication(spec) {
        analysis.registry = Some(diff::RegistryInfo {
            publisher: publication.account,
            trusted_repository: publication.trusted,
            ..Default::default()
        });
    }
    Ok(analysis)
}

/// A published extension version, with who published it and how.
fn load_openvsx(
    openvsx: &openvsx::Registry,
    spec: &fetch::Spec,
) -> Result<diff::PackageAnalysis, Error> {
    let version = openvsx.version(spec)?;
    let bytes = openvsx.download(&version)?;
    let tree = fetch::unpack_archive(&bytes, tree::Limits::default())?;
    let root = vscode::extension_root(&tree).ok_or_else(|| {
        Error::BadManifest(format!("{spec} from Open VSX is not a VS Code extension"))
    })?;
    let info = diff::RegistryInfo {
        publisher: version.publisher.clone(),
        provenance: version.trusted,
        ..Default::default()
    };
    diff::analyze_vscode(&tree.subtree(root), Some(info))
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
        ..Default::default()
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
                npm_dependency_findings(registry, &new.alias, &new_analysis, false, today)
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

/// Diff two Python lockfiles (`uv.lock`, `poetry.lock`, or a `requirements.txt` pinned with
/// hashes, recognized by their contents; the two may differ, as when a project moves from poetry
/// to uv). Every updated package gets a full behavior diff between its two releases on PyPI,
/// every newly installed one is checked for what it runs without being imported (as new
/// dependencies are in [`diff`]), and the digests the lockfile pins are checked against the
/// files PyPI serves. `lockfile` names the file in findings. Up to `jobs` packages are inspected
/// at a time.
pub fn diff_python_lockfiles(
    old: &[u8],
    new: &[u8],
    lockfile: &str,
    options: &Options,
    jobs: usize,
) -> Result<LockReport, Error> {
    let side = |which: &str, bytes: &[u8]| {
        pylock::parse(bytes)
            .map(|(_, entries)| entries)
            .map_err(|e| match e {
                Error::BadManifest(m) => Error::BadManifest(format!("{which} lockfile: {m}")),
                other => other,
            })
    };
    let old = side("old", old)?;
    let new = side("new", new)?;
    let key = |e: &pylock::PyLockEntry| (e.name.clone(), e.version.clone());
    let old_by: HashMap<(String, String), &pylock::PyLockEntry> =
        old.iter().map(|e| (key(e), e)).collect();
    let new_by: HashMap<(String, String), &pylock::PyLockEntry> =
        new.iter().map(|e| (key(e), e)).collect();
    let as_entries = |v: &[pylock::PyLockEntry]| {
        v.iter()
            .map(pylock::PyLockEntry::as_lock_entry)
            .collect::<Vec<_>>()
    };
    let mut changes = lockfile::changes(&as_entries(&old), &as_entries(&new));
    // The same version expecting other files: `changes` compares versions, not digests.
    for n in &new {
        if let Some(o) = old_by.get(&key(n))
            && pylock::hash_conflict(&o.hashes, &n.hashes)
        {
            changes.push(lockfile::LockChange {
                name: n.name.clone(),
                old: Some(o.as_lock_entry()),
                new: Some(n.as_lock_entry()),
                paths: vec![n.written.clone()],
            });
        }
    }
    let index = pypi_index::Index::new(options.cache.clone(), options.offline);
    let ctx = PyLockCtx {
        old: &old_by,
        new: &new_by,
        index: &index,
        options,
        lockfile,
        today: today(),
    };

    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<Option<LockPackage>>> = Mutex::new(vec![None; changes.len()]);
    std::thread::scope(|scope| {
        for _ in 0..jobs.clamp(1, changes.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(change) = changes.get(i) else { break };
                    let package = inspect_py_lock_change(change, &ctx);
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
        ecosystem: "pypi",
        lockfile: lockfile.to_string(),
        packages,
    })
}

/// Compare two `Cargo.lock` files: every crate whose version changed is diffed against the
/// version it replaces; a crate new to the lockfile is checked for what it runs at build time
/// ([`diff::crate_arrival_findings`]), by age. Workspace members are the project's own code
/// and are skipped.
pub fn diff_cargo_lockfiles(
    old: &[u8],
    new: &[u8],
    lockfile: &str,
    options: &Options,
    jobs: usize,
) -> Result<LockReport, Error> {
    let side = |which: &str, bytes: &[u8]| {
        cargolock::parse(bytes).map_err(|e| match e {
            Error::BadManifest(m) => Error::BadManifest(format!("{which} lockfile: {m}")),
            other => other,
        })
    };
    let old = side("old", old)?;
    let new = side("new", new)?;
    let key = |e: &cargolock::CargoLockEntry| (e.name.clone(), e.version.clone());
    let old_by: HashMap<(String, String), &cargolock::CargoLockEntry> =
        old.iter().map(|e| (key(e), e)).collect();
    let new_by: HashMap<(String, String), &cargolock::CargoLockEntry> =
        new.iter().map(|e| (key(e), e)).collect();
    let as_entries = |v: &[cargolock::CargoLockEntry]| {
        v.iter()
            .map(cargolock::CargoLockEntry::as_lock_entry)
            .collect::<Vec<_>>()
    };
    let mut changes = lockfile::changes(&as_entries(&old), &as_entries(&new));
    // The same version expecting another `.crate`: `changes` compares versions, not checksums.
    for n in &new {
        if let Some(o) = old_by.get(&key(n))
            && let (Some(a), Some(b)) = (&o.checksum, &n.checksum)
            && a != b
        {
            changes.push(lockfile::LockChange {
                name: n.name.clone(),
                old: Some(o.as_lock_entry()),
                new: Some(n.as_lock_entry()),
                paths: vec![n.name.clone()],
            });
        }
    }
    let crates = crates_index::Index::new(options.cache.clone(), options.offline);
    let ctx = CargoLockCtx {
        old: &old_by,
        new: &new_by,
        crates: &crates,
        options,
        lockfile,
        today: today(),
    };
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<Option<LockPackage>>> = Mutex::new(vec![None; changes.len()]);
    std::thread::scope(|scope| {
        for _ in 0..jobs.clamp(1, changes.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(change) = changes.get(i) else { break };
                    let package = inspect_cargo_lock_change(change, &ctx);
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
        ecosystem: "crates",
        lockfile: lockfile.to_string(),
        packages,
    })
}

struct CargoLockCtx<'a> {
    old: &'a HashMap<(String, String), &'a cargolock::CargoLockEntry>,
    new: &'a HashMap<(String, String), &'a cargolock::CargoLockEntry>,
    crates: &'a crates_index::Index,
    options: &'a Options,
    lockfile: &'a str,
    today: i64,
}

fn inspect_cargo_lock_change(change: &lockfile::LockChange, ctx: &CargoLockCtx<'_>) -> LockPackage {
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
        dev: false,
        files: None,
        findings: Vec::new(),
    };
    let Some(entry) = new.and_then(|n| ctx.new.get(&(n.name.clone(), n.version.clone()))) else {
        return package;
    };
    let previous = old
        .and_then(|o| ctx.old.get(&(o.name.clone(), o.version.clone())))
        .copied();
    let finding = |rule: &str, severity: Severity, message: String| Finding {
        rule: rule.into(),
        severity,
        change: Change::Changed,
        message,
        tier: Some(Tier::Install),
        file: Some(ctx.lockfile.to_string()),
        line: None,
        snippet: None,
        reached_from: Vec::new(),
        via: Vec::new(),
    };
    let label = format!("`{}@{}`", entry.name, entry.version);
    let same_version = previous.is_some_and(|p| p.version == entry.version);
    if same_version {
        package.findings.push(finding(
            "lockfile.integrity.changed",
            Severity::High,
            format!(
                "{label} keeps its version, but the lockfile now expects a `.crate` with a \
                 different sha256"
            ),
        ));
    }
    if let Some(source) = &entry.source {
        package.findings.push(finding(
            "lockfile.package.not-inspected",
            Severity::Low,
            format!("{label} comes from `{source}`, not crates.io; not inspected"),
        ));
        return package;
    }
    let spec = fetch::Spec {
        name: entry.name.clone(),
        version: entry.version.clone(),
    };
    let indexed = match ctx.crates.version(&spec) {
        Ok(e) => e,
        Err(e) => {
            package.findings.push(match e {
                Error::BadSpec(m) if m.ends_with("is not on crates.io") => finding(
                    "lockfile.package.missing",
                    Severity::High,
                    format!(
                        "{label} is pinned by the lockfile but crates.io no longer has it \
                         (crates.io deletes crates it finds malicious)"
                    ),
                ),
                other => finding(
                    "lockfile.package.not-inspected",
                    Severity::Low,
                    format!("{label} was not inspected: {}", reason(other)),
                ),
            });
            diff::sort_findings(&mut package.findings);
            return package;
        }
    };
    if let Some(pinned) = &entry.checksum
        && !pinned.eq_ignore_ascii_case(&indexed.cksum)
    {
        let analyzed = if same_version {
            ""
        } else {
            "; what was analyzed is crates.io's copy"
        };
        package.findings.push(finding(
            "lockfile.integrity.mismatch",
            Severity::High,
            format!(
                "The lockfile expects a different `.crate` for {label} than crates.io serves: \
                 crates.io's has sha256 {}, the lockfile pins {pinned}{analyzed}",
                indexed.cksum
            ),
        ));
    }
    if indexed.yanked {
        package.findings.push(finding(
            "lockfile.package.yanked",
            Severity::Low,
            format!(
                "{label} is yanked: its authors withdrew it (often for a bug, sometimes for a \
                 security problem); Cargo still builds it because the lockfile pins it"
            ),
        ));
    }
    if same_version {
        diff::sort_findings(&mut package.findings);
        return package;
    }

    let from_registry = previous.filter(|p| p.source.is_none());
    let compared = from_registry.map(|p| {
        let crate_at = |version: &str| {
            Source::Crates(fetch::Spec {
                name: entry.name.clone(),
                version: version.to_string(),
            })
        };
        let options = Options {
            new_dependencies: false,
            ..ctx.options.clone()
        };
        (
            p,
            diff(&crate_at(&p.version), &crate_at(&entry.version), &options),
        )
    });
    match compared {
        Some((_, Ok(mut report))) => {
            diff::crate_as_dependency(&mut report.findings);
            package.files = Some(report.files);
            package.findings.extend(report.findings);
        }
        other => {
            if let Some((p, Err(e))) = other {
                package.findings.push(finding(
                    "lockfile.package.not-inspected",
                    Severity::Low,
                    format!(
                        "`{}@{}` could not be compared ({}); {label} is checked like a new crate \
                         (what it runs at build time)",
                        p.name,
                        p.version,
                        reason(e)
                    ),
                ));
            }
            let age = crate_age(ctx.crates, &entry.name, ctx.today);
            let young = age.is_none_or(|d| d < diff::YOUNG_DEPENDENCY_DAYS);
            if previous.is_none()
                && young
                && let Some(popular) = crates_index::look_alike(&entry.name)
            {
                let mut f = diff::crate_dependency_look_alike(&entry.name, popular, None);
                f.file = Some(ctx.lockfile.to_string());
                f.message = f
                    .message
                    .replacen("New dependency", "Newly locked crate", 1);
                package.findings.push(f);
            }
            let analyzed = ctx
                .crates
                .download(&indexed)
                .and_then(|bytes| fetch::unpack_archive(&bytes, tree::Limits::default()))
                .and_then(|tree| diff::analyze_crate(&tree));
            match analyzed {
                Ok(dep) => package
                    .findings
                    .extend(diff::new_crate_dependency_findings(&dep, age, false)),
                Err(e) => package.findings.push(finding(
                    "lockfile.package.not-inspected",
                    Severity::Low,
                    format!("{label} was not inspected: {}", reason(e)),
                )),
            }
        }
    }
    diff::sort_findings(&mut package.findings);
    package
}

struct PyLockCtx<'a> {
    old: &'a HashMap<(String, String), &'a pylock::PyLockEntry>,
    new: &'a HashMap<(String, String), &'a pylock::PyLockEntry>,
    index: &'a pypi_index::Index,
    options: &'a Options,
    lockfile: &'a str,
    today: i64,
}

fn inspect_py_lock_change(change: &lockfile::LockChange, ctx: &PyLockCtx<'_>) -> LockPackage {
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
    let Some(entry) = new.and_then(|n| ctx.new.get(&(n.name.clone(), n.version.clone()))) else {
        return package;
    };
    let previous = old
        .and_then(|o| ctx.old.get(&(o.name.clone(), o.version.clone())))
        .copied();
    let finding = |rule: &str, severity: Severity, message: String| Finding {
        rule: rule.into(),
        severity,
        change: Change::Changed,
        message,
        tier: Some(Tier::Install),
        file: Some(ctx.lockfile.to_string()),
        line: None,
        snippet: None,
        reached_from: Vec::new(),
        via: Vec::new(),
    };
    let label = format!("`{}=={}`", entry.written, entry.version);
    let same_version = previous.is_some_and(|p| p.version == entry.version);
    if same_version {
        package.findings.push(finding(
            "lockfile.integrity.changed",
            Severity::High,
            format!(
                "{label} keeps its version, but the lockfile now expects files with different \
                 sha256 digests"
            ),
        ));
    }
    if let Some(source) = &entry.source {
        package.findings.push(finding(
            "lockfile.package.not-inspected",
            Severity::Low,
            format!("{label} is installed from `{source}`, not PyPI; not inspected"),
        ));
        return package;
    }
    let spec = fetch::Spec {
        name: entry.name.clone(),
        version: entry.version.clone(),
    };
    let release = match ctx.index.release(&spec) {
        Ok(r) => r,
        Err(e) => {
            package.findings.push(match e {
                Error::BadSpec(m) if m.ends_with("is not on PyPI") => finding(
                    "lockfile.package.missing",
                    Severity::High,
                    format!(
                        "{label} is pinned by the lockfile but PyPI no longer serves it (PyPI \
                         deletes releases and projects it finds malicious; authors can delete \
                         their own)"
                    ),
                ),
                other => finding(
                    "lockfile.package.not-inspected",
                    Severity::Low,
                    format!("{label} was not inspected: {}", reason(other)),
                ),
            });
            diff::sort_findings(&mut package.findings);
            return package;
        }
    };
    let served: Vec<(Option<String>, String)> = release
        .files
        .iter()
        .filter_map(|f| {
            let h = f.digests.sha256.as_deref()?.to_ascii_lowercase();
            Some((Some(f.filename.clone()), h))
        })
        .collect();
    if pylock::hash_conflict(&entry.hashes, &served) {
        // Name the file when the lockfile does.
        let named = entry.hashes.iter().find_map(|(file, pinned)| {
            let file = file.as_ref()?;
            let (_, served) = served
                .iter()
                .find(|(f, d)| f.as_ref() == Some(file) && d != pinned)?;
            Some(format!(
                "PyPI's `{file}` has sha256 {served}, the lockfile pins {pinned}"
            ))
        });
        let detail = named.unwrap_or_else(|| {
            "none of the sha256 digests it pins is a file PyPI serves for it".into()
        });
        let analyzed = if same_version {
            ""
        } else {
            "; what was analyzed is PyPI's copy"
        };
        package.findings.push(finding(
            "lockfile.integrity.mismatch",
            Severity::High,
            format!(
                "The lockfile expects different files for {label} than PyPI serves: \
                 {detail}{analyzed}"
            ),
        ));
    }
    if same_version {
        diff::sort_findings(&mut package.findings);
        return package;
    }

    let from_pypi = previous.filter(|p| p.source.is_none());
    let compared = from_pypi.map(|p| {
        let pypi = |version: &str| {
            Source::Pypi(pypi_index::PypiSpec {
                spec: fetch::Spec {
                    name: entry.name.clone(),
                    version: version.to_string(),
                },
                kind: None,
            })
        };
        let options = Options {
            new_dependencies: false,
            ..ctx.options.clone()
        };
        (p, diff(&pypi(&p.version), &pypi(&entry.version), &options))
    });
    match compared {
        Some((_, Ok(report))) => {
            package.files = Some(report.files);
            package.findings.extend(report.findings);
        }
        other => {
            if let Some((p, Err(e))) = other {
                package.findings.push(finding(
                    "lockfile.package.not-inspected",
                    Severity::Low,
                    format!(
                        "`{}=={}` could not be compared ({}); {label} is checked like a new \
                         package (what it runs without being imported)",
                        p.written,
                        p.version,
                        reason(e)
                    ),
                ));
            }
            let first_day = ctx
                .index
                .project(&entry.name)
                .ok()
                .and_then(|p| p.first_upload_day());
            let analyzed = release
                .installed()
                .ok_or_else(|| Error::BadSpec("PyPI has no wheel or sdist for it".into()))
                .and_then(|file| ctx.index.download(file))
                .and_then(|bytes| fetch::unpack_archive(&bytes, tree::Limits::default()))
                .and_then(|tree| diff::analyze_pypi(&tree));
            match analyzed {
                Ok(dep) => package.findings.extend(diff::new_pypi_dependency_findings(
                    &dep,
                    first_day.map(|d| ctx.today - d),
                    false,
                )),
                Err(e) => package.findings.push(finding(
                    "lockfile.package.not-inspected",
                    Severity::Low,
                    format!("{label} was not inspected: {}", reason(e)),
                )),
            }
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
