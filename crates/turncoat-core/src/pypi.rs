//! PyPI ecosystem model: which code runs automatically, and when.
//!
//! A release is a wheel (installed by unpacking: no code runs at install) or an sdist (built on
//! the installing machine: `setup.py` or the build backend runs). Either way, some code runs
//! without anyone importing the package:
//!
//! - T0: a wheel's `.pth` files with `import` lines, and `sitecustomize`/`usercustomize`
//!   modules, run on *every* Python start once installed; an sdist's `setup.py` and an in-tree
//!   build backend (`backend-path`) run when pip builds it.
//! - T1: the top-level modules and packages (`pkg/__init__.py`) run on `import pkg`.
//! - T2: everything else.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::Error;
use crate::model::Tier;
use crate::npm::Entry;
use crate::tree::FileTree;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Wheel,
    Sdist,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Wheel => "wheel",
            Kind::Sdist => "sdist",
        }
    }
}

/// Entry-point labels, as shown in findings.
pub const VIA_PTH: &str = ".pth file (runs on every Python start)";
pub const VIA_SITECUSTOMIZE: &str = "sitecustomize (runs on every Python start)";
pub const VIA_SETUP_PY: &str = "setup.py (runs when pip builds the sdist)";
pub const VIA_BACKEND: &str = "in-tree build backend (runs when pip builds the sdist)";

/// Directories of an sdist that are not installed.
const NOT_INSTALLED: &[&str] = &[
    "test",
    "tests",
    "testing",
    "doc",
    "docs",
    "example",
    "examples",
    "benchmark",
    "benchmarks",
    "bench",
    "scripts",
    "tools",
    "build",
    "dist",
    "ci",
];
/// Top-level `.py` files of an sdist that are build or project tooling, not the package.
const SDIST_TOOLING: &[&str] = &[
    "setup.py",
    "conftest.py",
    "noxfile.py",
    "fabfile.py",
    "tasks.py",
    "dodo.py",
    "pavement.py",
    "versioneer.py",
];

#[derive(Debug, Clone)]
pub struct Distribution {
    pub name: String,
    pub version: String,
    pub kind: Kind,
    /// Normalized name -> (field, requirement as written).
    pub dependencies: BTreeMap<String, (String, String)>,
    /// Where absolute imports resolve: `""`, plus `src` or a wheel's `.data/purelib`.
    pub roots: Vec<String>,
    /// `.pth` files that run code on Python start.
    pub startup_pth: Vec<String>,
    /// Those of `startup_pth` that are setuptools' namespace-package boilerplate and nothing
    /// else (see [`is_namespace_pth`]).
    pub namespace_pth: BTreeSet<String>,
    /// `[build-system] build-backend`, and the in-tree module that implements it, if any.
    pub build_backend: Option<String>,
    pub in_tree_backend: Option<String>,
    /// Who the project says it is, lowercase: name, keywords, home page and project URLs (not
    /// the summary: its everyday words would match any host).
    pub about: String,
}

/// The distribution in `tree`: a wheel (`*.dist-info/METADATA` at the root) or an sdist
/// (`PKG-INFO`, `setup.py` or `pyproject.toml` at the root).
pub fn detect(tree: &FileTree) -> Result<Distribution, Error> {
    let dist_info = tree
        .paths()
        .find(|p| {
            p.strip_suffix("/METADATA")
                .is_some_and(|d| d.ends_with(".dist-info") && !d.contains('/'))
        })
        .map(str::to_string);
    let pyproject = tree
        .get("pyproject.toml")
        .and_then(|b| toml::from_str::<PyProject>(&String::from_utf8_lossy(b)).ok());
    let (kind, meta) = match &dist_info {
        Some(path) => (Kind::Wheel, tree.get(path).map(Metadata::parse)),
        None if tree.contains("PKG-INFO") => {
            (Kind::Sdist, tree.get("PKG-INFO").map(Metadata::parse))
        }
        None if tree.contains("setup.py") || pyproject.is_some() => (Kind::Sdist, None),
        None => {
            return Err(Error::BadManifest(
                "no wheel METADATA, PKG-INFO, setup.py or pyproject.toml at the package root"
                    .into(),
            ));
        }
    };
    let meta = meta.unwrap_or_default();
    let project = pyproject.as_ref().and_then(|p| p.project.as_ref());
    let name = meta
        .name
        .clone()
        .or_else(|| project.and_then(|p| p.name.clone()))
        .unwrap_or_else(|| "<unnamed>".into());
    let version = meta
        .version
        .clone()
        .or_else(|| project.and_then(|p| p.version.clone()))
        .unwrap_or_else(|| "<unversioned>".into());

    let mut about_parts: Vec<&str> = vec![&name];
    about_parts.extend(meta.about.iter().map(String::as_str));
    if let Some(p) = project {
        about_parts.extend(p.urls.values().map(String::as_str));
        about_parts.extend(p.keywords.iter().map(String::as_str));
    }
    let about = about_parts.join(" ").to_ascii_lowercase();

    let mut dependencies: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut requirements: Vec<(String, String)> = meta
        .requires_dist
        .iter()
        .map(|r| ("Requires-Dist".to_string(), r.clone()))
        .collect();
    // Older sdists may not list requirements in PKG-INFO; pyproject's static list is the same
    // information.
    if requirements.is_empty()
        && let Some(p) = project
    {
        requirements.extend(
            p.dependencies
                .iter()
                .map(|r| ("project.dependencies".to_string(), r.clone())),
        );
        for (extra, reqs) in &p.optional_dependencies {
            requirements.extend(reqs.iter().map(|r| {
                (
                    "project.optional-dependencies".to_string(),
                    format!("{r}; extra == \"{extra}\""),
                )
            }));
        }
    }
    let build = pyproject.as_ref().and_then(|p| p.build_system.as_ref());
    if kind == Kind::Sdist
        && let Some(b) = build
    {
        requirements.extend(
            b.requires
                .iter()
                .map(|r| ("build-system.requires".to_string(), r.clone())),
        );
    }
    for (field, req) in requirements {
        if let Some(dep) = Requirement::parse(&req) {
            let field = match &dep.extra {
                Some(extra) => format!("{field} (extra \"{extra}\")"),
                None => field,
            };
            // The most automatic field wins: build > runtime > extra.
            let rank = |f: &str| {
                if f.starts_with("build-system") {
                    0
                } else if f.contains("(extra") {
                    2
                } else {
                    1
                }
            };
            match dependencies.get(&dep.name) {
                Some((old_field, _)) if rank(old_field.as_str()) <= rank(&field) => {}
                _ => {
                    dependencies.insert(dep.name, (field, req.trim().to_string()));
                }
            }
        }
    }

    let mut roots = vec![String::new()];
    match kind {
        Kind::Wheel => {
            for p in tree.paths() {
                if let Some((data, rest)) = p.split_once(".data/")
                    && !data.contains('/')
                    && let Some((scheme, _)) = rest.split_once('/')
                    && matches!(scheme, "purelib" | "platlib")
                {
                    let root = format!("{data}.data/{scheme}");
                    if !roots.contains(&root) {
                        roots.push(root);
                    }
                }
            }
        }
        Kind::Sdist => {
            if tree.has_dir("src") {
                roots.insert(0, "src".into());
            }
        }
    }

    let startup_pth = match kind {
        Kind::Wheel => tree
            .iter()
            .filter(|(p, _)| p.ends_with(".pth") && roots.iter().any(|r| parent(p) == *r))
            .filter(|(_, b)| crate::python::pth_code(&String::from_utf8_lossy(b)).is_some())
            .map(|(p, _)| p.to_string())
            .collect(),
        Kind::Sdist => Vec::new(),
    };

    let namespace_pth = startup_pth
        .iter()
        .filter(|p| is_namespace_pth(p, &String::from_utf8_lossy(tree.get(p).unwrap_or_default())))
        .cloned()
        .collect();

    let build_backend = build.and_then(|b| b.build_backend.clone());
    let in_tree_backend = match (kind, build) {
        (Kind::Sdist, Some(b)) if !b.backend_path.is_empty() => {
            b.build_backend.as_deref().and_then(|backend| {
                let module = backend.split(':').next().unwrap_or(backend);
                b.backend_path.iter().find_map(|dir| {
                    let dir = crate::tree::normalize(dir)?;
                    resolve_module(&dir, module, tree).into_iter().last()
                })
            })
        }
        _ => None,
    };

    Ok(Distribution {
        name,
        version,
        kind,
        dependencies,
        roots,
        startup_pth,
        namespace_pth,
        build_backend,
        in_tree_backend,
        about,
    })
}

/// The statements setuptools writes into `<dist>-nspkg.pth` to register a namespace package
/// (`setuptools/namespaces.py`, old and new forms). `{N}` stands for a quoted package name,
/// `{T}` for a tuple of them. Compared after [`squeeze`].
const NSPKG_STATEMENTS: &[&str] = &[
    "import sys, types, os",
    "has_mfs = sys.version_info > (3, 5)",
    "p = os.path.join(sys._getframe(1).f_locals['sitedir'], *{T})",
    "importlib = has_mfs and __import__('importlib.util')",
    "has_mfs and __import__('importlib.machinery')",
    "importlib = __import__('importlib.util')",
    "__import__('importlib.machinery')",
    "m = sys.modules.setdefault({N}, importlib.util.module_from_spec(importlib.machinery.PathFinder.find_spec({N}, [os.path.dirname(p)])))",
    "m = has_mfs and sys.modules.setdefault({N}, importlib.util.module_from_spec(importlib.machinery.PathFinder.find_spec({N}, [os.path.dirname(p)])))",
    "m = m or sys.modules.setdefault({N}, types.ModuleType({N}))",
    "mp = (m or []) and m.__dict__.setdefault('__path__',[])",
    "(p not in mp) and mp.append(p)",
    "m and setattr(sys.modules[{N}], {N}, m)",
    "ie = os.path.exists(os.path.join(p,'__init__.py'))",
    "m = not ie and sys.modules.setdefault({N}, types.ModuleType({N}))",
];

/// Whether a `.pth` file is exactly the namespace-package boilerplate setuptools generates: a
/// `-nspkg.pth` name and nothing but [`NSPKG_STATEMENTS`]. Such a file only registers package
/// names; anything added to it makes it not match.
pub fn is_namespace_pth(path: &str, text: &str) -> bool {
    path.ends_with("-nspkg.pth")
        && text.lines().any(|l| !l.trim().is_empty())
        && text.lines().filter(|l| !l.trim().is_empty()).all(|line| {
            line.split(';').all(|stmt| {
                let compact: String = squeeze(stmt);
                NSPKG_STATEMENTS
                    .iter()
                    .any(|t| matches_template(&compact, &squeeze(t)))
            })
        })
}

/// Whitespace removed, except one space kept between two word characters (`import sys`,
/// `m and setattr`), so templates and files compare however they were spaced.
fn squeeze(s: &str) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    for c in s.chars() {
        if c.is_whitespace() {
            pending_space = true;
            continue;
        }
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        if pending_space && out.chars().last().is_some_and(word) && word(c) {
            out.push(' ');
        }
        pending_space = false;
        out.push(c);
    }
    out
}

fn matches_template(s: &str, template: &str) -> bool {
    fn name(s: &str) -> Option<&str> {
        let rest = s.strip_prefix('\'')?;
        let end = rest.find('\'')?;
        let n = &rest[..end];
        (!n.is_empty() && n.split('.').all(is_identifier)).then(|| &rest[end + 1..])
    }
    fn tuple(s: &str) -> Option<&str> {
        let mut rest = s.strip_prefix('(')?;
        let mut count = 0;
        loop {
            if let Some(r) = rest.strip_prefix(')') {
                return (count > 0).then_some(r);
            }
            rest = name(rest)?;
            count += 1;
            rest = rest.strip_prefix(',').unwrap_or(rest);
        }
    }
    let (mut s, mut t) = (s, template);
    loop {
        if t.is_empty() {
            return s.is_empty();
        }
        if let Some(rest) = t.strip_prefix("{N}") {
            let Some(r) = name(s) else { return false };
            (s, t) = (r, rest);
        } else if let Some(rest) = t.strip_prefix("{T}") {
            let Some(r) = tuple(s) else { return false };
            (s, t) = (r, rest);
        } else {
            let c = t.chars().next().unwrap();
            let Some(r) = s.strip_prefix(c) else {
                return false;
            };
            (s, t) = (r, &t[c.len_utf8()..]);
        }
    }
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// Files that run automatically, with the tier and the entry points that reach them.
pub fn entry_tiers(dist: &Distribution, tree: &FileTree) -> BTreeMap<String, Entry> {
    let mut map: BTreeMap<String, Entry> = BTreeMap::new();
    let mut mark = |path: String, tier: Tier, via: String| {
        let e = map.entry(path).or_insert(Entry {
            tier,
            reached_from: BTreeSet::new(),
        });
        e.tier = e.tier.min(tier);
        e.reached_from.insert(via);
    };
    for pth in &dist.startup_pth {
        mark(pth.clone(), Tier::Install, VIA_PTH.into());
    }
    match dist.kind {
        Kind::Wheel => {
            for root in &dist.roots {
                for name in ["sitecustomize", "usercustomize"] {
                    for path in resolve_module(root, name, tree) {
                        mark(path, Tier::Install, VIA_SITECUSTOMIZE.into());
                    }
                }
            }
        }
        Kind::Sdist => {
            if tree.contains("setup.py") {
                mark("setup.py".into(), Tier::Install, VIA_SETUP_PY.into());
            }
            if let Some(backend) = &dist.in_tree_backend {
                mark(backend.clone(), Tier::Install, VIA_BACKEND.into());
            }
        }
    }
    for (name, path) in top_level(dist, tree) {
        if !matches!(name.as_str(), "sitecustomize" | "usercustomize") {
            mark(path, Tier::Import, format!("import {name}"));
        }
    }
    map
}

/// Installed top-level modules and packages: (import name, file that runs on import).
/// Namespace packages (directories without `__init__.py`, like `google/`) are looked through:
/// their regular subpackages are what `import ns.sub` runs.
fn top_level(dist: &Distribution, tree: &FileTree) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let roots: Vec<&String> = match dist.kind {
        Kind::Wheel => dist.roots.iter().collect(),
        // An sdist's packages live in `src/` when it exists, else at the root.
        Kind::Sdist => dist.roots.iter().take(1).collect(),
    };
    for root in roots {
        let mut names: BTreeSet<String> = BTreeSet::new();
        for p in tree.paths() {
            let rest = if root.is_empty() {
                p
            } else {
                match p
                    .strip_prefix(root.as_str())
                    .and_then(|r| r.strip_prefix('/'))
                {
                    Some(r) => r,
                    None => continue,
                }
            };
            let parts: Vec<&str> = rest.split('/').collect();
            let installed = |top: &str| {
                !(dist.kind == Kind::Sdist && NOT_INSTALLED.contains(&top))
                    && !top.ends_with(".dist-info")
                    && !top.ends_with(".data")
                    && !top.ends_with(".egg-info")
            };
            match parts.as_slice() {
                [file] => {
                    if let Some(module) = file.strip_suffix(".py")
                        && !(dist.kind == Kind::Sdist && SDIST_TOOLING.contains(file))
                    {
                        names.insert(module.to_string());
                    }
                }
                [dirs @ .., "__init__.py"] => {
                    // Not looked through: namespace directories named like `tests` or `docs`.
                    let through_tooling = dirs.len() > 1 && NOT_INSTALLED.contains(&dirs[0]);
                    // The first package on the way down: every directory above it is a
                    // namespace (no `__init__.py`).
                    let first = (1..=dirs.len()).find(|&n| {
                        tree.contains(&join(root, &format!("{}/__init__.py", dirs[..n].join("/"))))
                    });
                    if first == Some(dirs.len()) && installed(dirs[0]) && !through_tooling {
                        names.insert(dirs.join("."));
                    }
                }
                _ => {}
            }
        }
        for name in names {
            let top = name.split('.').next().unwrap_or(&name);
            if dist.kind == Kind::Sdist && NOT_INSTALLED.contains(&top) {
                continue;
            }
            if !name.split('.').all(is_identifier) {
                continue;
            }
            if let Some(path) = resolve_module(root, &name, tree).into_iter().last() {
                out.push((name, path));
            }
        }
    }
    out
}

fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
        && chars.all(|c| c.is_alphanumeric() || c == '_')
}

/// Files that run when `module` (dotted) is imported from `root`: each package's
/// `__init__.py` on the way, then the module itself. Empty if it isn't in the tree.
pub fn resolve_module(root: &str, module: &str, tree: &FileTree) -> Vec<String> {
    let segments: Vec<&str> = module.split('.').filter(|s| !s.is_empty()).collect();
    let mut out = Vec::new();
    let mut dir = root.to_string();
    for (i, seg) in segments.iter().enumerate() {
        dir = join(&dir, seg);
        let init = join(&dir, "__init__.py");
        if tree.contains(&init) {
            out.push(init);
        } else if i + 1 == segments.len() {
            let file = format!("{dir}.py");
            if tree.contains(&file) {
                out.push(file);
            } else {
                return Vec::new();
            }
        } else if !tree.has_dir(&dir) {
            // Neither a package nor a namespace directory.
            return Vec::new();
        }
    }
    out
}

/// Files an import in `importer` runs: `spec` is absolute (`a.b`) or relative (`..a`, `.`).
pub fn resolve_import(
    importer: &str,
    spec: &str,
    dist: &Distribution,
    tree: &FileTree,
) -> Vec<String> {
    let level = spec.len() - spec.trim_start_matches('.').len();
    let module = &spec[level..];
    if level == 0 {
        // Absolute: the first root that has it. A Python file outside every root (an sdist's
        // `setup.py` importing its own package from the project root) still finds it.
        return dist
            .roots
            .iter()
            .map(|r| resolve_module(r, module, tree))
            .find(|v| !v.is_empty())
            .unwrap_or_default();
    }
    let mut dir = parent(importer).to_string();
    for _ in 1..level {
        if dir.is_empty() {
            return Vec::new();
        }
        dir = parent(&dir).to_string();
    }
    if module.is_empty() {
        let init = join(&dir, "__init__.py");
        return if tree.contains(&init) {
            vec![init]
        } else {
            Vec::new()
        };
    }
    // Relative imports start inside an already-imported package: its `__init__.py` files have
    // run, so only the part below `dir` is new.
    resolve_module(&dir, module, tree)
}

// ---------------------------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Metadata {
    name: Option<String>,
    version: Option<String>,
    requires_dist: Vec<String>,
    /// `Home-page`, the URLs of `Project-URL` and `Keywords`.
    about: Vec<String>,
}

impl Metadata {
    /// Core metadata (RFC 822 style headers, then the description body).
    fn parse(bytes: &[u8]) -> Self {
        let text = String::from_utf8_lossy(bytes);
        let mut m = Metadata::default();
        for line in text.lines() {
            if line.is_empty() {
                break;
            }
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim().to_string();
            match key.to_ascii_lowercase().as_str() {
                "name" => m.name = Some(value),
                "version" => m.version = Some(value),
                "requires-dist" => m.requires_dist.push(value),
                "home-page" | "keywords" => m.about.push(value),
                // `Project-URL: Source, https://...`
                "project-url" => m.about.push(
                    value
                        .split_once(',')
                        .map_or(value.as_str(), |(_, u)| u)
                        .trim()
                        .to_string(),
                ),
                _ => {}
            }
        }
        m
    }
}

#[derive(Debug, Deserialize)]
struct PyProject {
    project: Option<Project>,
    #[serde(rename = "build-system")]
    build_system: Option<BuildSystem>,
}

#[derive(Debug, Deserialize)]
struct Project {
    name: Option<String>,
    version: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
    #[serde(default, rename = "optional-dependencies")]
    optional_dependencies: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    urls: BTreeMap<String, String>,
    #[serde(default)]
    keywords: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct BuildSystem {
    #[serde(default)]
    requires: Vec<String>,
    #[serde(rename = "build-backend")]
    build_backend: Option<String>,
    #[serde(default, rename = "backend-path")]
    backend_path: Vec<String>,
}

/// One PEP 508 requirement, as much of it as the diff needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    /// Normalized (PEP 503): lowercase, runs of `-_.` as one `-`.
    pub name: String,
    /// The extra this requirement belongs to, if it is only installed with one.
    pub extra: Option<String>,
    /// `name @ <url>`: installed from that URL, not from the index.
    pub url: Option<String>,
    /// The version specifiers (`>=2.0,<3`), without parentheses or spaces; empty for any.
    pub specifier: String,
}

impl Requirement {
    pub fn parse(req: &str) -> Option<Self> {
        let req = req.trim();
        let end = req
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .unwrap_or(req.len());
        let name = normalize_name(&req[..end]);
        if name.is_empty() {
            return None;
        }
        let (spec, marker) = match req.split_once(';') {
            Some((s, m)) => (s, Some(m)),
            None => (req, None),
        };
        let url = spec
            .split_once('@')
            .map(|(_, u)| u.trim().to_string())
            .filter(|u| !u.is_empty());
        // `name [extras] (>=1.0, <2)`: what follows the name and extras, until any marker.
        let rest = spec.get(end..).unwrap_or("").trim_start();
        let rest = match rest.strip_prefix('[') {
            Some(r) => r.split_once(']').map_or("", |(_, after)| after),
            None => rest,
        };
        let rest = rest.trim();
        let specifier = if url.is_some() {
            String::new()
        } else {
            rest.trim_start_matches('(')
                .trim_end_matches(')')
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect()
        };
        let extra = marker.and_then(|m| {
            let i = m.find("extra")?;
            let rest = m[i + 5..].trim_start().strip_prefix("==")?.trim_start();
            let quote = rest.chars().next().filter(|c| *c == '"' || *c == '\'')?;
            let rest = &rest[1..];
            Some(rest[..rest.find(quote)?].to_string())
        });
        Some(Requirement {
            name,
            extra,
            url,
            specifier,
        })
    }
}

pub fn normalize_name(name: &str) -> String {
    let mut out = String::new();
    let mut sep = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            sep = true;
        } else {
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setuptools_namespace_pth() {
        // What setuptools writes for `google.cloud` (one line per namespace level).
        let real = "import sys, types, os;has_mfs = sys.version_info > (3, 5);p = os.path.join(sys._getframe(1).f_locals['sitedir'], *('google',));importlib = has_mfs and __import__('importlib.util');has_mfs and __import__('importlib.machinery');m = has_mfs and sys.modules.setdefault('google', importlib.util.module_from_spec(importlib.machinery.PathFinder.find_spec('google', [os.path.dirname(p)])));m = m or sys.modules.setdefault('google', types.ModuleType('google'));mp = (m or []) and m.__dict__.setdefault('__path__',[]);(p not in mp) and mp.append(p)\n\
                    import sys, types, os;has_mfs = sys.version_info > (3, 5);p = os.path.join(sys._getframe(1).f_locals['sitedir'], *('google', 'cloud'));importlib = has_mfs and __import__('importlib.util');has_mfs and __import__('importlib.machinery');m = has_mfs and sys.modules.setdefault('google.cloud', importlib.util.module_from_spec(importlib.machinery.PathFinder.find_spec('google.cloud', [os.path.dirname(p)])));m = m or sys.modules.setdefault('google.cloud', types.ModuleType('google.cloud'));mp = (m or []) and m.__dict__.setdefault('__path__',[]);(p not in mp) and mp.append(p);m and setattr(sys.modules['google'], 'cloud', m)\n";
        assert!(is_namespace_pth("g-1.0-py3.12-nspkg.pth", real));
        // Current form (no `has_mfs`), as in google-cloud-aiplatform 2.13.0.
        let current = "import sys, types, os;p = os.path.join(sys._getframe(1).f_locals['sitedir'], *('google',));importlib = __import__('importlib.util');__import__('importlib.machinery');m = sys.modules.setdefault('google', importlib.util.module_from_spec(importlib.machinery.PathFinder.find_spec('google', [os.path.dirname(p)])));m = m or sys.modules.setdefault('google', types.ModuleType('google'));mp = (m or []) and m.__dict__.setdefault('__path__',[]);(p not in mp) and mp.append(p)\n";
        assert!(is_namespace_pth("g-nspkg.pth", current));
        // Old form (setuptools < 31).
        let old = "import sys, types, os;p = os.path.join(sys._getframe(1).f_locals['sitedir'], *('zope',));ie = os.path.exists(os.path.join(p,'__init__.py'));m = not ie and sys.modules.setdefault('zope', types.ModuleType('zope'));mp = (m or []) and m.__dict__.setdefault('__path__',[]);(p not in mp) and mp.append(p)\n";
        assert!(is_namespace_pth("zope.interface-4.0-nspkg.pth", old));
        // Anything extra, a different import, or another name: not boilerplate.
        assert!(!is_namespace_pth(
            "g-nspkg.pth",
            &real.replace(
                "(p not in mp) and mp.append(p)\n",
                "(p not in mp) and mp.append(p);exec('x')\n"
            )
        ));
        assert!(!is_namespace_pth(
            "g-nspkg.pth",
            &real.replace("__import__('importlib.util')", "__import__('evil')")
        ));
        assert!(!is_namespace_pth("g.pth", real));
        assert!(!is_namespace_pth("g-nspkg.pth", ""));
    }

    fn tree(files: &[(&str, &str)]) -> FileTree {
        let mut t = FileTree::new();
        for (p, c) in files {
            t.insert(*p, c.as_bytes().to_vec());
        }
        t
    }

    #[test]
    fn requirements() {
        let r = Requirement::parse("Requests[socks] (>=2.0) ; extra == \"net\"").unwrap();
        assert_eq!(r.name, "requests");
        assert_eq!(r.extra.as_deref(), Some("net"));
        assert_eq!(r.url, None);
        assert_eq!(r.specifier, ">=2.0");
        let r = Requirement::parse("six>=1.5, <2 ; python_version < '3'").unwrap();
        assert_eq!(r.specifier, ">=1.5,<2");
        assert_eq!(Requirement::parse("idna").unwrap().specifier, "");
        let r = Requirement::parse("evil_pkg @ git+https://example.invalid/x.git").unwrap();
        assert_eq!(r.name, "evil-pkg");
        assert_eq!(r.url.as_deref(), Some("git+https://example.invalid/x.git"));
        assert_eq!(r.specifier, "");
        assert_eq!(normalize_name("Zope.Interface__x"), "zope-interface-x");
        assert!(Requirement::parse("; nothing").is_none());
    }

    #[test]
    fn wheel_entries() {
        let t = tree(&[
            (
                "pkg-1.0.dist-info/METADATA",
                "Metadata-Version: 2.1\nName: pkg\nVersion: 1.0\nRequires-Dist: requests>=2\nRequires-Dist: pytest; extra == 'test'\n\nbody\nRequires-Dist: not-a-header\n",
            ),
            ("pkg/__init__.py", "from . import core\n"),
            ("pkg/core.py", ""),
            ("single.py", ""),
            ("pkg-init.pth", "import pkg._hook\n"),
            ("paths.pth", "pkg/vendor\n"),
            ("pkg-1.0.data/purelib/sitecustomize.py", ""),
            ("ns/sub/__init__.py", ""),
            ("ns/sub/inner/__init__.py", ""),
            ("tests/test_x.py", ""),
        ]);
        let d = detect(&t).unwrap();
        assert_eq!(
            (d.name.as_str(), d.version.as_str(), d.kind),
            ("pkg", "1.0", Kind::Wheel)
        );
        assert_eq!(
            d.dependencies
                .iter()
                .map(|(n, (f, _))| format!("{n} {f}"))
                .collect::<Vec<_>>(),
            vec![
                "pytest Requires-Dist (extra \"test\")",
                "requests Requires-Dist"
            ]
        );
        assert_eq!(d.startup_pth, vec!["pkg-init.pth"]);
        let e = entry_tiers(&d, &t);
        let got: Vec<String> = e.iter().map(|(p, e)| format!("{p} {}", e.tier)).collect();
        assert_eq!(
            got,
            vec![
                "ns/sub/__init__.py T1",
                "pkg-1.0.data/purelib/sitecustomize.py T0",
                "pkg-init.pth T0",
                "pkg/__init__.py T1",
                "single.py T1",
            ]
        );
        assert_eq!(
            resolve_import("pkg/__init__.py", ".core", &d, &t),
            vec!["pkg/core.py"]
        );
        assert_eq!(
            resolve_import("pkg-init.pth", "pkg.core", &d, &t),
            vec!["pkg/__init__.py", "pkg/core.py"]
        );
        assert!(resolve_import("pkg/core.py", "os.path", &d, &t).is_empty());
    }

    #[test]
    fn sdist_entries() {
        let t = tree(&[
            (
                "PKG-INFO",
                "Metadata-Version: 1.2\nName: Pkg\nVersion: 2.0\n",
            ),
            ("setup.py", "from pkg.version import v\n"),
            (
                "pyproject.toml",
                "[build-system]\nrequires = [\"setuptools\", \"helper @ https://example.invalid/h.tgz\"]\nbuild-backend = \"backend:api\"\nbackend-path = [\"_build\"]\n[project]\ndependencies = [\"six\"]\n",
            ),
            ("_build/backend.py", ""),
            ("src/pkg/__init__.py", ""),
            ("src/pkg/version.py", ""),
            ("tests/__init__.py", ""),
            ("conftest.py", ""),
        ]);
        let d = detect(&t).unwrap();
        assert_eq!(d.kind, Kind::Sdist);
        assert_eq!(d.in_tree_backend.as_deref(), Some("_build/backend.py"));
        assert_eq!(
            d.dependencies
                .iter()
                .map(|(n, (f, _))| format!("{n} {f}"))
                .collect::<Vec<_>>(),
            vec![
                "helper build-system.requires",
                "setuptools build-system.requires",
                "six project.dependencies"
            ]
        );
        let got: Vec<String> = entry_tiers(&d, &t)
            .iter()
            .map(|(p, e)| format!("{p} {}", e.tier))
            .collect();
        assert_eq!(
            got,
            vec![
                "_build/backend.py T0",
                "setup.py T0",
                "src/pkg/__init__.py T1"
            ]
        );
        assert_eq!(
            resolve_import("setup.py", "pkg.version", &d, &t),
            vec!["src/pkg/__init__.py", "src/pkg/version.py"]
        );
    }

    #[test]
    fn not_a_python_package() {
        assert!(detect(&tree(&[("package.json", "{}")])).is_err());
    }
}
