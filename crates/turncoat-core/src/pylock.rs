//! Python lockfiles: `uv.lock`, `poetry.lock`, and `requirements.txt` pinned with hashes
//! (`pip-compile --generate-hashes`, `uv pip compile`).
//!
//! Each gives, per installed package, its version, where it comes from, and the sha256 digests
//! of the files the installer may accept. `uv.lock` and `poetry.lock` name each file;
//! `requirements.txt` only lists digests.

use std::collections::BTreeMap;

use toml::{Table, Value};

use crate::Error;
use crate::lockfile::{LockEntry, MAX_LOCKFILE_BYTES};
use crate::pypi::normalize_name;

/// PyPI's simple index, as `uv.lock` records it.
const PYPI_SIMPLE: &[&str] = &["https://pypi.org/simple", "https://pypi.org/simple/"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Uv,
    Poetry,
    Requirements,
}

impl Format {
    pub fn label(self) -> &'static str {
        match self {
            Format::Uv => "uv.lock",
            Format::Poetry => "poetry.lock",
            Format::Requirements => "requirements file",
        }
    }
}

/// One installed package, as a Python lockfile records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PyLockEntry {
    /// Normalized (PEP 503).
    pub name: String,
    /// As written in the lockfile.
    pub written: String,
    pub version: String,
    /// Where it comes from when not PyPI: a git repository, a URL, a local path, or another
    /// index.
    pub source: Option<String>,
    /// sha256 digests (lowercase hex) the lockfile accepts, with the file name when the
    /// lockfile records it.
    pub hashes: Vec<(Option<String>, String)>,
    /// Installed only for development (poetry's `category = "dev"`).
    pub dev: bool,
}

impl PyLockEntry {
    /// As a generic lock entry, to pair versions with [`crate::lockfile::changes`]. Contents
    /// are compared separately ([`hash_conflict`]).
    pub fn as_lock_entry(&self) -> LockEntry {
        LockEntry {
            path: self.written.clone(),
            name: self.name.clone(),
            alias: self.written.clone(),
            version: self.version.clone(),
            resolved: self.source.clone(),
            integrity: None,
            dev: self.dev,
        }
    }
}

/// Read a Python lockfile, recognized by its contents.
pub fn parse(bytes: &[u8]) -> Result<(Format, Vec<PyLockEntry>), Error> {
    if bytes.len() > MAX_LOCKFILE_BYTES {
        return Err(Error::LimitExceeded(format!(
            "lockfile is larger than {MAX_LOCKFILE_BYTES} bytes"
        )));
    }
    let text = String::from_utf8_lossy(bytes);
    if let Ok(doc) = toml::from_str::<Table>(&text)
        && doc.get("package").is_some_and(Value::is_array)
    {
        return if doc
            .get("metadata")
            .and_then(Value::as_table)
            .is_some_and(|m| m.contains_key("content-hash") || m.contains_key("lock-version"))
        {
            Ok((Format::Poetry, parse_poetry(&doc)))
        } else {
            Ok((Format::Uv, parse_uv(&doc)))
        };
    }
    let entries = parse_requirements(&text);
    if entries.is_empty() && !text.trim().is_empty() && text.contains("[[package]]") {
        return Err(Error::BadManifest(
            "looks like a TOML lockfile but does not parse".into(),
        ));
    }
    Ok((Format::Requirements, entries))
}

fn str_of<'a>(t: &'a Table, key: &str) -> Option<&'a str> {
    t.get(key).and_then(Value::as_str)
}

/// `sha256:<hex>` -> `<hex>`; other algorithms are dropped (PyPI publishes sha256).
fn sha256(hash: &str) -> Option<String> {
    let (alg, hex) = hash.split_once(':')?;
    (alg.eq_ignore_ascii_case("sha256")
        && hex.len() == 64
        && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    .then(|| hex.to_ascii_lowercase())
}

/// The last path segment of a URL, without query or fragment.
fn file_name(url: &str) -> Option<String> {
    let path = url.split(['?', '#']).next()?;
    let name = path.rsplit('/').next()?;
    (!name.is_empty()).then(|| name.to_string())
}

fn parse_uv(doc: &Table) -> Vec<PyLockEntry> {
    let mut out = Vec::new();
    for pkg in doc
        .get("package")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_table)
    {
        let (Some(written), Some(version)) = (str_of(pkg, "name"), str_of(pkg, "version")) else {
            continue;
        };
        let source = pkg.get("source").and_then(Value::as_table);
        // The project itself and workspace members are not installed from anywhere.
        if source.is_some_and(|s| {
            s.contains_key("editable") || s.contains_key("virtual") || s.contains_key("directory")
        }) {
            continue;
        }
        let source = source.and_then(|s| {
            if let Some(registry) = str_of(s, "registry") {
                return (!PYPI_SIMPLE.contains(&registry)).then(|| registry.to_string());
            }
            ["git", "url", "path"]
                .iter()
                .find_map(|k| str_of(s, k).map(|v| format!("{k}: {v}")))
        });
        let mut hashes = Vec::new();
        let mut file = |f: &Table| {
            if let Some(h) = str_of(f, "hash").and_then(sha256) {
                hashes.push((str_of(f, "url").and_then(file_name), h));
            }
        };
        if let Some(sdist) = pkg.get("sdist").and_then(Value::as_table) {
            file(sdist);
        }
        for wheel in pkg
            .get("wheels")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_table)
        {
            file(wheel);
        }
        out.push(PyLockEntry {
            name: normalize_name(written),
            written: written.to_string(),
            version: version.to_string(),
            source,
            hashes,
            dev: false,
        });
    }
    out
}

fn parse_poetry(doc: &Table) -> Vec<PyLockEntry> {
    // Lock format 1.x kept file hashes in `[metadata.files]`, by package name.
    let legacy_files = doc
        .get("metadata")
        .and_then(Value::as_table)
        .and_then(|m| m.get("files"))
        .and_then(Value::as_table);
    let mut out = Vec::new();
    for pkg in doc
        .get("package")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_table)
    {
        let (Some(written), Some(version)) = (str_of(pkg, "name"), str_of(pkg, "version")) else {
            continue;
        };
        let source = pkg.get("source").and_then(Value::as_table).and_then(|s| {
            let kind = str_of(s, "type").unwrap_or("source");
            let url = str_of(s, "url").unwrap_or("");
            // A secondary index that mirrors PyPI under the name `pypi` still counts as PyPI.
            if kind == "legacy" && str_of(s, "reference") == Some("pypi") {
                return None;
            }
            Some(format!("{kind}: {url}"))
        });
        let files = pkg.get("files").and_then(Value::as_array).or_else(|| {
            legacy_files
                .and_then(|f| f.get(written))
                .and_then(Value::as_array)
        });
        let hashes = files
            .into_iter()
            .flatten()
            .filter_map(Value::as_table)
            .filter_map(|f| {
                let h = str_of(f, "hash").and_then(sha256)?;
                Some((str_of(f, "file").map(str::to_string), h))
            })
            .collect();
        out.push(PyLockEntry {
            name: normalize_name(written),
            written: written.to_string(),
            version: version.to_string(),
            source,
            hashes,
            dev: str_of(pkg, "category") == Some("dev"),
        });
    }
    out
}

/// `name==1.0 --hash=sha256:...` lines, joined across `\` continuations. Lines that pin
/// nothing (`name>=1`), options (`--index-url`, `-r other.txt`) and comments are skipped;
/// editable installs, direct URLs and VCS requirements are kept with their source.
fn parse_requirements(text: &str) -> Vec<PyLockEntry> {
    let mut logical = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        // A comment starts at `#` after whitespace (or at the line start), not inside a URL
        // fragment (`#egg=`).
        let line = match line
            .find(" #")
            .or_else(|| line.starts_with('#').then_some(0))
        {
            Some(i) => &line[..i],
            None => line,
        };
        let trimmed = line.trim_end();
        match trimmed.strip_suffix('\\') {
            Some(rest) => {
                current.push_str(rest);
                current.push(' ');
            }
            None => {
                current.push_str(trimmed);
                logical.push(std::mem::take(&mut current));
            }
        }
    }
    logical.push(current);

    let mut out: BTreeMap<(String, String), PyLockEntry> = BTreeMap::new();
    for line in logical {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut hashes = Vec::new();
        let mut words = Vec::new();
        for word in line.split_whitespace() {
            match word.strip_prefix("--hash=") {
                Some(h) => hashes.extend(sha256(h).map(|h| (None, h))),
                None => words.push(word),
            }
        }
        let spec = words.join(" ");
        let (written, version, source) = if let Some(rest) = spec
            .strip_prefix("-e ")
            .or_else(|| spec.strip_prefix("--editable "))
        {
            let name = rest
                .split("#egg=")
                .nth(1)
                .map(|n| n.split(['&', ' ']).next().unwrap_or(n).to_string())
                .unwrap_or_else(|| rest.trim().to_string());
            (
                name,
                String::new(),
                Some(format!("editable: {}", rest.trim())),
            )
        } else if spec.starts_with('-') {
            continue;
        } else {
            // The requirement, without its environment marker.
            let req = spec.split(';').next().unwrap_or(&spec).trim();
            if let Some((name, url)) = req.split_once('@')
                && url.contains("://")
            {
                let name = name.split('[').next().unwrap_or(name).trim().to_string();
                (name, String::new(), Some(format!("url: {}", url.trim())))
            } else if let Some((name, version)) = req.split_once("==") {
                let name = name.split('[').next().unwrap_or(name).trim().to_string();
                let version = version.split([' ', ',']).next().unwrap_or("").trim();
                if version.is_empty() || version.contains('*') {
                    continue;
                }
                (name, version.to_string(), None)
            } else {
                continue;
            }
        };
        if !crate::pypi_index::valid_name(&written) {
            continue;
        }
        let name = normalize_name(&written);
        // The same pin repeated under different markers: one entry, every digest.
        out.entry((name.clone(), version.clone()))
            .and_modify(|e| e.hashes.extend(hashes.iter().cloned()))
            .or_insert(PyLockEntry {
                name,
                written,
                version,
                source,
                hashes,
                dev: false,
            });
    }
    out.into_values().collect()
}

/// True when two lockfile records of the same version expect different contents: a file named
/// on both sides with different digests or, where files aren't named, no digest in common.
/// More digests on one side is not a conflict: wheels for new platforms get added to a release.
pub fn hash_conflict(a: &[(Option<String>, String)], b: &[(Option<String>, String)]) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let named = |h: &[(Option<String>, String)]| -> BTreeMap<String, String> {
        h.iter()
            .filter_map(|(f, d)| f.clone().map(|f| (f, d.clone())))
            .collect()
    };
    let (na, nb) = (named(a), named(b));
    if na
        .iter()
        .any(|(f, d)| nb.get(f).is_some_and(|other| other != d))
    {
        return true;
    }
    if na.len() == a.len() && nb.len() == b.len() {
        return false;
    }
    !a.iter().any(|(_, d)| b.iter().any(|(_, other)| other == d))
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const H3: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn summary(entries: &[PyLockEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|e| {
                format!(
                    "{} {} {} {} {}",
                    e.name,
                    e.version,
                    e.source.as_deref().unwrap_or("pypi"),
                    e.hashes
                        .iter()
                        .map(|(f, h)| format!("{}={}", f.as_deref().unwrap_or("?"), &h[..1]))
                        .collect::<Vec<_>>()
                        .join(","),
                    if e.dev { "dev" } else { "-" }
                )
            })
            .collect()
    }

    #[test]
    fn uv_lock() {
        let text = format!(
            r#"version = 1
requires-python = ">=3.12"

[[package]]
name = "app"
version = "0.1.0"
source = {{ editable = "." }}

[[package]]
name = "Anyio"
version = "4.4.0"
source = {{ registry = "https://pypi.org/simple" }}
sdist = {{ url = "https://files.pythonhosted.org/packages/ab/anyio-4.4.0.tar.gz", hash = "sha256:{H1}", size = 1 }}
wheels = [
    {{ url = "https://files.pythonhosted.org/packages/cd/anyio-4.4.0-py3-none-any.whl", hash = "sha256:{H2}", size = 2 }},
]

[[package]]
name = "torch"
version = "2.4.0+cpu"
source = {{ registry = "https://download.pytorch.org/whl/cpu" }}

[[package]]
name = "tool"
version = "0.0.1"
source = {{ git = "https://github.com/o/tool?rev=main#abc123" }}
"#
        );
        let (format, entries) = parse(text.as_bytes()).unwrap();
        assert_eq!(format, Format::Uv);
        assert_eq!(
            summary(&entries),
            [
                "anyio 4.4.0 pypi anyio-4.4.0.tar.gz=1,anyio-4.4.0-py3-none-any.whl=2 -",
                "torch 2.4.0+cpu https://download.pytorch.org/whl/cpu  -",
                "tool 0.0.1 git: https://github.com/o/tool?rev=main#abc123  -",
            ]
        );
    }

    #[test]
    fn poetry_lock() {
        let text = format!(
            r#"[[package]]
name = "requests"
version = "2.32.3"
description = "HTTP"
optional = false
python-versions = ">=3.8"
files = [
    {{file = "requests-2.32.3-py3-none-any.whl", hash = "sha256:{H1}"}},
]

[[package]]
name = "pytest"
version = "6.0.0"
category = "dev"
optional = false
python-versions = "*"

[[package]]
name = "internal"
version = "1.0"
optional = false
python-versions = "*"

[package.source]
type = "legacy"
url = "https://pkgs.example.invalid/simple"
reference = "corp"

[metadata]
lock-version = "1.1"
content-hash = "x"

[metadata.files]
pytest = [
    {{file = "pytest-6.0.0.tar.gz", hash = "sha256:{H2}"}},
]
"#
        );
        let (format, entries) = parse(text.as_bytes()).unwrap();
        assert_eq!(format, Format::Poetry);
        assert_eq!(
            summary(&entries),
            [
                "requests 2.32.3 pypi requests-2.32.3-py3-none-any.whl=1 -",
                "pytest 6.0.0 pypi pytest-6.0.0.tar.gz=2 dev",
                "internal 1.0 legacy: https://pkgs.example.invalid/simple  -",
            ]
        );
    }

    #[test]
    fn requirements_with_hashes() {
        let text = format!(
            "# generated by pip-compile\n\
             --index-url https://pypi.org/simple\n\
             Charset_Normalizer==3.3.2 \\\n    --hash=sha256:{H1} \\\n    --hash=sha256:{H2}\n    # via requests\n\
             idna[all]==3.7 ; python_version >= \"3.8\" --hash=sha256:{H3}\n\
             -e git+https://github.com/o/r.git@abc#egg=local_pkg\n\
             direct @ https://example.invalid/direct-1.0.tar.gz\n\
             loose>=1.0 ; python_version == \"3.8\"\n\
             -e .\n\
             -r other.txt\n"
        );
        let (format, entries) = parse(text.as_bytes()).unwrap();
        assert_eq!(format, Format::Requirements);
        assert_eq!(
            summary(&entries),
            [
                "charset-normalizer 3.3.2 pypi ?=1,?=2 -",
                "direct  url: https://example.invalid/direct-1.0.tar.gz  -",
                "idna 3.7 pypi ?=3 -",
                "local-pkg  editable: git+https://github.com/o/r.git@abc#egg=local_pkg  -",
            ]
        );
    }

    #[test]
    fn conflicts() {
        let named = |f: &str, h: &str| (Some(f.to_string()), h.to_string());
        let bare = |h: &str| (None, h.to_string());
        // A file named on both sides with another digest.
        assert!(hash_conflict(&[named("a.whl", H1)], &[named("a.whl", H2)]));
        // New files only: not a conflict.
        assert!(!hash_conflict(
            &[named("a.whl", H1)],
            &[named("a.whl", H1), named("b.whl", H2)]
        ));
        assert!(!hash_conflict(&[named("a.whl", H1)], &[named("b.whl", H2)]));
        // Unnamed digests: a conflict only when none agree.
        assert!(!hash_conflict(&[bare(H1), bare(H2)], &[bare(H2), bare(H3)]));
        assert!(hash_conflict(&[bare(H1)], &[bare(H2), bare(H3)]));
        assert!(!hash_conflict(&[], &[bare(H1)]));
    }
}
