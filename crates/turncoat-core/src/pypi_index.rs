//! PyPI's JSON API: release files and their sha256 digests, with an on-disk cache.
//!
//! `https://pypi.org/pypi/<name>/<version>/json` lists one release's files; `/pypi/<name>/json`
//! lists every release. Downloads come from the URLs those give and are checked against the
//! sha256 PyPI recorded at upload.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;

use pep440_rs::{Version, VersionSpecifiers};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::Error;
use crate::fetch::{Spec, http_agent, http_get, write_atomic};
use crate::pypi::{Kind, normalize_name};

pub const DEFAULT_INDEX: &str = "https://pypi.org";
const MAX_META_BYTES: u64 = 64 << 20;
const MAX_FILE_BYTES: u64 = 256 << 20;

#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseFile {
    pub filename: String,
    pub url: String,
    #[serde(default)]
    pub packagetype: String,
    #[serde(default)]
    pub digests: Digests,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub yanked: bool,
    #[serde(default)]
    pub upload_time_iso_8601: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Digests {
    pub sha256: Option<String>,
}

impl ReleaseFile {
    pub fn kind(&self) -> Option<Kind> {
        let f = self.filename.to_ascii_lowercase();
        if f.ends_with(".whl") {
            Some(Kind::Wheel)
        } else if self.packagetype == "sdist" && (f.ends_with(".tar.gz") || f.ends_with(".zip")) {
            Some(Kind::Sdist)
        } else {
            None
        }
    }

    /// A wheel that installs on any platform (`-none-any.whl`).
    pub fn is_pure_wheel(&self) -> bool {
        self.filename
            .to_ascii_lowercase()
            .ends_with("-none-any.whl")
    }
}

/// One release: its files.
#[derive(Debug, Clone)]
pub struct Release {
    pub name: String,
    pub version: String,
    pub files: Vec<ReleaseFile>,
}

impl Release {
    /// What pip most likely installs, as turncoat compares it: a pure wheel, else the sdist,
    /// else a platform wheel (manylinux x86_64 first, for a stable choice).
    pub fn best(&self) -> Option<&ReleaseFile> {
        self.pure_wheel()
            .or_else(|| self.sdist())
            .or_else(|| self.platform_wheel())
    }

    pub fn pure_wheel(&self) -> Option<&ReleaseFile> {
        self.files.iter().find(|f| f.is_pure_wheel())
    }

    pub fn sdist(&self) -> Option<&ReleaseFile> {
        let mut sdists: Vec<&ReleaseFile> = self
            .files
            .iter()
            .filter(|f| f.kind() == Some(Kind::Sdist))
            .collect();
        sdists.sort_by_key(|f| !f.filename.ends_with(".tar.gz"));
        sdists.into_iter().next()
    }

    pub fn platform_wheel(&self) -> Option<&ReleaseFile> {
        let mut wheels: Vec<&ReleaseFile> = self
            .files
            .iter()
            .filter(|f| f.kind() == Some(Kind::Wheel))
            .collect();
        wheels.sort_by_key(|f| {
            let n = f.filename.as_str();
            (
                !(n.contains("manylinux") && n.contains("x86_64")),
                std::cmp::Reverse(n.to_string()),
            )
        });
        wheels.into_iter().next()
    }

    pub fn has_wheel(&self) -> bool {
        self.files.iter().any(|f| f.kind() == Some(Kind::Wheel))
    }

    /// The file of this kind turncoat compares: a pure wheel before a platform wheel.
    pub fn of_kind(&self, kind: Kind) -> Option<&ReleaseFile> {
        match kind {
            Kind::Wheel => self.pure_wheel().or_else(|| self.platform_wheel()),
            Kind::Sdist => self.sdist(),
        }
    }
}

impl Release {
    /// The day its first file was uploaded, in days since 1970-01-01.
    pub fn upload_day(&self) -> Option<i64> {
        first_day(&self.files)
    }

    /// The file pip most likely installs from this release: a wheel (pure, else for the
    /// most common platform), else the sdist, which pip builds.
    pub fn installed(&self) -> Option<&ReleaseFile> {
        self.pure_wheel()
            .or_else(|| self.platform_wheel())
            .or_else(|| self.sdist())
    }
}

/// The files to compare for two releases: the same kind for both when possible, so packaging
/// differences don't show up as code changes.
pub fn choose<'a>(
    old: &'a Release,
    new: &'a Release,
) -> (Option<&'a ReleaseFile>, Option<&'a ReleaseFile>) {
    if let (Some(o), Some(n)) = (old.pure_wheel(), new.pure_wheel()) {
        return (Some(o), Some(n));
    }
    if let (Some(o), Some(n)) = (old.sdist(), new.sdist()) {
        return (Some(o), Some(n));
    }
    (old.best(), new.best())
}

/// Every release of a project, by version.
#[derive(Debug, Clone, Default)]
pub struct Project {
    pub name: String,
    pub releases: BTreeMap<String, Vec<ReleaseFile>>,
}

/// Days since 1970-01-01 of an ISO 8601 time (`2024-03-01T12:34:56.789Z`).
pub fn iso_day(s: &str) -> Option<i64> {
    let date = s.get(..10)?;
    let mut parts = date.split('-');
    let (y, m, d): (i64, i64, i64) = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Howard Hinnant's days_from_civil.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn first_day(files: &[ReleaseFile]) -> Option<i64> {
    files
        .iter()
        .filter_map(|f| f.upload_time_iso_8601.as_deref().and_then(iso_day))
        .min()
}

impl Project {
    /// The day the project's first file was uploaded, in days since 1970-01-01.
    pub fn first_upload_day(&self) -> Option<i64> {
        self.releases.values().filter_map(|f| first_day(f)).min()
    }

    /// The release pip would install for `specifier` (PEP 440, `>=2,<3`; empty for any): the
    /// highest matching version with files that aren't yanked. Pre-releases count only when the
    /// specifier names one or no final release matches; yanked releases only when nothing else
    /// does (an exact pin). `Err` if the specifier doesn't parse.
    pub fn resolve(&self, specifier: &str) -> Result<Option<Release>, String> {
        let specs = VersionSpecifiers::from_str(specifier).map_err(|e| e.to_string())?;
        let pick = |allow_yanked: bool| {
            let matching: Vec<(Version, &String)> = self
                .releases
                .iter()
                .filter(|(_, files)| {
                    files
                        .iter()
                        .any(|f| f.kind().is_some() && (allow_yanked || !f.yanked))
                })
                .filter_map(|(raw, _)| Version::from_str(raw).ok().map(|v| (v, raw)))
                .filter(|(v, _)| specs.contains(v))
                .collect();
            let allow_pre = specs.iter().any(|s| s.any_prerelease())
                || matching.iter().all(|(v, _)| v.any_prerelease());
            matching
                .into_iter()
                .filter(|(v, _)| allow_pre || !v.any_prerelease())
                .max_by(|a, b| a.0.cmp(&b.0))
                .map(|(_, raw)| raw.clone())
        };
        let Some(version) = pick(false).or_else(|| pick(true)) else {
            return Ok(None);
        };
        let files = &self.releases[&version];
        let unyanked: Vec<ReleaseFile> = files.iter().filter(|f| !f.yanked).cloned().collect();
        Ok(Some(Release {
            name: self.name.clone(),
            version,
            files: if unyanked.is_empty() {
                files.clone()
            } else {
                unyanked
            },
        }))
    }
}

/// Who published a file, as its PEP 740 attestation says: a trusted publisher, which is a CI
/// identity (a GitHub or GitLab workflow, a Google Cloud service account), not an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publisher {
    /// `GitHub`, `GitLab`, `Google Cloud`, ...
    pub kind: String,
    /// The repository, or the service account.
    pub identity: String,
    /// The workflow file, if any.
    pub workflow: String,
    /// The CI environment, if any.
    pub environment: String,
}

impl std::fmt::Display for Publisher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} `{}`", self.kind, self.identity)?;
        if !self.workflow.is_empty() {
            write!(f, ", workflow `{}`", self.workflow)?;
        }
        if !self.environment.is_empty() {
            write!(f, ", environment `{}`", self.environment)?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct ProvenanceJson {
    #[serde(default)]
    attestation_bundles: Vec<Bundle>,
}

#[derive(Deserialize)]
struct Bundle {
    #[serde(default)]
    publisher: serde_json::Map<String, serde_json::Value>,
}

fn publisher_of(p: &serde_json::Map<String, serde_json::Value>) -> Option<Publisher> {
    let text = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| p.get(*k).and_then(|v| v.as_str()))
            .unwrap_or("")
            .to_string()
    };
    let kind = text(&["kind"]);
    (!kind.is_empty()).then(|| Publisher {
        kind,
        identity: text(&["repository", "project", "email"]),
        workflow: text(&["workflow", "workflow_filepath"]),
        environment: text(&["environment"]),
    })
}

#[derive(Deserialize)]
struct ReleaseJson {
    info: Info,
    #[serde(default)]
    urls: Vec<ReleaseFile>,
}

#[derive(Deserialize)]
struct ProjectJson {
    info: Info,
    #[serde(default)]
    releases: BTreeMap<String, Vec<ReleaseFile>>,
}

#[derive(Deserialize)]
struct Info {
    name: String,
    version: String,
}

/// PyPI names: letters, digits, `-_.`, starting and ending with a letter or digit.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.ends_with(|c: char| c.is_ascii_alphanumeric())
}

/// PEP 440 versions, loosely: what may appear in a URL path segment.
pub fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '!'))
}

/// A PyPI release, and optionally which kind of file to compare (`#wheel`, `#sdist`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PypiSpec {
    pub spec: Spec,
    pub kind: Option<Kind>,
}

impl std::fmt::Display for PypiSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            Some(k) => write!(f, "{}#{}", self.spec, k.label()),
            None => write!(f, "{}", self.spec),
        }
    }
}

fn split_kind(s: &str) -> Result<(&str, Option<Kind>), Error> {
    match s.rsplit_once('#') {
        Some((rest, "wheel")) => Ok((rest, Some(Kind::Wheel))),
        Some((rest, "sdist")) => Ok((rest, Some(Kind::Sdist))),
        Some((_, other)) => Err(Error::BadSpec(format!(
            "unknown file kind `#{other}` (use #wheel or #sdist)"
        ))),
        None => Ok((s, None)),
    }
}

/// `name@version`, optionally `#wheel` or `#sdist`.
pub fn parse_spec(s: &str) -> Result<PypiSpec, Error> {
    let bad = || Error::BadSpec(format!("expected name@version, got `{s}`"));
    let (s, kind) = split_kind(s)?;
    let (name, version) = s.rsplit_once('@').ok_or_else(bad)?;
    if !valid_name(name) || !valid_version(version) {
        return Err(bad());
    }
    Ok(PypiSpec {
        spec: Spec {
            name: name.to_string(),
            version: version.to_string(),
        },
        kind,
    })
}

/// `name@old..new`, optionally `#wheel` or `#sdist` for both.
pub fn parse_range(s: &str) -> Result<(PypiSpec, PypiSpec), Error> {
    let bad = || Error::BadSpec(format!("expected name@old..new, got `{s}`"));
    let (s, kind) = split_kind(s)?;
    let (left, new_version) = s.split_once("..").ok_or_else(bad)?;
    let old = parse_spec(left)?;
    if !valid_version(new_version) {
        return Err(bad());
    }
    let new = PypiSpec {
        spec: Spec {
            name: old.spec.name.clone(),
            version: new_version.to_string(),
        },
        kind,
    };
    Ok((PypiSpec { kind, ..old }, new))
}

pub struct Index {
    base: String,
    cache: Option<PathBuf>,
    offline: bool,
    agent: ureq::Agent,
}

impl Index {
    pub fn new(cache: Option<PathBuf>, offline: bool) -> Self {
        let base = std::env::var("TURNCOAT_PYPI_URL")
            .unwrap_or_else(|_| DEFAULT_INDEX.to_string())
            .trim_end_matches('/')
            .to_string();
        Self {
            base,
            cache,
            offline,
            agent: http_agent(),
        }
    }

    fn cache_path(&self, parts: &[&str]) -> Option<PathBuf> {
        self.cache.as_ref().map(|c| {
            let mut p = c.join("pypi");
            for part in parts {
                p.push(part);
            }
            p
        })
    }

    fn json(
        &self,
        url: &str,
        cache: Option<PathBuf>,
        fresh: bool,
        what: &str,
    ) -> Result<Vec<u8>, Error> {
        if (!fresh || self.offline)
            && let Some(b) = cache.as_deref().and_then(|p| fs::read(p).ok())
        {
            return Ok(b);
        }
        if self.offline {
            return Err(Error::NotCached(what.to_string()));
        }
        let b =
            http_get(&self.agent, url, MAX_META_BYTES, Some("application/json")).map_err(|e| {
                match e {
                    Error::Network(m) if m.contains("404") => {
                        Error::BadSpec(format!("{what} is not on PyPI"))
                    }
                    other => other,
                }
            })?;
        if let Some(path) = &cache {
            write_atomic(path, &b);
        }
        Ok(b)
    }

    /// One release's files. Cached: a release's files never change (only their `yanked` flag).
    pub fn release(&self, spec: &Spec) -> Result<Release, Error> {
        let name = normalize_name(&spec.name);
        if !valid_name(&spec.name) || !valid_version(&spec.version) {
            return Err(Error::BadSpec(format!("invalid PyPI spec `{spec}`")));
        }
        let url = format!("{}/pypi/{name}/{}/json", self.base, spec.version);
        let cache = self.cache_path(&["release", &name, &format!("{}.json", spec.version)]);
        let bytes = self.json(&url, cache, false, &format!("{name} {}", spec.version))?;
        let json: ReleaseJson = serde_json::from_slice(&bytes)
            .map_err(|e| Error::BadManifest(format!("PyPI metadata for {spec}: {e}")))?;
        if normalize_name(&json.info.name) != name {
            return Err(Error::BadManifest(format!(
                "asked for {spec}, PyPI answered {} {}",
                json.info.name, json.info.version
            )));
        }
        Ok(Release {
            name: json.info.name,
            version: spec.version.clone(),
            files: json.urls,
        })
    }

    /// Every release of a project. Online it is always fetched fresh; offline the cached copy.
    pub fn project(&self, name: &str) -> Result<Project, Error> {
        if !valid_name(name) {
            return Err(Error::BadSpec(format!("invalid PyPI name `{name}`")));
        }
        let norm = normalize_name(name);
        let url = format!("{}/pypi/{norm}/json", self.base);
        let cache = self.cache_path(&["projects", &format!("{norm}.json")]);
        let bytes = self.json(&url, cache, true, &format!("the release list of {name}"))?;
        let json: ProjectJson = serde_json::from_slice(&bytes)
            .map_err(|e| Error::BadManifest(format!("PyPI release list for {name}: {e}")))?;
        let _ = json.info.version;
        Ok(Project {
            name: json.info.name,
            releases: json.releases,
        })
    }

    /// The trusted publisher that attested `file` (PEP 740), as PyPI's integrity API reports
    /// it after verifying the attestation at upload; `None` if the file has no attestation.
    /// Cached: attestations are uploaded with their file and never change.
    pub fn provenance(
        &self,
        release: &Release,
        file: &ReleaseFile,
    ) -> Result<Option<Publisher>, Error> {
        let name = normalize_name(&release.name);
        let safe = |s: &str| {
            !s.is_empty()
                && !s.starts_with('.')
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '!'))
        };
        if !safe(&release.version) || !safe(&file.filename) {
            return Err(Error::BadSpec(format!(
                "unexpected file name `{}`",
                file.filename
            )));
        }
        let url = format!(
            "{}/integrity/{name}/{}/{}/provenance",
            self.base, release.version, file.filename
        );
        let cache = self.cache_path(&[
            "provenance",
            &name,
            &release.version,
            &format!("{}.json", file.filename),
        ]);
        let what = format!("an attestation for {}", file.filename);
        let bytes = match self.json(&url, cache.clone(), false, &what) {
            Ok(b) => b,
            // No attestation: remember that, so offline runs know it too.
            Err(Error::BadSpec(m)) if m.ends_with("is not on PyPI") => {
                if let Some(path) = &cache {
                    write_atomic(path, b"{}");
                }
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let json: ProvenanceJson = serde_json::from_slice(&bytes).map_err(|e| {
            Error::BadManifest(format!("PyPI provenance for {}: {e}", file.filename))
        })?;
        Ok(json
            .attestation_bundles
            .iter()
            .find_map(|b| publisher_of(&b.publisher)))
    }

    /// The verified bytes of a release file.
    pub fn download(&self, file: &ReleaseFile) -> Result<Vec<u8>, Error> {
        let expected = file
            .digests
            .sha256
            .as_deref()
            .map(str::to_ascii_lowercase)
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| {
                Error::Integrity(format!("PyPI gave no sha256 for {}", file.filename))
            })?;
        let verify = |bytes: &[u8]| {
            let actual: String = Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if actual == expected {
                Ok(())
            } else {
                Err(Error::Integrity(format!(
                    "{}: sha256 mismatch",
                    file.filename
                )))
            }
        };
        let cache = self.cache_path(&["files", &format!("{expected}.bin")]);
        if let Some(bytes) = cache.as_deref().and_then(|p| fs::read(p).ok())
            && verify(&bytes).is_ok()
        {
            return Ok(bytes);
        }
        if self.offline {
            return Err(Error::NotCached(file.filename.clone()));
        }
        if !file.url.starts_with("https://") {
            return Err(Error::BadSpec(format!(
                "{}: refusing a non-https download URL",
                file.filename
            )));
        }
        if file.size > MAX_FILE_BYTES {
            return Err(Error::LimitExceeded(format!(
                "{} is {} MiB, over the {} MiB download limit",
                file.filename,
                file.size >> 20,
                MAX_FILE_BYTES >> 20
            )));
        }
        let bytes = http_get(&self.agent, &file.url, MAX_FILE_BYTES, None)?;
        verify(&bytes)?;
        if let Some(path) = &cache {
            write_atomic(path, &bytes);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, kind: &str) -> ReleaseFile {
        ReleaseFile {
            filename: name.into(),
            url: String::new(),
            packagetype: kind.into(),
            digests: Digests::default(),
            size: 0,
            yanked: false,
            upload_time_iso_8601: None,
        }
    }

    fn release(files: &[(&str, &str)]) -> Release {
        Release {
            name: "x".into(),
            version: "1".into(),
            files: files.iter().map(|(n, k)| file(n, k)).collect(),
        }
    }

    #[test]
    fn artifact_choice() {
        let pure = release(&[
            ("x-1.tar.gz", "sdist"),
            ("x-1-py3-none-any.whl", "bdist_wheel"),
        ]);
        let sdist_only = release(&[("x-2.tar.gz", "sdist")]);
        let native = release(&[
            ("x-3-cp312-cp312-win_amd64.whl", "bdist_wheel"),
            ("x-3-cp312-cp312-manylinux_2_17_x86_64.whl", "bdist_wheel"),
            ("x-3-cp311-cp311-manylinux_2_17_x86_64.whl", "bdist_wheel"),
        ]);
        assert_eq!(pure.best().unwrap().filename, "x-1-py3-none-any.whl");
        let (o, n) = choose(&pure, &sdist_only);
        assert_eq!(
            (o.unwrap().filename.as_str(), n.unwrap().filename.as_str()),
            ("x-1.tar.gz", "x-2.tar.gz")
        );
        assert_eq!(
            native.best().unwrap().filename,
            "x-3-cp312-cp312-manylinux_2_17_x86_64.whl"
        );
        assert!(!sdist_only.has_wheel());
    }

    #[test]
    fn resolves_like_pip() {
        let wheel = |v: &str, yanked: bool| ReleaseFile {
            yanked,
            ..file(&format!("x-{v}-py3-none-any.whl"), "bdist_wheel")
        };
        let mut p = Project {
            name: "x".into(),
            releases: BTreeMap::new(),
        };
        for (v, yanked) in [
            ("1.0", false),
            ("1.10", false),
            ("1.9", false),
            ("2.0", true),
            ("2.1rc1", false),
            ("3.0.dev0", false),
        ] {
            p.releases.insert(v.into(), vec![wheel(v, yanked)]);
        }
        p.releases.insert("4.0".into(), Vec::new());
        p.releases
            .insert("not-a-version".into(), vec![wheel("9", false)]);
        let got = |spec: &str| p.resolve(spec).unwrap().map(|r| r.version);
        // Highest by PEP 440, not as text; no yanked, empty or pre-release versions.
        assert_eq!(got("").as_deref(), Some("1.10"));
        assert_eq!(got(">=1.0,<1.10").as_deref(), Some("1.9"));
        assert_eq!(got("~=1.9").as_deref(), Some("1.10"));
        // An exact pin to a yanked release still gets it; a pre-release when asked for or
        // when nothing else matches.
        assert_eq!(got("==2.0").as_deref(), Some("2.0"));
        assert_eq!(got(">=2.1rc1").as_deref(), Some("3.0.dev0"));
        assert_eq!(got(">2.0").as_deref(), Some("3.0.dev0"));
        assert_eq!(got(">=5"), None);
        assert!(p.resolve(">=>1").is_err());
        assert_eq!(iso_day("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(iso_day("2024-03-01T12:34:56.789012Z"), Some(19_783));
        assert_eq!(iso_day("2024-13-01"), None);
        p.releases.get_mut("1.0").unwrap()[0].upload_time_iso_8601 =
            Some("2020-01-02T00:00:00Z".into());
        p.releases.get_mut("1.9").unwrap()[0].upload_time_iso_8601 =
            Some("2019-12-31T23:00:00Z".into());
        assert_eq!(p.first_upload_day(), iso_day("2019-12-31"));
        let r = release(&[
            ("x-3.tar.gz", "sdist"),
            ("x-3-cp312-cp312-manylinux_2_17_x86_64.whl", "bdist_wheel"),
        ]);
        assert_eq!(
            r.installed().unwrap().filename,
            "x-3-cp312-cp312-manylinux_2_17_x86_64.whl"
        );
    }

    #[test]
    fn provenance_publishers() {
        let json = r#"{"version":1,"attestation_bundles":[{"publisher":{"claims":null,"environment":"","kind":"GitHub","repository":"pypa/sampleproject","workflow":"release.yml"},"attestations":[]}]}"#;
        let p: ProvenanceJson = serde_json::from_str(json).unwrap();
        let publisher = publisher_of(&p.attestation_bundles[0].publisher).unwrap();
        assert_eq!(
            publisher.to_string(),
            "GitHub `pypa/sampleproject`, workflow `release.yml`"
        );
        let gitlab = r#"{"attestation_bundles":[{"publisher":{"kind":"GitLab","repository":"g/p","workflow_filepath":".gitlab-ci.yml","environment":"release"}}]}"#;
        let p: ProvenanceJson = serde_json::from_str(gitlab).unwrap();
        assert_eq!(
            publisher_of(&p.attestation_bundles[0].publisher)
                .unwrap()
                .to_string(),
            "GitLab `g/p`, workflow `.gitlab-ci.yml`, environment `release`"
        );
        let none: ProvenanceJson = serde_json::from_str("{}").unwrap();
        assert!(none.attestation_bundles.is_empty());
    }

    #[test]
    fn specs() {
        assert_eq!(parse_spec("Django@5.0.1").unwrap().spec.name, "Django");
        assert!(parse_spec("@x@1").is_err());
        let (o, n) = parse_range("requests@2.31.0..2.32.0#sdist").unwrap();
        assert_eq!(
            (o.spec.version.as_str(), n.spec.version.as_str()),
            ("2.31.0", "2.32.0")
        );
        assert_eq!((o.kind, n.kind), (Some(Kind::Sdist), Some(Kind::Sdist)));
        assert_eq!(parse_spec("x@1#wheel").unwrap().to_string(), "x@1#wheel");
        assert!(parse_spec("x@1#egg").is_err());
        assert!(parse_spec("a/b@1").is_err());
    }
}
