//! npm registry client: version metadata, verified tarball download, local cache, safe unpack.
//!
//! Everything downloaded is untrusted. Tarballs must match the registry's integrity hash before
//! they are unpacked, and unpacking happens in memory with size limits; nothing is executed or
//! written outside the cache directory.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::Error;
use crate::tree::{FileTree, Fnv1a, Limits, Oversized, normalize};

pub const DEFAULT_REGISTRY: &str = "https://registry.npmjs.org";
const USER_AGENT: &str = concat!("turncoat/", env!("CARGO_PKG_VERSION"));
const MAX_META_BYTES: u64 = 16 << 20;
const MAX_TARBALL_BYTES: u64 = 256 << 20;
/// Version lists of long-lived packages run to tens of MiB even abbreviated.
const MAX_PACKUMENT_BYTES: u64 = 128 << 20;
/// npm's abbreviated metadata format: only what installing needs, far smaller than the full one.
const ABBREVIATED: &str = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8";

/// A package name and an exact version, e.g. `@scope/name@1.2.3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub name: String,
    pub version: String,
}

impl Spec {
    /// Parse `name@version` or `@scope/name@version` (no `npm:` prefix).
    pub fn parse(s: &str) -> Result<Self, Error> {
        let bad = || Error::BadSpec(format!("expected name@version, got `{s}`"));
        // The version separator is the last `@` that isn't the scope's leading `@`.
        let at = s.rfind('@').filter(|&i| i > 0).ok_or_else(bad)?;
        let (name, version) = (&s[..at], &s[at + 1..]);
        if !valid_name(name) || !valid_version(version) {
            return Err(bad());
        }
        Ok(Self {
            name: name.to_string(),
            version: version.to_string(),
        })
    }

    /// The name as it appears in a registry URL path (`@scope/name` becomes `@scope%2fname`).
    pub fn url_name(&self) -> String {
        self.name.replacen('/', "%2f", 1)
    }
}

impl std::fmt::Display for Spec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.name, self.version)
    }
}

/// `name@1.0.0..1.0.1` gives the two specs.
pub fn parse_range(s: &str) -> Result<(Spec, Spec), Error> {
    let bad = || Error::BadSpec(format!("expected name@old..new, got `{s}`"));
    let (left, new_version) = s.split_once("..").ok_or_else(bad)?;
    let old = Spec::parse(left)?;
    if !valid_version(new_version) {
        return Err(bad());
    }
    let new = Spec {
        name: old.name.clone(),
        version: new_version.to_string(),
    };
    Ok((old, new))
}

/// npm names: lowercase in new packages, but legacy names may have capitals. One optional scope.
pub(crate) fn valid_name(name: &str) -> bool {
    let body_ok = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~'))
    };
    match name.strip_prefix('@') {
        Some(scoped) => match scoped.split_once('/') {
            Some((scope, pkg)) => body_ok(scope) && body_ok(pkg),
            None => false,
        },
        None => body_ok(name),
    }
}

fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 256
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
}

/// What the registry says about one published version.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionMeta {
    pub name: String,
    pub version: String,
    pub tarball: String,
    /// Subresource-integrity string, e.g. `sha512-...`.
    pub integrity: Option<String>,
    /// Legacy hex sha1, used only when `integrity` is missing.
    pub shasum: Option<String>,
    /// npm account that published this version (`_npmUser.name`). Emails are not kept.
    pub publisher: Option<String>,
    /// Published with a provenance attestation (`dist.attestations`).
    pub provenance: bool,
    pub dependencies: BTreeMap<String, String>,
    pub optional_dependencies: BTreeMap<String, String>,
    pub peer_dependencies: BTreeMap<String, String>,
    /// The author marked this version deprecated; npm avoids it when another version fits.
    pub deprecated: bool,
}

impl VersionMeta {
    pub fn from_json(v: &Value) -> Result<Self, Error> {
        let bad = |what: &str| Error::BadManifest(format!("registry metadata: {what}"));
        let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        let deps = |k: &str| -> BTreeMap<String, String> {
            v.get(k)
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                        .collect()
                })
                .unwrap_or_default()
        };
        let dist = v.get("dist").ok_or_else(|| bad("no dist"))?;
        Ok(Self {
            name: s(v, "name").ok_or_else(|| bad("no name"))?,
            version: s(v, "version").ok_or_else(|| bad("no version"))?,
            tarball: s(dist, "tarball").ok_or_else(|| bad("no dist.tarball"))?,
            integrity: s(dist, "integrity"),
            shasum: s(dist, "shasum"),
            publisher: v.get("_npmUser").and_then(|u| s(u, "name")),
            provenance: dist
                .get("attestations")
                .is_some_and(|a| a.get("provenance").is_some()),
            dependencies: deps("dependencies"),
            optional_dependencies: deps("optionalDependencies"),
            peer_dependencies: deps("peerDependencies"),
            deprecated: v
                .get("deprecated")
                .and_then(Value::as_str)
                .is_some_and(|d| !d.is_empty()),
        })
    }
}

/// Every published version of a package (the registry's "packument").
#[derive(Debug, Clone, Default)]
pub struct Packument {
    pub name: String,
    pub dist_tags: BTreeMap<String, String>,
    pub versions: BTreeMap<String, VersionMeta>,
}

impl Packument {
    pub fn from_json(v: &Value) -> Result<Self, Error> {
        let name = v
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::BadManifest("registry version list: no name".into()))?
            .to_string();
        let dist_tags = v
            .get("dist-tags")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        // A malformed version entry can't be installed either; leave it out.
        let versions = v
            .get("versions")
            .and_then(Value::as_object)
            .map(|m| {
                m.values()
                    .filter_map(|v| VersionMeta::from_json(v).ok())
                    .map(|meta| (meta.version.clone(), meta))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            name,
            dist_tags,
            versions,
        })
    }

    /// npm has taken the package down: every version is its `0.0.1-security` placeholder,
    /// which the npm security team publishes in place of packages found to be malicious.
    pub fn taken_down(&self) -> bool {
        !self.versions.is_empty()
            && self
                .versions
                .keys()
                .all(|v| v.starts_with("0.0.1-security"))
    }

    /// The version `npm install` picks for `range`, following npm-pick-manifest: a dist-tag
    /// names its version; otherwise the `latest` tag wins if it satisfies the range and isn't
    /// deprecated, else the highest satisfying version, non-deprecated ones first.
    pub fn resolve(&self, range: &str) -> Option<&VersionMeta> {
        let range = range.trim();
        let range = if range.is_empty() { "*" } else { range };
        if let Some(v) = self.dist_tags.get(range) {
            return self.versions.get(v);
        }
        let parsed = nodejs_semver::Range::parse(range).ok()?;
        if let Some(latest) = self
            .dist_tags
            .get("latest")
            .and_then(|v| self.versions.get(v))
            && !latest.deprecated
            && nodejs_semver::Version::parse(&latest.version).is_ok_and(|v| parsed.satisfies(&v))
        {
            return Some(latest);
        }
        self.versions
            .values()
            .filter_map(|m| Some((nodejs_semver::Version::parse(&m.version).ok()?, m)))
            .filter(|(v, _)| parsed.satisfies(v))
            .max_by(|(va, a), (vb, b)| b.deprecated.cmp(&a.deprecated).then_with(|| va.cmp(vb)))
            .map(|(_, m)| m)
    }
}

/// Check `bytes` against the strongest hash the registry gave. Refuses unverifiable data.
pub fn verify_integrity(
    bytes: &[u8],
    integrity: Option<&str>,
    shasum: Option<&str>,
) -> Result<(), Error> {
    let fail = |msg: String| Err(Error::Integrity(msg));
    if let Some(sri) = integrity {
        // Several hashes may be listed; use the strongest one we support.
        let mut best: Option<(u8, &str, &str)> = None;
        for part in sri.split_whitespace() {
            let Some((algo, b64)) = part.split_once('-') else {
                continue;
            };
            let rank = match algo {
                "sha512" => 4,
                "sha384" => 3,
                "sha256" => 2,
                "sha1" => 1,
                _ => continue,
            };
            if best.is_none_or(|(r, _, _)| rank > r) {
                best = Some((rank, algo, b64));
            }
        }
        if let Some((_, algo, b64)) = best {
            let expected = base64::engine::general_purpose::STANDARD
                .decode(b64.split('?').next().unwrap_or(b64))
                .map_err(|_| Error::Integrity(format!("malformed {algo} integrity")))?;
            let actual: Vec<u8> = match algo {
                "sha512" => Sha512::digest(bytes).to_vec(),
                "sha384" => Sha384::digest(bytes).to_vec(),
                "sha256" => Sha256::digest(bytes).to_vec(),
                _ => Sha1::digest(bytes).to_vec(),
            };
            return if actual == expected {
                Ok(())
            } else {
                fail(format!("{algo} mismatch"))
            };
        }
    }
    if let Some(hex) = shasum {
        let actual = to_hex(&Sha1::digest(bytes));
        return if actual.eq_ignore_ascii_case(hex) {
            Ok(())
        } else {
            fail("sha1 mismatch".into())
        };
    }
    fail("registry gave no hash to verify against".into())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Unpack an npm `.tgz` into memory.
///
/// Only regular files are kept. The top-level folder (usually `package/`) is stripped. Entries
/// whose path would leave the package, symlinks and hardlinks are skipped, as npm itself does.
pub fn unpack_tgz(bytes: &[u8], limits: Limits) -> Result<FileTree, Error> {
    let bad = |e: std::io::Error| Error::BadArchive(e.to_string());
    // Backstop against decompression bombs: never decompress more than the limits allow
    // (plus room for tar headers).
    let budget = limits
        .max_total_bytes
        .saturating_mul(2)
        .saturating_add(1 << 20);
    let gz = flate2::read::GzDecoder::new(bytes).take(budget);
    let mut archive = tar::Archive::new(gz);
    let mut tree = FileTree::new();
    let mut total: u64 = 0;
    for entry in archive.entries().map_err(bad)? {
        let mut entry = entry.map_err(bad)?;
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind == tar::EntryType::Continuous) {
            continue;
        }
        let raw = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let Some(path) = strip_top_dir(&raw) else {
            continue;
        };
        let size = entry.header().size().map_err(bad)?;
        if tree.file_count() >= limits.max_files && !tree.contains(&path) {
            return Err(Error::LimitExceeded(format!(
                "more than {} files",
                limits.max_files
            )));
        }
        if size > limits.max_file_bytes {
            // Too big to hold: hash it as it streams past, keep only size and hash.
            let (size, hash) = Fnv1a::hash_reader(&mut entry).map_err(bad)?;
            tree.insert_oversized(
                path,
                Oversized {
                    size,
                    hash,
                    native: None,
                },
            );
            continue;
        }
        total += size;
        if total > limits.max_total_bytes {
            return Err(Error::LimitExceeded(format!(
                "package is larger than {} bytes",
                limits.max_total_bytes
            )));
        }
        let mut data = Vec::with_capacity(size as usize);
        entry.read_to_end(&mut data).map_err(bad)?;
        tree.insert(path, data);
    }
    Ok(tree)
}

/// Unpack a zip archive (a wheel, or an sdist in `.zip` form) into memory, with the same rules
/// as [`unpack_tgz`]. The top-level folder is stripped only when every file is inside one
/// folder that isn't a wheel's `.dist-info` (a wheel's files sit at its root).
pub fn unpack_zip(bytes: &[u8], limits: Limits) -> Result<FileTree, Error> {
    let bad = |e: zip::result::ZipError| Error::BadArchive(e.to_string());
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(bad)?;
    let mut entries: Vec<(usize, String)> = Vec::new();
    for i in 0..archive.len() {
        let file = archive.by_index_raw(i).map_err(bad)?;
        if file.is_dir() || file.is_symlink() {
            continue;
        }
        let raw = String::from_utf8_lossy(file.name_raw()).into_owned();
        if let Some(path) = normalize(&raw).filter(|p| !p.is_empty()) {
            entries.push((i, path));
        }
    }
    let top = entries
        .first()
        .and_then(|(_, p)| p.split_once('/').map(|(t, _)| t.to_string()));
    let strip = top.as_ref().is_some_and(|t| {
        !t.ends_with(".dist-info")
            && entries.iter().all(|(_, p)| {
                p.strip_prefix(t.as_str())
                    .is_some_and(|r| r.starts_with('/'))
            })
    });
    if entries.len() > limits.max_files {
        return Err(Error::LimitExceeded(format!(
            "more than {} files",
            limits.max_files
        )));
    }
    let mut tree = FileTree::new();
    let mut total: u64 = 0;
    for (i, path) in entries {
        let path = match (&top, strip) {
            (Some(t), true) => path[t.len() + 1..].to_string(),
            _ => path,
        };
        let mut file = archive.by_index(i).map_err(bad)?;
        let read_err = |e: std::io::Error| Error::BadArchive(e.to_string());
        if file.size() > limits.max_file_bytes {
            let (size, hash) =
                Fnv1a::hash_reader((&mut file).take(MAX_TARBALL_BYTES * 4)).map_err(read_err)?;
            tree.insert_oversized(
                path,
                Oversized {
                    size,
                    hash,
                    native: None,
                },
            );
            continue;
        }
        // The declared size may lie; never read more than it allows.
        let mut data = Vec::with_capacity(file.size() as usize);
        (&mut file)
            .take(limits.max_file_bytes + 1)
            .read_to_end(&mut data)
            .map_err(read_err)?;
        if data.len() as u64 > limits.max_file_bytes {
            return Err(Error::BadArchive(format!(
                "{path}: larger than its declared size"
            )));
        }
        total += data.len() as u64;
        if total > limits.max_total_bytes {
            return Err(Error::LimitExceeded(format!(
                "package is larger than {} bytes",
                limits.max_total_bytes
            )));
        }
        tree.insert(path, data);
    }
    Ok(tree)
}

/// Unpack a package archive by its content: gzip (an npm tarball or an sdist `.tar.gz`) or zip
/// (a wheel or a `.zip` sdist).
pub fn unpack_archive(bytes: &[u8], limits: Limits) -> Result<FileTree, Error> {
    match bytes {
        [0x1f, 0x8b, ..] => unpack_tgz(bytes, limits),
        [b'P', b'K', ..] => unpack_zip(bytes, limits),
        _ => Err(Error::BadArchive(
            "not a gzip tarball or zip archive".into(),
        )),
    }
}

fn strip_top_dir(raw: &str) -> Option<String> {
    let normalized = normalize(raw)?;
    let rest = match normalized.split_once('/') {
        Some((_, rest)) => rest.to_string(),
        None => normalized,
    };
    (!rest.is_empty()).then_some(rest)
}

/// Where downloads are cached: `$TURNCOAT_CACHE`, else the platform cache directory.
pub fn default_cache_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("TURNCOAT_CACHE") {
        return Some(PathBuf::from(dir));
    }
    let home = |var: &str| std::env::var_os(var).map(PathBuf::from);
    if cfg!(windows) {
        home("LOCALAPPDATA").map(|d| d.join("turncoat").join("cache"))
    } else if cfg!(target_os = "macos") {
        home("HOME").map(|d| d.join("Library/Caches/turncoat"))
    } else {
        home("XDG_CACHE_HOME")
            .map(|d| d.join("turncoat"))
            .or_else(|| home("HOME").map(|d| d.join(".cache/turncoat")))
    }
}

/// Talks to an npm registry, with an on-disk cache of immutable data (version metadata and
/// tarballs).
pub struct Registry {
    base: String,
    cache: Option<PathBuf>,
    offline: bool,
    agent: ureq::Agent,
}

impl Registry {
    pub fn new(cache: Option<PathBuf>, offline: bool) -> Self {
        let base = std::env::var("TURNCOAT_NPM_REGISTRY")
            .unwrap_or_else(|_| DEFAULT_REGISTRY.to_string())
            .trim_end_matches('/')
            .to_string();
        let agent = http_agent();
        Self {
            base,
            cache,
            offline,
            agent,
        }
    }

    /// Metadata for one exact version.
    pub fn version_meta(&self, spec: &Spec) -> Result<VersionMeta, Error> {
        let cache_file = self.cache.as_ref().map(|c| {
            c.join("npm")
                .join("meta")
                .join(spec.url_name())
                .join(format!("{}.json", spec.version))
        });
        let bytes = match cache_file.as_deref().and_then(|p| fs::read(p).ok()) {
            Some(b) => b,
            None => {
                if self.offline {
                    return Err(Error::NotCached(format!("metadata for {spec}")));
                }
                let url = format!("{}/{}/{}", self.base, spec.url_name(), spec.version);
                let b = self.get(&url, MAX_META_BYTES, None).map_err(|e| match e {
                    Error::Network(m) if m.contains("404") => {
                        Error::BadSpec(format!("{spec} is not on the registry"))
                    }
                    other => other,
                })?;
                if let Some(path) = &cache_file {
                    write_atomic(path, &b);
                }
                b
            }
        };
        let json: Value = serde_json::from_slice(&bytes)
            .map_err(|e| Error::BadManifest(format!("registry metadata for {spec}: {e}")))?;
        let meta = VersionMeta::from_json(&json)?;
        if meta.name != spec.name || meta.version != spec.version {
            return Err(Error::BadManifest(format!(
                "asked for {spec}, registry answered {}@{}",
                meta.name, meta.version
            )));
        }
        Ok(meta)
    }

    /// The version list of a package. Online it is always fetched fresh (it changes with every
    /// publish) and cached; offline the cached copy is used.
    pub fn packument(&self, name: &str) -> Result<Packument, Error> {
        if !valid_name(name) {
            return Err(Error::BadSpec(format!("invalid package name `{name}`")));
        }
        let url_name = name.replacen('/', "%2f", 1);
        let cache_file = self.cache.as_ref().map(|c| {
            c.join("npm")
                .join("packuments")
                .join(format!("{url_name}.json"))
        });
        let bytes = if self.offline {
            cache_file
                .as_deref()
                .and_then(|p| fs::read(p).ok())
                .ok_or_else(|| Error::NotCached(format!("version list for {name}")))?
        } else {
            let url = format!("{}/{url_name}", self.base);
            let b = self
                .get(&url, MAX_PACKUMENT_BYTES, Some(ABBREVIATED))
                .map_err(|e| match e {
                    Error::Network(m) if m.contains("404") => {
                        Error::BadSpec(format!("{name} is not on the registry"))
                    }
                    other => other,
                })?;
            if let Some(path) = &cache_file {
                write_atomic(path, &b);
            }
            b
        };
        let json: Value = serde_json::from_slice(&bytes)
            .map_err(|e| Error::BadManifest(format!("registry version list for {name}: {e}")))?;
        let packument = Packument::from_json(&json)?;
        if packument.name != name {
            return Err(Error::BadManifest(format!(
                "asked for {name}, registry answered {}",
                packument.name
            )));
        }
        Ok(packument)
    }

    /// The verified tarball bytes for a version.
    pub fn tarball(&self, meta: &VersionMeta) -> Result<Vec<u8>, Error> {
        let key = meta
            .integrity
            .as_deref()
            .or(meta.shasum.as_deref())
            .map(|k| {
                k.chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect::<String>()
            });
        let cache_file = match (&self.cache, key) {
            (Some(c), Some(k)) => Some(c.join("npm").join("tarballs").join(format!("{k}.tgz"))),
            _ => None,
        };
        if let Some(path) = &cache_file
            && let Ok(bytes) = fs::read(path)
            && verify_integrity(&bytes, meta.integrity.as_deref(), meta.shasum.as_deref()).is_ok()
        {
            return Ok(bytes);
        }
        if self.offline {
            return Err(Error::NotCached(format!(
                "tarball for {}@{}",
                meta.name, meta.version
            )));
        }
        let bytes = self.get(&meta.tarball, MAX_TARBALL_BYTES, None)?;
        verify_integrity(&bytes, meta.integrity.as_deref(), meta.shasum.as_deref())?;
        if let Some(path) = &cache_file {
            write_atomic(path, &bytes);
        }
        Ok(bytes)
    }

    /// When a package and each of its versions were published, as days since 1970-01-01:
    /// `created` plus one entry per version, from the full version list (the abbreviated one
    /// npm serves for installs has no dates). Asked only when an age changes a finding, since
    /// the full list of a much-published package runs to megabytes. Publish dates never change,
    /// so the cached copy is used while it knows `version`.
    pub fn publish_days(&self, name: &str, version: &str) -> Result<BTreeMap<String, i64>, Error> {
        if !valid_name(name) {
            return Err(Error::BadSpec(format!("invalid package name `{name}`")));
        }
        let url_name = name.replacen('/', "%2f", 1);
        let cache_file = self.cache.as_ref().map(|c| {
            c.join("npm")
                .join("publish-days")
                .join(format!("{url_name}.json"))
        });
        let cached: Option<BTreeMap<String, i64>> = cache_file
            .as_deref()
            .and_then(|p| fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok());
        if let Some(days) = &cached
            && (days.contains_key(version) || self.offline)
        {
            return Ok(days.clone());
        }
        if self.offline {
            return Err(Error::NotCached(format!("publish dates of {name}")));
        }
        let url = format!("{}/{url_name}", self.base);
        let bytes = self.get(&url, MAX_PACKUMENT_BYTES, Some("application/json"))?;
        let json: Value = serde_json::from_slice(&bytes)
            .map_err(|e| Error::BadManifest(format!("registry version list for {name}: {e}")))?;
        let days: BTreeMap<String, i64> = json
            .get("time")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| {
                        Some((k.clone(), crate::pypi_index::iso_day(v.as_str()?)?))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if let Some(path) = &cache_file
            && let Ok(b) = serde_json::to_vec(&days)
        {
            write_atomic(path, &b);
        }
        Ok(days)
    }

    /// Metadata plus the unpacked package.
    pub fn fetch(&self, spec: &Spec, limits: Limits) -> Result<(VersionMeta, FileTree), Error> {
        let meta = self.version_meta(spec)?;
        let tree = unpack_tgz(&self.tarball(&meta)?, limits)?;
        Ok((meta, tree))
    }

    /// A `file://` URL (a registry laid out in a folder, for tests) is read from disk; a missing
    /// file answers like a registry's 404.
    fn get(&self, url: &str, limit: u64, accept: Option<&str>) -> Result<Vec<u8>, Error> {
        if let Some(path) = url.strip_prefix("file://") {
            let bytes =
                fs::read(path).map_err(|e| Error::Network(format!("GET {url}: 404 ({e})")))?;
            if bytes.len() as u64 > limit {
                return Err(Error::Network(format!("GET {url}: over {limit} bytes")));
            }
            return Ok(bytes);
        }
        http_get(&self.agent, url, limit, accept)
    }
}

pub(crate) fn http_agent() -> ureq::Agent {
    http_agent_with(Duration::from_secs(120))
}

/// An agent whose requests, body included, may take up to `timeout`.
pub(crate) fn http_agent_with(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .user_agent(USER_AGENT)
        .build()
        .into()
}

pub(crate) fn http_get(
    agent: &ureq::Agent,
    url: &str,
    limit: u64,
    accept: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let mut req = agent.get(url);
    if let Some(accept) = accept {
        req = req.header("Accept", accept);
    }
    let mut resp = req
        .call()
        .map_err(|e| Error::Network(format!("GET {url}: {e}")))?;
    resp.body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|e| Error::Network(format!("GET {url}: {e}")))
}

/// Best-effort cache write: a failed write only costs a re-download later.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) {
    let Some(dir) = path.parent() else { return };
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    // Unique per process and per call: lockfile diffs fetch from several threads at once.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp{}-{n}", std::process::id()));
    if fs::write(&tmp, bytes).is_ok() && fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tgz(entries: &[(&str, &[u8], tar::EntryType)]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        for (path, data, kind) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(*kind);
            h.set_size(if kind.is_file() { data.len() as u64 } else { 0 });
            h.set_mode(0o644);
            if *kind == tar::EntryType::Symlink {
                h.set_link_name("/etc/passwd").unwrap();
            }
            // Write the raw name so tests can include `..` (tar::Builder refuses it otherwise).
            let name = path.as_bytes();
            h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
            h.set_cksum();
            let body: &[u8] = if kind.is_file() { data } else { &[] };
            b.append(&h, body).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn spec_parsing() {
        let s = Spec::parse("@scope/pkg@1.2.3-beta.1").unwrap();
        assert_eq!(
            (s.name.as_str(), s.version.as_str()),
            ("@scope/pkg", "1.2.3-beta.1")
        );
        assert_eq!(s.url_name(), "@scope%2fpkg");
        assert_eq!(Spec::parse("lodash@4.17.21").unwrap().name, "lodash");
        for bad in [
            "lodash",
            "@scope/pkg",
            "a@",
            "a b@1",
            "a@1/../x",
            "@scope@1",
            "../x@1",
        ] {
            assert!(Spec::parse(bad).is_err(), "{bad}");
        }
        let (o, n) = parse_range("@a/b@1.0.0..1.0.1").unwrap();
        assert_eq!((o.version.as_str(), n.name.as_str()), ("1.0.0", "@a/b"));
        assert!(parse_range("a@1..").is_err());
    }

    #[test]
    fn integrity_checks() {
        let data = b"hello";
        let sri = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(data))
        );
        assert!(verify_integrity(data, Some(&sri), None).is_ok());
        assert!(verify_integrity(b"tampered", Some(&sri), None).is_err());
        let sha1 = to_hex(&Sha1::digest(data));
        assert!(verify_integrity(data, None, Some(&sha1)).is_ok());
        assert!(verify_integrity(b"x", None, Some(&sha1)).is_err());
        assert!(verify_integrity(data, None, None).is_err());
        // The strongest listed hash is the one checked.
        let weak_ok_strong_bad = format!(
            "sha1-{} sha512-AAAA",
            base64::engine::general_purpose::STANDARD.encode(Sha1::digest(data))
        );
        assert!(verify_integrity(data, Some(&weak_ok_strong_bad), None).is_err());
    }

    #[test]
    fn unpack_keeps_regular_files_and_strips_top_dir() {
        let bytes = tgz(&[
            ("package/package.json", b"{}", tar::EntryType::Regular),
            ("package/lib/a.js", b"x", tar::EntryType::Regular),
            ("package/lib", b"", tar::EntryType::Directory),
            ("package/link.js", b"", tar::EntryType::Symlink),
            ("package/../../evil.js", b"y", tar::EntryType::Regular),
        ]);
        // The hostile entries really are in the archive, so skipping them is what we test.
        let raw: Vec<String> = tar::Archive::new(flate2::read::GzDecoder::new(&bytes[..]))
            .entries()
            .unwrap()
            .map(|e| String::from_utf8_lossy(&e.unwrap().path_bytes()).into_owned())
            .collect();
        assert!(
            raw.contains(&"package/../../evil.js".to_string()),
            "{raw:?}"
        );
        assert!(raw.contains(&"package/link.js".to_string()), "{raw:?}");

        let tree = unpack_tgz(&bytes, Limits::default()).unwrap();
        let paths: Vec<&str> = tree.paths().collect();
        assert_eq!(paths, vec!["lib/a.js", "package.json"]);
    }

    #[test]
    fn unpack_records_oversized_files_without_loading_them() {
        let bytes = tgz(&[
            ("package/big.js", &[b'a'; 2048], tar::EntryType::Regular),
            ("package/small.js", b"x", tar::EntryType::Regular),
        ]);
        let limits = Limits {
            max_file_bytes: 1024,
            ..Limits::default()
        };
        let tree = unpack_tgz(&bytes, limits).unwrap();
        assert_eq!(tree.paths().collect::<Vec<_>>(), vec!["small.js"]);
        let big: Vec<_> = tree.oversized().collect();
        assert_eq!(big.len(), 1);
        assert_eq!(big[0].0, "big.js");
        assert_eq!(big[0].1.size, 2048);
        assert_eq!(big[0].1.hash, Fnv1a::hash(&[b'a'; 2048]));
    }

    #[test]
    fn unpack_enforces_total_and_count_limits() {
        let files: Vec<(String, Vec<u8>)> = (0..3)
            .map(|i| (format!("package/f{i}.js"), vec![b'a'; 600]))
            .collect();
        let entries: Vec<(&str, &[u8], tar::EntryType)> = files
            .iter()
            .map(|(p, d)| (p.as_str(), d.as_slice(), tar::EntryType::Regular))
            .collect();
        let bytes = tgz(&entries);
        let total = Limits {
            max_total_bytes: 1000,
            ..Limits::default()
        };
        assert!(matches!(
            unpack_tgz(&bytes, total),
            Err(Error::LimitExceeded(_))
        ));
        let count = Limits {
            max_files: 2,
            ..Limits::default()
        };
        assert!(matches!(
            unpack_tgz(&bytes, count),
            Err(Error::LimitExceeded(_))
        ));
    }

    #[test]
    fn unpack_rejects_garbage() {
        assert!(unpack_tgz(b"not a tarball", Limits::default()).is_err());
    }

    #[test]
    fn meta_from_registry_json() {
        let v: Value = serde_json::from_str(
            r#"{"name":"a","version":"1.0.0","_npmUser":{"name":"alice","email":"a@x"},
                "dependencies":{"b":"^1"},"optionalDependencies":{"c":"2"},
                "dist":{"tarball":"https://r/a.tgz","integrity":"sha512-x",
                        "attestations":{"url":"u","provenance":{"predicateType":"p"}}}}"#,
        )
        .unwrap();
        let m = VersionMeta::from_json(&v).unwrap();
        assert_eq!(m.publisher.as_deref(), Some("alice"));
        assert!(m.provenance);
        assert_eq!(m.dependencies["b"], "^1");
        assert_eq!(m.optional_dependencies["c"], "2");
    }

    #[test]
    fn resolve_follows_npm_pick_manifest() {
        let version = |v: &str, deprecated: bool| {
            let mut doc = serde_json::json!({
                "name": "p", "version": v,
                "dist": {"tarball": format!("https://r/p-{v}.tgz"), "integrity": "sha512-x"}
            });
            if deprecated {
                doc["deprecated"] = "use something else".into();
            }
            (v.to_string(), doc)
        };
        let doc = |latest: &str, versions: Vec<(String, Value)>| {
            let mut v = serde_json::json!({"name": "p", "dist-tags": {"latest": latest, "next": "3.0.0-rc.1"}});
            v["versions"] = Value::Object(versions.into_iter().collect());
            Packument::from_json(&v).unwrap()
        };
        let p = doc(
            "1.11.21",
            vec![
                version("1.11.20", false),
                version("1.11.21", false),
                version("1.11.22", false),
                version("2.0.0", false),
                version("3.0.0-rc.1", false),
                // Unparseable entries are left out, not fatal.
                ("9.9.9".into(), serde_json::json!({"version": "9.9.9"})),
            ],
        );
        let pick = |range: &str| p.resolve(range).map(|m| m.version.as_str());
        // `latest` wins when it satisfies the range, even with a higher match available.
        assert_eq!(pick("^1.11.0"), Some("1.11.21"));
        assert_eq!(pick("*"), Some("1.11.21"));
        assert_eq!(pick(""), Some("1.11.21"));
        // Otherwise the highest satisfying version.
        assert_eq!(pick(">=1.11.22"), Some("2.0.0"));
        assert_eq!(pick("~1.11.22"), Some("1.11.22"));
        assert_eq!(pick("1.11.20"), Some("1.11.20"));
        // Tags name a version; prereleases only when asked for.
        assert_eq!(pick("next"), Some("3.0.0-rc.1"));
        assert_eq!(pick("^3.0.0"), None);
        assert_eq!(pick("^3.0.0-rc.0"), Some("3.0.0-rc.1"));
        assert_eq!(pick("^4"), None);
        assert_eq!(pick("not a range"), None);
        assert_eq!(p.versions.len(), 5);

        // Deprecated versions lose to non-deprecated ones, `latest` included.
        let d = doc(
            "1.2.0",
            vec![
                version("1.1.0", false),
                version("1.2.0", true),
                version("1.3.0", true),
            ],
        );
        assert_eq!(d.resolve("^1").map(|m| m.version.as_str()), Some("1.1.0"));
        assert_eq!(d.resolve("^1.2").map(|m| m.version.as_str()), Some("1.3.0"));
        assert!(!p.taken_down() && !d.taken_down());
        let placeholder = doc("0.0.1-security.0", vec![version("0.0.1-security.0", false)]);
        assert!(placeholder.taken_down());
        // A package whose versions were all removed resolves to nothing.
        let empty =
            Packument::from_json(&serde_json::json!({"name": "p", "versions": {}})).unwrap();
        assert!(empty.resolve("*").is_none());
        assert!(!empty.taken_down());
    }

    /// Hits the real registry. Run with `cargo test -- --ignored`.
    #[test]
    #[ignore = "network"]
    fn live_fetch_verifies_and_unpacks() {
        let dir = std::env::temp_dir().join(format!("turncoat-test-{}", std::process::id()));
        let reg = Registry::new(Some(dir.clone()), false);
        let (meta, tree) = reg
            .fetch(&Spec::parse("chalk@5.4.1").unwrap(), Limits::default())
            .unwrap();
        assert_eq!(meta.version, "5.4.1");
        assert!(tree.contains("package.json"));
        // Second fetch works offline from the cache.
        let offline = Registry::new(Some(dir.clone()), true);
        assert!(
            offline
                .fetch(&Spec::parse("chalk@5.4.1").unwrap(), Limits::default())
                .is_ok()
        );
        let _ = fs::remove_dir_all(dir);
    }
}
