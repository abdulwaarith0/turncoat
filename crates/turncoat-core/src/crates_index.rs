//! crates.io: versions and checksums from the sparse index, `.crate` files from the static
//! download host (checked against the index's sha256), and who published a version from the
//! web API. Everything is cached; `--offline` reads only the cache.
//!
//! Endpoints can be moved with `TURNCOAT_CRATES_INDEX_URL`, `TURNCOAT_CRATES_DL_URL` and
//! `TURNCOAT_CRATES_API_URL` (a mirror, or a test server). A `file://` URL reads a directory
//! laid out the same way.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::Error;
use crate::fetch::{Spec, http_agent, http_get, write_atomic};

const DEFAULT_INDEX: &str = "https://index.crates.io";
const DEFAULT_DL: &str = "https://static.crates.io/crates";
const DEFAULT_API: &str = "https://crates.io/api/v1";

/// crates.io refuses uploads over 10 MiB by default; some crates have a raised limit.
const MAX_CRATE_BYTES: u64 = 64 << 20;
const MAX_META_BYTES: u64 = 32 << 20;

/// `name@version`.
pub fn parse_spec(s: &str) -> Result<Spec, Error> {
    let bad = || Error::BadSpec(format!("expected name@version, got `{s}`"));
    let (name, version) = s.rsplit_once('@').ok_or_else(bad)?;
    if !valid_name(name) || !valid_version(version) {
        return Err(bad());
    }
    Ok(Spec {
        name: name.to_string(),
        version: version.to_string(),
    })
}

/// `name@old..new`.
pub fn parse_range(s: &str) -> Result<(Spec, Spec), Error> {
    let bad = || Error::BadSpec(format!("expected name@old..new, got `{s}`"));
    let (left, new_version) = s.split_once("..").ok_or_else(bad)?;
    let old = parse_spec(left)?;
    if !valid_version(new_version) {
        return Err(bad());
    }
    let new = Spec {
        name: old.name.clone(),
        version: new_version.to_string(),
    };
    Ok((old, new))
}

/// crates.io names: ASCII letters, digits, `-` and `_`, starting with a letter, 64 at most.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// crates.io treats `-` and `_` as the same, and case as insignificant.
pub fn normalize_name(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// One version's line in the sparse index.
#[derive(Debug, Clone, Deserialize)]
pub struct IndexEntry {
    pub name: String,
    pub vers: String,
    pub cksum: String,
    #[serde(default)]
    pub yanked: bool,
    #[serde(default)]
    pub links: Option<String>,
    /// When it was published (index format v2 entries since 2025).
    #[serde(default)]
    pub pubtime: Option<String>,
}

/// Who published a version: an account, or a trusted publisher (CI with OIDC).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Publication {
    pub account: Option<String>,
    /// `github:owner/repo` when published through trusted publishing.
    pub trusted: Option<String>,
}

#[derive(Deserialize)]
struct VersionResponse {
    version: VersionJson,
}

#[derive(Deserialize)]
struct VersionJson {
    #[serde(default)]
    published_by: Option<User>,
    #[serde(default)]
    trustpub_data: Option<TrustPub>,
}

#[derive(Deserialize)]
struct User {
    login: String,
}

/// One page of `/api/v1/crates/{name}/versions`.
#[derive(Deserialize)]
struct VersionsPage {
    versions: Vec<VersionRow>,
    meta: PageMeta,
}

#[derive(Deserialize)]
struct VersionRow {
    num: String,
    created_at: String,
    published_by: Option<User>,
}

#[derive(Deserialize)]
struct PageMeta {
    next_page: Option<String>,
}

/// At most this many pages of 100 versions are read to learn who published before.
const MAX_VERSION_PAGES: usize = 20;

#[derive(Deserialize)]
struct TrustPub {
    provider: String,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    project_path: Option<String>,
}

pub struct Index {
    index: String,
    dl: String,
    api: String,
    cache: Option<PathBuf>,
    offline: bool,
    agent: ureq::Agent,
}

fn base(var: &str, default: &str) -> String {
    std::env::var(var)
        .unwrap_or_else(|_| default.to_string())
        .trim_end_matches('/')
        .to_string()
}

/// The sparse index's path for a crate: `1/a`, `2/ab`, `3/a/abc`, `se/rd/serde`.
fn index_path(name: &str) -> String {
    let n = name.to_ascii_lowercase();
    match n.len() {
        1 => format!("1/{n}"),
        2 => format!("2/{n}"),
        3 => format!("3/{}/{n}", &n[..1]),
        _ => format!("{}/{}/{n}", &n[..2], &n[2..4]),
    }
}

impl Index {
    pub fn new(cache: Option<PathBuf>, offline: bool) -> Self {
        Self {
            index: base("TURNCOAT_CRATES_INDEX_URL", DEFAULT_INDEX),
            dl: base("TURNCOAT_CRATES_DL_URL", DEFAULT_DL),
            api: base("TURNCOAT_CRATES_API_URL", DEFAULT_API),
            cache,
            offline,
            agent: http_agent(),
        }
    }

    fn cache_path(&self, parts: &[&str]) -> Option<PathBuf> {
        self.cache.as_ref().map(|c| {
            let mut p = c.join("crates");
            for part in parts {
                p.push(part);
            }
            p
        })
    }

    /// A URL's body, from the cache unless `fresh` (and not offline).
    fn get(
        &self,
        url: &str,
        cache: Option<PathBuf>,
        fresh: bool,
        what: &str,
    ) -> Result<Vec<u8>, Error> {
        if let Some(path) = url.strip_prefix("file://") {
            return fs::read(path)
                .map_err(|_| Error::BadSpec(format!("{what} is not on crates.io")));
        }
        if (!fresh || self.offline)
            && let Some(b) = cache.as_deref().and_then(|p| fs::read(p).ok())
        {
            return Ok(b);
        }
        if self.offline {
            return Err(Error::NotCached(what.to_string()));
        }
        let b = http_get(&self.agent, url, MAX_META_BYTES, None).map_err(|e| match e {
            Error::Network(m) if m.contains("404") => {
                Error::BadSpec(format!("{what} is not on crates.io"))
            }
            other => other,
        })?;
        if let Some(path) = &cache {
            write_atomic(path, &b);
        }
        Ok(b)
    }

    /// Every version of a crate the index lists, oldest first. The cached copy serves until
    /// a version it lacks is asked for (see [`Index::version`]).
    pub fn versions(&self, name: &str, fresh: bool) -> Result<Vec<IndexEntry>, Error> {
        if !valid_name(name) {
            return Err(Error::BadSpec(format!("invalid crate name `{name}`")));
        }
        let path = index_path(name);
        let url = format!("{}/{path}", self.index);
        let cache = self.cache_path(&["index", &path]);
        let bytes = self.get(&url, cache, fresh, name)?;
        let wanted = normalize_name(name);
        Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .filter_map(|line| serde_json::from_str::<IndexEntry>(line).ok())
            .filter(|e| normalize_name(&e.name) == wanted)
            .collect())
    }

    /// One version's index entry.
    pub fn version(&self, spec: &Spec) -> Result<IndexEntry, Error> {
        let find = |entries: Vec<IndexEntry>| entries.into_iter().find(|e| e.vers == spec.version);
        if let Some(e) = find(self.versions(&spec.name, false)?) {
            return Ok(e);
        }
        // Published since the index was cached?
        find(self.versions(&spec.name, true)?)
            .ok_or_else(|| Error::BadSpec(format!("{spec} is not on crates.io")))
    }

    /// The verified bytes of a version's `.crate` file.
    pub fn download(&self, entry: &IndexEntry) -> Result<Vec<u8>, Error> {
        let expected = entry.cksum.to_ascii_lowercase();
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Integrity(format!(
                "the index gave no sha256 for {} {}",
                entry.name, entry.vers
            )));
        }
        let verify = |bytes: &[u8]| {
            let actual: String = Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if actual == expected {
                Ok(())
            } else {
                Err(Error::Integrity(format!(
                    "{} {}: sha256 mismatch",
                    entry.name, entry.vers
                )))
            }
        };
        let cache = self.cache_path(&["files", &format!("{expected}.crate")]);
        if let Some(bytes) = cache.as_deref().and_then(|p| fs::read(p).ok())
            && verify(&bytes).is_ok()
        {
            return Ok(bytes);
        }
        if self.offline {
            return Err(Error::NotCached(format!("{} {}", entry.name, entry.vers)));
        }
        let url = format!(
            "{}/{}/{}-{}.crate",
            self.dl, entry.name, entry.name, entry.vers
        );
        let bytes = match url.strip_prefix("file://") {
            Some(path) => fs::read(path).map_err(|e| Error::io(std::path::Path::new(path), e))?,
            None => http_get(&self.agent, &url, MAX_CRATE_BYTES, None)?,
        };
        verify(&bytes)?;
        if let Some(path) = &cache {
            write_atomic(path, &bytes);
        }
        Ok(bytes)
    }

    /// The newest version a requirement allows, as Cargo picks it: no yanked versions, and
    /// pre-releases only when the requirement names one.
    pub fn resolve(&self, name: &str, requirement: &str) -> Result<Option<IndexEntry>, Error> {
        let req = semver::VersionReq::parse(requirement).map_err(|e| {
            Error::BadSpec(format!(
                "can't read the version requirement `{requirement}`: {e}"
            ))
        })?;
        let pick = |entries: Vec<IndexEntry>| {
            entries
                .into_iter()
                .filter(|e| !e.yanked)
                .filter_map(|e| Some((semver::Version::parse(&e.vers).ok()?, e)))
                .filter(|(v, _)| req.matches(v))
                .max_by(|(a, _), (b, _)| a.cmp(b))
                .map(|(_, e)| e)
        };
        match pick(self.versions(name, false)?) {
            Some(e) => Ok(Some(e)),
            None => Ok(pick(self.versions(name, true)?)),
        }
    }

    /// Who published a version. Cached: it never changes.
    pub fn publication(&self, spec: &Spec) -> Result<Publication, Error> {
        let url = format!("{}/crates/{}/{}", self.api, spec.name, spec.version);
        let cache = self.cache_path(&[
            "versions",
            &normalize_name(&spec.name),
            &format!("{}.json", spec.version),
        ]);
        let bytes = self.get(&url, cache, false, &spec.to_string())?;
        let json: VersionResponse = serde_json::from_slice(&bytes)
            .map_err(|e| Error::BadManifest(format!("crates.io metadata for {spec}: {e}")))?;
        Ok(Publication {
            account: json.version.published_by.map(|u| u.login),
            trusted: json.version.trustpub_data.map(|t| {
                let place = t.repository.or(t.project_path).unwrap_or_default();
                format!("{}:{place}", t.provider)
            }),
        })
    }
}

impl Index {
    /// Every account that published a version of the crate before `spec` (crates.io records
    /// the account from 2019 on). Cached: it never changes.
    pub fn earlier_publishers(&self, spec: &Spec) -> Result<BTreeSet<String>, Error> {
        let cache = self.cache_path(&[
            "publishers",
            &normalize_name(&spec.name),
            &format!("{}.json", spec.version),
        ]);
        if let Some(set) = cache
            .as_deref()
            .and_then(|p| fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
        {
            return Ok(set);
        }
        let base = format!("{}/crates/{}/versions", self.api, spec.name);
        let mut query = "?per_page=100&sort=date".to_string();
        let mut rows = Vec::new();
        for _ in 0..MAX_VERSION_PAGES {
            let bytes = self.get(&format!("{base}{query}"), None, true, &spec.name)?;
            let page: VersionsPage = serde_json::from_slice(&bytes).map_err(|e| {
                Error::BadManifest(format!("crates.io versions of {}: {e}", spec.name))
            })?;
            rows.extend(page.versions);
            match page.meta.next_page {
                Some(next) => query = next,
                None => break,
            }
        }
        let at = rows
            .iter()
            .find(|r| r.num == spec.version)
            .map(|r| r.created_at.clone())
            .ok_or_else(|| Error::BadSpec(format!("{spec} is not on crates.io")))?;
        // RFC 3339 times in UTC sort as text.
        let set: BTreeSet<String> = rows
            .into_iter()
            .filter(|r| r.created_at < at)
            .filter_map(|r| r.published_by.map(|u| u.login))
            .collect();
        if let (Some(path), Ok(json)) = (&cache, serde_json::to_vec(&set)) {
            write_atomic(path, &json);
        }
        Ok(set)
    }
}

/// The day a crate was first published, in days since 1970-01-01. `Some(None)`: before the
/// index recorded publish times (2025), so long established.
pub fn first_published_day(entries: &[IndexEntry]) -> Option<Option<i64>> {
    let first = entries.first()?;
    Some(
        first
            .pubtime
            .as_deref()
            .and_then(crate::pypi_index::iso_day),
    )
}

/// The 1,000 most downloaded crates (crates.io, 2026-12-18), for spotting look-alike names.
/// Checked against the 1,000 newest crates that day: one matched (`azbus`, one letter from
/// `zbus`); with the top 300 none did, but `rust_decimal` (rank 689, imitated by the 2022
/// `rustdecimal` crate) was missing.
const POPULAR: &str = include_str!("../data/popular-crates.txt");

/// The popular crate `name` imitates: one edit away (`proc-macro1` for `proc-macro2`), or the
/// same once `-` and `_` are dropped (`serdejson`), without being that crate.
pub fn look_alike(name: &str) -> Option<&'static str> {
    let n = normalize_name(name);
    let squash = |s: &str| s.replace('-', "");
    let popular = || POPULAR.lines().map(str::trim).filter(|l| !l.is_empty());
    if popular().any(|p| normalize_name(p) == n) {
        return None;
    }
    popular().find(|p| {
        let p_norm = normalize_name(p);
        squash(&p_norm) == squash(&n) || (p_norm.len() >= 4 && one_edit(&p_norm, &n))
    })
}

/// Exactly one insertion, deletion, substitution or swap of neighbors apart.
fn one_edit(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (ra, rb) = (&a[prefix..], &b[prefix..]);
    match ra.len().cmp(&rb.len()) {
        std::cmp::Ordering::Equal => {
            ra[1..] == rb[1..]
                || (ra.len() >= 2 && ra[0] == rb[1] && ra[1] == rb[0] && ra[2..] == rb[2..])
        }
        std::cmp::Ordering::Greater => ra[1..] == *rb,
        std::cmp::Ordering::Less => *ra == rb[1..],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs_and_index_paths() {
        let s = parse_spec("serde_json@1.0.157").unwrap();
        assert_eq!(
            (s.name.as_str(), s.version.as_str()),
            ("serde_json", "1.0.157")
        );
        let (o, n) = parse_range("syn@2.0.119..3.0.10").unwrap();
        assert_eq!(
            (o.version.as_str(), n.version.as_str()),
            ("2.0.119", "3.0.10")
        );
        assert!(parse_spec("../x@1").is_err());
        assert!(parse_spec("syn").is_err());
        assert_eq!(index_path("a"), "1/a");
        assert_eq!(index_path("cc"), "2/cc");
        assert_eq!(index_path("syn"), "3/s/syn");
        assert_eq!(index_path("Serde_JSON"), "se/rd/serde_json");
        assert_eq!(normalize_name("Serde_JSON"), "serde-json");
    }

    #[test]
    fn look_alikes() {
        assert_eq!(look_alike("proc-macro1"), Some("proc-macro2"));
        assert_eq!(look_alike("proc_macro3"), Some("proc-macro2"));
        assert_eq!(look_alike("serdejson"), Some("serde_json"));
        assert_eq!(look_alike("tokioo"), Some("tokio"));
        assert_eq!(look_alike("lazy_statci"), Some("lazy_static"));
        assert_eq!(look_alike("rustdecimal"), Some("rust_decimal"));
        // The real crates, and names that are simply different.
        assert_eq!(look_alike("proc-macro2"), None);
        assert_eq!(look_alike("Serde_Json"), None);
        assert_eq!(look_alike("arrayref"), None);
        assert_eq!(look_alike("my-own-crate"), None);
    }
}
