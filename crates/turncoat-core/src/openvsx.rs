//! Open VSX: an extension version's metadata (who published it, and whether through trusted
//! publishing) and its `.vsix`, checked against the registry's sha256. Everything is cached;
//! `--offline` reads only the cache.
//!
//! `TURNCOAT_OPENVSX_URL` moves the API (a mirror, or a test server); a `file://` URL reads a
//! directory laid out like it: `<namespace>/<name>/<version>` holds the version's JSON.

use std::fs;
use std::path::PathBuf;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::Error;
use crate::fetch::{Spec, http_agent, http_agent_with, http_get, write_atomic};

const DEFAULT_API: &str = "https://open-vsx.org/api";
const MAX_VSIX_BYTES: u64 = 256 << 20;
const MAX_META_BYTES: u64 = 8 << 20;

/// Platforms to compare, in order of preference, for an extension published per platform:
/// the universal build when there is one, else Linux x64 (what CI and containers run).
const PLATFORMS: &[&str] = &["universal", "linux-x64", "web"];

/// `publisher.name@version`.
pub fn parse_spec(s: &str) -> Result<Spec, Error> {
    let bad = || Error::BadSpec(format!("expected publisher.name@version, got `{s}`"));
    let (id, version) = s.rsplit_once('@').ok_or_else(bad)?;
    if split_id(id).is_none() || !valid_version(version) {
        return Err(bad());
    }
    Ok(Spec {
        name: id.to_string(),
        version: version.to_string(),
    })
}

/// `publisher.name@old..new`.
pub fn parse_range(s: &str) -> Result<(Spec, Spec), Error> {
    let bad = || Error::BadSpec(format!("expected publisher.name@old..new, got `{s}`"));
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

/// `publisher.name` into its parts: letters, digits, `-` and `_` each.
fn split_id(id: &str) -> Option<(&str, &str)> {
    let (namespace, name) = id.split_once('.')?;
    let part = |p: &str| {
        !p.is_empty()
            && p.len() <= 128
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    (part(namespace) && part(name)).then_some((namespace, name))
}

fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.starts_with(|c: char| c.is_ascii_digit())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
}

/// One published version, for one platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub id: String,
    pub version: String,
    /// `universal`, or the platform this build is for.
    pub target: String,
    pub download: String,
    pub sha256: Option<String>,
    /// The Open VSX account that published it.
    pub publisher: Option<String>,
    /// Published through trusted publishing (from CI, with no personal token).
    pub trusted: bool,
    pub timestamp: Option<String>,
}

#[derive(Deserialize)]
struct VersionJson {
    version: String,
    #[serde(rename = "targetPlatform")]
    target_platform: Option<String>,
    files: Files,
    #[serde(rename = "publishedBy")]
    published_by: Option<User>,
    #[serde(rename = "publishedWithTrustedPublishing", default)]
    trusted: bool,
    timestamp: Option<String>,
    #[serde(default)]
    downloads: std::collections::BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Files {
    download: String,
    sha256: Option<String>,
}

#[derive(Deserialize)]
struct User {
    #[serde(rename = "loginName")]
    login_name: Option<String>,
}

pub struct Registry {
    api: String,
    cache: Option<PathBuf>,
    offline: bool,
    agent: ureq::Agent,
    /// For `.vsix` files: extensions that ship a native binary run to 200 MB, and Open VSX
    /// serves them slowly.
    download_agent: ureq::Agent,
}

impl Registry {
    pub fn new(cache: Option<PathBuf>, offline: bool) -> Self {
        Self {
            api: std::env::var("TURNCOAT_OPENVSX_URL")
                .unwrap_or_else(|_| DEFAULT_API.to_string())
                .trim_end_matches('/')
                .to_string(),
            cache,
            offline,
            agent: http_agent(),
            download_agent: http_agent_with(std::time::Duration::from_secs(900)),
        }
    }

    fn cache_path(&self, parts: &[&str]) -> Option<PathBuf> {
        self.cache.as_ref().map(|c| {
            let mut p = c.join("openvsx");
            for part in parts {
                p.push(part);
            }
            p
        })
    }

    /// A URL's body: from `file://`, else the cache, else the network.
    fn get(
        &self,
        url: &str,
        cache: Option<PathBuf>,
        limit: u64,
        what: &str,
    ) -> Result<Vec<u8>, Error> {
        if let Some(path) = url.strip_prefix("file://") {
            return fs::read(path)
                .map_err(|_| Error::BadSpec(format!("{what} is not on Open VSX")));
        }
        if let Some(b) = cache.as_deref().and_then(|p| fs::read(p).ok()) {
            return Ok(b);
        }
        if self.offline {
            return Err(Error::NotCached(what.to_string()));
        }
        let b = http_get(&self.agent, url, limit, None).map_err(|e| match e {
            Error::Network(m) if m.contains("404") => {
                Error::BadSpec(format!("{what} is not on Open VSX"))
            }
            other => other,
        })?;
        if let Some(path) = &cache {
            write_atomic(path, &b);
        }
        Ok(b)
    }

    fn version_json(&self, spec: &Spec, target: Option<&str>) -> Result<VersionJson, Error> {
        let (namespace, name) = split_id(&spec.name)
            .ok_or_else(|| Error::BadSpec(format!("invalid extension id `{}`", spec.name)))?;
        let path = match target {
            Some(t) => format!("{namespace}/{name}/{t}/{}", spec.version),
            None => format!("{namespace}/{name}/{}", spec.version),
        };
        let url = format!("{}/{path}", self.api);
        let file = format!("{}.json", target.unwrap_or("default"));
        let cache = self.cache_path(&["versions", namespace, name, &spec.version, &file]);
        let bytes = self.get(&url, cache, MAX_META_BYTES, &spec.to_string())?;
        serde_json::from_slice(&bytes)
            .map_err(|e| Error::BadManifest(format!("Open VSX metadata for {spec}: {e}")))
    }

    /// A version's metadata, for the platform turncoat compares (see [`PLATFORMS`]).
    pub fn version(&self, spec: &Spec) -> Result<Version, Error> {
        let mut json = self.version_json(spec, None)?;
        let current = json
            .target_platform
            .clone()
            .unwrap_or_else(|| "universal".into());
        let wanted = PLATFORMS
            .iter()
            .find(|p| json.downloads.contains_key(**p) || current == **p)
            .map(|p| p.to_string())
            .or_else(|| json.downloads.keys().next().cloned())
            .unwrap_or_else(|| current.clone());
        if wanted != current {
            json = self.version_json(spec, Some(&wanted))?;
        }
        if json.version != spec.version {
            return Err(Error::BadSpec(format!("{spec} is not on Open VSX")));
        }
        Ok(Version {
            id: spec.name.clone(),
            version: json.version,
            target: json.target_platform.unwrap_or_else(|| "universal".into()),
            download: json.files.download,
            sha256: json.files.sha256,
            publisher: json.published_by.and_then(|u| u.login_name),
            trusted: json.trusted,
            timestamp: json.timestamp,
        })
    }

    /// The verified bytes of a version's `.vsix`.
    pub fn download(&self, v: &Version) -> Result<Vec<u8>, Error> {
        let what = format!("{}@{} ({})", v.id, v.version, v.target);
        let sha_url = v
            .sha256
            .as_deref()
            .ok_or_else(|| Error::Integrity(format!("Open VSX gives no sha256 for {what}")))?;
        let (namespace, name) = split_id(&v.id).unwrap_or((&v.id, ""));
        let sha_cache = self.cache_path(&[
            "versions",
            namespace,
            name,
            &v.version,
            &format!("{}.sha256", v.target),
        ]);
        let text = self.get(sha_url, sha_cache, 4096, &what)?;
        let expected: String = String::from_utf8_lossy(&text)
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Integrity(format!(
                "Open VSX's sha256 for {what} is not a sha256"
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
                Err(Error::Integrity(format!("{what}: sha256 mismatch")))
            }
        };
        let cache = self.cache_path(&["files", &format!("{expected}.vsix")]);
        if let Some(bytes) = cache.as_deref().and_then(|p| fs::read(p).ok())
            && verify(&bytes).is_ok()
        {
            return Ok(bytes);
        }
        if self.offline {
            return Err(Error::NotCached(what));
        }
        let bytes = match v.download.strip_prefix("file://") {
            Some(path) => fs::read(path).map_err(|e| Error::io(std::path::Path::new(path), e))?,
            None => http_get(&self.download_agent, &v.download, MAX_VSIX_BYTES, None)?,
        };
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

    #[test]
    fn specs() {
        let s = parse_spec("redhat.vscode-yaml@1.15.0").unwrap();
        assert_eq!(
            (s.name.as_str(), s.version.as_str()),
            ("redhat.vscode-yaml", "1.15.0")
        );
        let (o, n) = parse_range("nrwl.angular-console@18.94.0..18.95.0").unwrap();
        assert_eq!(
            (o.version.as_str(), n.version.as_str()),
            ("18.94.0", "18.95.0")
        );
        assert_eq!(n.name, "nrwl.angular-console");
        for bad in [
            "vscode-yaml@1.0.0",
            "redhat.@1.0.0",
            "redhat.vscode-yaml",
            "redhat.vscode-yaml@",
            "red hat.x@1.0.0",
            "redhat.x@1.0.0/../y",
            "../x.y@1.0.0",
        ] {
            assert!(parse_spec(bad).is_err(), "{bad}");
        }
    }
}
