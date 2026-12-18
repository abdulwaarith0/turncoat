//! npm ecosystem model: which code runs automatically, and when.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::Error;
use crate::model::Tier;
use crate::tree::{FileTree, normalize};

/// Lifecycle scripts npm runs without the user calling the package.
///
/// `prepare` runs when installing from git or a local folder, so it is install-time too.
pub const INSTALL_HOOKS: &[&str] = &["preinstall", "install", "postinstall"];

/// Lifecycle scripts npm runs only when installing from git or a local folder, never when
/// installing a published tarball from the registry.
pub const GIT_ONLY_HOOKS: &[&str] = &["prepare"];

/// Exact install commands of the standard native-build helpers. Switching to one of these is
/// worth a look but is routine; anything else in the command keeps full severity.
const KNOWN_BUILD_HELPERS: &[&str] = &[
    "node-gyp rebuild",
    "node-gyp-build",
    "node-gyp-build-optional-packages",
    "prebuild-install",
    "prebuild-install || node-gyp rebuild",
    "node-pre-gyp install --fallback-to-build",
];

/// True if `command` is exactly one of the standard native-build helper invocations.
pub fn is_known_build_helper(command: &str) -> bool {
    let normalized = command.split_whitespace().collect::<Vec<_>>().join(" ");
    KNOWN_BUILD_HELPERS.contains(&normalized.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hook {
    pub name: String,
    pub command: String,
    /// True when npm runs it without a `scripts` entry (`binding.gyp` triggers `node-gyp rebuild`).
    pub implicit: bool,
    /// True for hooks that never run for registry installs (see [`GIT_ONLY_HOOKS`]).
    pub git_only: bool,
}

impl Hook {
    /// How automatically the hook's code runs for someone installing the published package.
    pub fn tier(&self) -> Tier {
        if self.git_only {
            Tier::Call
        } else {
            Tier::Install
        }
    }
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    pub scripts: BTreeMap<String, String>,
    pub main: Option<String>,
    /// File targets from `exports` (all conditions).
    pub exports: Vec<String>,
    /// File targets from `bin`.
    pub bin: Vec<String>,
    /// Other files loaded when the package is used: (field, target). Bundlers read `module`
    /// and `browser`; CDNs serve `unpkg` and `jsdelivr` straight to web pages.
    pub other_entries: Vec<(String, String)>,
    /// Every dependency npm installs automatically: name -> (field, range).
    /// npm 7+ installs `peerDependencies` too, so they count.
    pub dependencies: BTreeMap<String, (String, String)>,
    /// Who the package says it is, lowercase: name, keywords, homepage, repository and issue
    /// tracker (not the description: its everyday words would match any host).
    pub about: String,
}

/// Fields besides `main`/`exports` that name a file loaded when the package is used.
const ENTRY_FIELDS: &[&str] = &["module", "browser", "unpkg", "jsdelivr"];

/// Dependency fields npm installs without being asked, least specific last so that a name
/// listed in several fields reports the field that matters most.
const DEPENDENCY_FIELDS: &[&str] = &["peerDependencies", "optionalDependencies", "dependencies"];

impl Manifest {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let v: Value = serde_json::from_slice(bytes)
            .map_err(|e| Error::BadManifest(format!("package.json: {e}")))?;
        let str_field = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        let scripts = v
            .get("scripts")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let mut exports = Vec::new();
        if let Some(e) = v.get("exports") {
            collect_strings(e, &mut exports);
        }
        let mut bin = Vec::new();
        if let Some(b) = v.get("bin") {
            collect_strings(b, &mut bin);
        }
        let mut other_entries = Vec::new();
        for field in ENTRY_FIELDS {
            let mut targets = Vec::new();
            match v.get(*field) {
                Some(Value::String(s)) => targets.push(s.clone()),
                // `browser` may map files to replacements: `{"./a.js": "./a-browser.js"}`.
                Some(Value::Object(map)) => {
                    targets.extend(map.values().filter_map(Value::as_str).map(str::to_string))
                }
                _ => {}
            }
            other_entries.extend(targets.into_iter().map(|t| (field.to_string(), t)));
        }
        let mut dependencies = BTreeMap::new();
        for field in DEPENDENCY_FIELDS {
            if let Some(map) = v.get(*field).and_then(Value::as_object) {
                for (name, range) in map {
                    let range = range.as_str().unwrap_or("").to_string();
                    dependencies.insert(name.clone(), (field.to_string(), range));
                }
            }
        }
        Ok(Self {
            name: str_field("name").unwrap_or_else(|| "<unnamed>".into()),
            version: str_field("version").unwrap_or_else(|| "<unversioned>".into()),
            scripts,
            main: str_field("main"),
            exports,
            bin,
            other_entries,
            dependencies,
            about: about(&v),
        })
    }
}

/// See [`Manifest::about`]. `repository` and `bugs` may be a URL or `{"url": ...}`.
fn about(v: &Value) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for key in ["name", "homepage", "repository", "bugs"] {
        match v.get(key) {
            Some(Value::String(s)) => parts.push(s),
            Some(Value::Object(o)) => parts.extend(o.get("url").and_then(Value::as_str)),
            _ => {}
        }
    }
    if let Some(keywords) = v.get("keywords").and_then(Value::as_array) {
        parts.extend(keywords.iter().filter_map(Value::as_str));
    }
    parts.join(" ").to_ascii_lowercase()
}

fn collect_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
        Value::Object(o) => o.values().for_each(|x| collect_strings(x, out)),
        _ => {}
    }
}

/// Install-time hooks, explicit and implicit.
/// Scripts named like an install hook but with different letter case (`postInstall`). npm and
/// yarn match script names exactly, so these do *not* run on install (checked with npm 10.9 and
/// yarn 1.22); they are still a sign someone meant them to. Returns (name, hook, command).
pub fn hook_lookalikes(manifest: &Manifest) -> Vec<(String, String, String)> {
    manifest
        .scripts
        .iter()
        .filter_map(|(name, command)| {
            let lower = name.to_ascii_lowercase();
            let hook = INSTALL_HOOKS.iter().find(|h| **h == lower)?;
            (name != hook).then(|| (name.clone(), hook.to_string(), command.clone()))
        })
        .collect()
}

pub fn hooks(manifest: &Manifest, tree: &FileTree) -> Vec<Hook> {
    let mut out: Vec<Hook> = INSTALL_HOOKS
        .iter()
        .chain(GIT_ONLY_HOOKS)
        .filter_map(|&name| {
            manifest.scripts.get(name).map(|cmd| Hook {
                name: name.to_string(),
                command: cmd.clone(),
                implicit: false,
                git_only: GIT_ONLY_HOOKS.contains(&name),
            })
        })
        .collect();
    // npm runs `node-gyp rebuild` when binding.gyp exists and neither install nor preinstall is set.
    let has_install =
        manifest.scripts.contains_key("install") || manifest.scripts.contains_key("preinstall");
    if tree.contains("binding.gyp") && !has_install {
        out.push(Hook {
            name: "install".into(),
            command: "node-gyp rebuild".into(),
            implicit: true,
            git_only: false,
        });
    }
    out
}

/// JS files a shell command runs, e.g. `node scripts/setup.js && echo ok` -> `scripts/setup.js`.
pub fn command_targets(command: &str, tree: &FileTree) -> Vec<String> {
    let mut out = Vec::new();
    for token in
        command.split(|c: char| c.is_whitespace() || matches!(c, '&' | '|' | ';' | '(' | ')'))
    {
        let token = token.trim_matches(|c| c == '"' || c == '\'');
        if token.is_empty() || token.starts_with('-') {
            continue;
        }
        if let Some(path) = resolve_file(token, tree)
            && crate::js::is_js_path(&path)
            && !out.contains(&path)
        {
            out.push(path);
        }
    }
    out
}

/// Resolve a package-relative module path the way Node would for a file: exact, `.js`,
/// `.cjs`, `.mjs`, `.json`, then `index.*`.
pub fn resolve_file(spec: &str, tree: &FileTree) -> Option<String> {
    let base = normalize(spec)?;
    let candidates = [
        base.clone(),
        format!("{base}.js"),
        format!("{base}.cjs"),
        format!("{base}.mjs"),
        format!("{base}/index.js"),
        format!("{base}/index.cjs"),
        format!("{base}/index.mjs"),
    ];
    candidates
        .into_iter()
        .find(|c| !c.is_empty() && tree.contains(c))
}

/// Resolve an in-package import (`./x`, `../y`) made by `importer`. Bare specifiers
/// (dependencies, builtins) return `None`.
pub fn resolve_relative(importer: &str, spec: &str, tree: &FileTree) -> Option<String> {
    if !(spec.starts_with("./") || spec.starts_with("../") || spec == "." || spec == "..") {
        return None;
    }
    let dir = importer.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let joined = if dir.is_empty() {
        spec.to_string()
    } else {
        format!("{dir}/{spec}")
    };
    resolve_file(&joined, tree)
}

/// Files that run automatically, with the tier and the entry points that reach them.
///
/// These are only the entry files; [`crate::graph::propagate`] spreads tiers along imports.
pub fn entry_tiers(
    manifest: &Manifest,
    hooks: &[Hook],
    tree: &FileTree,
) -> BTreeMap<String, Entry> {
    let mut map: BTreeMap<String, Entry> = BTreeMap::new();
    let mut mark = |path: String, tier: Tier, via: String| {
        let e = map.entry(path).or_insert(Entry {
            tier,
            reached_from: BTreeSet::new(),
        });
        e.tier = e.tier.min(tier);
        e.reached_from.insert(via);
    };
    for hook in hooks {
        for path in command_targets(&hook.command, tree) {
            mark(path, hook.tier(), hook.name.clone());
        }
    }
    let main = manifest.main.clone().unwrap_or_else(|| "index.js".into());
    if let Some(path) = resolve_file(&main, tree) {
        mark(path, Tier::Import, "main".into());
    }
    for target in &manifest.exports {
        if let Some(path) = resolve_file(target, tree) {
            mark(path, Tier::Import, "exports".into());
        }
    }
    for (field, target) in &manifest.other_entries {
        if let Some(path) = resolve_file(target, tree) {
            mark(path, Tier::Import, field.clone());
        }
    }
    for target in &manifest.bin {
        if let Some(path) = resolve_file(target, tree) {
            mark(path, Tier::Call, "bin".into());
        }
    }
    map
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub tier: Tier,
    pub reached_from: BTreeSet<String>,
}

/// Where npm gets a dependency from, judged from its version spec (as npm-package-arg does).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepSource {
    /// A semver range, version or dist-tag: resolved through the registry.
    Registry,
    /// `npm:<name>@<range>`: the registry, but a *different* package under this name.
    Alias(String),
    /// A git repository (`github:u/r`, `git+https://...`, the `u/r` shorthand, ...). npm runs
    /// the repository's `prepare` script when installing it.
    Git,
    /// A tarball URL.
    Url,
    /// A path on the installing machine (`file:`, `link:`, `./x`).
    Local,
}

impl DepSource {
    pub fn of(spec: &str) -> Self {
        let s = spec.trim();
        let lower = s.to_ascii_lowercase();
        if let Some(rest) = s.strip_prefix("npm:") {
            // `npm:name@range` or `npm:@scope/name@range`; keep only the name.
            let name = match rest.strip_prefix('@') {
                Some(scoped) => format!("@{}", scoped.split('@').next().unwrap_or(scoped)),
                None => rest.split('@').next().unwrap_or(rest).to_string(),
            };
            return Self::Alias(name);
        }
        const GIT_PREFIXES: [&str; 7] = [
            "git+",
            "git://",
            "github:",
            "gitlab:",
            "bitbucket:",
            "gist:",
            "git@",
        ];
        if GIT_PREFIXES.iter().any(|p| lower.starts_with(p)) {
            return Self::Git;
        }
        if lower.starts_with("http://") || lower.starts_with("https://") {
            // npm treats links to known git hosts as git repositories, other links as tarballs.
            let host = lower.split('/').nth(2).unwrap_or("");
            let git_host = [
                "github.com",
                "gitlab.com",
                "bitbucket.org",
                "gist.github.com",
            ]
            .contains(&host);
            let tarball = [".tgz", ".tar.gz", ".tar"]
                .iter()
                .any(|e| lower.ends_with(e));
            return if git_host && !tarball {
                Self::Git
            } else {
                Self::Url
            };
        }
        if lower.starts_with("file:")
            || lower.starts_with("link:")
            || s.starts_with("./")
            || s.starts_with("../")
            || s.starts_with('/')
            || s.starts_with("~/")
            || (s.len() > 2 && s.as_bytes()[1] == b':' && s.as_bytes()[2] == b'\\')
        {
            return Self::Local;
        }
        // A `/` can't appear in a semver range or tag: `user/repo[#ref]` is GitHub shorthand.
        if s.contains('/') && !s.contains(' ') {
            return Self::Git;
        }
        Self::Registry
    }

    /// Code from these sources never went through the registry.
    pub fn bypasses_registry(&self) -> bool {
        matches!(self, Self::Git | Self::Url)
    }

    pub fn describe(&self) -> &'static str {
        match self {
            Self::Registry => "the npm registry",
            Self::Alias(_) => "the npm registry, under another package's name",
            Self::Git => "a git repository",
            Self::Url => "a tarball URL",
            Self::Local => "a local path",
        }
    }
}

/// For a dependency the registry resolves: the package npm fetches and the range it asks for.
/// `"x": "^1"` gives `("x", "^1")`; the alias `"x": "npm:y@^2"` gives `("y", "^2")`. An empty
/// range means any version. `None` for git, URL and local dependencies.
pub fn registry_request<'a>(name: &'a str, spec: &'a str) -> Option<(&'a str, &'a str)> {
    let spec = spec.trim();
    let (name, range) = match DepSource::of(spec) {
        DepSource::Registry => (name, spec),
        DepSource::Alias(_) => {
            let rest = spec.strip_prefix("npm:")?;
            // The version separator is the first `@` after the scope's leading one.
            let at = rest
                .char_indices()
                .skip(1)
                .find(|&(_, c)| c == '@')
                .map(|(i, _)| i);
            match at {
                Some(i) => (&rest[..i], &rest[i + 1..]),
                None => (rest, ""),
            }
        }
        _ => return None,
    };
    Some((name, if range.is_empty() { "*" } else { range }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_requests() {
        for (name, spec, want) in [
            ("x", "^1.2.3", Some(("x", "^1.2.3"))),
            ("x", "", Some(("x", "*"))),
            ("x", " latest ", Some(("x", "latest"))),
            ("x", "npm:y@^2", Some(("y", "^2"))),
            ("x", "npm:@s/y@~1.0.0", Some(("@s/y", "~1.0.0"))),
            ("x", "npm:@s/y", Some(("@s/y", "*"))),
            ("x", "npm:y", Some(("y", "*"))),
            ("x", "github:u/r", None),
            ("x", "https://example.com/x.tgz", None),
            ("x", "file:../x", None),
        ] {
            assert_eq!(registry_request(name, spec), want, "{spec}");
        }
    }

    #[test]
    fn dependency_sources() {
        use DepSource::*;
        for (spec, want) in [
            ("^1.2.3", Registry),
            ("1.x || >=2.5.0", Registry),
            ("latest", Registry),
            ("*", Registry),
            ("", Registry),
            (
                "github:tanstack/router#79ac49eedf774dd4b0cfa308722bc463cfe5885c",
                Git,
            ),
            ("git+https://github.com/a/b.git", Git),
            ("git+ssh://git@github.com:a/b.git#v1", Git),
            ("git://example.invalid/b.git", Git),
            ("gitlab:a/b", Git),
            ("bitbucket:a/b", Git),
            ("gist:11081aaa281", Git),
            ("a/b", Git),
            ("a/b#semver:^1", Git),
            ("https://github.com/a/b", Git),
            ("https://github.com/a/b/archive/main.tar.gz", Url),
            ("https://example.invalid/pkg-1.0.0.tgz", Url),
            ("http://example.invalid/x", Url),
            ("file:../local", Local),
            ("link:../local", Local),
            ("./vendor/x", Local),
            ("/abs/path", Local),
            ("C:\\pkgs\\x", Local),
        ] {
            assert_eq!(DepSource::of(spec), want, "{spec}");
        }
        assert_eq!(DepSource::of("npm:evil@1.0.0"), Alias("evil".into()));
        assert_eq!(DepSource::of("npm:@s/evil@^2"), Alias("@s/evil".into()));
        assert_eq!(DepSource::of("npm:evil"), Alias("evil".into()));
    }

    fn tree(files: &[(&str, &str)]) -> FileTree {
        let mut t = FileTree::new();
        for (p, c) in files {
            t.insert(*p, c.as_bytes().to_vec());
        }
        t
    }

    #[test]
    fn explicit_and_implicit_hooks() {
        let m = Manifest::parse(br#"{"name":"a","version":"1.0.0","scripts":{"postinstall":"node x.js","test":"jest"}}"#).unwrap();
        let t = tree(&[("binding.gyp", "{}"), ("x.js", "")]);
        let h = hooks(&m, &t);
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].name, "postinstall");
        assert!(h[1].implicit && h[1].command == "node-gyp rebuild");
    }

    #[test]
    fn prepare_is_git_only() {
        let m = Manifest::parse(br#"{"scripts":{"prepare":"node build.js"}}"#).unwrap();
        let t = tree(&[("build.js", "")]);
        let h = hooks(&m, &t);
        assert!(h[0].git_only);
        assert_eq!(h[0].tier(), Tier::Call);
        assert_eq!(entry_tiers(&m, &h, &t)["build.js"].tier, Tier::Call);
    }

    #[test]
    fn build_helpers_match_exactly() {
        assert!(is_known_build_helper("node-gyp-build"));
        assert!(is_known_build_helper(
            "prebuild-install  ||  node-gyp rebuild"
        ));
        assert!(!is_known_build_helper(
            "node-gyp-build && curl https://x.example.invalid"
        ));
        assert!(!is_known_build_helper("node install.js"));
    }

    #[test]
    fn install_script_suppresses_implicit_gyp() {
        let m =
            Manifest::parse(br#"{"scripts":{"install":"prebuild-install || node-gyp rebuild"}}"#)
                .unwrap();
        let t = tree(&[("binding.gyp", "{}")]);
        assert!(hooks(&m, &t).iter().all(|h| !h.implicit));
    }

    #[test]
    fn command_targets_resolve() {
        let t = tree(&[("scripts/setup.js", ""), ("lib/index.js", "")]);
        assert_eq!(
            command_targets("node ./scripts/setup.js --flag && node lib", &t),
            vec!["scripts/setup.js", "lib/index.js"]
        );
    }

    #[test]
    fn hook_lookalikes_are_found_but_are_not_hooks() {
        let m = Manifest::parse(
            br#"{"scripts":{"postInstall":"node bundle.js","PREINSTALL":"x","postinstall":"y","build":"z"}}"#,
        )
        .unwrap();
        assert_eq!(
            hook_lookalikes(&m),
            vec![
                ("PREINSTALL".into(), "preinstall".into(), "x".into()),
                (
                    "postInstall".into(),
                    "postinstall".into(),
                    "node bundle.js".into()
                ),
            ]
        );
        let names: Vec<_> = hooks(&m, &FileTree::new())
            .into_iter()
            .map(|h| h.name)
            .collect();
        assert_eq!(names, vec!["postinstall"]);
    }

    #[test]
    fn bundler_and_cdn_entry_fields() {
        let m = Manifest::parse(
            br#"{"main":"index.cjs","module":"dist/index.mjs","unpkg":"dist/cdn.js",
                "browser":{"./index.cjs":"./dist/browser.js","fs":false}}"#,
        )
        .unwrap();
        let t = tree(&[
            ("index.cjs", ""),
            ("dist/index.mjs", ""),
            ("dist/cdn.js", ""),
            ("dist/browser.js", ""),
            ("dist/unused.js", ""),
        ]);
        let e = entry_tiers(&m, &hooks(&m, &t), &t);
        let got: Vec<(String, Tier, Vec<String>)> = e
            .iter()
            .map(|(p, e)| (p.clone(), e.tier, e.reached_from.iter().cloned().collect()))
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "dist/browser.js".into(),
                    Tier::Import,
                    vec!["browser".into()]
                ),
                ("dist/cdn.js".into(), Tier::Import, vec!["unpkg".into()]),
                ("dist/index.mjs".into(), Tier::Import, vec!["module".into()]),
                ("index.cjs".into(), Tier::Import, vec!["main".into()]),
            ]
        );
    }

    #[test]
    fn tiers_take_the_most_automatic() {
        let m =
            Manifest::parse(br#"{"main":"lib/a.js","scripts":{"postinstall":"node lib/a.js"}}"#)
                .unwrap();
        let t = tree(&[("lib/a.js", "")]);
        let h = hooks(&m, &t);
        let e = entry_tiers(&m, &h, &t);
        let a = &e["lib/a.js"];
        assert_eq!(a.tier, Tier::Install);
        assert_eq!(
            a.reached_from.iter().cloned().collect::<Vec<_>>(),
            vec!["main", "postinstall"]
        );
    }
}
