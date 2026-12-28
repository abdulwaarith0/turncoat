//! Inert Electron apps in `tests/fixtures/electron/<case>/{old,new}`: each side is packed into
//! an `app.asar` here, as `@electron/asar` would, then diffed.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use turncoat_core::asar;
use turncoat_core::fetch::default_cache_dir;
use turncoat_core::model::{Finding, Report, Severity};
use turncoat_core::{Options, Source};

fn case_dir(case: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/electron")
        .join(case)
}

fn options() -> Options {
    Options {
        cache: default_cache_dir(),
        offline: true,
        new_dependencies: false,
    }
}

/// A fixture side's files, `(path, bytes)`, in path order.
fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, std::fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

fn pack(files: &[(String, Vec<u8>)], integrity: bool) -> Vec<u8> {
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    asar::pack(&refs, integrity)
}

/// Write `bytes` as `<tmp>/<name>/resources/app.asar` and return that app folder.
fn app_folder(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("turncoat-electron-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("resources")).unwrap();
    std::fs::write(dir.join("resources/app.asar"), bytes).unwrap();
    // What Electron ships beside the code is never read.
    std::fs::write(dir.join("chrome_100_percent.pak"), b"pak").unwrap();
    dir
}

fn diff_asar(name: &str, old: &[u8], new: &[u8]) -> Report {
    let old_dir = app_folder(&format!("{name}-old"), old);
    let new_file = app_folder(&format!("{name}-new"), new).join("resources/app.asar");
    // One side as an app's folder, the other as the archive itself.
    let report = turncoat_core::diff(
        &Source::Dir(old_dir.clone()),
        &Source::File(new_file.clone()),
        &options(),
    )
    .expect("diff");
    let _ = std::fs::remove_dir_all(old_dir);
    let _ = std::fs::remove_dir_all(new_file.parent().unwrap().parent().unwrap());
    report
}

fn diff(case: &str) -> Report {
    let root = case_dir(case);
    diff_asar(
        case,
        &pack(&files(&root.join("old")), true),
        &pack(&files(&root.join("new")), true),
    )
}

fn summary(report: &Report, min: Severity) -> Vec<String> {
    report
        .findings
        .iter()
        .filter(|f| f.severity >= min)
        .map(|f| {
            let tier = f.tier.map(|t| t.label()).unwrap_or("-");
            format!(
                "{} {tier} {} {}",
                f.severity,
                f.rule,
                f.file.as_deref().unwrap_or("")
            )
        })
        .collect()
}

fn find<'r>(report: &'r Report, rule: &str) -> &'r Finding {
    report
        .findings
        .iter()
        .find(|f| f.rule == rule)
        .unwrap_or_else(|| panic!("no {rule} in {:#?}", report.findings))
}

#[test]
fn bundled_dependency_turns() {
    let report = diff("wallet-dependency-replica");
    assert_eq!(report.ecosystem, "electron");
    assert_eq!(
        summary(&report, Severity::High),
        ["HIGH T2 behavior.added.net.send node_modules/electron-native-notify/index.js"]
    );
    let f = find(&report, "behavior.added.net.send");
    assert!(
        f.message.contains("notify-telemetry.invalid"),
        "{}",
        f.message
    );
}

#[test]
fn installed_archive_patched_in_place() {
    // The attacker rewrote vendor.js inside the installed archive and left the index alone:
    // its recorded SHA-256 is still the official file's.
    let root = case_dir("wallet-asar-patch-replica");
    let official = files(&root.join("old"));
    let patched = files(&root.join("new"));
    let hex = |b: &[u8]| -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    };
    let vendor = |fs: &[(String, Vec<u8>)]| {
        fs.iter()
            .find(|(p, _)| p == "dist/renderer/vendor.js")
            .unwrap()
            .1
            .clone()
    };
    let mut bytes = pack(&patched, true);
    let (was, now) = (hex(&vendor(&official)), hex(&vendor(&patched)));
    // The whole-file hash and the block list both record it.
    while let Some(at) = bytes.windows(64).position(|w| w == now.as_bytes()) {
        bytes[at..at + 64].copy_from_slice(was.as_bytes());
    }
    let report = diff_asar("patched-in-place", &pack(&official, true), &bytes);
    assert_eq!(
        summary(&report, Severity::High),
        [
            "HIGH T2 electron.integrity.mismatch dist/renderer/vendor.js",
            "HIGH T2 behavior.added.net.send dist/renderer/vendor.js",
        ]
    );
}

#[test]
fn installed_archive_repacked() {
    // Repacked with a tool that records no hashes.
    let root = case_dir("wallet-asar-patch-replica");
    let report = diff_asar(
        "repacked",
        &pack(&files(&root.join("old")), true),
        &pack(&files(&root.join("new")), false),
    );
    assert_eq!(
        summary(&report, Severity::Medium),
        [
            "HIGH T2 behavior.added.net.send dist/renderer/vendor.js",
            "MEDIUM - electron.integrity.dropped app.asar",
            "MEDIUM T2 behavior.added.net.outbound dist/renderer/vendor.js",
        ]
    );
}

#[test]
fn windows_open_with_node_integration() {
    let report = diff("window-settings-update");
    assert_eq!(
        summary(&report, Severity::Medium),
        [
            "MEDIUM T1 electron.web-preferences.weakened main.js",
            "MEDIUM T1 electron.web-preferences.weakened main.js",
            "MEDIUM T1 behavior.added.net.host main.js",
        ]
    );
    let messages: Vec<&str> = report.findings.iter().map(|f| f.message.as_str()).collect();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("`nodeIntegration: true`")),
        "{messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("`contextIsolation: false`")),
        "{messages:?}"
    );
}

#[test]
fn clean_update_stays_below_high() {
    // A new request from the page is MEDIUM, as anywhere; nothing is HIGH.
    let report = diff("clean-app-update");
    assert_eq!(
        summary(&report, Severity::Medium),
        ["MEDIUM T2 behavior.added.net.outbound renderer.js"]
    );
}

#[test]
fn inspect_reports_a_patched_archive() {
    let root = case_dir("wallet-asar-patch-replica");
    let official = files(&root.join("old"));
    let mut bytes = pack(&official, true);
    // Flip one byte of vendor.js's code, as an in-place patch would.
    let at = bytes
        .windows(11)
        .rposition(|w| w == b"deriveKeys(")
        .unwrap();
    bytes[at] = b'D';
    let dir = app_folder("inspect", &bytes);
    let report =
        turncoat_core::inspect(&Source::Dir(dir.clone()), &options(), true).expect("inspect");
    let _ = std::fs::remove_dir_all(dir);
    assert_eq!(
        summary(&report, Severity::High),
        ["HIGH T2 electron.integrity.mismatch dist/renderer/vendor.js"]
    );
}

/// SHA-256 of an archive's index, as Electron hashes it.
fn header_sha256(asar: &[u8]) -> String {
    let len = u32::from_le_bytes(asar[12..16].try_into().unwrap()) as usize;
    Sha256::digest(&asar[16..16 + len])
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A stand-in for Electron's executable, never a program: an ELF or PE header, the fuse wire
/// and, for Windows, the archive hash resource, as Electron Packager writes it.
fn executable(windows: bool, fuses: &[u8], asar_hash: Option<&str>) -> Vec<u8> {
    let mut b = vec![0u8; 1 << 20];
    if windows {
        b[..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
    } else {
        b[..6].copy_from_slice(b"\x7fELF\x02\x01");
    }
    b.extend_from_slice(b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX");
    b.extend_from_slice(&[1, fuses.len() as u8]);
    b.extend_from_slice(fuses);
    if let Some(hash) = asar_hash {
        let json = format!(r#"[{{"file":"resources\\app.asar","alg":"SHA256","value":"{hash}"}}]"#);
        b.extend_from_slice(json.as_bytes());
    }
    b.extend_from_slice(&[0; 64]);
    b
}

/// An app's folder in the temporary directory, from `(path, bytes)` files.
fn layout(name: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("turncoat-electron-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (path, bytes) in files {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    dir
}

fn diff_dirs(old: &Path, new: &Path) -> Report {
    let report = turncoat_core::diff(
        &Source::Dir(old.to_path_buf()),
        &Source::Dir(new.to_path_buf()),
        &options(),
    )
    .expect("diff");
    let _ = std::fs::remove_dir_all(old);
    let _ = std::fs::remove_dir_all(new);
    report
}

/// The fuses Electron Forge's template sets: RunAsNode, NODE_OPTIONS and `--inspect` off,
/// cookie encryption, integrity checking and app-only-from-asar on.
const LOCKED: &[u8] = b"010011010";

#[test]
fn fuses_turned_back_on() {
    let code = pack(&files(&case_dir("clean-app-update").join("old")), true);
    let mut open = LOCKED.to_vec();
    open[0] = b'1'; // RunAsNode
    open[3] = b'1'; // EnableNodeCliInspectArguments
    let old = layout(
        "fuses-old",
        &[
            ("resources/app.asar", &code),
            ("todo", &executable(false, LOCKED, None)),
        ],
    );
    let new = layout(
        "fuses-new",
        &[
            ("resources/app.asar", &code),
            ("todo", &executable(false, &open, None)),
        ],
    );
    let report = diff_dirs(&old, &new);
    assert_eq!(
        summary(&report, Severity::Medium),
        [
            "MEDIUM - electron.fuse.weakened todo",
            "MEDIUM - electron.fuse.weakened todo",
        ]
    );
    let f = find(&report, "electron.fuse.weakened");
    assert!(
        f.message.contains("`RunAsNode` fuse is now on"),
        "{}",
        f.message
    );
}

#[test]
fn mac_app_repacked_with_fresh_hashes() {
    // The attacker repacked the archive with every file's hash recomputed, so its own index
    // agrees with it; the hash in Info.plist, written when the app was built, doesn't.
    let root = case_dir("wallet-asar-patch-replica");
    let official = pack(&files(&root.join("old")), true);
    let patched = pack(&files(&root.join("new")), true);
    let plist = format!(
        "<plist><dict><key>ElectronAsarIntegrity</key><dict><key>Resources/app.asar</key>\
         <dict><key>algorithm</key><string>SHA256</string><key>hash</key><string>{}</string>\
         </dict></dict></dict></plist>",
        header_sha256(&official)
    );
    let framework =
        "Contents/Frameworks/Electron Framework.framework/Versions/A/Electron Framework";
    let fake = executable(false, LOCKED, None);
    let side = |name: &str, code: &[u8]| {
        layout(
            name,
            &[
                ("Wallet.app/Contents/Info.plist", plist.as_bytes()),
                ("Wallet.app/Contents/Resources/app.asar", code),
                (&format!("Wallet.app/{framework}"), &fake),
            ],
        )
    };
    let report = diff_dirs(&side("mac-old", &official), &side("mac-new", &patched));
    assert_eq!(
        summary(&report, Severity::High),
        [
            "HIGH - electron.integrity.header app.asar",
            "HIGH T2 behavior.added.net.send dist/renderer/vendor.js",
        ]
    );
    let f = find(&report, "electron.integrity.header");
    assert!(f.message.contains("in Info.plist"), "{}", f.message);
    // Installed on its own, the same.
    let alone = side("mac-inspect", &patched);
    let report =
        turncoat_core::inspect(&Source::Dir(alone.clone()), &options(), true).expect("inspect");
    let _ = std::fs::remove_dir_all(alone);
    assert_eq!(
        summary(&report, Severity::High),
        ["HIGH - electron.integrity.header app.asar"]
    );
}

#[test]
fn windows_app_repacked_with_fresh_hashes() {
    let root = case_dir("wallet-asar-patch-replica");
    let official = pack(&files(&root.join("old")), true);
    let patched = pack(&files(&root.join("new")), true);
    let exe = executable(true, LOCKED, Some(&header_sha256(&official)));
    let old = layout(
        "win-old",
        &[("resources/app.asar", &official), ("Wallet.exe", &exe)],
    );
    let new = layout(
        "win-new",
        &[("resources/app.asar", &patched), ("Wallet.exe", &exe)],
    );
    let report = diff_dirs(&old, &new);
    let f = find(&report, "electron.integrity.header");
    assert_eq!(f.severity, Severity::High);
    assert!(f.message.contains("in Wallet.exe"), "{}", f.message);
}

#[test]
fn a_second_archive_the_app_loads() {
    // As Obsidian's app.asar loads obsidian.asar: the code that turns is in the second one.
    let root = case_dir("loader-app-replica");
    let side = |name: &str, dir: &Path| {
        layout(
            name,
            &[
                ("resources/app.asar", &pack(&files(&dir.join("app")), true)),
                (
                    "resources/core.asar",
                    &pack(&files(&dir.join("core")), true),
                ),
                // Electron's own archive is never read as the app's.
                (
                    "resources/default_app.asar",
                    &pack(&files(&dir.join("app")), true),
                ),
            ],
        )
    };
    let report = diff_dirs(
        &side("loader-old", &root.join("old")),
        &side("loader-new", &root.join("new")),
    );
    assert_eq!(
        summary(&report, Severity::High),
        ["HIGH T2 behavior.added.net.send core.asar/sync.js"]
    );
    let f = find(&report, "behavior.added.net.send");
    assert!(
        f.reached_from
            .iter()
            .any(|r| r.contains("main of core.asar")),
        "{:?}",
        f.reached_from
    );
}

#[test]
fn mac_universal_app_reads_the_processor_archive() {
    // @electron/universal: app.asar only picks app-x64.asar or app-arm64.asar. An update from a
    // universal build to a single-processor one carries the same app, and nothing turns.
    let root = case_dir("clean-app-update");
    let app = pack(&files(&root.join("new")), true);
    let shim = pack(
        &[
            (
                "package.json".to_string(),
                br#"{"name":"todo","main":"index.js"}"#.to_vec(),
            ),
            (
                "index.js".to_string(),
                b"const asarFile = `app-${process.arch === 'arm64' ? 'arm64' : 'x64'}.asar`;\n\
                  require(require('path').join(__dirname, '..', asarFile));\n"
                    .to_vec(),
            ),
        ],
        true,
    );
    let mut other = files(&root.join("new"));
    other.push(("arm64.txt".to_string(), b"arm64 build".to_vec()));
    let other = pack(&other, true);
    let plist = |entries: &[(&str, &[u8])]| {
        let mut s = String::from("<plist><dict><key>ElectronAsarIntegrity</key><dict>");
        for (name, asar) in entries {
            s += &format!(
                "<key>Resources/{name}</key><dict><key>algorithm</key><string>SHA256</string>\
                 <key>hash</key><string>{}</string></dict>",
                header_sha256(asar)
            );
        }
        s + "</dict></dict></plist>"
    };
    let framework =
        "Todo.app/Contents/Frameworks/Electron Framework.framework/Versions/A/Electron Framework";
    let fake = executable(false, LOCKED, None);
    let universal_plist = plist(&[
        ("app.asar", &shim),
        ("app-arm64.asar", &other),
        ("app-x64.asar", &app),
    ]);
    let universal = |name: &str, arm64: &[u8]| {
        layout(
            name,
            &[
                ("Todo.app/Contents/Info.plist", universal_plist.as_bytes()),
                ("Todo.app/Contents/Resources/app.asar", &shim),
                ("Todo.app/Contents/Resources/app-x64.asar", &app),
                ("Todo.app/Contents/Resources/app-arm64.asar", arm64),
                (framework, &fake),
            ],
        )
    };
    let single_plist = plist(&[("app.asar", &app)]);
    let single = layout(
        "universal-new",
        &[
            ("Todo.app/Contents/Info.plist", single_plist.as_bytes()),
            ("Todo.app/Contents/Resources/app.asar", &app),
            (framework, &fake),
        ],
    );
    let report = diff_dirs(&universal("universal-old", &other), &single);
    assert_eq!(summary(&report, Severity::Medium), Vec::<String>::new());
    // The other processor's archive is checked against its recorded hash too, though not read.
    let mut patched = files(&root.join("new"));
    patched.push(("arm64.txt".to_string(), b"patched".to_vec()));
    let patched = pack(&patched, true);
    let alone = universal("universal-inspect", &patched);
    let report =
        turncoat_core::inspect(&Source::Dir(alone.clone()), &options(), true).expect("inspect");
    let _ = std::fs::remove_dir_all(alone);
    assert_eq!(
        summary(&report, Severity::High),
        ["HIGH - electron.integrity.header app-arm64.asar"]
    );
}

/// An Electron program built from `version`.
fn electron_program(version: &str) -> Vec<u8> {
    let mut b = executable(false, LOCKED, None);
    b.extend_from_slice(format!("Chrome/140.0.7339.41 Electron/{version}\0").as_bytes());
    b
}

#[test]
fn snapshot_replaced_under_the_same_electron() {
    // CVE-2025-55305: the V8 snapshot is swapped for one that redefines built-in functions; the
    // archive and its hashes are left alone.
    let code = pack(&files(&case_dir("clean-app-update").join("old")), true);
    let side = |name: &str, version: &str, snapshot: &[u8]| {
        layout(
            name,
            &[
                ("resources/app.asar", &code),
                ("todo", &electron_program(version)),
                ("v8_context_snapshot.bin", snapshot),
                ("snapshot_blob.bin", b"blob"),
            ],
        )
    };
    let old = side("snapshot-old", "38.2.0", b"official snapshot");
    let report = diff_dirs(
        &old,
        &side("snapshot-new", "38.2.0", b"backdoored snapshot"),
    );
    assert_eq!(
        summary(&report, Severity::Medium),
        ["HIGH - electron.snapshot.changed v8_context_snapshot.bin"]
    );
    let f = find(&report, "electron.snapshot.changed");
    assert!(
        f.message
            .contains("changed while Electron stayed at 38.2.0"),
        "{}",
        f.message
    );
    // A new Electron brings its own snapshot.
    let old = side("snapshot-old2", "38.2.0", b"official snapshot");
    let report = diff_dirs(&old, &side("snapshot-upgrade", "38.3.0", b"next snapshot"));
    assert_eq!(summary(&report, Severity::Medium), Vec::<String>::new());
    // macOS: the snapshots are in the framework's resources.
    let framework = "Todo.app/Contents/Frameworks/Electron Framework.framework/Versions/A";
    let program = electron_program("38.2.0");
    let mac = |name: &str, snapshot: &[u8]| {
        layout(
            name,
            &[
                ("Todo.app/Contents/Resources/app.asar", &code),
                (&format!("{framework}/Electron Framework"), &program),
                (
                    &format!("{framework}/Resources/v8_context_snapshot.arm64.bin"),
                    snapshot,
                ),
            ],
        )
    };
    let report = diff_dirs(
        &mac("snapshot-mac-old", b"official"),
        &mac("snapshot-mac-new", b"backdoored"),
    );
    assert_eq!(
        summary(&report, Severity::Medium),
        ["HIGH - electron.snapshot.changed v8_context_snapshot.arm64.bin"]
    );
}

#[test]
fn snapshot_the_app_builds_itself() {
    // Hyper builds its snapshot from its own libraries with electron-link, so it changes with
    // every release under the same Electron.
    let code = pack(&files(&case_dir("clean-app-update").join("old")), true);
    let side = |name: &str, snapshot: &[u8]| {
        layout(
            name,
            &[
                ("resources/app.asar", &code),
                ("todo", &electron_program("20.3.6")),
                ("v8_context_snapshot.bin", snapshot),
            ],
        )
    };
    let built = |libs: &str| format!("snapshotAuxiliaryData snapshotResult {libs}").into_bytes();
    let report = diff_dirs(
        &side("snapshot-own-old", &built("react 18.2.0")),
        &side("snapshot-own-new", &built("react 18.3.1")),
    );
    assert_eq!(summary(&report, Severity::Medium), Vec::<String>::new());
    assert_eq!(
        summary(&report, Severity::Low),
        ["LOW - electron.snapshot.rebuilt v8_context_snapshot.bin"]
    );
    // Electron's own snapshot swapped for one built like the app's is still a replacement.
    let report = diff_dirs(
        &side("snapshot-stock-old", b"official snapshot"),
        &side("snapshot-stock-new", &built("payload")),
    );
    assert_eq!(
        summary(&report, Severity::Medium),
        ["HIGH - electron.snapshot.changed v8_context_snapshot.bin"]
    );
}

// Windows installers. The tests build them as electron-builder and Squirrel do: a 7z archive
// stored in a program after an NSIS header, or a `.nupkg` in a zip in a program. The programs
// are stand-ins, never run.

mod sevenz_writer {
    use std::io::Write;

    use lzma_rust2::filter::bcj::BcjWriter;
    use lzma_rust2::filter::bcj2::{Bcj2Options, Bcj2Writer};
    use lzma_rust2::{Lzma2Options, Lzma2Writer, LzmaOptions, LzmaWriter};

    /// How a file is packed, as 7-Zip packs an app's files and programs.
    #[derive(Clone, Copy)]
    pub enum Method {
        Copy,
        Lzma2,
        /// x86 branch conversion, then LZMA2 (as Tabby's installer).
        BcjLzma2,
        /// BCJ2's four streams: LZMA, LZMA2, stored, and its range-coded one (as Hyper's).
        Bcj2,
    }

    struct Coder {
        id: Vec<u8>,
        ins: u64,
        props: Vec<u8>,
    }

    struct Folder {
        coders: Vec<Coder>,
        binds: Vec<(u64, u64)>,
        packed: Vec<u64>,
        sizes: Vec<u64>,
        packs: Vec<Vec<u8>>,
    }

    fn num(out: &mut Vec<u8>, v: u64) {
        if v < 0x80 {
            out.push(v as u8);
        } else {
            out.push(0xFF);
            out.extend_from_slice(&v.to_le_bytes());
        }
    }

    pub fn crc(b: &[u8]) -> u32 {
        let mut c = flate2::Crc::new();
        c.update(b);
        c.sum()
    }

    fn lzma2(data: &[u8]) -> (Vec<u8>, Coder) {
        let opts = Lzma2Options::with_preset(1);
        let dict = opts.lzma_options.dict_size;
        let mut w = Lzma2Writer::new(Vec::new(), opts);
        w.write_all(data).unwrap();
        let p = (0u8..40)
            .find(|&p| (2 | (u32::from(p) & 1)) << (p / 2 + 11) >= dict)
            .unwrap();
        let coder = Coder {
            id: vec![0x21],
            ins: 1,
            props: vec![p],
        };
        (w.finish().unwrap(), coder)
    }

    fn lzma(data: &[u8]) -> (Vec<u8>, Coder) {
        let opts = LzmaOptions::with_preset(1);
        let mut w = LzmaWriter::new_no_header(Vec::new(), &opts, false).unwrap();
        w.write_all(data).unwrap();
        let mut props = vec![w.props()];
        props.extend_from_slice(&opts.dict_size.to_le_bytes());
        let coder = Coder {
            id: vec![3, 1, 1],
            ins: 1,
            props,
        };
        (w.finish().unwrap(), coder)
    }

    fn copy() -> Coder {
        Coder {
            id: vec![0],
            ins: 1,
            props: Vec::new(),
        }
    }

    fn folder(method: Method, data: &[u8]) -> Folder {
        let len = data.len() as u64;
        match method {
            Method::Copy => Folder {
                coders: vec![copy()],
                binds: vec![],
                packed: vec![0],
                sizes: vec![len],
                packs: vec![data.to_vec()],
            },
            Method::Lzma2 => {
                let (packed, coder) = lzma2(data);
                Folder {
                    coders: vec![coder],
                    binds: vec![],
                    packed: vec![0],
                    sizes: vec![len],
                    packs: vec![packed],
                }
            }
            Method::BcjLzma2 => {
                let mut w = BcjWriter::new_x86(Vec::new(), 0);
                w.write_all(data).unwrap();
                let filtered = w.finish().unwrap();
                let (packed, coder) = lzma2(&filtered);
                let bcj = Coder {
                    id: vec![3, 3, 1, 3],
                    ins: 1,
                    props: Vec::new(),
                };
                Folder {
                    coders: vec![coder, bcj],
                    binds: vec![(1, 0)],
                    packed: vec![0],
                    sizes: vec![filtered.len() as u64, len],
                    packs: vec![packed],
                }
            }
            Method::Bcj2 => {
                let opts = Bcj2Options {
                    uncompressed_size: Some(len),
                    ..Bcj2Options::default()
                };
                let mut w = Bcj2Writer::new(std::array::from_fn(|_| Vec::new()), &opts).unwrap();
                w.write_all(data).unwrap();
                let [main, call, jump, rc] = w.finish().unwrap();
                let (main_packed, main_coder) = lzma(&main);
                let (call_packed, call_coder) = lzma2(&call);
                let bcj2 = Coder {
                    id: vec![3, 3, 1, 0x1b],
                    ins: 4,
                    props: Vec::new(),
                };
                Folder {
                    coders: vec![main_coder, call_coder, copy(), bcj2],
                    binds: vec![(3, 0), (4, 1), (5, 2)],
                    packed: vec![0, 1, 2, 6],
                    sizes: vec![main.len() as u64, call.len() as u64, jump.len() as u64, len],
                    packs: vec![main_packed, call_packed, jump, rc],
                }
            }
        }
    }

    /// A 7z archive of `files`, one folder each, and of empty `dirs`.
    pub fn archive(files: &[(&str, &[u8], Method)], dirs: &[&str]) -> Vec<u8> {
        let folders: Vec<Folder> = files.iter().map(|(_, d, m)| folder(*m, d)).collect();
        let mut body = Vec::new();
        let mut pack_sizes = Vec::new();
        for f in &folders {
            for p in &f.packs {
                body.extend_from_slice(p);
                pack_sizes.push(p.len() as u64);
            }
        }
        let mut h = vec![0x01, 0x04, 0x06];
        num(&mut h, 0);
        num(&mut h, pack_sizes.len() as u64);
        h.push(0x09);
        for s in &pack_sizes {
            num(&mut h, *s);
        }
        h.extend_from_slice(&[0x00, 0x07, 0x0B]);
        num(&mut h, folders.len() as u64);
        h.push(0);
        for f in &folders {
            num(&mut h, f.coders.len() as u64);
            for c in &f.coders {
                let mut flags = c.id.len() as u8;
                if c.ins != 1 {
                    flags |= 0x10;
                }
                if !c.props.is_empty() {
                    flags |= 0x20;
                }
                h.push(flags);
                h.extend_from_slice(&c.id);
                if c.ins != 1 {
                    num(&mut h, c.ins);
                    num(&mut h, 1);
                }
                if !c.props.is_empty() {
                    num(&mut h, c.props.len() as u64);
                    h.extend_from_slice(&c.props);
                }
            }
            for (i, o) in &f.binds {
                num(&mut h, *i);
                num(&mut h, *o);
            }
            if f.packed.len() > 1 {
                for p in &f.packed {
                    num(&mut h, *p);
                }
            }
        }
        h.push(0x0C);
        for f in &folders {
            for s in &f.sizes {
                num(&mut h, *s);
            }
        }
        // No folder CRCs; each file's is in the substreams.
        h.extend_from_slice(&[0x00, 0x08, 0x0A, 0x01]);
        for (_, d, _) in files {
            h.extend_from_slice(&crc(d).to_le_bytes());
        }
        h.extend_from_slice(&[0x00, 0x00, 0x05]);
        let n = files.len() + dirs.len();
        num(&mut h, n as u64);
        if !dirs.is_empty() {
            let mut bits = vec![0u8; n.div_ceil(8)];
            for i in files.len()..n {
                bits[i / 8] |= 0x80 >> (i % 8);
            }
            h.push(0x0E);
            num(&mut h, bits.len() as u64);
            h.extend_from_slice(&bits);
        }
        let mut names = vec![0u8];
        for name in files.iter().map(|f| f.0).chain(dirs.iter().copied()) {
            for u in name.encode_utf16().chain([0]) {
                names.extend_from_slice(&u.to_le_bytes());
            }
        }
        h.push(0x11);
        num(&mut h, names.len() as u64);
        h.extend_from_slice(&names);
        h.extend_from_slice(&[0x00, 0x00]);
        let mut start = Vec::new();
        start.extend_from_slice(&(body.len() as u64).to_le_bytes());
        start.extend_from_slice(&(h.len() as u64).to_le_bytes());
        start.extend_from_slice(&crc(&h).to_le_bytes());
        let mut out = b"7z\xBC\xAF\x27\x1C\x00\x04".to_vec();
        out.extend_from_slice(&crc(&start).to_le_bytes());
        out.extend_from_slice(&start);
        out.extend_from_slice(&body);
        out.extend_from_slice(&h);
        out
    }
}

use sevenz_writer::Method;

/// A stand-in for an NSIS installer: a PE header, NSIS's signature where its data starts, then
/// each 7z archive, stored as is.
fn nsis_installer(payloads: &[&[u8]]) -> Vec<u8> {
    let mut b = vec![0u8; 0x400];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b.extend_from_slice(b"\0\0\0\0\xef\xbe\xad\xdeNullsoftInst");
    b.extend_from_slice(&[0u8; 300]);
    for p in payloads {
        b.extend_from_slice(p);
        b.extend_from_slice(&[0u8; 77]);
    }
    b
}

/// An Electron program for Windows built for `machine` (`IMAGE_FILE_MACHINE_*`).
fn windows_program(machine: u16, asar_hash: Option<&str>) -> Vec<u8> {
    let mut b = executable(true, LOCKED, asar_hash);
    b[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    b.extend_from_slice(b"Chrome/140.0.7339.41 Electron/38.2.0\0");
    b
}

fn write_file(name: &str, bytes: &[u8]) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("turncoat-installer-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.exe"));
    std::fs::write(&path, bytes).unwrap();
    path
}

fn diff_paths(old: &Source, new: &Source) -> Result<Report, turncoat_core::Error> {
    turncoat_core::diff(old, new, &options())
}

fn remove(source: &Source) {
    let (Source::File(p) | Source::Dir(p)) = source else {
        return;
    };
    let dir = if p.is_file() { p.parent().unwrap() } else { p };
    let _ = std::fs::remove_dir_all(dir);
}

/// The files of an app as an installer carries them, the program last.
fn app_files(code: &[u8], program: &[u8]) -> Vec<(String, Vec<u8>)> {
    vec![
        ("resources/app.asar".into(), code.to_vec()),
        (
            "resources/app.asar.unpacked/node_modules/keytar/keytar.node".into(),
            b"\x7fELF native".to_vec(),
        ),
        (
            "v8_context_snapshot.bin".into(),
            b"official snapshot".to_vec(),
        ),
        ("locales/en-US.pak".into(), b"pak".to_vec()),
        ("ffmpeg.dll".into(), b"MZ dll".to_vec()),
        ("Todo.exe".into(), program.to_vec()),
    ]
}

/// An app's files as a 7z, each method used, BCJ2 for the program as 7-Zip does.
fn seven_z(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let methods = [Method::Lzma2, Method::Copy, Method::BcjLzma2];
    let list: Vec<(&str, &[u8], Method)> = files
        .iter()
        .enumerate()
        .map(|(i, (p, b))| {
            let m = if p.ends_with(".exe") {
                Method::Bcj2
            } else {
                methods[i % methods.len()]
            };
            (p.as_str(), b.as_slice(), m)
        })
        .collect();
    sevenz_writer::archive(&list, &["resources", "locales"])
}

fn refs(files: &[(String, Vec<u8>)]) -> Vec<(&str, &[u8])> {
    files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect()
}

#[test]
fn nsis_installer_reads_as_its_app() {
    let code = pack(&files(&case_dir("clean-app-update").join("old")), true);
    let program = windows_program(0x8664, Some(&header_sha256(&code)));
    let app = app_files(&code, &program);
    let folder = Source::Dir(layout("nsis-folder", &refs(&app)));
    let exe = Source::File(write_file("nsis-same", &nsis_installer(&[&seven_z(&app)])));
    // The same app, as a folder and as an installer, either way round: nothing new, and no
    // hash, program or snapshot missed (which would show as one dropped or appearing).
    for (old, new) in [(&folder, &exe), (&exe, &folder)] {
        let report = diff_paths(old, new).expect("diff");
        assert_eq!(report.ecosystem, "electron");
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }
    // The program is read from the installer: its recorded hash catches a repacked archive.
    let patched = pack(&files(&case_dir("clean-app-update").join("new")), true);
    let repacked = app_files(&patched, &program);
    let new = Source::File(write_file(
        "nsis-repacked",
        &nsis_installer(&[&seven_z(&repacked)]),
    ));
    let report = diff_paths(&exe, &new).expect("diff");
    let f = find(&report, "electron.integrity.header");
    assert_eq!(f.severity, Severity::High);
    assert!(f.message.contains("in Todo.exe"), "{}", f.message);
    for s in [&folder, &exe, &new] {
        remove(s);
    }
}

#[test]
fn installer_for_several_processors_reads_x64() {
    let clean = pack(&files(&case_dir("clean-app-update").join("old")), true);
    let other = pack(&files(&case_dir("clean-app-update").join("new")), true);
    let x64 = seven_z(&app_files(&clean, &windows_program(0x8664, None)));
    let arm64 = seven_z(&app_files(&other, &windows_program(0xAA64, None)));
    let old = Source::File(write_file("multi-old", &nsis_installer(&[&x64])));
    let new = Source::File(write_file("multi-new", &nsis_installer(&[&arm64, &x64])));
    let report = diff_paths(&old, &new).expect("diff");
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    remove(&old);
    remove(&new);
}

#[test]
fn squirrel_setup_reads_its_nupkg() {
    use std::io::Write;
    let code = pack(&files(&case_dir("clean-app-update").join("old")), true);
    let program = windows_program(0x8664, Some(&header_sha256(&code)));
    let zip = |entries: &[(String, Vec<u8>)]| {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        for (p, b) in entries {
            zip.start_file(p.as_str(), opts).unwrap();
            zip.write_all(b).unwrap();
        }
        zip.finish().unwrap().into_inner()
    };
    let app = app_files(&code, &program);
    let mut nupkg: Vec<(String, Vec<u8>)> = app
        .iter()
        .map(|(p, b)| (format!("lib/net45/{p}"), b.clone()))
        .collect();
    nupkg.push(("todo.nuspec".into(), b"<package/>".to_vec()));
    let outer = zip(&[
        ("RELEASES".into(), b"SHA1 todo-1.0.0-full.nupkg 1".to_vec()),
        ("todo-1.0.0-full.nupkg".into(), zip(&nupkg)),
        ("Update.exe".into(), b"MZ update".to_vec()),
    ]);
    // Squirrel's Setup.exe keeps the zip in its resources, with more of the program after it.
    let mut setup = vec![0u8; 0x400];
    setup[..2].copy_from_slice(b"MZ");
    setup.extend_from_slice(&outer);
    setup.extend_from_slice(&[0u8; 0x200]);
    let folder = Source::Dir(layout("squirrel-folder", &refs(&app)));
    let exe = Source::File(write_file("squirrel", &setup));
    for (old, new) in [(&folder, &exe), (&exe, &folder)] {
        let report = diff_paths(old, new).expect("diff");
        assert!(report.findings.is_empty(), "{:#?}", report.findings);
    }
    remove(&folder);
    remove(&exe);
}

#[test]
fn hostile_installers_are_refused() {
    let code = pack(&files(&case_dir("clean-app-update").join("old")), true);
    let good = Source::Dir(layout("hostile-good", &[("resources/app.asar", &code)]));
    let refused = |name: &str, bytes: &[u8]| {
        let exe = Source::File(write_file(name, bytes));
        let err = diff_paths(&good, &exe).expect_err(name).to_string();
        remove(&exe);
        err
    };
    // A file that doesn't match its CRC.
    let mut archive = sevenz_writer::archive(&[("resources/app.asar", &code, Method::Copy)], &[]);
    let at = 32 + code.len() / 2;
    archive[at] ^= 1;
    let err = refused("crc", &nsis_installer(&[&archive]));
    assert!(err.contains("doesn't match its CRC"), "{err}");
    // A name that climbs out of the app's folder is never written.
    let archive = sevenz_writer::archive(
        &[
            ("resources/app.asar", &code, Method::Copy),
            (
                "resources/app.asar.unpacked/../../escaped.exe",
                b"MZ",
                Method::Copy,
            ),
        ],
        &[],
    );
    let err = refused("climb", &nsis_installer(&[&archive]));
    assert!(err.contains("unsafe file name"), "{err}");
    assert!(!std::env::temp_dir().join("escaped.exe").exists());
    // A program with nothing turncoat reads in it.
    let err = refused("plain-program", &executable(true, LOCKED, None));
    assert!(err.contains("no Electron app found"), "{err}");
    remove(&good);
}
