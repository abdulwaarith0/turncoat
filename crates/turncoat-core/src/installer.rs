//! Windows installers of Electron apps, and `.7z` archives of them: where the app is in the
//! file, and copying out the files turncoat reads.
//!
//! electron-builder's NSIS installers and portable programs carry the app as a 7z archive that
//! NSIS stores as is; Electron Forge's Squirrel `Setup.exe` carries the app's `.nupkg`, a zip
//! with the app under `lib/net45/`. A file can hold several 7z archives, one per processor:
//! the x64 one is read. Nothing in the installer is run: its bytes are only read.
//!
//! The files copied out are the app's archives (`resources/*.asar`, their `.unpacked/`
//! folders), an unpacked `resources/app/`, the programs beside `resources/` and Electron's V8
//! snapshots: what turncoat reads of an app on disk. They go to a private temporary folder, under
//! names checked part by part; links are skipped.

use std::cell::RefCell;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::Error;
use crate::electron;
use crate::sevenz::{self, Archive};

const MAX_FILES: usize = 200_000;
const MAX_BYTES: u64 = 4 << 30;
/// Candidate archives looked at in one file.
const MAX_CANDIDATES: usize = 64;

/// Whether a file that starts with `head` may be an installer turncoat reads: a Windows program,
/// or a 7z archive.
pub fn may_be_installer(head: &[u8]) -> bool {
    head.starts_with(b"MZ") || head.starts_with(sevenz::SIGNATURE)
}

/// A folder removed when dropped.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        for _ in 0..100 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("turncoat-app-{}-{nanos:x}-{n}", std::process::id()));
            match std::fs::create_dir(&dir) {
                Ok(()) => return Ok(TempDir(dir)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("no free temporary folder name"))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The parts of an archive path, if every one is a plain name that is safe to create on any
/// system.
fn safe_parts(name: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = name.split('/').collect();
    let ok = parts.iter().all(|p| {
        let stem = p.split('.').next().unwrap_or("").to_ascii_uppercase();
        !p.is_empty()
            && *p != "."
            && *p != ".."
            && !p.ends_with(['.', ' '])
            && !p.contains([':', '\0', '\\', '<', '>', '"', '|', '?', '*'])
            && !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            && !((stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.len() == 4
                && stem.ends_with(|c: char| c.is_ascii_digit()))
    });
    ok.then_some(parts)
}

/// Where the app is among an archive's paths: the part before `resources/`.
fn app_prefix<'a>(names: impl Iterator<Item = &'a str>) -> Option<String> {
    names
        .filter_map(|n| {
            n.strip_suffix("resources/app.asar")
                .or_else(|| n.strip_suffix("resources/app/package.json"))
        })
        .filter(|p| p.is_empty() || p.ends_with('/'))
        .min_by_key(|p| p.len())
        .map(str::to_string)
}

/// Whether turncoat reads the file at `rel`, a path under the app's folder.
fn wanted(rel: &str) -> bool {
    match rel.split('/').collect::<Vec<_>>().as_slice() {
        [name] => name.to_ascii_lowercase().ends_with(".exe") || electron::is_snapshot(name),
        ["resources", name] => name.ends_with(".asar"),
        ["resources", dir, _, ..] => dir.ends_with(".asar.unpacked") || *dir == "app",
        _ => false,
    }
}

/// Files written under a folder, within limits.
struct Out<'a> {
    root: &'a Path,
    files: usize,
    bytes: u64,
}

impl Out<'_> {
    fn write(&mut self, rel: &str, data: &mut dyn Read) -> Result<(), Error> {
        let parts = safe_parts(rel).ok_or_else(|| {
            Error::BadArchive(format!("an unsafe file name in the installer: {rel}"))
        })?;
        self.files += 1;
        if self.files > MAX_FILES {
            return Err(Error::LimitExceeded(format!(
                "more than {MAX_FILES} of the app's files in the installer"
            )));
        }
        let mut path = self.root.to_path_buf();
        for p in &parts {
            path.push(p);
        }
        let dir = path.parent().unwrap_or(self.root);
        std::fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
        let file = File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| Error::io(&path, e))?;
        let mut out = BufWriter::new(file);
        let left = MAX_BYTES - self.bytes;
        let n = io::copy(&mut data.take(left + 1), &mut out).map_err(|e| Error::io(&path, e))?;
        out.flush().map_err(|e| Error::io(&path, e))?;
        if n > left {
            return Err(Error::LimitExceeded(format!(
                "more than {MAX_BYTES} bytes of the app's files in the installer"
            )));
        }
        self.bytes += n;
        Ok(())
    }
}

/// Offsets of `needle` in the file, up to `max`, read a chunk at a time.
fn find_all(file: &mut File, needle: &[u8], max: usize) -> io::Result<Vec<u64>> {
    const CHUNK: usize = 8 << 20;
    let mut found = Vec::new();
    let mut buf = vec![0u8; CHUNK + needle.len()];
    let mut carried = 0usize;
    let mut at = 0u64;
    file.seek(SeekFrom::Start(0))?;
    loop {
        let n = file.read(&mut buf[carried..])?;
        if n == 0 {
            return Ok(found);
        }
        let len = carried + n;
        let mut i = 0;
        while let Some(p) = buf[i..len].windows(needle.len()).position(|w| w == needle) {
            found.push(at + (i + p) as u64);
            if found.len() >= max {
                return Ok(found);
            }
            i += p + 1;
        }
        let keep = (needle.len() - 1).min(len);
        buf.copy_within(len - keep..len, 0);
        at += (len - keep) as u64;
        carried = keep;
    }
}

/// The processor a Windows program is built for (`IMAGE_FILE_MACHINE_*`), from its first bytes.
fn machine(head: &[u8]) -> Option<u16> {
    let pe = u32::from_le_bytes(head.get(0x3C..0x40)?.try_into().ok()?) as usize;
    if head.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    Some(u16::from_le_bytes(
        head.get(pe + 4..pe + 6)?.try_into().ok()?,
    ))
}

/// Copy the app's files out of the installer (or `.7z`) at `path` into `dest`.
pub fn extract_app(path: &Path, dest: &Path) -> Result<(), Error> {
    let io_err = |e: io::Error| Error::io(path, e);
    let mut file = File::open(path).map_err(io_err)?;
    let starts = find_all(&mut file, sevenz::SIGNATURE, MAX_CANDIDATES).map_err(io_err)?;
    let source = Rc::new(RefCell::new(file));
    // Every 7z archive in the file that holds an app, best processor first.
    let mut best: Option<(u8, Archive<File>, String)> = None;
    let mut end = 0u64;
    let mut failure = None;
    for start in starts {
        if start < end {
            continue;
        }
        let archive = match Archive::open(source.clone(), start) {
            Ok(a) => a,
            Err(e) => {
                failure.get_or_insert(e);
                continue;
            }
        };
        end = archive.end;
        let Some(prefix) = app_prefix(archive.entries.iter().map(|e| e.name.as_str())) else {
            continue;
        };
        let program = archive
            .entries
            .iter()
            .filter(|e| {
                e.name
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|r| !r.contains('/') && r.to_ascii_lowercase().ends_with(".exe"))
            })
            .max_by_key(|e| e.size);
        let rank = match program.map(|p| archive.head(p, 4096).map(|h| machine(&h))) {
            Some(Ok(Some(0x8664))) => 0,
            Some(Ok(Some(0x014c))) => 1,
            _ => 2,
        };
        if best.as_ref().is_none_or(|b| rank < b.0) {
            best = Some((rank, archive, prefix));
        }
    }
    let mut out = Out {
        root: dest,
        files: 0,
        bytes: 0,
    };
    if let Some((_, archive, prefix)) = best {
        // A file that can't be written stops the extraction; its error is the one reported.
        let mut failed = None;
        let done = archive.extract(
            |e| e.name.strip_prefix(prefix.as_str()).is_some_and(wanted),
            |e, data| {
                out.write(&e.name[prefix.len()..], data).map_err(|err| {
                    failed = Some(err);
                    io::Error::other("stopped")
                })
            },
        );
        if let Some(err) = failed {
            return Err(err);
        }
        return done.map_err(|e| Error::BadArchive(format!("{}: {e}", path.display())));
    }
    let file = Rc::try_unwrap(source)
        .map(RefCell::into_inner)
        .map_err(|_| Error::BadArchive("the installer is still in use".into()))?;
    if extract_squirrel(file, &mut out)? {
        return Ok(());
    }
    Err(Error::BadArchive(match failure {
        Some(e) => format!("{}: {e}", path.display()),
        None => format!(
            "{}: no Electron app found in it (turncoat reads electron-builder's installers and portable programs, Squirrel's Setup.exe and .7z archives)",
            path.display()
        ),
    }))
}

/// A part of a file, read as if it were the whole of one.
struct Slice {
    file: File,
    start: u64,
    end: u64,
    pos: u64,
}

impl Read for Slice {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.end.saturating_sub(self.pos);
        let n = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        if n == 0 {
            return Ok(0);
        }
        self.file.seek(SeekFrom::Start(self.pos))?;
        let got = self.file.read(&mut buf[..n])?;
        self.pos += got as u64;
        Ok(got)
    }
}

impl Seek for Slice {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(n) => self.start.checked_add(n),
            SeekFrom::End(n) => self.end.checked_add_signed(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
        };
        match target {
            Some(t) if t >= self.start => {
                self.pos = t;
                Ok(t - self.start)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek out of range",
            )),
        }
    }
}

/// A Squirrel `Setup.exe`: a zip inside the program holds the app's `.nupkg`, itself a zip
/// with the app under `lib/net45/`. The inner zip is found from its end record, which says how
/// far back its start is; the `.nupkg` is copied to a temporary file to be read.
fn extract_squirrel(mut file: File, out: &mut Out) -> Result<bool, Error> {
    let read_err = |e: io::Error| Error::BadArchive(e.to_string());
    let zip_err = |e: zip::result::ZipError| Error::BadArchive(e.to_string());
    let len = file.metadata().map_err(read_err)?.len();
    let mut ends = find_all(&mut file, b"PK\x05\x06", MAX_CANDIDATES).map_err(read_err)?;
    ends.reverse();
    for eocd in ends {
        let mut rec = [0u8; 22];
        file.seek(SeekFrom::Start(eocd)).map_err(read_err)?;
        if file.read_exact(&mut rec).is_err() {
            continue;
        }
        let cd_size = u64::from(u32::from_le_bytes(rec[12..16].try_into().expect("4")));
        let cd_offset = u64::from(u32::from_le_bytes(rec[16..20].try_into().expect("4")));
        let comment = u64::from(u16::from_le_bytes(rec[20..22].try_into().expect("2")));
        let Some(start) = eocd
            .checked_sub(cd_size)
            .and_then(|s| s.checked_sub(cd_offset))
        else {
            continue;
        };
        let end = eocd + 22 + comment;
        if end > len {
            continue;
        }
        let mut sig = [0u8; 4];
        file.seek(SeekFrom::Start(start)).map_err(read_err)?;
        if file.read_exact(&mut sig).is_err() || &sig != b"PK\x03\x04" {
            continue;
        }
        let slice = Slice {
            file: file.try_clone().map_err(read_err)?,
            start,
            end,
            pos: start,
        };
        let Ok(mut zip) = zip::ZipArchive::new(slice) else {
            continue;
        };
        if extract_zip(&mut zip, out)? {
            return Ok(true);
        }
        let nupkg = (0..zip.len()).find(|&i| {
            zip.by_index_raw(i).is_ok_and(|f| {
                !f.is_dir()
                    && !f.is_symlink()
                    && f.name_raw().to_ascii_lowercase().ends_with(b"-full.nupkg")
            })
        });
        let Some(i) = nupkg else {
            continue;
        };
        let held = TempDir::new().map_err(read_err)?;
        let path = held.path().join("app.nupkg");
        {
            let mut entry = zip.by_index(i).map_err(zip_err)?;
            let mut copy = BufWriter::new(File::create_new(&path).map_err(read_err)?);
            let n = io::copy(&mut (&mut entry).take(MAX_BYTES + 1), &mut copy).map_err(read_err)?;
            copy.flush().map_err(read_err)?;
            if n > MAX_BYTES {
                return Err(Error::LimitExceeded(format!(
                    "a .nupkg larger than {MAX_BYTES} bytes in the installer"
                )));
            }
        }
        let mut inner =
            zip::ZipArchive::new(File::open(&path).map_err(read_err)?).map_err(zip_err)?;
        if extract_zip(&mut inner, out)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Copy the app's files out of a zip whose paths hold an app; false when they don't.
fn extract_zip<R: Read + Seek>(zip: &mut zip::ZipArchive<R>, out: &mut Out) -> Result<bool, Error> {
    let names: Vec<(usize, String)> = (0..zip.len())
        .filter_map(|i| {
            let f = zip.by_index_raw(i).ok()?;
            (!f.is_dir() && !f.is_symlink())
                .then(|| (i, String::from_utf8_lossy(f.name_raw()).replace('\\', "/")))
        })
        .collect();
    let Some(prefix) = app_prefix(names.iter().map(|(_, n)| n.as_str())) else {
        return Ok(false);
    };
    for (i, name) in &names {
        let Some(rel) = name.strip_prefix(prefix.as_str()).filter(|r| wanted(r)) else {
            continue;
        };
        let mut entry = zip
            .by_index(*i)
            .map_err(|e| Error::BadArchive(e.to_string()))?;
        out.write(rel, &mut entry)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_written_to_disk() {
        assert!(safe_parts("resources/app.asar").is_some());
        assert!(safe_parts("comp/console.js").is_some());
        assert!(safe_parts("resources/app.asar.unpacked/node_modules/x/a.node").is_some());
        for name in [
            "../x",
            "resources/../../x",
            "/etc/passwd",
            "C:/x",
            "a//b",
            "a/./b",
            "CON",
            "nul.txt",
            "com1",
            "LPT9.log",
            "a/b.",
            "a/b ",
            "a\\b",
        ] {
            assert!(safe_parts(name).is_none(), "{name}");
        }
    }

    #[test]
    fn what_is_copied_out() {
        assert_eq!(
            app_prefix(["lib/net45/resources/app.asar", "lib/net45/Todo.exe"].into_iter()),
            Some("lib/net45/".into())
        );
        assert_eq!(
            app_prefix(["resources/app.asar"].into_iter()),
            Some(String::new())
        );
        assert_eq!(app_prefix(["myresources/app.asar"].into_iter()), None);
        for rel in [
            "Todo.exe",
            "v8_context_snapshot.bin",
            "resources/app.asar",
            "resources/obsidian.asar",
            "resources/app.asar.unpacked/node_modules/x/x.node",
            "resources/app/package.json",
        ] {
            assert!(wanted(rel), "{rel}");
        }
        for rel in [
            "ffmpeg.dll",
            "locales/en-US.pak",
            "resources/elevate.exe",
            "resources/app-update.yml",
            "swiftshader/libEGL.dll",
        ] {
            assert!(!wanted(rel), "{rel}");
        }
    }

    #[test]
    fn programs_by_processor() {
        let mut head = vec![0u8; 0x200];
        head[..2].copy_from_slice(b"MZ");
        head[0x3C] = 0x80;
        head[0x80..0x84].copy_from_slice(b"PE\0\0");
        head[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        assert_eq!(machine(&head), Some(0x8664));
        assert_eq!(machine(b"MZ"), None);
    }
}
