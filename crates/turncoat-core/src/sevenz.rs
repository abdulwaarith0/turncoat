//! A 7z archive reader, enough for the archive an Electron app's Windows installer carries
//! (electron-builder packs the app as a 7z that its NSIS installer stores as is).
//!
//! It reads the archive's index, then decodes only the files asked for, a folder (7z's unit of
//! compression) at a time, and checks each file against the CRC the archive records. Methods:
//! Copy, LZMA, LZMA2, BCJ (x86) and BCJ2, the ones 7-Zip uses for an app's files and programs;
//! nothing encrypted. Input is treated as hostile: the index's size, the number of files,
//! folders and coders, and the dictionary a decoder may allocate are all bounded.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::rc::Rc;

use lzma_rust2::filter::bcj::BcjReader;
use lzma_rust2::filter::bcj2::Bcj2Reader;
use lzma_rust2::{Lzma2Reader, LzmaReader};

/// The first six bytes of a 7z archive.
pub const SIGNATURE: &[u8; 6] = b"7z\xBC\xAF\x27\x1C";

const MAX_HEADER: u64 = 64 << 20;
const MAX_ENTRIES: u64 = 500_000;
const MAX_CODERS: u64 = 8;
const MAX_DICT: u32 = 256 << 20;

/// A file or folder in the archive.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The name as recorded, with `\` turned into `/`.
    pub name: String,
    pub size: u64,
    pub dir: bool,
    /// A symbolic link (Unix mode, or a Windows reparse point): never followed or written.
    pub link: bool,
    crc: Option<u32>,
    /// The folder holding the file's bytes, and which of its streams they are.
    stream: Option<(usize, usize)>,
}

#[derive(Debug)]
struct Coder {
    id: Vec<u8>,
    ins: usize,
    props: Vec<u8>,
}

#[derive(Debug, Default)]
struct Folder {
    coders: Vec<Coder>,
    /// (in stream, out stream): a coder's input fed by another coder's output.
    binds: Vec<(usize, usize)>,
    /// The in streams fed by the archive's packed streams, in order.
    packed: Vec<usize>,
    /// The size of each coder's output.
    sizes: Vec<u64>,
    crc: Option<u32>,
    first_pack: usize,
    /// The files' streams the folder decodes to, in order.
    streams: Vec<(u64, Option<u32>)>,
}

impl Folder {
    fn main_out(&self) -> io::Result<usize> {
        (0..self.sizes.len())
            .find(|o| !self.binds.iter().any(|b| b.1 == *o))
            .ok_or_else(|| bad("a folder with no output"))
    }

    fn unpack_size(&self) -> io::Result<u64> {
        Ok(self.sizes[self.main_out()?])
    }
}

/// An archive inside `source`, which is shared: a folder can read several packed streams at once.
pub struct Archive<R> {
    source: Rc<RefCell<R>>,
    pack_offsets: Vec<u64>,
    pack_sizes: Vec<u64>,
    folders: Vec<Folder>,
    pub entries: Vec<Entry>,
    /// Where the archive ends in `source`.
    pub end: u64,
}

fn bad(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("7z: {}", what.into()))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(bytes);
    c.sum()
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().expect("four bytes"))
}

fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().expect("eight bytes"))
}

/// A cursor over an index, every read bounds-checked.
struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn new(b: &'a [u8]) -> Self {
        Cur { b, p: 0 }
    }

    fn byte(&mut self) -> io::Result<u8> {
        let v = *self
            .b
            .get(self.p)
            .ok_or_else(|| bad("the index ends early"))?;
        self.p += 1;
        Ok(v)
    }

    fn take(&mut self, n: u64) -> io::Result<&'a [u8]> {
        let end = usize::try_from(n)
            .ok()
            .and_then(|n| self.p.checked_add(n))
            .filter(|&e| e <= self.b.len())
            .ok_or_else(|| bad("the index ends early"))?;
        let v = &self.b[self.p..end];
        self.p = end;
        Ok(v)
    }

    /// 7z's variable-length number: the first byte's leading one bits count the bytes after it.
    fn num(&mut self) -> io::Result<u64> {
        let first = self.byte()?;
        let mut mask = 0x80u8;
        let mut value = 0u64;
        for i in 0..8 {
            if first & mask == 0 {
                let high = u64::from(first & mask.wrapping_sub(1));
                return Ok(value | (high << (8 * i)));
            }
            value |= u64::from(self.byte()?) << (8 * i);
            mask >>= 1;
        }
        Ok(value)
    }

    fn count(&mut self, max: u64) -> io::Result<usize> {
        let n = self.num()?;
        if n > max {
            return Err(bad(format!("{n} items, more than {max}")));
        }
        Ok(n as usize)
    }

    fn u32(&mut self) -> io::Result<u32> {
        Ok(le32(self.take(4)?))
    }

    fn bits(&mut self, n: usize) -> io::Result<Vec<bool>> {
        let mut out = Vec::with_capacity(n);
        let mut byte = 0u8;
        for i in 0..n {
            if i % 8 == 0 {
                byte = self.byte()?;
            }
            out.push(byte & (0x80 >> (i % 8)) != 0);
        }
        Ok(out)
    }

    /// A vector of defined flags, all set when its first byte says so.
    fn defined(&mut self, n: usize) -> io::Result<Vec<bool>> {
        if self.byte()? != 0 {
            Ok(vec![true; n])
        } else {
            self.bits(n)
        }
    }

    fn crcs(&mut self, n: usize) -> io::Result<Vec<Option<u32>>> {
        let defined = self.defined(n)?;
        defined
            .into_iter()
            .map(|d| if d { self.u32().map(Some) } else { Ok(None) })
            .collect()
    }
}

/// The streams part of an index: where the packed streams are and how folders decode them.
#[derive(Default)]
struct Streams {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
    folders: Vec<Folder>,
}

fn read_streams(c: &mut Cur) -> io::Result<Streams> {
    let mut s = Streams::default();
    let mut substreams = false;
    loop {
        match c.byte()? {
            0 => break,
            6 => {
                s.pack_pos = c.num()?;
                let n = c.count(MAX_ENTRIES)?;
                loop {
                    match c.byte()? {
                        0 => break,
                        9 => {
                            s.pack_sizes = (0..n).map(|_| c.num()).collect::<io::Result<_>>()?;
                        }
                        10 => {
                            c.crcs(n)?;
                        }
                        t => return Err(bad(format!("unexpected property {t} in pack info"))),
                    }
                }
            }
            7 => read_folders(c, &mut s)?,
            8 => {
                read_substreams(c, &mut s.folders)?;
                substreams = true;
            }
            t => return Err(bad(format!("unexpected property {t} in streams info"))),
        }
    }
    if !substreams {
        for f in &mut s.folders {
            f.streams = vec![(f.unpack_size()?, f.crc)];
        }
    }
    let mut next = 0usize;
    for f in &mut s.folders {
        f.first_pack = next;
        next += f.packed.len();
    }
    if next > s.pack_sizes.len() {
        return Err(bad("folders use more packed streams than the archive has"));
    }
    Ok(s)
}

fn read_folders(c: &mut Cur, s: &mut Streams) -> io::Result<()> {
    if c.byte()? != 11 {
        return Err(bad("folders expected"));
    }
    let n = c.count(MAX_ENTRIES)?;
    if c.byte()? != 0 {
        return Err(bad("folders kept elsewhere are not supported"));
    }
    for _ in 0..n {
        let mut f = Folder::default();
        let coders = c.count(MAX_CODERS)?;
        let (mut ins, mut outs) = (0usize, 0usize);
        for _ in 0..coders {
            let flags = c.byte()?;
            if flags & 0x80 != 0 {
                return Err(bad("alternative methods are not supported"));
            }
            let id = c.take(u64::from(flags & 0x0F))?.to_vec();
            let (i, o) = if flags & 0x10 != 0 {
                (c.count(4)?, c.count(4)?)
            } else {
                (1, 1)
            };
            if o != 1 || i == 0 {
                return Err(bad("a method with more than one output is not supported"));
            }
            let props = if flags & 0x20 != 0 {
                let len = c.num()?;
                c.take(len)?.to_vec()
            } else {
                Vec::new()
            };
            ins += i;
            outs += o;
            f.coders.push(Coder { id, ins: i, props });
        }
        if outs == 0 {
            return Err(bad("a folder with no coder"));
        }
        for _ in 0..outs - 1 {
            let (i, o) = (c.num()?, c.num()?);
            if i >= ins as u64 || o >= outs as u64 {
                return Err(bad("a bind pair out of range"));
            }
            f.binds.push((i as usize, o as usize));
        }
        let packed = ins
            .checked_sub(outs - 1)
            .ok_or_else(|| bad("more bind pairs than inputs"))?;
        if packed == 1 {
            let free = (0..ins)
                .find(|i| !f.binds.iter().any(|b| b.0 == *i))
                .ok_or_else(|| bad("no input left for the packed stream"))?;
            f.packed.push(free);
        } else {
            for _ in 0..packed {
                let i = c.num()?;
                if i >= ins as u64 {
                    return Err(bad("a packed stream out of range"));
                }
                f.packed.push(i as usize);
            }
        }
        s.folders.push(f);
    }
    if c.byte()? != 12 {
        return Err(bad("unpack sizes expected"));
    }
    for f in &mut s.folders {
        f.sizes = (0..f.coders.len())
            .map(|_| c.num())
            .collect::<io::Result<_>>()?;
    }
    match c.byte()? {
        0 => Ok(()),
        10 => {
            let crcs = c.crcs(s.folders.len())?;
            for (f, crc) in s.folders.iter_mut().zip(crcs) {
                f.crc = crc;
            }
            if c.byte()? != 0 {
                return Err(bad("unexpected property after folder CRCs"));
            }
            Ok(())
        }
        t => Err(bad(format!("unexpected property {t} in unpack info"))),
    }
}

fn read_substreams(c: &mut Cur, folders: &mut [Folder]) -> io::Result<()> {
    let mut counts = vec![1usize; folders.len()];
    let mut t = c.byte()?;
    if t == 13 {
        let mut total = 0u64;
        for n in counts.iter_mut() {
            *n = c.count(MAX_ENTRIES)?;
            total += *n as u64;
            if total > MAX_ENTRIES {
                return Err(bad("too many files"));
            }
        }
        t = c.byte()?;
    }
    let explicit = t == 9;
    for (f, &n) in folders.iter_mut().zip(&counts) {
        f.streams.clear();
        if n == 0 {
            continue;
        }
        let total = f.unpack_size()?;
        let mut sum = 0u64;
        for _ in 1..n {
            if !explicit {
                return Err(bad("sizes missing for a folder of several files"));
            }
            let size = c.num()?;
            sum = sum
                .checked_add(size)
                .filter(|&s| s <= total)
                .ok_or_else(|| bad("files larger than their folder"))?;
            f.streams.push((size, None));
        }
        f.streams.push((total - sum, None));
        if n == 1 {
            f.streams[0].1 = f.crc;
        }
    }
    if explicit {
        t = c.byte()?;
    }
    while t != 0 {
        if t != 10 {
            return Err(bad(format!("unexpected property {t} in substreams")));
        }
        let unknown: usize = folders
            .iter()
            .map(|f| {
                if f.streams.len() == 1 && f.crc.is_some() {
                    0
                } else {
                    f.streams.len()
                }
            })
            .sum();
        let mut crcs = c.crcs(unknown)?.into_iter();
        for f in folders.iter_mut() {
            if f.streams.len() == 1 && f.crc.is_some() {
                continue;
            }
            for s in &mut f.streams {
                s.1 = crcs.next().flatten();
            }
        }
        t = c.byte()?;
    }
    Ok(())
}

fn read_files(c: &mut Cur, folders: &[Folder]) -> io::Result<Vec<Entry>> {
    let n = c.count(MAX_ENTRIES)?;
    let mut empty_stream = vec![false; n];
    let mut empty_file: Vec<bool> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut attrs: Vec<Option<u32>> = vec![None; n];
    loop {
        let prop = c.byte()?;
        if prop == 0 {
            break;
        }
        let size = c.num()?;
        let mut body = Cur::new(c.take(size)?);
        match prop {
            14 => empty_stream = body.bits(n)?,
            15 => empty_file = body.bits(empty_stream.iter().filter(|e| **e).count())?,
            17 => {
                if body.byte()? != 0 {
                    return Err(bad("names kept elsewhere are not supported"));
                }
                let units: Vec<u16> = body.b[1..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|p| u16::from_le_bytes(*p))
                    .collect();
                names = units
                    .split(|u| *u == 0)
                    .take(n)
                    .map(String::from_utf16_lossy)
                    .collect();
            }
            21 => {
                let defined = body.defined(n)?;
                if body.byte()? != 0 {
                    return Err(bad("attributes kept elsewhere are not supported"));
                }
                for (a, d) in attrs.iter_mut().zip(defined) {
                    if d {
                        *a = Some(body.u32()?);
                    }
                }
            }
            _ => {}
        }
    }
    if names.len() != n {
        return Err(bad("the file names don't match the number of files"));
    }
    let mut streams = folders
        .iter()
        .enumerate()
        .flat_map(|(f, folder)| (0..folder.streams.len()).map(move |i| (f, i)));
    let mut empties = 0usize;
    let mut entries = Vec::with_capacity(n);
    for (i, name) in names.into_iter().enumerate() {
        let attr = attrs[i].unwrap_or(0);
        let unix_link = attr & 0x8000 != 0 && (attr >> 16) & 0o170000 == 0o120000;
        let link = unix_link || attr & 0x400 != 0;
        let name = name.replace('\\', "/");
        if empty_stream[i] {
            let dir = !empty_file.get(empties).copied().unwrap_or(false);
            empties += 1;
            entries.push(Entry {
                name,
                size: 0,
                dir,
                link,
                crc: None,
                stream: None,
            });
        } else {
            let (f, s) = streams
                .next()
                .ok_or_else(|| bad("more files than streams"))?;
            let (size, crc) = folders[f].streams[s];
            entries.push(Entry {
                name,
                size,
                dir: false,
                link,
                crc,
                stream: Some((f, s)),
            });
        }
    }
    Ok(entries)
}

/// A window on the shared source, read through a seek before every read.
struct Window<R> {
    source: Rc<RefCell<R>>,
    pos: u64,
    end: u64,
}

impl<R: Read + Seek> Read for Window<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.end.saturating_sub(self.pos);
        let n = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        if n == 0 {
            return Ok(0);
        }
        let mut source = self.source.borrow_mut();
        source.seek(SeekFrom::Start(self.pos))?;
        let got = source.read(&mut buf[..n])?;
        self.pos += got as u64;
        Ok(got)
    }
}

/// Reads through, keeping the CRC of what was read.
struct Checked<R> {
    inner: R,
    crc: flate2::Crc,
    read: u64,
}

impl<R: Read> Read for Checked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.crc.update(&buf[..n]);
        self.read += n as u64;
        Ok(n)
    }
}

fn read_at<R: Read + Seek>(source: &Rc<RefCell<R>>, at: u64, len: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut s = source.borrow_mut();
    s.seek(SeekFrom::Start(at))?;
    (&mut *s).take(len).read_to_end(&mut out)?;
    if out.len() as u64 != len {
        return Err(bad("the archive ends early"));
    }
    Ok(out)
}

impl<R: Read + Seek + 'static> Archive<R> {
    /// The archive whose signature is at `start` in `source`.
    pub fn open(source: Rc<RefCell<R>>, start: u64) -> io::Result<Self> {
        let head = read_at(&source, start, 32)?;
        if &head[..6] != SIGNATURE {
            return Err(bad("no 7z signature"));
        }
        if crc32(&head[12..32]) != le32(&head[8..12]) {
            return Err(bad("the start header's CRC doesn't match"));
        }
        let (offset, size, crc) = (
            le64(&head[12..20]),
            le64(&head[20..28]),
            le32(&head[28..32]),
        );
        if size > MAX_HEADER {
            return Err(bad("an index larger than 64 MiB"));
        }
        let base = start + 32;
        let at = base
            .checked_add(offset)
            .ok_or_else(|| bad("the index is out of range"))?;
        let mut header = read_at(&source, at, size)?;
        if crc32(&header) != crc {
            return Err(bad("the index's CRC doesn't match"));
        }
        let end = at + size;
        // The index may itself be packed, described by a small streams part.
        for _ in 0..4 {
            let mut c = Cur::new(&header);
            match c.byte()? {
                0x01 => {
                    let mut archive = Archive::parse(source, base, &mut c)?;
                    archive.end = end;
                    return Ok(archive);
                }
                0x17 => {
                    let streams = read_streams(&mut c)?;
                    let packed = Archive::with_streams(source.clone(), base, streams, Vec::new())?;
                    let folder = packed.folders.first().ok_or_else(|| bad("no index"))?;
                    let len = folder.unpack_size()?;
                    if len > MAX_HEADER {
                        return Err(bad("an index larger than 64 MiB"));
                    }
                    let mut out = Vec::new();
                    packed.folder_reader(0)?.take(len).read_to_end(&mut out)?;
                    if out.len() as u64 != len || folder.crc.is_some_and(|c| c != crc32(&out)) {
                        return Err(bad("the packed index doesn't decode"));
                    }
                    header = out;
                }
                t => return Err(bad(format!("unexpected index type {t}"))),
            }
        }
        Err(bad("an index packed too many times"))
    }

    fn with_streams(
        source: Rc<RefCell<R>>,
        base: u64,
        s: Streams,
        entries: Vec<Entry>,
    ) -> io::Result<Self> {
        let mut pack_offsets = Vec::with_capacity(s.pack_sizes.len());
        let mut at = base
            .checked_add(s.pack_pos)
            .ok_or_else(|| bad("packed streams out of range"))?;
        for size in &s.pack_sizes {
            pack_offsets.push(at);
            at = at
                .checked_add(*size)
                .ok_or_else(|| bad("packed streams out of range"))?;
        }
        Ok(Archive {
            source,
            pack_offsets,
            pack_sizes: s.pack_sizes,
            folders: s.folders,
            entries,
            end: at,
        })
    }

    fn parse(source: Rc<RefCell<R>>, base: u64, c: &mut Cur) -> io::Result<Self> {
        let mut t = c.byte()?;
        if t == 2 {
            loop {
                if c.byte()? == 0 {
                    break;
                }
                let len = c.num()?;
                c.take(len)?;
            }
            t = c.byte()?;
        }
        if t == 3 {
            return Err(bad("additional streams are not supported"));
        }
        let mut streams = Streams::default();
        if t == 4 {
            streams = read_streams(c)?;
            t = c.byte()?;
        }
        let mut entries = Vec::new();
        if t == 5 {
            entries = read_files(c, &streams.folders)?;
            t = c.byte()?;
        }
        if t != 0 {
            return Err(bad(format!("unexpected property {t} in the index")));
        }
        Archive::with_streams(source, base, streams, entries)
    }

    fn pack_stream(&self, k: usize) -> io::Result<Box<dyn Read>> {
        let (&pos, &size) = self
            .pack_offsets
            .get(k)
            .zip(self.pack_sizes.get(k))
            .ok_or_else(|| bad("a packed stream out of range"))?;
        let window = Window {
            source: self.source.clone(),
            pos,
            end: pos + size,
        };
        Ok(Box::new(io::BufReader::with_capacity(1 << 16, window)))
    }

    /// The decoded output of a folder.
    fn folder_reader(&self, f: usize) -> io::Result<Box<dyn Read>> {
        let folder = &self.folders[f];
        self.out_stream(folder, folder.main_out()?, 0)
    }

    fn out_stream(&self, folder: &Folder, out: usize, depth: u64) -> io::Result<Box<dyn Read>> {
        if depth > MAX_CODERS {
            return Err(bad("coders bound in a loop"));
        }
        // Each coder has one output, so output `out` is coder `out`'s.
        let coder = folder
            .coders
            .get(out)
            .ok_or_else(|| bad("an output out of range"))?;
        let first_in: usize = folder.coders[..out].iter().map(|c| c.ins).sum();
        let mut inputs = Vec::with_capacity(coder.ins);
        for i in first_in..first_in + coder.ins {
            if let Some(&(_, from)) = folder.binds.iter().find(|b| b.0 == i) {
                inputs.push(self.out_stream(folder, from, depth + 1)?);
            } else {
                let p = folder
                    .packed
                    .iter()
                    .position(|&x| x == i)
                    .ok_or_else(|| bad("an input fed by nothing"))?;
                inputs.push(self.pack_stream(folder.first_pack + p)?);
            }
        }
        let size = folder.sizes[out];
        Ok(Box::new(decoder(coder, inputs, size)?.take(size)))
    }

    /// The first `n` bytes of a file (all of it when shorter), decoding only what comes before.
    pub fn head(&self, entry: &Entry, n: u64) -> io::Result<Vec<u8>> {
        let Some((f, s)) = entry.stream else {
            return Ok(Vec::new());
        };
        let mut r = self.folder_reader(f)?;
        let before: u64 = self.folders[f].streams[..s].iter().map(|x| x.0).sum();
        io::copy(&mut (&mut r).take(before), &mut io::sink())?;
        let mut out = Vec::new();
        r.take(n.min(entry.size)).read_to_end(&mut out)?;
        Ok(out)
    }

    /// Calls `each` with every file `want` picks, in the archive's order, and a reader of its
    /// bytes. A file's CRC is checked once it has been read whole.
    pub fn extract(
        &self,
        want: impl Fn(&Entry) -> bool,
        mut each: impl FnMut(&Entry, &mut dyn Read) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut by_folder: BTreeMap<usize, BTreeMap<usize, &Entry>> = BTreeMap::new();
        for e in &self.entries {
            if let Some((f, s)) = e.stream.filter(|_| !e.dir && !e.link && want(e)) {
                by_folder.entry(f).or_default().insert(s, e);
            }
        }
        for (f, wanted) in by_folder {
            let last = *wanted.keys().next_back().expect("a wanted file");
            let mut r = io::BufReader::with_capacity(1 << 16, self.folder_reader(f)?);
            for (s, &(size, _)) in self.folders[f].streams.iter().enumerate().take(last + 1) {
                let Some(e) = wanted.get(&s) else {
                    let skipped = io::copy(&mut (&mut r).take(size), &mut io::sink())?;
                    if skipped != size {
                        return Err(bad("a folder ends early"));
                    }
                    continue;
                };
                let mut part = Checked {
                    inner: (&mut r).take(size),
                    crc: flate2::Crc::new(),
                    read: 0,
                };
                each(e, &mut part)?;
                io::copy(&mut part, &mut io::sink())?;
                if part.read != size {
                    return Err(bad(format!("{} ends early", e.name)));
                }
                if e.crc.is_some_and(|c| c != part.crc.sum()) {
                    return Err(bad(format!("{} doesn't match its CRC", e.name)));
                }
            }
        }
        Ok(())
    }
}

/// A coder's decoder over its inputs.
fn decoder(c: &Coder, mut inputs: Vec<Box<dyn Read>>, size: u64) -> io::Result<Box<dyn Read>> {
    let method = c.id.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let one = |inputs: &mut Vec<Box<dyn Read>>| -> io::Result<Box<dyn Read>> {
        if inputs.len() != 1 {
            return Err(bad(format!("method {method} takes one input")));
        }
        Ok(inputs.remove(0))
    };
    match c.id.as_slice() {
        [0x00] => one(&mut inputs),
        [0x21] => {
            let p = *c
                .props
                .first()
                .ok_or_else(|| bad("LZMA2 without properties"))?;
            if p > 40 {
                return Err(bad("an LZMA2 dictionary out of range"));
            }
            let dict = if p == 40 {
                u32::MAX
            } else {
                (2 | (u32::from(p) & 1)) << (p / 2 + 11)
            };
            if dict > MAX_DICT {
                return Err(bad("an LZMA2 dictionary larger than 256 MiB"));
            }
            Ok(Box::new(Lzma2Reader::new(one(&mut inputs)?, dict, None)))
        }
        [0x03, 0x01, 0x01] => {
            if c.props.len() != 5 || c.props[0] >= 225 {
                return Err(bad("LZMA properties out of range"));
            }
            let dict = le32(&c.props[1..5]);
            if dict > MAX_DICT {
                return Err(bad("an LZMA dictionary larger than 256 MiB"));
            }
            Ok(Box::new(LzmaReader::new_with_props(
                one(&mut inputs)?,
                size,
                c.props[0],
                dict,
                None,
            )?))
        }
        [0x03, 0x03, 0x01, 0x03] => Ok(Box::new(BcjReader::new_x86(one(&mut inputs)?, 0))),
        [0x03, 0x03, 0x01, 0x1b] => Ok(Box::new(Bcj2Reader::try_new(inputs, size)?)),
        _ => Err(bad(format!("method {method} is not supported"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        let read = |b: &[u8]| Cur::new(b).num().unwrap();
        assert_eq!(read(&[0x05]), 5);
        assert_eq!(read(&[0x81, 0x02]), 0x102);
        assert_eq!(read(&[0xC0, 0x34, 0x12]), 0x1234);
        assert_eq!(read(&[0xFF, 1, 2, 3, 4, 5, 6, 7, 8]), 0x0807_0605_0403_0201);
        assert!(Cur::new(&[0x81]).num().is_err());
    }

    #[test]
    fn garbage_is_refused() {
        let source = |b: Vec<u8>| Rc::new(RefCell::new(io::Cursor::new(b)));
        assert!(Archive::open(source(b"not an archive at all, not at all".to_vec()), 0).is_err());
        let mut head = SIGNATURE.to_vec();
        head.resize(32, 0);
        // The start header's CRC doesn't match its fields.
        head[20] = 1;
        assert!(Archive::open(source(head), 0).is_err());
    }
}
