//! Just enough of ZIP (APPNOTE 6.3) to list every name an archive can
//! show any extractor, tell which entries are encrypted and extract one.
//!
//! Extractors disagree on where entries are: some seek through the
//! central directory (and pick different end records, or fall back to the
//! raw offset when the directory's size is wrong), some stream the local
//! headers (and skip differently over data with a descriptor). Instead of
//! following any one of them, the archive's bytes are swept once for
//! every local (`PK\x03\x04`) and central (`PK\x01\x02`) header signature,
//! and every candidate that parses within the bytes gives its names, its
//! encryption and its method. A candidate that is really compressed data
//! only adds names to check; its encryption flag counts only when its
//! method is one ZIP defines, so that chance bytes do not refuse a
//! message for a password.
//!
//! The structure (end records and the offsets they give) is read only to
//! find an entry's data, to open a nested archive. Every central header
//! counts against the message's entry budget, and so does every local
//! header no central header points at.

use super::{Budget, Fail};
use flate2::{Decompress, FlushDecompress, Status};
use std::collections::{BTreeMap, BTreeSet, HashSet};

const EOCD: &[u8] = b"PK\x05\x06";
const EOCD64_LOCATOR: &[u8] = b"PK\x06\x07";
const EOCD64: &[u8] = b"PK\x06\x06";
const CENTRAL: &[u8] = b"PK\x01\x02";
const LOCAL: &[u8] = b"PK\x03\x04";
const CENTRAL_LEN: usize = 46;
const LOCAL_LEN: usize = 30;
/// The fixed part of a ZIP64 end record, which sits right before its
/// locator unless it has extensible data.
const EOCD64_LEN: usize = 56;
/// General purpose flag bit 0: the entry is encrypted (APPNOTE 4.4.4).
const FLAG_ENCRYPTED: u16 = 0x0001;
/// Bit 3: sizes follow the data in a descriptor (they may be 0 here).
const FLAG_DESCRIPTOR: u16 = 0x0008;
/// Compression method 99: WinZip AES, which sets bit 0 too.
const METHOD_AES: u16 = 99;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATED: u16 = 8;
/// The methods APPNOTE 4.4.5 defines.
const METHODS: &[u16] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 17, 18, 19, 20, 93, 94, 95, 96, 97, 98, 99,
];
const EXTRA_ZIP64: u16 = 0x0001;
const EXTRA_UNICODE_PATH: u16 = 0x7075;
const SATURATED: u64 = u32::MAX as u64;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    let bytes = data.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn has(data: &[u8], at: usize, signature: &[u8]) -> bool {
    at.checked_add(signature.len())
        .and_then(|end| data.get(at..end))
        == Some(signature)
}

/// Where each signature starts: one pass over the bytes.
#[derive(Default)]
struct Sweep {
    locals: Vec<usize>,
    centrals: Vec<usize>,
    ends: Vec<usize>,
    /// ZIP64 end records.
    records64: Vec<usize>,
    /// Every header and end record found, sorted: where data of unknown
    /// length ends (a descriptor after it is only trailing bytes).
    all: Vec<usize>,
}

fn sweep(data: &[u8]) -> Sweep {
    let mut found = Sweep::default();
    let mut at = 0;
    while let Some(i) = data.get(at..).and_then(|rest| memchr::memchr(b'P', rest)) {
        let p = at + i;
        at = p + 1;
        let Some(signature) = data.get(p..p + 4) else {
            continue;
        };
        let list = if signature == LOCAL {
            &mut found.locals
        } else if signature == CENTRAL {
            &mut found.centrals
        } else if signature == EOCD {
            &mut found.ends
        } else if signature == EOCD64 {
            found.records64.push(p);
            continue;
        } else {
            continue;
        };
        list.push(p);
        found.all.push(p);
    }
    found
}

/// One entry, under every name it has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// The central headers' names, then the local header's (Unicode
    /// paths included); they may repeat each other.
    pub names: Vec<String>,
    pub encrypted: bool,
    /// A reader follows it: a central header in a directory lists it, or
    /// a reader that streams the archive reaches its local header.
    pub listed: bool,
    /// A central header in a directory lists it: the archive says it is
    /// there, so data that cannot be found is missing, not cut short.
    pub central: bool,
    /// A streamed entry whose stated size runs past the end of the bytes:
    /// its data is what is there, read as a streaming reader reads it.
    pub cut: bool,
    method: u16,
    /// Where its compressed data starts in the archive's bytes, and how
    /// many bytes it may take; `None` when no local header was found.
    data: Option<(usize, usize)>,
}

/// What one header (central or local) says.
struct Header {
    names: Vec<String>,
    /// The disk its entry is on (central headers; 0 for local ones).
    disk: u32,
    flags: u16,
    method: u16,
    compressed: u64,
}

impl Header {
    /// A copy for one more reading of this header: its names charged, and
    /// the copy held, before it is kept.
    fn charged_copy(
        &self,
        budget: &mut Budget,
        held: &mut super::cost::Held,
    ) -> Result<Self, Fail> {
        let names = charged_copy(&self.names, budget, held)?;
        held.add(HEADER_BYTES + CENTRAL_BYTES);
        Ok(Self { names, ..*self })
    }
}

/// A reading of a central header: the header, whether a directory lists
/// it, and the local header it is read at.
type Central = (Header, bool, Option<usize>);

/// What a [`Central`] holds in the list of them, with its place among
/// those with a raw offset. The list is kept while the entries
/// ([`HEADER_BYTES`]) are made from it.
pub(super) const CENTRAL_BYTES: usize =
    std::mem::size_of::<Central>() + std::mem::size_of::<(usize, usize)>();

/// Where the local header `offset` gives is, moved by `shift`, when there
/// is one.
fn local_at(offset: u64, shift: u64, locals: &BTreeSet<usize>) -> Option<usize> {
    let local = usize::try_from(offset.checked_add(shift)?).ok()?;
    locals.contains(&local).then_some(local)
}

/// Encrypted, by a header whose method ZIP defines.
fn encrypted(flags: u16, method: u16) -> bool {
    METHODS.contains(&method) && (flags & FLAG_ENCRYPTED != 0 || method == METHOD_AES)
}

impl Header {
    fn encrypted(&self) -> bool {
        encrypted(self.flags, self.method)
    }
}

/// The headers already counted against the entry limit in this message,
/// by the buffer they are in and their offset there: a ZIP stored in
/// another is the same bytes, swept with the outer one and read again when
/// opened, and its headers count once.
#[derive(Default)]
pub struct Ledger {
    seen: HashSet<(u64, usize)>,
    buffers: u64,
}

impl Ledger {
    /// A buffer of its own, for bytes decoded or inflated.
    pub fn buffer(&mut self) -> Origin {
        self.buffers += 1;
        Origin {
            buffer: self.buffers,
            base: 0,
        }
    }
}

/// Where an archive's bytes are: in which buffer, and at which offset.
#[derive(Clone, Copy, Debug)]
pub struct Origin {
    buffer: u64,
    base: usize,
}

pub struct Archive<'a> {
    data: &'a [u8],
    pub entries: Vec<Entry>,
    origin: Origin,
    /// The names the entries keep.
    _held: super::cost::Held,
}

impl<'a> Archive<'a> {
    /// Every entry a header anywhere in the bytes gives. `Unreadable` when
    /// no header parses and no end record does either (an empty archive
    /// is only an end record).
    ///
    /// Every header found gives its names. What a reader would follow
    /// decides the rest (docs/attachments.md rule 2): a central header is
    /// listed only inside the directory an end record gives, and a local
    /// header only when a listed central header points at it or a reader
    /// that streams the archive from its first local header reaches it.
    /// Only listed entries can be encrypted or claimed to be archives, and
    /// only those a central header lists can be missing (a streamed entry
    /// whose data runs past the end was cut short); the others only add
    /// names.
    pub fn read(
        data: &'a [u8],
        budget: &mut Budget,
        ledger: &mut Ledger,
        origin: Origin,
    ) -> Result<Self, Fail> {
        budget.search(data.len())?;
        let found = sweep(data);
        // What the sweep found, and the set of local headers made of it.
        let signatures =
            found.locals.len() + found.centrals.len() + found.ends.len() + found.records64.len();
        let _found =
            super::cost::Held::new(16 * (signatures + found.all.len()) + 48 * found.locals.len());
        let ends = ends(data, &found, budget)?;
        let mut readable = ends.any;
        // The walk's index, held while the archive is read.
        let _walked = super::cost::Held::new(32 * (ends.walked.len() + ends.shared.len()));
        let local_set: BTreeSet<usize> = found.locals.iter().copied().collect();
        let mut held = super::cost::Held::default();
        let bytes = |names: &[String]| {
            names
                .iter()
                .map(|n| super::NAME_OVERHEAD + n.len())
                .sum::<usize>()
        };
        let mut count = |at: usize, budget: &mut Budget| {
            let fresh = ledger
                .seen
                .insert((origin.buffer, origin.base.saturating_add(at)));
            if fresh { budget.entries(1) } else { Ok(()) }
        };
        // Central headers first: each counts, and says where its local
        // headers are: under the shift of each directory around it, else at
        // its raw offset. Each local header found is a reading of its own
        // (rule 2), with a copy of the central header whose names are
        // charged before it is kept: nothing is kept per header and shift
        // but the readings the names limit lets in, and past it the
        // archive cannot be checked (review of #42).
        let mut centrals: Vec<Central> = Vec::new();
        let mut around = ends.around();
        // The local headers the shifts find for one header (room for the
        // directories around it: DIRECTORY_BYTES).
        let mut shifted = Vec::new();
        // Central headers, by their place in `centrals`, whose raw offset
        // leads to a local header that no shift found.
        let mut raws: Vec<(usize, usize)> = Vec::new();
        // Info-ZIP unzip drops the shift for the rest of the archive when
        // an entry's local header is only at its offset as it is: then
        // every entry is also read there.
        let mut unshifted = false;
        for &at in &found.centrals {
            count(at, budget)?;
            // Its name and extra field, read for ZIP64 values and names:
            // charged before they are.
            budget.search(name_and_extra(data, at, CENTRAL_LEN, 28))?;
            let Some((mut header, offset, bytes_of)) = central(data, at) else {
                continue;
            };
            readable = true;
            header.names = bytes_of.names(budget)?;
            held.add(bytes(&header.names) + HEADER_BYTES + CENTRAL_BYTES);
            // Every directory around it lists it for its disk, and gives
            // its shift to find its local header with.
            let around = around.at(at, budget)?;
            let find = |shift| local_at(offset, shift, &local_set);
            let listed = ends.lists(at, header.disk, around);
            shifted.clear();
            shifted.extend(around.iter().filter_map(|&(_, shift, _)| find(shift)));
            shifted.sort_unstable();
            shifted.dedup();
            let raw = find(0).filter(|raw| shifted.binary_search(raw).is_err());
            let first = shifted.first().copied();
            for &local in shifted.iter().skip(1) {
                let copy = header.charged_copy(budget, &mut held)?;
                centrals.push((copy, listed, Some(local)));
            }
            if let (Some(raw), Some(_)) = (raw, first) {
                raws.push((centrals.len(), raw));
            }
            unshifted |= listed && first.is_none() && raw.is_some();
            centrals.push((header, listed, first.or(raw)));
        }
        if unshifted {
            for (i, raw) in raws {
                let (header, listed, _) = &centrals[i];
                let copy = (header.charged_copy(budget, &mut held)?, *listed, Some(raw));
                centrals.push(copy);
            }
        }
        let pointed: BTreeSet<usize> = centrals
            .iter()
            .filter(|(_, listed, _)| *listed)
            .filter_map(|(_, _, local)| *local)
            .collect();
        let followed = walk(data, &local_set, &found.all);
        let mut entries: BTreeMap<usize, Entry> = BTreeMap::new();
        // Each local header as it is, before any central header reads it:
        // every reading starts from this, never from another reading.
        let mut locals: BTreeMap<usize, Entry> = BTreeMap::new();
        for &at in &found.locals {
            if !pointed.contains(&at) {
                count(at, budget)?;
            }
            budget.search(name_and_extra(data, at, LOCAL_LEN, 26))?;
            if let Some((mut entry, bytes_of)) = local_entry(data, at, &found.all) {
                readable = true;
                entry.names = bytes_of.names(budget)?;
                entry.listed = followed.contains(&at);
                held.add(2 * (bytes(&entry.names) + HEADER_BYTES));
                locals.insert(at, entry.clone());
                entries.insert(at, entry);
            }
        }
        // Only a listed central header tells how its entry is read. One no
        // directory lists is an entry of its own, for its names: it never
        // changes the method, encryption or size of an entry a reader
        // follows (rule 2).
        // Several listed central headers may point at one local header, and
        // readers follow one or another. Each gives a reading of the local
        // header as it is (never of what another reading left): readings
        // that agree (method, data, cut short) are one entry, with every
        // name; one that differs is an entry of its own, with its central
        // header's names and the local header's, charged again.
        let mut lost: Vec<Entry> = Vec::new();
        // The readings of each local header so far, by how they read it:
        // the entry itself (`None`) or one in `lost`.
        // Looked up by how it is read, so that matching a reading costs the
        // same however many there are.
        let mut readings: BTreeMap<usize, std::collections::HashMap<Reading, Option<usize>>> =
            BTreeMap::new();
        for (header, listed, local) in centrals {
            let Some(at) = local.filter(|l| listed && entries.contains_key(l)) else {
                lost.push(Entry {
                    encrypted: header.encrypted(),
                    listed,
                    central: listed,
                    cut: false,
                    names: header.names,
                    method: header.method,
                    data: None,
                });
                continue;
            };
            let (Some(base), Some(entry)) = (locals.get(&at), entries.get_mut(&at)) else {
                continue;
            };
            let read = reading(base, &header, data);
            let key = (read.method, read.data, read.cut);
            let known = readings.entry(at).or_default();
            if !entry.central {
                // A streaming reader follows the local header itself: when
                // the directory reads it otherwise, that is a reading too.
                let own = (base.method, base.data, base.cut);
                if base.listed && own != key {
                    let names = charged_copy(&base.names, budget, &mut held)?;
                    held.add(READING_BYTES);
                    known.insert(own, Some(lost.len()));
                    lost.push(Entry {
                        names,
                        ..base.clone_without_names()
                    });
                }
                let local_names = std::mem::take(&mut entry.names);
                *entry = Entry {
                    names: header.names,
                    ..read
                };
                entry.names.extend(local_names);
                held.add(READING_BYTES);
                known.insert(key, None);
                continue;
            }
            match known.get(&key).copied() {
                Some(None) => {
                    entry.encrypted |= read.encrypted;
                    entry.names.extend(header.names);
                }
                Some(Some(i)) => {
                    lost[i].encrypted |= read.encrypted;
                    lost[i].names.extend(header.names);
                }
                None => {
                    let mut names = header.names;
                    names.extend(charged_copy(&base.names, budget, &mut held)?);
                    held.add(READING_BYTES);
                    known.insert(key, Some(lost.len()));
                    lost.push(Entry { names, ..read });
                }
            }
        }
        if !readable {
            return Err(Fail::Unreadable);
        }
        let mut list: Vec<Entry> = entries.into_values().collect();
        list.extend(lost);
        Ok(Self {
            data,
            entries: list,
            origin,
            _held: held,
        })
    }

    /// Whether these bytes are one piece of a split archive (they start
    /// with its marker): an entry's data may go on in the next piece, so
    /// none missing here is a fault.
    pub fn is_piece(&self) -> bool {
        self.data.starts_with(b"PK\x07\x08") || self.data.starts_with(b"PK00")
    }

    /// Where an entry's content is when it is these bytes as they are
    /// (stored): in this archive's buffer, after its own offset. `None`
    /// for an entry that is decoded into a buffer of its own.
    pub fn stored_origin(&self, entry: &Entry) -> Option<Origin> {
        let (start, _) = entry.data?;
        (entry.method == METHOD_STORED).then_some(Origin {
            buffer: self.origin.buffer,
            base: self.origin.base.saturating_add(start),
        })
    }

    /// The entry's content: with `head`, its first `head` bytes or fewer;
    /// else all of it, within the budget (`Limit` past it). Every byte fed
    /// to the inflater and every byte out counts, as it goes and whether
    /// or not the entry inflates. An entry whose header is lost is
    /// `Unreadable` (the scan asks for no encrypted entry); a method this
    /// reader does not know gives an empty head and an `Unreadable` whole.
    pub fn extract(
        &self,
        entry: &Entry,
        head: Option<usize>,
        budget: &mut Budget,
    ) -> Result<Vec<u8>, Fail> {
        let (out, whole) = self.read_entry(entry, head, budget)?;
        if head.is_none() && !whole {
            return Err(Fail::Unreadable);
        }
        Ok(out)
    }

    /// The entry's content as far as it goes, and whether that is all of
    /// it. One reading, charged once: what a damaged stream gave before it
    /// stopped is there to be swept, whatever the entry claims (review of
    /// #42).
    pub fn extract_as_far(
        &self,
        entry: &Entry,
        budget: &mut Budget,
    ) -> Result<(Vec<u8>, bool), Fail> {
        self.read_entry(entry, None, budget)
    }

    /// See [`Archive::extract`], and whether the content is whole. A
    /// deflate stream is whole only when it reaches its end (its final
    /// block): one that stops before it is not, unless the entry is cut
    /// short ([`Entry::cut`]), which gives what inflated before its bytes
    /// ran out, as a streaming reader does; stored data cut short gives
    /// what is there.
    fn read_entry(
        &self,
        entry: &Entry,
        head: Option<usize>,
        budget: &mut Budget,
    ) -> Result<(Vec<u8>, bool), Fail> {
        let Some((start, len)) = entry.data else {
            return Err(Fail::Unreadable);
        };
        let input = self
            .data
            .get(start..start.checked_add(len).ok_or(Fail::Unreadable)?)
            .ok_or(Fail::Unreadable)?;
        let cap = head.unwrap_or_else(|| budget.output_left());
        match entry.method {
            METHOD_STORED => {
                if head.is_none() && input.len() > cap {
                    return Err(Fail::Limit);
                }
                let out = &input[..input.len().min(cap)];
                // Copying is input too: nothing past what is left.
                if out.len() > budget.input_left() {
                    return Err(Fail::Limit);
                }
                budget.input(out.len())?;
                budget.output(out.len())?;
                Ok((out.to_vec(), true))
            }
            METHOD_DEFLATED => {
                let fed = &input[..input.len().min(budget.input_left())];
                let (mut out, consumed, ended) = inflate(fed, cap.saturating_add(1));
                budget.input(consumed)?;
                budget.output(out.len())?;
                // Out of input budget before the data ended.
                let whole = ended || entry.cut;
                let starved = fed.len() < input.len() && consumed >= fed.len();
                match head {
                    Some(n) if out.len() >= n => {
                        out.truncate(n);
                        Ok((out, whole))
                    }
                    _ if starved => Err(Fail::Limit),
                    None if out.len() > cap => Err(Fail::Limit),
                    _ => Ok((out, whole)),
                }
            }
            _ if head.is_some() => Ok((Vec::new(), true)),
            _ => Err(Fail::Unreadable),
        }
    }
}

/// Inflates raw deflate data into at most `limit` bytes: what came out,
/// the input read, and whether the stream reached its end. A stream that
/// is damaged, or whose input runs out first, stops where it is.
fn inflate(fed: &[u8], limit: usize) -> (Vec<u8>, usize, bool) {
    inflate_in_steps(fed, limit, 64 << 10)
}

/// [`inflate`], giving the decoder room for `step` bytes at a time. A
/// decoder may give output from what it already read, without reading
/// more: that is progress too, and only a call that does neither stops.
pub(super) fn inflate_in_steps(fed: &[u8], limit: usize, step: usize) -> (Vec<u8>, usize, bool) {
    let mut inflater = Decompress::new(false);
    let mut out = Vec::new();
    // The output is held as it grows, whether or not the stream gets to
    // its end: a bomb fills it to the limit before it is given up.
    let mut held = super::cost::Held::default();
    let read = |inflater: &Decompress| usize::try_from(inflater.total_in()).unwrap_or(usize::MAX);
    loop {
        if out.len() >= limit {
            out.truncate(limit);
            return (out, read(&inflater), false);
        }
        let before = out.capacity();
        out.reserve_exact(step.max(1).min(limit - out.len()));
        held.add(out.capacity() - before);
        let (before_in, before_out) = (inflater.total_in(), inflater.total_out());
        let rest = fed.get(read(&inflater)..).unwrap_or_default();
        match inflater.decompress_vec(rest, &mut out, FlushDecompress::None) {
            Ok(Status::StreamEnd) => {
                out.truncate(limit);
                return (out, read(&inflater), true);
            }
            Ok(_) if inflater.total_in() == before_in && inflater.total_out() == before_out => {
                return (out, read(&inflater), false);
            }
            Ok(_) => {}
            Err(_) => return (out, read(&inflater), false),
        }
    }
}

/// How an entry is read: its method, its data, and whether it is cut
/// short.
type Reading = (u16, Option<(usize, usize)>, bool);

/// What a header's entry holds besides its names (its fields, its place
/// in the lists and maps that keep it), for [`Held`](super::cost::Held).
pub(super) const HEADER_BYTES: usize = 192;

/// What a reading's place in the index of readings holds, for [`Held`](super::cost::Held).
pub(super) const READING_BYTES: usize = 64;

/// `names` again, each charged as a name and held.
fn charged_copy(
    names: &[String],
    budget: &mut Budget,
    held: &mut super::cost::Held,
) -> Result<Vec<String>, Fail> {
    let mut copy = Vec::with_capacity(names.len());
    for name in names {
        budget.names(name.len())?;
        held.add(super::NAME_OVERHEAD + name.len());
        copy.push(name.clone());
    }
    Ok(copy)
}

impl Entry {
    fn clone_without_names(&self) -> Self {
        Self {
            names: Vec::new(),
            encrypted: self.encrypted,
            listed: self.listed,
            central: self.central,
            cut: self.cut,
            method: self.method,
            data: self.data,
        }
    }
}

/// How a listed central header reads the local header `base` (as it is,
/// before any reading): its method and encryption, and its size, which
/// the directory knows better than a local header with a descriptor; data
/// the directory says is there in full and is not is missing. No names.
fn reading(base: &Entry, header: &Header, data: &[u8]) -> Entry {
    let fits = |start: usize| {
        usize::try_from(header.compressed)
            .ok()
            .filter(|len| start.checked_add(*len).is_some_and(|end| end <= data.len()))
    };
    // The directory gives the size: data it says is there and is not is
    // missing, whatever the local header says.
    let (range, cut) = match base.data {
        Some((start, _)) if let Some(len) = fits(start) => (Some((start, len)), false),
        _ => (None, false),
    };
    Entry {
        names: Vec::new(),
        encrypted: base.encrypted || header.encrypted(),
        listed: true,
        central: true,
        cut,
        method: header.method,
        data: range,
    }
}

/// What the end records say: where each directory is, and what to add to
/// the local offsets its central headers give to find their headers in
/// the bytes (where it starts less where the record says it starts; 0, as
/// an archive without data in front has it and as some extractors read it
/// when the directory's size is wrong, is tried after).
/// Every end record is read, each charged. A ZIP64 record is looked for
/// right before its locator, at the offset the locator gives, and where
/// one's own size says it ends at the locator ([`shift`]).
struct Ends {
    /// Each directory's byte range, its shift and its disk, sorted by
    /// start, each once.
    directories: Vec<(usize, usize, u64, u32)>,
    /// Central headers a reader reaches by walking a directory header by
    /// header from the offset an end record gives, with the disk of the
    /// first end record that reaches it...
    walked: std::collections::HashMap<usize, u32>,
    /// ... and those that end records of two disks or more reach, listed
    /// whatever their disk: what a reader follows depends on which record
    /// it reads. Neither depends on the order of the records, and each
    /// holds a central header at most once.
    shared: HashSet<usize>,
    /// Some end record could be read.
    any: bool,
    /// What the directories and their walks hold (review of #42).
    _held: super::cost::Held,
}

/// The directories around central headers taken in the order of the
/// bytes: those that start at or before the header and reach past it.
/// Each directory joins once and leaves once, so the work is the
/// directories plus, for each header, those around it.
struct Around<'e> {
    directories: &'e [(usize, usize, u64, u32)],
    next: usize,
    /// (end, shift, disk) of each directory around the last header.
    active: Vec<(usize, u64, u32)>,
}

impl Around<'_> {
    /// The directories around a central header at `at`, no earlier than
    /// the last one asked about; each charged before it is looked at, as
    /// end records may be many.
    fn at(&mut self, at: usize, budget: &mut Budget) -> Result<&[(usize, u64, u32)], Fail> {
        while let Some(&(start, end, shift, disk)) = self.directories.get(self.next) {
            if start > at {
                break;
            }
            self.active.push((end, shift, disk));
            self.next += 1;
        }
        budget.search(DIRECTORY_LOOK.saturating_mul(self.active.len()))?;
        self.active.retain(|&(end, _, _)| at < end);
        Ok(&self.active)
    }
}

impl Ends {
    /// The directories around each central header, asked in the order
    /// of the bytes.
    fn around(&self) -> Around<'_> {
        Around {
            directories: &self.directories,
            next: 0,
            active: Vec::new(),
        }
    }

    /// Whether one of the directories `around` a central header at `at`,
    /// for an entry on disk `disk`, lists it: one of that disk holds it, or
    /// a walk reached it.
    fn lists(&self, at: usize, disk: u32, around: &[(usize, u64, u32)]) -> bool {
        self.shared.contains(&at)
            || self.walked.get(&at) == Some(&disk)
            || around.iter().any(|&(_, _, this)| this == disk)
    }
}

/// What a directory holds while an archive is read: its place in the
/// list, in the walks, and among those around a header, with the local
/// header it finds for it.
pub(super) const DIRECTORY_BYTES: usize = 3 * std::mem::size_of::<(usize, usize, u64, u32)>();

/// What a ZIP64 end record kept by where it ends holds: its place in the
/// map, twice over for the map's empty slots and its growing, and the
/// list it is in, with its allocation.
pub(super) const BY_END_BYTES: usize = 2
    * (std::mem::size_of::<usize>() + std::mem::size_of::<Vec<usize>>())
    + std::mem::size_of::<usize>()
    + super::cost::ALLOCATION;

/// What looking at one directory for a central header costs, as searched:
/// about the time a search of this many bytes takes, since the look is a
/// lookup of the local header its shift leads to. Charged less, many
/// directories around many headers took a second to reach the limit
/// (review of #42).
pub(super) const DIRECTORY_LOOK: usize = 64;

/// How many central headers the directory walks hold, counted once for
/// each disk they keep (tests: the index is bounded by the headers).
#[cfg(test)]
pub(super) fn walk_index_len(data: &[u8]) -> usize {
    let found = sweep(data);
    let ends = ends(data, &found, &mut Budget::default()).unwrap_or_else(|_| Ends {
        directories: Vec::new(),
        walked: Default::default(),
        shared: Default::default(),
        any: false,
        _held: Default::default(),
    });
    ends.walked.len() + ends.shared.len()
}

/// Whether the end records of `data` list a central header at `at` for
/// an entry on disk `disk` (tests).
#[cfg(test)]
pub(super) fn listed_by_ends(data: &[u8], at: usize, disk: u32) -> bool {
    let found = sweep(data);
    let mut budget = Budget::default();
    ends(data, &found, &mut budget).is_ok_and(|ends| {
        let mut around = ends.around();
        around
            .at(at, &mut budget)
            .is_ok_and(|around| ends.lists(at, disk, around))
    })
}

fn ends(data: &[u8], found: &Sweep, budget: &mut Budget) -> Result<Ends, Fail> {
    let mut directories = Vec::new();
    let mut directories_held = super::cost::Held::default();
    let mut walked = std::collections::HashMap::new();
    let mut shared = HashSet::new();
    let mut any = false;
    let mut walks = Vec::new();
    // Each ZIP64 end record by where its size says it ends: where its
    // locator is when it sits right before it, extensible data and all.
    let mut by_end: std::collections::HashMap<usize, Vec<usize>> = Default::default();
    // Held as it grows, until the directories are read (review of #42).
    let mut held = super::cost::Held::default();
    for &record in &found.records64 {
        budget.search(12)?;
        held.add(BY_END_BYTES);
        let end = u64_at(data, record + 4)
            .and_then(|size| size.checked_add(12))
            .and_then(|size| usize::try_from(size).ok())
            .and_then(|size| record.checked_add(size));
        if let Some(end) = end {
            by_end.entry(end).or_default().push(record);
        }
    }
    for &eocd in &found.ends {
        for (shift, (start, end, disk), offset) in shift(data, eocd, &by_end, budget)? {
            any = true;
            directories.push((start, end, shift, disk));
            walks.push((end, usize::try_from(offset).unwrap_or(usize::MAX), disk));
            directories_held.add(DIRECTORY_BYTES);
        }
    }
    // Readers find a directory by its size before the end record (its
    // range, above), or, when that leads nowhere, by its offset: from there
    // they read one central header after the other until something else,
    // or the record. The walks go farthest-reaching first: one that meets
    // what an earlier walk of its disk (or of two disks) reached has
    // nothing more to learn, since that walk went at least as far. So
    // what is listed does not depend on the order of the records, and
    // each central header is walked at most twice.
    walks.sort_unstable_by(|a, b| b.cmp(a));
    for (end, offset, disk) in walks {
        let mut at = offset;
        while at < end {
            budget.search(CENTRAL.len())?;
            if !has(data, at, CENTRAL) {
                break;
            }
            // A chain walked already goes on as it did: walked for this
            // disk, or shared already, there is nothing more to learn.
            match walked.get(&at) {
                None => {
                    walked.insert(at, disk);
                }
                Some(&first) if first == disk => break,
                Some(_) => {
                    if !shared.insert(at) {
                        break;
                    }
                }
            }
            let lengths = [28, 30, 32].map(|f| u16_at(data, at + f).map_or(0, usize::from));
            at = at.saturating_add(CENTRAL_LEN + lengths.iter().sum::<usize>());
        }
    }
    directories.sort_unstable();
    directories.dedup();
    Ok(Ends {
        directories,
        walked,
        shared,
        any,
        _held: directories_held,
    })
}

/// The local headers a reader that streams the archive reaches: from the
/// start of the bytes, or right after a spanning marker there (stream
/// readers do not skip anything else that comes before), each
/// entry's data, then the next header (after a data descriptor too).
fn walk(data: &[u8], local_set: &BTreeSet<usize>, all: &[usize]) -> BTreeSet<usize> {
    let mut followed = BTreeSet::new();
    // A split or spanned archive starts with a marker (APPNOTE 8.5.3):
    // `PK\x07\x08`, or `PK00` where it ended up in one piece.
    let marker = data.starts_with(b"PK\x07\x08") || data.starts_with(b"PK00");
    let first = if marker { 4 } else { 0 };
    if !local_set.contains(&first) {
        return followed;
    }
    let mut at = first;
    while followed.insert(at) {
        let Some((entry, _)) = local_entry(data, at, all) else {
            break;
        };
        let Some((start, len)) = entry.data else {
            break;
        };
        let end = start.saturating_add(len);
        // The next local header, right after the data or after a data
        // descriptor (at most 24 bytes, with its optional signature).
        let next = local_set
            .range(end..=end.saturating_add(24))
            .next()
            .copied();
        match next {
            Some(next) => at = next,
            None => break,
        }
    }
    followed
}

/// Where a directory is in the bytes, its start and end, and the number
/// of the disk (the piece of a split archive) it is on.
type Directory = (usize, usize, u32);

/// Also where the record says the directory starts, in the archive's own
/// numbering. An end record with a ZIP64 locator before it gives the
/// directory of each ZIP64 end record a reader finds from the locator:
/// right before it, at the offset it gives (as Info-ZIP unzip reads it,
/// with data in front counted in), and one whose own size says it ends at
/// the locator (extensible data, behind a prefix: the offset then misses
/// it by the prefix). More readings only list more (rule 2).
fn shift(
    data: &[u8],
    eocd: usize,
    by_end: &std::collections::HashMap<usize, Vec<usize>>,
    budget: &mut Budget,
) -> Result<Vec<(u64, Directory, u64)>, Fail> {
    let mut probe = |at: usize, signature: &[u8]| -> Result<bool, Fail> {
        budget.search(signature.len())?;
        Ok(has(data, at, signature))
    };
    let (Some(size), Some(offset)) = (u32_at(data, eocd + 12), u32_at(data, eocd + 16)) else {
        return Ok(Vec::new());
    };
    let disk = u32::from(u16_at(data, eocd + 4).unwrap_or(0));
    // (size, offset, where the directory ends, disk) for each reading.
    let mut readings = Vec::new();
    if let Some(locator) = eocd.checked_sub(20)
        && probe(locator, EOCD64_LOCATOR)?
    {
        let mut records: Vec<usize> = Vec::new();
        if let Some(at) = locator.checked_sub(EOCD64_LEN)
            && probe(at, EOCD64)?
        {
            records.push(at);
        }
        if let Some(at) = u64_at(data, locator + 8).and_then(|o| usize::try_from(o).ok())
            && probe(at, EOCD64)?
        {
            records.push(at);
        }
        records.extend(by_end.get(&locator).into_iter().flatten().copied());
        records.sort_unstable();
        records.dedup();
        for record in records {
            if let (Some(s), Some(o)) = (u64_at(data, record + 40), u64_at(data, record + 48)) {
                let disk = u32_at(data, record + 16).unwrap_or(disk);
                readings.push((s, o, record, disk));
            }
        }
    }
    if readings.is_empty() {
        readings.push((u64::from(size), u64::from(offset), eocd, disk));
    }
    Ok(readings
        .into_iter()
        .filter_map(|(size, offset, end, disk)| {
            let start = u64::try_from(end).ok()?.checked_sub(size)?;
            let begin = usize::try_from(start).ok()?;
            let shift = start.checked_sub(offset)?;
            Some((shift, (begin, end, disk), offset))
        })
        .collect())
}

/// A central header at `at`: what it says, and where its local header is
/// in the archive's own numbering.
fn central(data: &[u8], at: usize) -> Option<(Header, u64, NameBytes<'_>)> {
    let flags = u16_at(data, at + 8)?;
    let method = u16_at(data, at + 10)?;
    let mut compressed = u64::from(u32_at(data, at + 20)?);
    let mut uncompressed = u64::from(u32_at(data, at + 24)?);
    let name_len = usize::from(u16_at(data, at + 28)?);
    let extra_len = usize::from(u16_at(data, at + 30)?);
    let mut local = u64::from(u32_at(data, at + 42)?);
    let disk = u32::from(u16_at(data, at + 34)?);
    let name_at = at.checked_add(CENTRAL_LEN)?;
    let extra_at = name_at.checked_add(name_len)?;
    // A header gives its names once its fixed part and its name are in
    // the bytes: no field after them can take them away (rule 2). An
    // extra field cut by the end is read as far as it goes.
    let name = data.get(name_at..extra_at)?;
    let extra_end = extra_at.saturating_add(extra_len).min(data.len());
    let extra = data.get(extra_at..extra_end).unwrap_or_default();
    // Only the saturated fields are there, in this order (APPNOTE 4.5.3).
    for (_, field) in extra_fields(extra).filter(|(id, _)| *id == EXTRA_ZIP64) {
        let mut values = field
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c));
        for value in [&mut uncompressed, &mut compressed, &mut local] {
            if *value == SATURATED {
                match values.next() {
                    Some(v) => *value = v,
                    None => break,
                }
            }
        }
    }
    let header = Header {
        names: Vec::new(),
        disk,
        flags,
        method,
        compressed,
    };
    Some((header, local, NameBytes { name, extra }))
}

/// The local header at `at` as an entry: its names, flags, method, and
/// where its data is. With a descriptor and no size, the data runs to the
/// next signature the sweep found.
fn local_entry<'a>(
    data: &'a [u8],
    at: usize,
    signatures: &[usize],
) -> Option<(Entry, NameBytes<'a>)> {
    let flags = u16_at(data, at + 6)?;
    let method = u16_at(data, at + 8)?;
    let mut compressed = u64::from(u32_at(data, at + 18)?);
    let mut uncompressed = u64::from(u32_at(data, at + 22)?);
    let name_len = usize::from(u16_at(data, at + 26)?);
    let extra_len = usize::from(u16_at(data, at + 28)?);
    // A header gives its names once its fixed part and its name are in the
    // bytes: no size, extra field or data after them can take them away
    // (rule 2). A size that cannot be read makes the entry cut short.
    let name_at = at.checked_add(LOCAL_LEN)?;
    let extra_at = name_at.checked_add(name_len)?;
    let name = data.get(name_at..extra_at)?;
    let start = extra_at.saturating_add(extra_len).min(data.len());
    let extra = data.get(extra_at..start).unwrap_or_default();
    // One value per saturated size, uncompressed first (APPNOTE 4.5.3), as
    // libarchive reads it; a value that is not there leaves the size
    // unknown.
    for (_, field) in extra_fields(extra).filter(|(id, _)| *id == EXTRA_ZIP64) {
        let mut values = field
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c));
        for value in [&mut uncompressed, &mut compressed] {
            if *value == SATURATED {
                match values.next() {
                    Some(v) => *value = v,
                    None => break,
                }
            }
        }
    }
    let len = if flags & FLAG_DESCRIPTOR != 0 && compressed == 0 {
        let next = signatures.partition_point(|&s| s < start);
        signatures.get(next).copied().unwrap_or(data.len()) - start
    } else {
        usize::try_from(compressed).unwrap_or(usize::MAX)
    };
    let fits = start.checked_add(len).is_some_and(|end| end <= data.len());
    // Past the end, the data is what is there.
    let (data_range, cut) = if fits {
        (Some((start, len)), false)
    } else {
        (Some((start, data.len() - start)), true)
    };
    let entry = Entry {
        names: Vec::new(),
        listed: false,
        central: false,
        cut,
        encrypted: encrypted(flags, method),
        method,
        data: data_range,
    };
    Some((entry, NameBytes { name, extra }))
}

/// Where a header's names are: its name and its extra field.
struct NameBytes<'a> {
    name: &'a [u8],
    extra: &'a [u8],
}

impl NameBytes<'_> {
    /// The header's name and its Info-ZIP Unicode path, each charged as
    /// kept. The bytes read were charged as searched before the header
    /// was ([`name_and_extra`]): headers may share the same bytes, so no
    /// name is free because another header already read it.
    fn names(&self, budget: &mut Budget) -> Result<Vec<String>, Fail> {
        let mut names = Vec::new();
        let paths = extra_fields(self.extra)
            .filter(|(id, _)| *id == EXTRA_UNICODE_PATH)
            .filter_map(|(_, field)| unicode_path(field));
        for name in std::iter::once(String::from_utf8_lossy(self.name).into_owned()).chain(paths) {
            budget.names(name.len())?;
            names.push(name);
        }
        Ok(names)
    }
}

/// How many bytes of the name and extra field of the header at `at` are
/// in `data`: what reading the header searches. `fixed` is the length of
/// its fixed part, `lengths` where the two lengths are in it.
fn name_and_extra(data: &[u8], at: usize, fixed: usize, lengths: usize) -> usize {
    let len = |off: usize| {
        at.checked_add(off)
            .and_then(|off| u16_at(data, off))
            .map_or(0, usize::from)
    };
    let start = at.saturating_add(fixed).min(data.len());
    let end = start
        .saturating_add(len(lengths))
        .saturating_add(len(lengths + 2))
        .min(data.len());
    end - start
}

/// The name of an Info-ZIP Unicode path field: a version, the CRC of the
/// header's name, then the name. Any version is read: one more name can
/// only refuse more.
fn unicode_path(field: &[u8]) -> Option<String> {
    field
        .get(5..)
        .map(|name| String::from_utf8_lossy(name).into_owned())
}

/// The extra field's records: (header id, data).
fn extra_fields(mut extra: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let id = u16_at(extra, 0)?;
        let len = usize::from(u16_at(extra, 2)?);
        let field = extra.get(4..4 + len)?;
        extra = &extra[4 + len..];
        Some((id, field))
    })
}
