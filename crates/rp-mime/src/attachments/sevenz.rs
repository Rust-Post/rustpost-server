//! Whether a 7z archive is protected by a password: whether a coder of
//! its folders is 7zAES (`06 F1 07 01`). The coders are in the header the
//! signature header points to. That is often an encoded header: a
//! description of a packed stream that holds the real header. When that
//! stream is itself encrypted (`-mhe`), its own coders say so; otherwise
//! it is unpacked (stored, LZMA, LZMA2 or Deflate) and read in turn, once.
//! Anything else, and any header that cannot be read through, is
//! `Unreadable`: the scan fails closed.

use super::{Budget, Fail, MAX_ENTRIES, MAX_SEARCHED, lzma};
use flate2::read::DeflateDecoder;
use std::io::Read;

const MAGIC: &[u8] = b"7z\xbc\xaf\x27\x1c";
const SIGNATURE_HEADER: usize = 32;

const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_ARCHIVE_PROPERTIES: u8 = 0x02;
const K_ADDITIONAL_STREAMS_INFO: u8 = 0x03;
const K_MAIN_STREAMS_INFO: u8 = 0x04;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUBSTREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0A;
const K_FOLDER: u8 = 0x0B;
const K_NUM_UNPACK_STREAM: u8 = 0x0D;
const K_FILES_INFO: u8 = 0x05;
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_ENCODED_HEADER: u8 = 0x17;

const AES: &[u8] = &[0x06, 0xF1, 0x07, 0x01];
const COPY: &[u8] = &[0x00];
const LZMA: &[u8] = &[0x03, 0x01, 0x01];
const LZMA2: &[u8] = &[0x21];
const DEFLATE: &[u8] = &[0x04, 0x01, 0x08];

/// Most coders in a folder, and streams of a coder; 7-Zip writes four at
/// most.
const MAX_CODERS: u64 = 64;

/// Whether the archive's coders include AES. Reading the header (each
/// try of a signature reads one), unpacking it and reading what it
/// unpacked to count against the budget.
pub fn encrypted(data: &[u8], budget: &mut Budget) -> Result<bool, Fail> {
    let header = next_header(data).ok_or(Fail::Unreadable)?;
    top(data, header, budget, true)
}

/// The header the signature header points to.
fn next_header(data: &[u8]) -> Option<&[u8]> {
    if !data.starts_with(MAGIC) {
        return None;
    }
    let offset = u64::from_le_bytes(data.get(12..20)?.try_into().ok()?);
    let size = u64::from_le_bytes(data.get(20..28)?.try_into().ok()?);
    let start = usize::try_from(offset)
        .ok()?
        .checked_add(SIGNATURE_HEADER)?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    data.get(start..end)
}

/// A header or an encoded header. `unpack`: the encoded header may be
/// unpacked and read (only the first one is; 7-Zip never packs twice).
fn top(data: &[u8], header: &[u8], budget: &mut Budget, unpack: bool) -> Result<bool, Fail> {
    // Each header read, the one unpacked too, is charged before it is.
    budget.search(header.len())?;
    let mut r = Reader::new(header);
    match r.byte() {
        Some(K_HEADER) => plain_header(&mut r).ok_or(Fail::Unreadable),
        Some(K_ENCODED_HEADER) => {
            let info = streams(&mut r, false).ok_or(Fail::Unreadable)?;
            if info.encrypted() {
                return Ok(true);
            }
            if !unpack {
                return Err(Fail::Unreadable);
            }
            let decoded = info.unpack_first(data, budget)?;
            let _decoded = super::cost::Held::new(decoded.len());
            top(data, &decoded, budget, false)
        }
        _ => Err(Fail::Unreadable),
    }
}

/// A plain header: archive properties skipped, then the coders of the
/// additional and the main streams.
fn plain_header(r: &mut Reader<'_>) -> Option<bool> {
    if r.peek()? == K_ARCHIVE_PROPERTIES {
        r.byte()?;
        loop {
            if r.byte()? == K_END {
                break;
            }
            let size = r.number()?;
            r.skip(size)?;
        }
    }
    if r.peek()? == K_ADDITIONAL_STREAMS_INFO {
        r.byte()?;
        // Read to its end, its substreams too: the main streams follow.
        if streams(r, true)?.encrypted() {
            return Some(true);
        }
    }
    match r.peek()? {
        K_MAIN_STREAMS_INFO => {
            r.byte()?;
            Some(streams(r, false)?.encrypted())
        }
        // No main streams: the files' names, or the end.
        K_FILES_INFO | K_END => Some(false),
        // Anything else is no header 7-Zip writes: what comes next is
        // not known to name no coder.
        _ => None,
    }
}

struct Coder {
    id: Vec<u8>,
    props: Vec<u8>,
}

/// What a StreamsInfo says that the scan uses, and no more: a header may
/// list [`MAX_ENTRIES`] folders of 64 coders each, and nothing of a folder
/// but the first is kept beyond a bit or two (review of #42: a list of
/// every folder's coders and sizes held 300 bytes for every 3 read, and
/// the scan's count of what it holds saw none of it).
#[derive(Default)]
struct Streams {
    pack_pos: u64,
    /// The first packed stream's size.
    first_pack_size: Option<u64>,
    /// How many folders the unpack info lists.
    folders: usize,
    /// Whether a coder of one of them is AES.
    aes: bool,
    /// The first folder's coder, when it has one alone.
    first_coder: Option<Coder>,
    /// The size of the first folder's first output stream.
    first_unpack_size: Option<u64>,
    /// Which folders' unpacked CRC the unpack info gives.
    folder_crcs: Vec<bool>,
    _held: super::cost::Held,
}

impl Streams {
    fn encrypted(&self) -> bool {
        self.aes
    }

    /// The first folder, unpacked, when it is one coder this decoder knows
    /// and fits in the budget. What is fed to the decoder and what comes
    /// out both count.
    fn unpack_first(&self, data: &[u8], budget: &mut Budget) -> Result<Vec<u8>, Fail> {
        let unreadable = |_| Fail::Unreadable;
        let Some(coder) = &self.first_coder else {
            return Err(Fail::Unreadable);
        };
        let size =
            usize::try_from(self.first_unpack_size.ok_or(Fail::Unreadable)?).map_err(unreadable)?;
        if size > budget.output_left() {
            return Err(Fail::Limit);
        }
        let start = usize::try_from(self.pack_pos)
            .map_err(unreadable)?
            .checked_add(SIGNATURE_HEADER)
            .ok_or(Fail::Unreadable)?;
        let len =
            usize::try_from(self.first_pack_size.ok_or(Fail::Unreadable)?).map_err(unreadable)?;
        let end = start.checked_add(len).ok_or(Fail::Unreadable)?;
        let packed = data.get(start..end).ok_or(Fail::Unreadable)?;
        let fed = &packed[..packed.len().min(budget.input_left())];
        // What the decoder writes, up to the size it was told: held while
        // it writes, whether or not it gets there.
        let _out = super::cost::Held::new(size);
        let decoded = match coder.id.as_slice() {
            COPY => {
                let out = fed.get(..size).map(<[u8]>::to_vec);
                let n = size.min(fed.len());
                lzma::Decoded {
                    out,
                    read: n,
                    produced: n,
                    tables: 0,
                }
            }
            LZMA => {
                // The table is charged before it is set up.
                let tables = coder.props.first().copied().and_then(lzma::tables);
                budget.search(tables.unwrap_or(0))?;
                lzma::Decoded {
                    tables: 0,
                    ..lzma::lzma(&coder.props, fed, size)
                }
            }
            LZMA2 => {
                let left = MAX_SEARCHED.saturating_sub(budget.searched);
                lzma::lzma2(fed, size, left)
            }
            DEFLATE => {
                let mut inflater = DeflateDecoder::new(fed);
                let mut out = Vec::new();
                let read = (&mut inflater)
                    .take(u64::try_from(size).unwrap_or(u64::MAX).saturating_add(1))
                    .read_to_end(&mut out);
                let consumed = usize::try_from(inflater.total_in()).unwrap_or(usize::MAX);
                let produced = out.len();
                let whole = read.is_ok() && out.len() == size;
                lzma::Decoded {
                    out: whole.then_some(out),
                    read: consumed,
                    produced,
                    tables: 0,
                }
            }
            _ => return Err(Fail::Unreadable),
        };
        // What the decoder did counts, whether or not it succeeded: the
        // tables set up as searched (past what was left, a limit).
        budget.search(decoded.tables)?;
        budget.input(decoded.read)?;
        budget.output(decoded.produced)?;
        match decoded.out {
            Some(out) => Ok(out),
            // Out of input budget before the header ended.
            None if fed.len() < packed.len() => Err(Fail::Limit),
            None => Err(Fail::Unreadable),
        }
    }
}

/// StreamsInfo: pack info, folders, and substreams info, each once and
/// in that order, as 7-Zip reads it (7zIn.cpp, `ReadStreamsInfo`): a
/// section again, or out of order, is no header 7-Zip reads. With
/// `whole`, the substreams info is read and the closing `kEnd` required,
/// so that what follows is where it is (additional streams, before the
/// main ones); without, reading stops at it (nothing after it names a
/// coder).
fn streams(r: &mut Reader<'_>, whole: bool) -> Option<Streams> {
    let mut info = Streams::default();
    // The sections read so far: 1 after the pack info, 2 after the
    // unpack info.
    let mut read = 0;
    loop {
        match r.byte()? {
            K_END => return Some(info),
            K_SUBSTREAMS_INFO if !whole => return Some(info),
            K_SUBSTREAMS_INFO => {
                substreams(r, &info)?;
                return (r.byte()? == K_END).then_some(info);
            }
            K_PACK_INFO if read < 1 => {
                read = 1;
                info.pack_pos = r.number()?;
                let count = r.count()?;
                let mut sized = false;
                loop {
                    match r.byte()? {
                        K_END => break,
                        // Once: the sizes again would be another list.
                        K_SIZE if !sized => {
                            sized = true;
                            for i in 0..count {
                                let size = r.number()?;
                                if i == 0 {
                                    info.first_pack_size = Some(size);
                                }
                            }
                        }
                        K_CRC => {
                            r.skip_digests(count)?;
                        }
                        _ => return None,
                    }
                }
            }
            K_UNPACK_INFO if read < 2 => {
                read = 2;
                if r.byte()? != K_FOLDER {
                    return None;
                }
                let count = r.count()?;
                // External: the folders are in another stream (never
                // written by 7-Zip).
                if r.byte()? != 0 {
                    return None;
                }
                // The output streams of all folders, whose sizes follow.
                let mut outputs = 0usize;
                for i in 0..count {
                    let folder = folder(r, i == 0)?;
                    info.aes |= folder.aes;
                    if i == 0 {
                        info.first_coder = folder.single;
                    }
                    outputs = outputs.checked_add(folder.outputs)?;
                }
                info.folders = count;
                if r.byte()? != K_CODERS_UNPACK_SIZE {
                    return None;
                }
                // The first folder's first output comes first.
                for i in 0..outputs {
                    let size = r.number()?;
                    if i == 0 {
                        info.first_unpack_size = Some(size);
                    }
                }
                info.folder_crcs = vec![false; count];
                info._held = super::cost::Held::new(count);
                loop {
                    match r.byte()? {
                        K_END => break,
                        K_CRC => info.folder_crcs = r.digests(count)?,
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
    }
}

/// SubStreamsInfo after its tag, to its `kEnd`: the number of files in
/// each folder, their sizes but the last, and the CRCs a folder's own does
/// not give (7zFormat.txt). Nothing is kept: the counts that follow are
/// summed as the numbers are read.
fn substreams(r: &mut Reader<'_>, info: &Streams) -> Option<()> {
    // Sizes to skip (each file's but its folder's last), and the files
    // whose CRC their folder's does not give.
    let (mut sizes, mut unknown) = (0usize, 0usize);
    let mut tag = r.byte()?;
    if tag == K_NUM_UNPACK_STREAM {
        for i in 0..info.folders {
            let n = usize::try_from(r.number()?).ok()?;
            sizes = sizes.checked_add(n.saturating_sub(1))?;
            let known = n == 1 && info.folder_crcs.get(i).copied().unwrap_or(false);
            if !known {
                unknown = unknown.checked_add(n)?;
            }
        }
        tag = r.byte()?;
    } else {
        // One file each: those of folders without a CRC (the unpack
        // info lists one flag for each of its folders).
        unknown = info.folder_crcs.iter().filter(|&&crc| !crc).count();
    }
    if tag == K_SIZE {
        // Each size read takes a byte at least: the header bounds this.
        for _ in 0..sizes {
            r.number()?;
        }
        tag = r.byte()?;
    }
    // However many kCRC tags follow, each skips the same count: the work
    // stays linear in the header.
    loop {
        match tag {
            K_END => return Some(()),
            K_CRC => r.skip_digests(unknown)?,
            _ => return None,
        }
        tag = r.byte()?;
    }
}

/// What the scan keeps of a folder.
struct Folder {
    /// Whether a coder of it is AES.
    aes: bool,
    /// Its coder, when it has one alone and `keep` asked for it.
    single: Option<Coder>,
    /// The number of its output streams.
    outputs: usize,
}

/// A folder: its coders read, only whether one is AES kept (and, with
/// `keep`, a lone coder).
fn folder(r: &mut Reader<'_>, keep: bool) -> Option<Folder> {
    let count = r.number()?;
    // None is caught below: no output stream to leave unbound.
    if count > MAX_CODERS {
        return None;
    }
    let mut aes = false;
    let mut single = None;
    let (mut total_in, mut total_out) = (0u64, 0u64);
    for _ in 0..count {
        let flags = r.byte()?;
        // Bit 7: alternative methods, which no writer uses.
        if flags & 0x80 != 0 {
            return None;
        }
        let id = r.take(usize::from(flags & 0x0F))?;
        let (inputs, outputs) = if flags & 0x10 != 0 {
            (r.number()?, r.number()?)
        } else {
            (1, 1)
        };
        if inputs > MAX_CODERS || outputs > MAX_CODERS {
            return None;
        }
        total_in += inputs;
        total_out += outputs;
        let props = if flags & 0x20 != 0 {
            let size = r.number()?;
            r.take(usize::try_from(size).ok()?)?
        } else {
            &[]
        };
        aes |= id == AES;
        if keep && count == 1 {
            single = Some(Coder {
                id: id.to_vec(),
                props: props.to_vec(),
            });
        }
    }
    let bind_pairs = total_out.checked_sub(1)?;
    for _ in 0..bind_pairs {
        r.number()?;
        r.number()?;
    }
    let packed = total_in.checked_sub(bind_pairs)?;
    if packed > 1 {
        for _ in 0..packed {
            r.number()?;
        }
    }
    Some(Folder {
        aes,
        single,
        outputs: usize::try_from(total_out).ok()?,
    })
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    fn byte(&mut self) -> Option<u8> {
        let b = *self.data.get(self.at)?;
        self.at += 1;
        Some(b)
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.at).copied()
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let bytes = self.data.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(bytes)
    }

    fn skip(&mut self, n: u64) -> Option<()> {
        self.take(usize::try_from(n).ok()?).map(|_| ())
    }

    /// 7z's NUMBER: the first byte's leading ones say how many bytes
    /// follow, little-endian, and its remaining bits are the top ones.
    fn number(&mut self) -> Option<u64> {
        let first = self.byte()?;
        let extra = first.leading_ones() as usize;
        let mut value = 0u64;
        for i in 0..extra.min(8) {
            value |= u64::from(self.byte()?) << (8 * i);
        }
        if extra < 8 {
            let high = u64::from(first) & ((1 << (7 - extra)) - 1);
            value |= high << (8 * extra);
        }
        Some(value)
    }

    /// A count of items, bounded so that nothing allocates for a lie.
    fn count(&mut self) -> Option<usize> {
        let n = self.number()?;
        usize::try_from(n).ok().filter(|&n| n <= MAX_ENTRIES)
    }

    /// A digest list: all-defined byte or a bit vector, then a CRC each.
    /// Which of `count` items (at most [`MAX_ENTRIES`]: folders) have a
    /// CRC, the CRCs skipped.
    fn digests(&mut self, count: usize) -> Option<Vec<bool>> {
        if count > MAX_ENTRIES {
            return None;
        }
        let start = self.at;
        let all = self.byte()? != 0;
        let bits = if all {
            &[][..]
        } else {
            self.take(count.div_ceil(8))?
        };
        let defined = (0..count)
            .map(|i| all || bits[i / 8] & (0x80 >> (i % 8)) != 0)
            .collect();
        self.at = start;
        self.skip_digests(count)?;
        Some(defined)
    }

    /// `count` items' digests skipped, nothing kept: a bit vector is read
    /// a byte at a time, whatever the count.
    fn skip_digests(&mut self, count: usize) -> Option<()> {
        let defined = if self.byte()? != 0 {
            count
        } else {
            let bits = self.take(count.div_ceil(8))?;
            let mut defined = bits.iter().map(|b| b.count_ones() as usize).sum::<usize>();
            // Bits past `count` in the last byte are not items.
            if !count.is_multiple_of(8)
                && let Some(last) = bits.last()
            {
                defined -= (last & (0xFF >> (count % 8))).count_ones() as usize;
            }
            defined
        };
        self.take(defined.checked_mul(4)?)?;
        Some(())
    }
}
