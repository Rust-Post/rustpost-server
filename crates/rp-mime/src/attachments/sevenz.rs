//! Whether a 7z archive is protected by a password: whether a coder of
//! its folders is 7zAES (`06 F1 07 01`). The coders are in the header the
//! signature header points to. That is often an encoded header: a
//! description of a packed stream that holds the real header. When that
//! stream is itself encrypted (`-mhe`), its own coders say so; otherwise
//! it is unpacked (LZMA, LZMA2 or stored) and read in turn, once.

use super::MAX_ENTRIES;
use super::lzma;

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
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_ENCODED_HEADER: u8 = 0x17;

const AES: &[u8] = &[0x06, 0xF1, 0x07, 0x01];
const COPY: &[u8] = &[0x00];
const LZMA: &[u8] = &[0x03, 0x01, 0x01];
const LZMA2: &[u8] = &[0x21];

/// Most coders in a folder, and streams of a coder; 7-Zip writes four at
/// most.
const MAX_CODERS: u64 = 64;

/// Whether the archive's coders include AES, and the bytes decompressed
/// to find out (at most `budget`).
pub fn encrypted(data: &[u8], budget: usize) -> (bool, usize) {
    let Some(header) = next_header(data) else {
        return (false, 0);
    };
    let mut spent = 0;
    let found = top(data, header, budget, &mut spent, true).unwrap_or(false);
    (found, spent)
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
/// unpacked and read (only the first one is).
fn top(data: &[u8], header: &[u8], budget: usize, spent: &mut usize, unpack: bool) -> Option<bool> {
    let mut r = Reader::new(header);
    match r.byte()? {
        K_HEADER => {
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
                if streams(&mut r)?.encrypted() {
                    return Some(true);
                }
            }
            if r.peek()? == K_MAIN_STREAMS_INFO {
                r.byte()?;
                return Some(streams(&mut r)?.encrypted());
            }
            Some(false)
        }
        K_ENCODED_HEADER => {
            let info = streams(&mut r)?;
            if info.encrypted() {
                return Some(true);
            }
            if !unpack {
                return None;
            }
            let decoded = info.unpack_first(data, budget, spent)?;
            top(data, &decoded, budget, spent, false)
        }
        _ => None,
    }
}

struct Coder {
    id: Vec<u8>,
    props: Vec<u8>,
}

struct Folder {
    coders: Vec<Coder>,
    /// The size of each coder's output streams, in order.
    unpack_sizes: Vec<u64>,
}

#[derive(Default)]
struct Streams {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
    folders: Vec<Folder>,
}

impl Streams {
    fn encrypted(&self) -> bool {
        self.folders
            .iter()
            .any(|f| f.coders.iter().any(|c| c.id == AES))
    }

    /// The first folder, unpacked, when it is one coder this decoder knows
    /// and fits in the budget.
    fn unpack_first(&self, data: &[u8], budget: usize, spent: &mut usize) -> Option<Vec<u8>> {
        let folder = self.folders.first()?;
        let [coder] = folder.coders.as_slice() else {
            return None;
        };
        let size = usize::try_from(*folder.unpack_sizes.first()?).ok()?;
        if size > budget {
            return None;
        }
        let start = usize::try_from(self.pack_pos)
            .ok()?
            .checked_add(SIGNATURE_HEADER)?;
        let end = start.checked_add(usize::try_from(*self.pack_sizes.first()?).ok()?)?;
        let packed = data.get(start..end)?;
        let out = match coder.id.as_slice() {
            COPY => packed.get(..size)?.to_vec(),
            LZMA => {
                *spent += size;
                lzma::lzma(&coder.props, packed, size)?
            }
            LZMA2 => {
                *spent += size;
                lzma::lzma2(packed, size)?
            }
            _ => return None,
        };
        Some(out)
    }
}

/// StreamsInfo: pack info, folders, and the start of substreams info,
/// where reading stops (nothing after it names a coder).
fn streams(r: &mut Reader<'_>) -> Option<Streams> {
    let mut info = Streams::default();
    loop {
        match r.byte()? {
            K_END | K_SUBSTREAMS_INFO => return Some(info),
            K_PACK_INFO => {
                info.pack_pos = r.number()?;
                let count = r.count()?;
                loop {
                    match r.byte()? {
                        K_END => break,
                        K_SIZE => {
                            info.pack_sizes =
                                (0..count).map(|_| r.number()).collect::<Option<_>>()?;
                        }
                        K_CRC => r.digests(count)?,
                        _ => return None,
                    }
                }
            }
            K_UNPACK_INFO => {
                if r.byte()? != K_FOLDER {
                    return None;
                }
                let count = r.count()?;
                // External: the folders are in another stream (never
                // written by 7-Zip).
                if r.byte()? != 0 {
                    return None;
                }
                let mut outputs = Vec::with_capacity(count);
                for _ in 0..count {
                    let (folder, total_out) = folder(r)?;
                    info.folders.push(folder);
                    outputs.push(total_out);
                }
                if r.byte()? != K_CODERS_UNPACK_SIZE {
                    return None;
                }
                for (folder, total_out) in info.folders.iter_mut().zip(outputs) {
                    folder.unpack_sizes =
                        (0..total_out).map(|_| r.number()).collect::<Option<_>>()?;
                }
                loop {
                    match r.byte()? {
                        K_END => break,
                        K_CRC => r.digests(count)?,
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
    }
}

/// A folder and the number of its output streams.
fn folder(r: &mut Reader<'_>) -> Option<(Folder, usize)> {
    let count = r.number()?;
    if count == 0 || count > MAX_CODERS {
        return None;
    }
    let mut coders = Vec::new();
    let (mut total_in, mut total_out) = (0u64, 0u64);
    for _ in 0..count {
        let flags = r.byte()?;
        // Bit 7: alternative methods, which no writer uses.
        if flags & 0x80 != 0 {
            return None;
        }
        let id = r.take(usize::from(flags & 0x0F))?.to_vec();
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
            r.take(usize::try_from(size).ok()?)?.to_vec()
        } else {
            Vec::new()
        };
        coders.push(Coder { id, props });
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
    let folder = Folder {
        coders,
        unpack_sizes: Vec::new(),
    };
    Some((folder, usize::try_from(total_out).ok()?))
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
    fn digests(&mut self, count: usize) -> Option<()> {
        let defined = if self.byte()? != 0 {
            count
        } else {
            let bits = self.take(count.div_ceil(8))?;
            (0..count)
                .filter(|i| bits[i / 8] & (0x80 >> (i % 8)) != 0)
                .count()
        };
        self.take(defined.checked_mul(4)?)?;
        Some(())
    }
}
