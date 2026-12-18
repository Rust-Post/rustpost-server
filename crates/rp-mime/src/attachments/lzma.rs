//! An LZMA and LZMA2 decoder for 7z headers, after the reference decoder
//! of the LZMA SDK (`LzmaSpec.cpp`) and the LZMA2 chunk format of xz. It
//! decodes into one buffer of a size known in advance, which is also the
//! dictionary, and fails rather than guess: any input it cannot follow is
//! `None`. Both decoders also say how many input bytes they read, which
//! the scan counts whether or not they succeed.

const PROB_BITS: u32 = 11;
const PROB_INIT: u16 = 1 << (PROB_BITS - 1);
const MOVE_BITS: u32 = 5;
const TOP: u32 = 1 << 24;
const STATES: usize = 12;
const POS_BITS_MAX: usize = 4;
const LEN_TO_POS_STATES: usize = 4;
const END_POS_MODEL: u32 = 14;
const FULL_DISTANCES: usize = 128;
const ALIGN_BITS: u32 = 4;
const MATCH_MIN_LEN: usize = 2;

struct Range<'a> {
    input: &'a [u8],
    at: usize,
    range: u32,
    code: u32,
    /// Read past the input, or found it corrupt.
    bad: bool,
}

impl<'a> Range<'a> {
    fn new(input: &'a [u8]) -> Self {
        let mut rc = Self {
            input,
            at: 0,
            range: u32::MAX,
            code: 0,
            bad: false,
        };
        let first = rc.byte();
        for _ in 0..4 {
            rc.code = (rc.code << 8) | u32::from(rc.byte());
        }
        if first != 0 || rc.code == rc.range {
            rc.bad = true;
        }
        rc
    }

    fn byte(&mut self) -> u8 {
        match self.input.get(self.at) {
            Some(&b) => {
                self.at += 1;
                b
            }
            None => {
                self.bad = true;
                0
            }
        }
    }

    fn normalize(&mut self) {
        if self.range < TOP {
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(self.byte());
        }
    }

    fn direct(&mut self, bits: u32) -> u32 {
        let mut result = 0u32;
        for _ in 0..bits {
            self.range >>= 1;
            self.code = self.code.wrapping_sub(self.range);
            let t = 0u32.wrapping_sub(self.code >> 31);
            self.code = self.code.wrapping_add(self.range & t);
            self.normalize();
            result = (result << 1).wrapping_add(t.wrapping_add(1));
        }
        result
    }

    fn bit(&mut self, prob: &mut u16) -> u32 {
        let p = u32::from(*prob);
        let bound = (self.range >> PROB_BITS).wrapping_mul(p);
        let bit = if self.code < bound {
            *prob = (p + (((1 << PROB_BITS) - p) >> MOVE_BITS)) as u16;
            self.range = bound;
            0
        } else {
            *prob = (p - (p >> MOVE_BITS)) as u16;
            self.code -= bound;
            self.range -= bound;
            1
        };
        self.normalize();
        bit
    }

    fn tree(&mut self, probs: &mut [u16], bits: u32) -> u32 {
        let mut m = 1usize;
        for _ in 0..bits {
            m = (m << 1) + self.bit(&mut probs[m]) as usize;
        }
        (m - (1 << bits)) as u32
    }

    fn reverse(&mut self, probs: &mut [u16], bits: u32) -> u32 {
        let mut m = 1usize;
        let mut symbol = 0u32;
        for i in 0..bits {
            let bit = self.bit(&mut probs[m]);
            m = (m << 1) + bit as usize;
            symbol |= bit << i;
        }
        symbol
    }
}

#[derive(Clone)]
struct Len {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; 1 << POS_BITS_MAX],
    mid: [[u16; 8]; 1 << POS_BITS_MAX],
    high: [u16; 256],
}

impl Len {
    fn new() -> Self {
        Self {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; 8]; 1 << POS_BITS_MAX],
            mid: [[PROB_INIT; 8]; 1 << POS_BITS_MAX],
            high: [PROB_INIT; 256],
        }
    }

    fn decode(&mut self, rc: &mut Range<'_>, pos_state: usize) -> usize {
        if rc.bit(&mut self.choice) == 0 {
            return rc.tree(&mut self.low[pos_state], 3) as usize;
        }
        if rc.bit(&mut self.choice2) == 0 {
            return 8 + rc.tree(&mut self.mid[pos_state], 3) as usize;
        }
        16 + rc.tree(&mut self.high, 8) as usize
    }
}

/// The model: probabilities and state, kept across LZMA2 chunks that do
/// not reset it.
struct Model {
    lc: u32,
    lp: u32,
    pb: u32,
    literal: Vec<u16>,
    is_match: [u16; STATES << POS_BITS_MAX],
    is_rep: [u16; STATES],
    is_rep_g0: [u16; STATES],
    is_rep_g1: [u16; STATES],
    is_rep_g2: [u16; STATES],
    is_rep0_long: [u16; STATES << POS_BITS_MAX],
    pos_slot: [[u16; 64]; LEN_TO_POS_STATES],
    pos_special: [u16; 1 + FULL_DISTANCES - END_POS_MODEL as usize],
    align: [u16; 1 << ALIGN_BITS],
    len: Len,
    rep_len: Len,
    state: usize,
    reps: [usize; 4],
}

/// Literal context, literal position and position bits from the
/// properties byte, if valid.
fn properties(byte: u8) -> Option<(u32, u32, u32)> {
    let mut d = u32::from(byte);
    if d >= 9 * 5 * 5 {
        return None;
    }
    let lc = d % 9;
    d /= 9;
    Some((lc, d % 5, d / 5))
}

impl Model {
    /// Back to the initial probabilities and state, with new properties,
    /// reusing the literal table's memory.
    fn reset(&mut self, lc: u32, lp: u32, pb: u32) {
        let mut literal = std::mem::take(&mut self.literal);
        literal.clear();
        literal.resize(0x300 << (lc + lp), PROB_INIT);
        super::cost::work(2 * literal.len());
        *self = Self::new_with(lc, lp, pb, literal);
    }

    fn new(lc: u32, lp: u32, pb: u32) -> Self {
        super::cost::work(2 * (0x300 << (lc + lp)));
        Self::new_with(lc, lp, pb, vec![PROB_INIT; 0x300 << (lc + lp)])
    }

    fn new_with(lc: u32, lp: u32, pb: u32, literal: Vec<u16>) -> Self {
        Self {
            lc,
            lp,
            pb,
            literal,
            is_match: [PROB_INIT; STATES << POS_BITS_MAX],
            is_rep: [PROB_INIT; STATES],
            is_rep_g0: [PROB_INIT; STATES],
            is_rep_g1: [PROB_INIT; STATES],
            is_rep_g2: [PROB_INIT; STATES],
            is_rep0_long: [PROB_INIT; STATES << POS_BITS_MAX],
            pos_slot: [[PROB_INIT; 64]; LEN_TO_POS_STATES],
            pos_special: [PROB_INIT; 1 + FULL_DISTANCES - END_POS_MODEL as usize],
            align: [PROB_INIT; 1 << ALIGN_BITS],
            len: Len::new(),
            rep_len: Len::new(),
            state: 0,
            reps: [0; 4],
        }
    }

    fn distance(&mut self, rc: &mut Range<'_>, len: usize) -> u32 {
        let len_state = len.min(LEN_TO_POS_STATES - 1);
        let slot = rc.tree(&mut self.pos_slot[len_state], 6);
        if slot < 4 {
            return slot;
        }
        let direct = (slot >> 1) - 1;
        let mut dist = (2 | (slot & 1)) << direct;
        if slot < END_POS_MODEL {
            let base = (dist - slot) as usize;
            dist += rc.reverse(&mut self.pos_special[base..], direct);
        } else {
            dist += rc.direct(direct - ALIGN_BITS) << ALIGN_BITS;
            dist += rc.reverse(&mut self.align, ALIGN_BITS);
        }
        dist
    }

    /// Decodes until `out` holds `end` bytes. The position the model
    /// sees is the stream's, from its start: 7-Zip and xz reset the
    /// dictionary only there, and a stream that resets it later decodes
    /// differently here, which fails the header that holds it (rule 4).
    fn decode(&mut self, rc: &mut Range<'_>, out: &mut Vec<u8>, end: usize) -> Option<()> {
        let start = out.len();
        let done = self.decode_to(rc, out, end);
        super::cost::work(out.len() - start);
        done
    }

    fn decode_to(&mut self, rc: &mut Range<'_>, out: &mut Vec<u8>, end: usize) -> Option<()> {
        // Stop as soon as the input is used up: read on, zeros would make
        // literals up to `end` that the scan never asked for.
        while out.len() < end {
            if rc.bad {
                return None;
            }
            let pos = out.len();
            let pos_state = pos & ((1 << self.pb) - 1);
            let state = self.state;
            if rc.bit(&mut self.is_match[(state << POS_BITS_MAX) + pos_state]) == 0 {
                let previous = if pos > 0 { out[out.len() - 1] } else { 0 };
                let lit_state = ((pos & ((1 << self.lp) - 1)) << self.lc)
                    + (usize::from(previous) >> (8 - self.lc));
                let probs = &mut self.literal[0x300 * lit_state..0x300 * (lit_state + 1)];
                let mut symbol = 1usize;
                if state >= 7 {
                    let mut matched =
                        usize::from(*out.get(out.len().checked_sub(self.reps[0] + 1)?)?);
                    while symbol < 0x100 {
                        let match_bit = (matched >> 7) & 1;
                        matched <<= 1;
                        let bit = rc.bit(&mut probs[((1 + match_bit) << 8) + symbol]) as usize;
                        symbol = (symbol << 1) | bit;
                        if match_bit != bit {
                            break;
                        }
                    }
                }
                while symbol < 0x100 {
                    symbol = (symbol << 1) | rc.bit(&mut probs[symbol]) as usize;
                }
                out.push((symbol - 0x100) as u8);
                self.state = match state {
                    0..4 => 0,
                    4..10 => state - 3,
                    _ => state - 6,
                };
                continue;
            }
            let len;
            // A rep at the start fails the checked reads below.
            if rc.bit(&mut self.is_rep[state]) != 0 {
                if rc.bit(&mut self.is_rep_g0[state]) == 0 {
                    if rc.bit(&mut self.is_rep0_long[(state << POS_BITS_MAX) + pos_state]) == 0 {
                        self.state = if state < 7 { 9 } else { 11 };
                        let byte = *out.get(out.len().checked_sub(self.reps[0] + 1)?)?;
                        out.push(byte);
                        continue;
                    }
                } else {
                    let dist;
                    if rc.bit(&mut self.is_rep_g1[state]) == 0 {
                        dist = self.reps[1];
                    } else {
                        if rc.bit(&mut self.is_rep_g2[state]) == 0 {
                            dist = self.reps[2];
                        } else {
                            dist = self.reps[3];
                            self.reps[3] = self.reps[2];
                        }
                        self.reps[2] = self.reps[1];
                    }
                    self.reps[1] = self.reps[0];
                    self.reps[0] = dist;
                }
                len = self.rep_len.decode(rc, pos_state);
                self.state = if state < 7 { 8 } else { 11 };
            } else {
                self.reps[3] = self.reps[2];
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];
                len = self.len.decode(rc, pos_state);
                self.state = if state < 7 { 7 } else { 10 };
                // The end marker (all ones) fails the distance check below,
                // as the size said more was to come.
                self.reps[0] = self.distance(rc, len) as usize;
            }
            let len = len + MATCH_MIN_LEN;
            if self.reps[0] >= pos || out.len().checked_add(len)? > end {
                return None;
            }
            for _ in 0..len {
                out.push(out[out.len() - self.reps[0] - 1]);
            }
        }
        (!rc.bad).then_some(())
    }
}

/// What a decoder did: the output when it is exactly the size asked for,
/// and the input bytes read and output bytes produced, which count either
/// way.
#[derive(Debug, PartialEq, Eq)]
pub struct Decoded {
    pub out: Option<Vec<u8>>,
    pub read: usize,
    pub produced: usize,
    /// Bytes of literal probability tables set up, which cost work
    /// however little input asked for them.
    pub tables: usize,
}

/// Bytes of the literal table the properties byte asks for.
pub fn tables(props: u8) -> Option<usize> {
    let (lc, lp, _) = properties(props)?;
    Some(2 * (0x300 << (lc + lp)))
}

/// 7z's LZMA coder: five property bytes (lc/lp/pb, then the dictionary
/// size, which a decoder that keeps everything does not need).
pub fn lzma(props: &[u8], packed: &[u8], size: usize) -> Decoded {
    let nothing = Decoded {
        out: None,
        read: 0,
        produced: 0,
        tables: 0,
    };
    let Some((lc, lp, pb)) = props.first().copied().and_then(properties) else {
        return nothing;
    };
    if props.len() != 5 {
        return nothing;
    }
    let mut model = Model::new(lc, lp, pb);
    let mut rc = Range::new(packed);
    let mut out = Vec::new();
    let done = model.decode(&mut rc, &mut out, size);
    Decoded {
        read: rc.at,
        produced: out.len(),
        out: done.map(|()| out),
        tables: 2 * model.literal.len(),
    }
}

/// 7z's LZMA2 coder: chunks of LZMA or stored data (xz's format), at most
/// `max_chunks` of them, setting up at most `max_tables` bytes of tables
/// (each chunk that resets the state sets its table up again). A chunk
/// that would pass `max_tables` is not decoded, and its table counts.
pub fn lzma2(packed: &[u8], size: usize, max_chunks: usize, max_tables: usize) -> Decoded {
    let mut at = 0;
    let mut out = Vec::new();
    let mut tables = 0;
    let limits = (max_chunks, max_tables);
    let done = lzma2_chunks(packed, size, limits, &mut at, &mut out, &mut tables);
    Decoded {
        read: at,
        produced: out.len(),
        out: done.map(|()| out),
        tables,
    }
}

fn lzma2_chunks(
    packed: &[u8],
    size: usize,
    (max_chunks, max_tables): (usize, usize),
    at: &mut usize,
    out: &mut Vec<u8>,
    tables: &mut usize,
) -> Option<()> {
    let mut model: Option<Model> = None;
    let mut chunks = 0;
    loop {
        let control = *packed.get(*at)?;
        *at += 1;
        if control == 0 {
            break;
        }
        chunks += 1;
        if chunks > max_chunks {
            return None;
        }
        let be16 = |at: usize| -> Option<usize> {
            let bytes = packed.get(at..at.checked_add(2)?)?;
            Some(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) + 1)
        };
        // A chunk that would pass `size` is not read.
        if control == 1 || control == 2 {
            let len = be16(*at)?;
            if out.len().checked_add(len)? > size {
                return None;
            }
            *at += 2;
            out.extend_from_slice(packed.get(*at..at.checked_add(len)?)?);
            *at += len;
            continue;
        }
        if control < 0x80 {
            return None;
        }
        let unpacked = (usize::from(control & 0x1f) << 16) + be16(*at)?;
        let compressed = be16(at.checked_add(2)?)?;
        let end = out.len().checked_add(unpacked)?;
        if end > size {
            return None;
        }
        *at += 4;
        let reset = (control >> 5) & 3;
        if reset >= 1 {
            let (lc, lp) = match (reset, model.as_ref()) {
                (1, Some(model)) => (model.lc, model.lp),
                (1, None) => return None,
                _ => {
                    let (lc, lp, _) = properties(*packed.get(*at)?)?;
                    (lc, lp)
                }
            };
            *tables = tables.saturating_add(2 * (0x300 << (lc + lp).min(12)));
            if *tables > max_tables {
                return None;
            }
        }
        if reset >= 2 {
            let (lc, lp, pb) = properties(*packed.get(*at)?)?;
            if lc + lp > 4 {
                return None;
            }
            *at += 1;
            match model.as_mut() {
                Some(model) => model.reset(lc, lp, pb),
                None => model = Some(Model::new(lc, lp, pb)),
            }
        } else if reset == 1 {
            let model = model.as_mut()?;
            let (lc, lp, pb) = (model.lc, model.lp, model.pb);
            model.reset(lc, lp, pb);
        }
        let model = model.as_mut()?;
        let chunk = packed.get(*at..at.checked_add(compressed)?)?;
        // Read whether or not it decodes.
        *at += compressed;
        let mut rc = Range::new(chunk);
        model.decode(&mut rc, out, end)?;
    }
    (out.len() == size).then_some(())
}
