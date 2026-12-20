//! A part's body with its Content-Transfer-Encoding removed, every way
//! readers remove it (docs/attachments.md rules 2 and 4).
//!
//! Decoders agree on well-formed data and part ways on the rest: one
//! stray `=` inside base64 makes one decoder realign and another drop a
//! character, and they then see different files. So base64 that is not
//! canonical cannot be checked, and quoted-printable with an `=` that is
//! not a plain escape or soft line break is read each way readers read it.

use super::{Budget, Fail};
use crate::BodyNode;
use mail_parser::Encoding;

/// What the body is once decoded.
pub(super) enum Decoded {
    /// The mechanism is not one of the five of RFC 2045 section 6.1: the
    /// body as it is.
    Unknown(Vec<u8>),
    /// Base64 that readers decode differently; the parser's reading.
    Unclear(Vec<u8>),
    /// Every distinct reading, the parser's first.
    Readings(Vec<Vec<u8>>),
}

/// The readings of `node`'s body in `raw`. Each reading, the parser's
/// included, is charged as a search of the body.
pub(super) fn readings(raw: &[u8], node: &BodyNode, budget: &mut Budget) -> Result<Decoded, Fail> {
    let body = crate::decode::body(raw, node);
    // Decoding or copying reads the body: charged like a search, before it
    // runs.
    budget.search(body.len())?;
    let Some(encoding) = crate::decode::transfer_encoding(node) else {
        return Ok(Decoded::Unknown(body.to_vec()));
    };
    let parser = encoding.decode(body).into_owned();
    // So does each check of it.
    if matches!(encoding, Encoding::Base64) {
        budget.search(body.len())?;
        if !canonical_base64(body) {
            return Ok(Decoded::Unclear(parser));
        }
    }
    let mut all = vec![parser];
    if matches!(encoding, Encoding::QuotedPrintable) && validated(body, budget, ambiguous_qp)? {
        for keep_bad in [true, false] {
            for loose_break in [true, false] {
                budget.search(body.len())?;
                let reading = quoted_printable(body, keep_bad, loose_break);
                if !all.contains(&reading) {
                    all.push(reading);
                }
            }
        }
    }
    Ok(Decoded::Readings(all))
}

/// Whether every reader decodes `node`'s body in `raw` to `parsed`, the
/// bytes the parser read an attached message from: the mechanism is known,
/// base64 is canonical, and quoted-printable has one reading. One decoding
/// is both checked and parsed, so the message walked is the one checked.
/// Each reading compared is charged as a search of the body.
/// `parsed` is `None` when the parser read the message in place, which is
/// right only for a body that is not encoded.
pub(super) fn consistent(
    raw: &[u8],
    node: &BodyNode,
    parsed: Option<&[u8]>,
    budget: &mut Budget,
) -> Result<bool, Fail> {
    let Some(encoding) = crate::decode::transfer_encoding(node) else {
        return Ok(false);
    };
    let body = crate::decode::body(raw, node);
    let Some(parsed) = parsed else {
        return Ok(matches!(encoding, Encoding::None));
    };
    match encoding {
        Encoding::Base64 => validated(body, budget, canonical_base64),
        Encoding::QuotedPrintable if validated(body, budget, ambiguous_qp)? => {
            for keep_bad in [true, false] {
                for loose_break in [true, false] {
                    budget.search(body.len())?;
                    let reading = quoted_printable(body, keep_bad, loose_break);
                    let _held = super::cost::Held::new(reading.len());
                    if reading != parsed {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        }
        _ => Ok(true),
    }
}

/// `check` of `body`, charged as a search of it first.
fn validated(body: &[u8], budget: &mut Budget, check: fn(&[u8]) -> bool) -> Result<bool, Fail> {
    budget.search(body.len())?;
    Ok(check(body))
}

/// Base64 every decoder reads the same: once space, tab, CR and LF are
/// removed, only characters of the alphabet, then at most two `=` that
/// end it, in a length that is a multiple of 4.
pub(super) fn canonical_base64(body: &[u8]) -> bool {
    let (mut len, mut padding) = (0_usize, 0_usize);
    for &byte in body {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            b'=' => padding += 1,
            _ if padding > 0 => return false,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => {}
            _ => return false,
        }
        len += 1;
    }
    len % 4 == 0 && padding <= 2
}

/// Whether some `=` is neither an escape of two hex digits nor a soft
/// line break right before CRLF or LF: there readers part ways.
pub(super) fn ambiguous_qp(body: &[u8]) -> bool {
    memchr::memchr_iter(b'=', body).any(|at| {
        let rest = &body[at + 1..];
        !(rest.starts_with(b"\r\n") || rest.starts_with(b"\n") || hex_pair(rest).is_some())
    })
}

fn hex_pair(rest: &[u8]) -> Option<u8> {
    let digit = |b: u8| char::from(b).to_digit(16);
    let high = digit(*rest.first()?)?;
    let low = digit(*rest.get(1)?)?;
    u8::try_from(high * 16 + low).ok()
}

/// One reading of quoted-printable. `keep_bad`: an `=` that starts no
/// escape is kept with what follows it (RFC 2045 6.7's advice), or
/// dropped. `loose_break`: an `=` followed by spaces or tabs and a line
/// break, or by a bare CR, is a soft line break (transports add trailing
/// white space; some readers end lines at a CR), or is no escape.
pub(super) fn quoted_printable(body: &[u8], keep_bad: bool, loose_break: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        let byte = body[i];
        if byte != b'=' {
            out.push(byte);
            i += 1;
            continue;
        }
        let rest = &body[i + 1..];
        let break_len = |s: &[u8]| {
            if s.starts_with(b"\r\n") {
                Some(2)
            } else if s.starts_with(b"\n") {
                Some(1)
            } else {
                None
            }
        };
        if let Some(n) = break_len(rest) {
            i += 1 + n;
            continue;
        }
        if let Some(value) = hex_pair(rest) {
            out.push(value);
            i += 3;
            continue;
        }
        if loose_break {
            let blanks = rest
                .iter()
                .take_while(|b| matches!(b, b' ' | b'\t'))
                .count();
            let after = &rest[blanks..];
            let n = break_len(after).or_else(|| after.starts_with(b"\r").then_some(1));
            if let Some(n) = n {
                i += 1 + blanks + n;
                continue;
            }
        }
        if keep_bad {
            out.push(b'=');
        }
        i += 1;
    }
    out
}
