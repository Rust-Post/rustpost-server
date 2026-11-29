//! Just enough BER to walk a PKCS #12 file and an RSA public key: tag,
//! length (definite or indefinite) and contents. Nothing is decoded beyond
//! the structure; a malformed input gives `None`.

/// One element: its identifier octet and its contents.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub contents: &'a [u8],
}

impl Tlv<'_> {}

pub const SEQUENCE: u8 = 0x30;
pub const INTEGER: u8 = 0x02;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
/// `[0]` EXPLICIT, as ContentInfo and SafeBag wrap their values.
pub const CONTEXT_0: u8 = 0xA0;

const MAX_DEPTH: usize = 32;

/// Reads the first element of `input`, returning it and what follows.
pub fn next(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    next_at(input, 0)
}

fn next_at(input: &[u8], depth: usize) -> Option<(Tlv<'_>, &[u8])> {
    if depth > MAX_DEPTH {
        return None;
    }
    let tag = *input.first()?;
    // High tag numbers do not occur in what we read.
    if tag & 0x1F == 0x1F {
        return None;
    }
    let first = *input.get(1)?;
    let rest = &input[2..];
    if first == 0x80 {
        // Indefinite: constructed contents up to the end-of-contents octets.
        if tag & 0x20 == 0 {
            return None;
        }
        let mut cursor = rest;
        loop {
            if cursor.starts_with(&[0, 0]) {
                let used = rest.len() - cursor.len();
                return Some((
                    Tlv {
                        tag,
                        contents: &rest[..used],
                    },
                    &cursor[2..],
                ));
            }
            let (_, after) = next_at(cursor, depth + 1)?;
            cursor = after;
        }
    }
    let (len, rest) = if first & 0x80 == 0 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 {
            return None;
        }
        let bytes = rest.get(..count)?;
        let len = bytes
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, &rest[count..])
    };
    let contents = rest.get(..len)?;
    Some((Tlv { tag, contents }, &rest[len..]))
}

/// Every element of a constructed value's contents.
pub fn children(contents: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut cursor = contents;
    while !cursor.is_empty() {
        // Indefinite-length contents end at their end-of-contents octets.
        if cursor.starts_with(&[0, 0]) {
            break;
        }
        let (tlv, rest) = next(cursor)?;
        out.push(tlv);
        cursor = rest;
    }
    Some(out)
}

/// An OCTET STRING's bytes; BER may split it into constructed pieces.
pub fn octets(tlv: &Tlv<'_>) -> Option<Vec<u8>> {
    match tlv.tag {
        OCTET_STRING => Some(tlv.contents.to_vec()),
        0x24 => {
            let mut out = Vec::new();
            for piece in children(tlv.contents)? {
                out.extend(octets(&piece)?);
            }
            Some(out)
        }
        _ => None,
    }
}

/// The value inside an EXPLICIT `[0]`.
pub fn explicit0<'a>(tlv: &Tlv<'a>) -> Option<Tlv<'a>> {
    if tlv.tag != CONTEXT_0 {
        return None;
    }
    children(tlv.contents)?.into_iter().next()
}

/// The size in bits of a DER INTEGER's magnitude.
pub fn integer_bits(contents: &[u8]) -> usize {
    let digits: &[u8] = match contents.iter().position(|&b| b != 0) {
        Some(at) => &contents[at..],
        None => &[],
    };
    match digits.first() {
        Some(&top) => (digits.len() - 1) * 8 + (8 - top.leading_zeros() as usize),
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definite_and_indefinite_lengths() {
        let der = [0x30, 0x03, 0x02, 0x01, 0x05];
        let (tlv, rest) = next(&der).unwrap();
        assert_eq!((tlv.tag, tlv.contents, rest.len()), (0x30, &der[2..], 0));
        let ber = [0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00, 0xFF];
        let (tlv, rest) = next(&ber).unwrap();
        assert_eq!(tlv.contents, &[0x02, 0x01, 0x05]);
        assert_eq!(rest, &[0xFF]);
        let long = [0x04, 0x81, 0x02, 0xAA, 0xBB];
        assert_eq!(next(&long).unwrap().0.contents, &[0xAA, 0xBB]);
        assert!(next(&[0x04, 0x05, 0x00]).is_none());
        let pieces = [0x24, 0x80, 0x04, 0x01, 0x61, 0x04, 0x01, 0x62, 0x00, 0x00];
        assert_eq!(octets(&next(&pieces).unwrap().0).unwrap(), b"ab");
        assert_eq!(integer_bits(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(integer_bits(&[0x01]), 1);
    }
}
