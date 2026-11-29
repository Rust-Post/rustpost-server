//! Which messages are signed or encrypted (docs/crypto.md section 4.1).
//!
//! The server never verifies or decrypts anything; it only recognises the
//! structures of PGP/MIME (RFC 3156), S/MIME (RFC 8551) and inline PGP, so
//! that lists, previews, attachments and future indexers treat protected
//! mail correctly and nothing rewrites its bytes.

use crate::{BodyNode, MessageMeta};
use serde::{Deserialize, Serialize};

/// What protects a message, as far as its structure says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protection {
    #[default]
    None,
    /// `multipart/encrypted; protocol="application/pgp-encrypted"`.
    PgpEncrypted,
    /// `multipart/signed; protocol="application/pgp-signature"`.
    PgpSigned,
    /// The first text body starts with `-----BEGIN PGP MESSAGE-----`.
    PgpInlineEncrypted,
    /// The first text body starts with `-----BEGIN PGP SIGNED MESSAGE-----`.
    PgpInlineSigned,
    /// `application/(x-)pkcs7-mime` with `smime-type` `enveloped-data` or
    /// `authEnveloped-data`, or without `smime-type` and named `smime.p7m`.
    SmimeEncrypted,
    /// `multipart/signed; protocol="application/(x-)pkcs7-signature"`.
    SmimeSigned,
    /// `application/(x-)pkcs7-mime; smime-type=signed-data`.
    SmimeSignedOpaque,
}

impl Protection {
    /// Whether the content is encrypted, so the server cannot read it.
    pub fn is_encrypted(self) -> bool {
        matches!(
            self,
            Protection::PgpEncrypted | Protection::PgpInlineEncrypted | Protection::SmimeEncrypted
        )
    }

    /// Whether the message is protected at all.
    pub fn is_protected(self) -> bool {
        self != Protection::None
    }

    /// The JMAP `security` value (docs/crypto.md section 5.2); `None` for a
    /// plain message.
    pub fn as_str(self) -> Option<&'static str> {
        Some(match self {
            Protection::None => return None,
            Protection::PgpEncrypted => "pgp-encrypted",
            Protection::PgpSigned => "pgp-signed",
            Protection::PgpInlineEncrypted => "pgp-inline-encrypted",
            Protection::PgpInlineSigned => "pgp-inline-signed",
            Protection::SmimeEncrypted => "smime-encrypted",
            Protection::SmimeSigned => "smime-signed",
            Protection::SmimeSignedOpaque => "smime-signed-opaque",
        })
    }
}

/// How far into the first text body inline armor is looked for, after
/// leading white space.
const INLINE_WINDOW: usize = 64;
/// How much of the first text body is decoded to find it. Leading white
/// space longer than this is not armor anybody wrote.
const INLINE_PREFIX: usize = 8 * 1024;

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

fn is(node: &BodyNode, media_type: &str, subtype: &str) -> bool {
    node.media_type.eq_ignore_ascii_case(media_type)
        && node.media_subtype.eq_ignore_ascii_case(subtype)
}

fn same(value: Option<&str>, expected: &[&str]) -> bool {
    value.is_some_and(|value| expected.iter().any(|e| value.eq_ignore_ascii_case(e)))
}

/// The protection one entity's own content type announces.
fn structural(node: &BodyNode) -> Protection {
    let protocol = param(&node.params, "protocol");
    if is(node, "multipart", "encrypted") && same(protocol, &["application/pgp-encrypted"]) {
        return Protection::PgpEncrypted;
    }
    if is(node, "multipart", "signed") {
        if same(protocol, &["application/pgp-signature"]) {
            return Protection::PgpSigned;
        }
        if same(
            protocol,
            &[
                "application/pkcs7-signature",
                "application/x-pkcs7-signature",
            ],
        ) {
            return Protection::SmimeSigned;
        }
        return Protection::None;
    }
    if is(node, "application", "pkcs7-mime") || is(node, "application", "x-pkcs7-mime") {
        return match param(&node.params, "smime-type") {
            Some(kind) if same(Some(kind), &["enveloped-data", "authEnveloped-data"]) => {
                Protection::SmimeEncrypted
            }
            Some(kind) if same(Some(kind), &["signed-data"]) => Protection::SmimeSignedOpaque,
            Some(_) => Protection::None,
            None => {
                let name = crate::part_name(node);
                if same(name, &["smime.p7m"]) {
                    Protection::SmimeEncrypted
                } else {
                    Protection::None
                }
            }
        };
    }
    Protection::None
}

/// The first `text/plain` leaf that is not an attachment, depth first,
/// without entering attached messages.
fn first_plain_text(node: &BodyNode) -> Option<&BodyNode> {
    if node.is_multipart() {
        return node.children.iter().find_map(first_plain_text);
    }
    let attachment = node
        .disposition
        .as_ref()
        .is_some_and(|(kind, _)| kind.eq_ignore_ascii_case("attachment"));
    (is(node, "text", "plain") && !attachment).then_some(node)
}

/// Inline PGP armor at the start of `node`'s decoded text.
fn inline(raw: &[u8], node: &BodyNode) -> Protection {
    let mut prefix = node.clone();
    let end = node
        .offset_end
        .min(node.offset_body.saturating_add(INLINE_PREFIX as u32));
    prefix.offset_end = end;
    // A cut in the middle of a base64 line would only add a broken quantum
    // at the end, far from the start that matters; still, cut at a line.
    if end < node.offset_end
        && let Some(body) = raw.get(node.offset_body as usize..end as usize)
        && let Some(newline) = body.iter().rposition(|&b| b == b'\n')
    {
        prefix.offset_end = node.offset_body + newline as u32 + 1;
    }
    let text = crate::part_text(raw, &prefix).text;
    let start = text.trim_start();
    let window = &start[..start.floor_char_boundary(INLINE_WINDOW)];
    if window.starts_with("-----BEGIN PGP MESSAGE-----") {
        Protection::PgpInlineEncrypted
    } else if window.starts_with("-----BEGIN PGP SIGNED MESSAGE-----") {
        Protection::PgpInlineSigned
    } else {
        Protection::None
    }
}

/// Classifies a parsed message: the root, then, when the root is
/// `multipart/mixed`, its first child (mailing lists that add a footer wrap
/// the original that way), then inline armor in the first plain text body.
pub fn protection(raw: &[u8], meta: &MessageMeta) -> Protection {
    let root = &meta.body;
    let found = structural(root);
    if found.is_protected() {
        return found;
    }
    if is(root, "multipart", "mixed")
        && let Some(first) = root.children.first()
    {
        let found = structural(first);
        if found.is_protected() {
            return found;
        }
    }
    match first_plain_text(root) {
        Some(node) => inline(raw, node),
        None => Protection::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse;

    fn of(raw: &[u8]) -> Protection {
        parse(raw).protection
    }

    /// Section 4.4 (a): PGP/MIME signed only, as the webmail writes it.
    const PGP_SIGNED: &[u8] = b"From: Ana <ana@example.org>\r\n\
        To: Bo <bo@remote.test>\r\n\
        Subject: Contract draft\r\n\
        MIME-Version: 1.0\r\n\
        Content-Type: multipart/signed; boundary=\"rp-s-5f2c0a1b2c3d4e5f\";\r\n \
        micalg=\"pgp-sha512\"; protocol=\"application/pgp-signature\"\r\n\
        \r\n\
        This is an OpenPGP/MIME signed message (RFC 3156 and RFC 9788).\r\n\
        --rp-s-5f2c0a1b2c3d4e5f\r\n\
        Content-Type: multipart/mixed; boundary=\"rp-m-91ab\"; hp=\"clear\"\r\n\
        From: Ana <ana@example.org>\r\n\
        Subject: Contract draft\r\n\
        \r\n\
        --rp-m-91ab\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\
        Content-Transfer-Encoding: quoted-printable\r\n\
        \r\n\
        Hola Bo.\r\n\
        --rp-m-91ab\r\n\
        Content-Type: application/pdf; name=\"contract.pdf\"\r\n\
        Content-Disposition: attachment; filename=\"contract.pdf\"\r\n\
        Content-Transfer-Encoding: base64\r\n\
        \r\n\
        JVBERi0xLjcK\r\n\
        --rp-m-91ab--\r\n\
        \r\n\
        --rp-s-5f2c0a1b2c3d4e5f\r\n\
        Content-Type: application/pgp-signature; name=\"OpenPGP_signature.asc\"\r\n\
        Content-Disposition: attachment; filename=\"OpenPGP_signature.asc\"\r\n\
        \r\n\
        -----BEGIN PGP SIGNATURE-----\r\n\
        \r\n\
        wnUEARYKAB0WIQ\r\n\
        -----END PGP SIGNATURE-----\r\n\
        \r\n\
        --rp-s-5f2c0a1b2c3d4e5f--\r\n";

    /// Section 4.4 (b): PGP/MIME signed and encrypted.
    const PGP_ENCRYPTED: &[u8] = b"From: Ana <ana@example.org>\r\n\
        To: Bo <bo@remote.test>\r\n\
        Subject: [...]\r\n\
        MIME-Version: 1.0\r\n\
        Content-Type: multipart/encrypted; boundary=\"rp-e-0c4d\";\r\n \
        protocol=\"application/pgp-encrypted\"\r\n\
        \r\n\
        This is an OpenPGP/MIME encrypted message (RFC 3156 and RFC 9788).\r\n\
        --rp-e-0c4d\r\n\
        Content-Type: application/pgp-encrypted\r\n\
        Content-Description: PGP/MIME version identification\r\n\
        \r\n\
        Version: 1\r\n\
        \r\n\
        --rp-e-0c4d\r\n\
        Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
        Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\
        \r\n\
        -----BEGIN PGP MESSAGE-----\r\n\
        \r\n\
        wV4D\r\n\
        -----END PGP MESSAGE-----\r\n\
        \r\n\
        --rp-e-0c4d--\r\n";

    fn smime_signed(protocol: &str) -> Vec<u8> {
        format!(
            "From: ana@example.org\r\n\
             Content-Type: multipart/signed; boundary=\"s\";\r\n \
             micalg=sha-256; protocol=\"{protocol}\"\r\n\
             \r\n\
             --s\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             hola\r\n\
             --s\r\n\
             Content-Type: {protocol}; name=\"smime.p7s\"\r\n\
             Content-Disposition: attachment; filename=\"smime.p7s\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             MIIKPwYJ\r\n\
             --s--\r\n"
        )
        .into_bytes()
    }

    fn pkcs7_mime(content_type: &str) -> Vec<u8> {
        format!(
            "From: ana@example.org\r\n\
             Content-Type: {content_type}\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             MIAGCSqGSIb3DQEHA6CAMIACAQAx\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn pgp_mime() {
        assert_eq!(of(PGP_SIGNED), Protection::PgpSigned);
        assert_eq!(of(PGP_ENCRYPTED), Protection::PgpEncrypted);
        assert!(Protection::PgpEncrypted.is_encrypted());
        assert!(!Protection::PgpSigned.is_encrypted());
    }

    #[test]
    fn parameters_compare_without_case() {
        let raw = b"Content-Type: Multipart/Encrypted; PROTOCOL=\"Application/PGP-Encrypted\";\r\n \
            boundary=e\r\n\r\n--e\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--e--\r\n";
        assert_eq!(of(raw), Protection::PgpEncrypted);
        // A multipart/encrypted of another protocol is not ours to name.
        let raw =
            b"Content-Type: multipart/encrypted; protocol=\"application/x-other\"; boundary=e\r\n\
            \r\n--e\r\nContent-Type: text/plain\r\n\r\nx\r\n--e--\r\n";
        assert_eq!(of(raw), Protection::None);
    }

    #[test]
    fn smime_signed_both_spellings() {
        assert_eq!(
            of(&smime_signed("application/pkcs7-signature")),
            Protection::SmimeSigned
        );
        assert_eq!(
            of(&smime_signed("application/x-pkcs7-signature")),
            Protection::SmimeSigned
        );
        assert_eq!(of(&smime_signed("application/other")), Protection::None);
    }

    #[test]
    fn smime_opaque_kinds() {
        for (content_type, expected) in [
            (
                "application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"",
                Protection::SmimeEncrypted,
            ),
            (
                "application/x-pkcs7-mime; smime-type=enveloped-data; name=smime.p7m",
                Protection::SmimeEncrypted,
            ),
            (
                "application/pkcs7-mime; smime-type=authEnveloped-data",
                Protection::SmimeEncrypted,
            ),
            (
                "application/pkcs7-mime; smime-type=AUTHENVELOPED-DATA",
                Protection::SmimeEncrypted,
            ),
            (
                "application/pkcs7-mime; smime-type=signed-data; name=smime.p7m",
                Protection::SmimeSignedOpaque,
            ),
            (
                "application/x-pkcs7-mime; smime-type=signed-data",
                Protection::SmimeSignedOpaque,
            ),
            // Old Outlook: no smime-type, only the file name.
            (
                "application/x-pkcs7-mime; name=\"smime.p7m\"",
                Protection::SmimeEncrypted,
            ),
            (
                "application/pkcs7-mime; name=SMIME.P7M",
                Protection::SmimeEncrypted,
            ),
            ("application/pkcs7-mime; name=other.p7m", Protection::None),
            (
                "application/pkcs7-mime; smime-type=certs-only; name=smime.p7c",
                Protection::None,
            ),
        ] {
            assert_eq!(of(&pkcs7_mime(content_type)), expected, "{content_type}");
        }
        // The file name may also come from the disposition only.
        let raw = b"Content-Type: application/pkcs7-mime\r\n\
            Content-Disposition: attachment; filename=\"smime.p7m\"\r\n\r\nMIAG\r\n";
        assert_eq!(of(raw), Protection::SmimeEncrypted);
    }

    #[test]
    fn mailing_list_wrapper() {
        let mut raw = b"From: list@example.org\r\n\
            Content-Type: multipart/mixed; boundary=\"list\"\r\n\
            \r\n\
            --list\r\n"
            .to_vec();
        // The original message's entity, then the footer the list added.
        let original = &PGP_ENCRYPTED[PGP_ENCRYPTED
            .windows(13)
            .position(|w| w == b"Content-Type:")
            .unwrap()..];
        let original = String::from_utf8_lossy(original).replace("MIME-Version: 1.0\r\n", "");
        raw.extend_from_slice(original.as_bytes());
        raw.extend_from_slice(
            b"\r\n--list\r\nContent-Type: text/plain\r\n\r\nTo unsubscribe, write to x.\r\n--list--\r\n",
        );
        assert_eq!(of(&raw), Protection::PgpEncrypted);

        // Only the first child counts: a signed part further down does not.
        let raw = b"Content-Type: multipart/mixed; boundary=m\r\n\r\n\
            --m\r\nContent-Type: text/plain\r\n\r\nhello\r\n\
            --m\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=s\r\n\r\n\
            --s\r\nContent-Type: text/plain\r\n\r\nx\r\n--s--\r\n\
            --m--\r\n";
        assert_eq!(of(raw), Protection::None);
    }

    #[test]
    fn inline_pgp() {
        let encrypted = b"Subject: x\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA\r\n-----END PGP MESSAGE-----\r\n";
        assert_eq!(of(encrypted), Protection::PgpInlineEncrypted);
        assert!(Protection::PgpInlineEncrypted.is_encrypted());

        // After leading white space, and in quoted-printable.
        let signed = b"Content-Type: text/plain; charset=utf-8\r\n\
            Content-Transfer-Encoding: quoted-printable\r\n\
            \r\n\
            \r\n   \t\r\n-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA256\r\n\r\nHola=20Bo\r\n";
        assert_eq!(of(signed), Protection::PgpInlineSigned);

        // In base64.
        let armor = "-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA\r\n";
        let b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, armor.as_bytes());
        let raw = format!(
            "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}\r\n"
        );
        assert_eq!(of(raw.as_bytes()), Protection::PgpInlineEncrypted);

        // The first text/plain leaf of a multipart message.
        let raw = b"Content-Type: multipart/alternative; boundary=a\r\n\r\n\
            --a\r\nContent-Type: text/plain\r\n\r\n-----BEGIN PGP MESSAGE-----\r\nx\r\n\
            --a\r\nContent-Type: text/html\r\n\r\n<pre>-----BEGIN PGP MESSAGE-----</pre>\r\n\
            --a--\r\n";
        assert_eq!(of(raw), Protection::PgpInlineEncrypted);
    }

    #[test]
    fn mentioning_armor_is_not_protection() {
        for raw in [
            &b"Subject: x\r\n\r\nPaste your key below:\r\n-----BEGIN PGP MESSAGE-----\r\n"[..],
            b"Subject: x\r\n\r\nPlease send -----BEGIN PGP SIGNED MESSAGE----- blocks\r\n",
            b"Subject: x\r\n\r\n-----BEGIN PGP PUBLIC KEY BLOCK-----\r\n\r\nmDMEZ\r\n",
            b"Subject: x\r\n\r\nhola\r\n",
            b"Content-Type: text/html\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n",
        ] {
            assert_eq!(
                of(raw),
                Protection::None,
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
        // Armor past the first 64 characters after white space.
        let late = format!(
            "Subject: x\r\n\r\n{}-----BEGIN PGP MESSAGE-----\r\n",
            "a".repeat(70)
        );
        assert_eq!(of(late.as_bytes()), Protection::None);
        // An attached .asc file does not make the message inline PGP.
        let raw = b"Content-Type: multipart/mixed; boundary=m\r\n\r\n\
            --m\r\nContent-Type: text/plain; name=msg.asc\r\n\
            Content-Disposition: attachment; filename=msg.asc\r\n\r\n\
            -----BEGIN PGP MESSAGE-----\r\nx\r\n\
            --m--\r\n";
        assert_eq!(of(raw), Protection::None);
    }

    #[test]
    fn long_white_space_and_huge_bodies() {
        let mut raw = b"Subject: x\r\n\r\n".to_vec();
        raw.extend_from_slice(b"-----BEGIN PGP MESSAGE-----\r\n");
        raw.extend(std::iter::repeat_n(b'A', 1_000_000));
        assert_eq!(of(&raw), Protection::PgpInlineEncrypted);
        let mut raw = b"Subject: x\r\n\r\n".to_vec();
        raw.extend(std::iter::repeat_n(b'\n', 20_000));
        raw.extend_from_slice(b"-----BEGIN PGP MESSAGE-----\r\n");
        assert_eq!(of(&raw), Protection::None);
    }

    #[test]
    fn values_and_metadata() {
        assert_eq!(Protection::None.as_str(), None);
        assert_eq!(
            Protection::SmimeSignedOpaque.as_str(),
            Some("smime-signed-opaque")
        );
        // Metadata cached before protection existed reads as plain.
        let mut old = serde_json::to_value(parse(PGP_ENCRYPTED)).unwrap();
        old.as_object_mut().unwrap().remove("protection");
        let meta: MessageMeta = serde_json::from_value(old).unwrap();
        assert_eq!(meta.protection, Protection::None);
        let meta = parse(PGP_ENCRYPTED);
        let json = crate::encode_meta(&meta);
        assert!(json.contains("\"protection\":\"pgp-encrypted\""), "{json}");
        assert_eq!(crate::decode_meta(&json).unwrap(), meta);
        // Plain metadata does not grow.
        assert!(!crate::encode_meta(&parse(b"Subject: x\r\n\r\nhi\r\n")).contains("protection"));
    }
}
