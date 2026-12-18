//! URLs found in a message: extraction from text, normalization, and the
//! registrable domain from the Public Suffix List (docs/spam-engine.md 5).
//!
//! Nothing here fetches anything (docs/spam-engine.md rule 11).

use serde::Serialize;
use std::net::IpAddr;

/// Where a link was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkSource {
    /// A URL written in plain text (or in HTML text).
    Text,
    /// An `<a href>` (or `<area href>`).
    Anchor,
    /// An image's `src`.
    Image,
    /// A form's `action`.
    Form,
    /// Anything else with a URL: `<meta refresh>`, `<iframe src>`, `<base>`.
    Other,
}

/// One URL, normalized.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Link {
    /// The URL as written, cut to 2048 bytes.
    #[serde(skip)]
    pub raw: String,
    pub scheme: String,
    /// The host in lower case, ASCII (punycode for IDNs), without a
    /// trailing dot; for an IP address, its canonical form.
    pub host: String,
    /// The host as Unicode (IDNs decoded), for display and lookalikes.
    pub host_unicode: String,
    pub ip: Option<IpAddr>,
    /// The registrable domain (`example.co.uk`); `None` for an IP or a
    /// host that is itself a public suffix.
    pub registrable: Option<String>,
    pub path: String,
    pub query: String,
    pub has_userinfo: bool,
    pub port: Option<u16>,
    pub source: LinkSource,
    /// The visible text of an anchor.
    pub text: Option<String>,
    /// Facts about how the URL was written.
    pub disguised_host: bool,
}

impl Link {
    /// What may be logged or traced: scheme and host only
    /// (docs/spam-engine.md rule 13).
    pub fn redacted(&self) -> String {
        format!("{}://{}/…", self.scheme, self.host)
    }

    pub fn is_http(&self) -> bool {
        self.scheme == "http" || self.scheme == "https"
    }

    /// The number of labels left of the registrable domain.
    pub fn subdomain_depth(&self) -> usize {
        match &self.registrable {
            Some(reg) if self.host.len() > reg.len() => self.host[..self.host.len() - reg.len()]
                .trim_end_matches('.')
                .split('.')
                .count(),
            _ => 0,
        }
    }
}

/// A domain name in canonical form: lower case, ASCII (IDNA), no trailing
/// dot; `None` if it is not one.
pub fn normalize_domain(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 || name.contains(['/', '@', ':', ' ']) {
        return None;
    }
    let ascii = url::Url::parse(&format!("http://{name}/"))
        .ok()?
        .host_str()?
        .to_owned();
    if ascii.parse::<IpAddr>().is_ok() || ascii.starts_with('[') {
        return None;
    }
    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|l| {
            l.is_empty()
                || l.len() > 63
                || l.starts_with('-')
                || l.ends_with('-')
                || !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    {
        return None;
    }
    Some(ascii)
}

/// The registrable domain (eTLD+1) of an ASCII host.
pub fn registrable_domain(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    // An unknown top-level domain counts as a public suffix, as the list's
    // algorithm says ("*" is the prevailing rule).
    let domain = psl::domain(host.as_bytes())?;
    std::str::from_utf8(domain.as_bytes())
        .ok()
        .map(str::to_owned)
}

/// Whether the host ends in a suffix the Public Suffix List knows: tells
/// `paypal.com` from `report.pdf` in text.
pub fn known_suffix(host: &str) -> bool {
    psl::suffix(host.to_ascii_lowercase().as_bytes()).is_some_and(|s| s.is_known())
}

/// The Unicode form of an ASCII (punycode) host.
pub fn to_unicode(host: &str) -> String {
    if !host.split('.').any(|l| l.starts_with("xn--")) {
        return host.to_owned();
    }
    let (unicode, result) = idna_to_unicode(host);
    if result { unicode } else { host.to_owned() }
}

fn idna_to_unicode(host: &str) -> (String, bool) {
    // `url` re-exports no IDNA decoder; decode each `xn--` label by hand
    // with RFC 3492.
    let mut out = Vec::new();
    for label in host.split('.') {
        match label.strip_prefix("xn--") {
            Some(code) => match punycode_decode(code) {
                Some(text) => out.push(text),
                None => return (String::new(), false),
            },
            None => out.push(label.to_owned()),
        }
    }
    (out.join("."), true)
}

/// RFC 3492 decoding, bounded to 63 output characters.
fn punycode_decode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    let (basic, rest) = match input.rfind('-') {
        Some(at) => (&input[..at], &input[at + 1..]),
        None => ("", input),
    };
    if !basic.is_ascii() {
        return None;
    }
    let mut output: Vec<char> = basic.chars().collect();
    let (mut n, mut i, mut bias) = (128u32, 0u32, 72u32);
    let mut chars = rest.bytes().peekable();
    while chars.peek().is_some() {
        let old_i = i;
        let mut w = 1u32;
        let mut k = BASE;
        loop {
            let byte = chars.next()?;
            let digit = match byte {
                b'a'..=b'z' => byte - b'a',
                b'A'..=b'Z' => byte - b'A',
                b'0'..=b'9' => byte - b'0' + 26,
                _ => return None,
            } as u32;
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let len = output.len() as u32 + 1;
        let mut delta = if old_i == 0 {
            (i - old_i) / DAMP
        } else {
            (i - old_i) / 2
        };
        delta += delta / len;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        bias = k + (BASE - TMIN + 1) * delta / (delta + SKEW);
        n = n.checked_add(i / len)?;
        i %= len;
        output.insert(i as usize, char::from_u32(n)?);
        i += 1;
        if output.len() > 63 {
            return None;
        }
    }
    Some(output.into_iter().collect())
}

/// Whether a host was written in a way meant to hide it: percent-encoded,
/// a decimal, octal or hexadecimal IPv4 address, or with an `@` trick.
fn disguised(raw_host: &str) -> bool {
    if raw_host.contains('%') {
        return true;
    }
    let host = raw_host.trim_end_matches('.');
    // 3232235777, 0xC0A80101, 0300.0250.1.1
    if !host.is_empty() && host.chars().all(|c| c.is_ascii_digit()) && host.len() > 3 {
        return true;
    }
    host.split('.').any(|part| {
        part.len() > 1
            && (part.starts_with("0x")
                || part.starts_with("0X")
                || (part.starts_with('0') && part.chars().all(|c| c.is_ascii_digit())))
    }) && host.split('.').all(|part| {
        part.starts_with("0x") || part.starts_with("0X") || part.chars().all(|c| c.is_ascii_digit())
    })
}

/// Parses and normalizes one URL; `None` if it is not an absolute URL
/// with a host (mailto:, cid:, relative links).
pub fn parse_link(raw: &str, source: LinkSource, text: Option<String>) -> Option<Link> {
    let raw = raw
        .trim()
        .trim_matches(|c: char| c == '<' || c == '>' || c == '"' || c == '\'');
    let raw = cut(raw, 2048);
    let lower = raw
        .get(..raw.len().min(12))
        .unwrap_or("")
        .to_ascii_lowercase();
    let with_scheme = if lower.starts_with("www.") {
        format!("http://{raw}")
    } else {
        raw.to_owned()
    };
    // The host exactly as written, before the parser normalizes it.
    let raw_host = with_scheme
        .split_once("://")
        .map(|(_, rest)| {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            if host_port.starts_with('[') {
                host_port
                    .split(']')
                    .next()
                    .unwrap_or("")
                    .trim_start_matches('[')
            } else {
                host_port.split(':').next().unwrap_or("")
            }
            .to_owned()
        })
        .unwrap_or_default();
    let parsed = url::Url::parse(&with_scheme).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "ftp") {
        return None;
    }
    let host = parsed.host()?;
    let (host, ip) = match host {
        url::Host::Domain(name) => (name.trim_end_matches('.').to_ascii_lowercase(), None),
        url::Host::Ipv4(ip) => (ip.to_string(), Some(IpAddr::V4(ip))),
        url::Host::Ipv6(ip) => (ip.to_string(), Some(IpAddr::V6(ip))),
    };
    if host.is_empty() {
        return None;
    }
    let registrable = if ip.is_none() {
        registrable_domain(&host)
    } else {
        None
    };
    Some(Link {
        raw: raw.to_owned(),
        host_unicode: to_unicode(&host),
        scheme,
        ip,
        registrable,
        path: cut(parsed.path(), 1024).to_owned(),
        query: cut(parsed.query().unwrap_or(""), 2048).to_owned(),
        has_userinfo: !parsed.username().is_empty() || parsed.password().is_some(),
        port: parsed.port(),
        source,
        text,
        disguised_host: disguised(&raw_host),
        host,
    })
}

/// The longest prefix of `text` of at most `max` bytes that ends on a
/// character boundary.
pub fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// URLs written in `text`: `http://`, `https://`, `ftp://` and `www.`
/// forms, at most `max`. Linear in the length of the text.
pub fn extract_from_text(text: &str, max: usize, out: &mut Vec<Link>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() && out.len() < max {
        let rest = &bytes[i..];
        let starts = |prefix: &[u8]| {
            rest.len() >= prefix.len() && rest[..prefix.len()].eq_ignore_ascii_case(prefix)
        };
        let at_word_start = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if at_word_start
            && (starts(b"http://") || starts(b"https://") || starts(b"ftp://") || starts(b"www."))
        {
            let end = rest
                .iter()
                .position(|&b| {
                    b.is_ascii_whitespace() || matches!(b, b'"' | b'<' | b'>' | b'`' | b'\\')
                })
                .unwrap_or(rest.len());
            let mut candidate = &text[i..i + end];
            // Trailing punctuation belongs to the sentence.
            candidate = candidate.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '\'']);
            if let Some(link) = parse_link(candidate, LinkSource::Text, None) {
                out.push(link);
            }
            i += end.max(1);
            continue;
        }
        // Step over a whole UTF-8 character.
        i += 1;
        while i < bytes.len() && (bytes[i] & 0xC0) == 0x80 {
            i += 1;
        }
    }
}

/// A host or registrable domain written in visible link text, if the text
/// looks like one (`www.paypal.com`, `https://paypal.com/login`,
/// `paypal.com`).
pub fn domain_in_text(text: &str) -> Option<String> {
    let text = text.trim();
    if text.len() > 512 || text.contains(char::is_whitespace) {
        return None;
    }
    let candidate = if text.contains("://") || text.to_ascii_lowercase().starts_with("www.") {
        parse_link(text, LinkSource::Text, None)?.host
    } else {
        let host = text.split(['/', '?', '#']).next()?;
        if !host.contains('.') || host.ends_with('.') {
            return None;
        }
        normalize_domain(host)?
    };
    // Only names under a real public suffix count, not "file.txt".
    (known_suffix(&candidate) && registrable_domain(&candidate).is_some()).then_some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(raw: &str) -> Link {
        parse_link(raw, LinkSource::Text, None).unwrap()
    }

    #[test]
    fn links_are_normalized() {
        let link = one("HTTPS://Login.Example.CO.UK./Path?q=1#frag");
        assert_eq!(link.scheme, "https");
        assert_eq!(link.host, "login.example.co.uk");
        assert_eq!(link.registrable.as_deref(), Some("example.co.uk"));
        assert_eq!(link.path, "/Path");
        assert_eq!(link.query, "q=1");
        assert_eq!(link.subdomain_depth(), 1);
        assert_eq!(link.redacted(), "https://login.example.co.uk/…");
        let www = one("www.example.com/x");
        assert_eq!(www.host, "www.example.com");
        assert!(parse_link("mailto:a@b.c", LinkSource::Anchor, None).is_none());
        assert!(parse_link("cid:part1", LinkSource::Image, None).is_none());
        assert!(parse_link("/relative", LinkSource::Anchor, None).is_none());
    }

    #[test]
    fn ip_hosts_userinfo_and_disguises_are_seen() {
        let ip = one("http://192.0.2.1/login");
        assert_eq!(ip.ip, Some("192.0.2.1".parse().unwrap()));
        assert!(ip.registrable.is_none());
        assert!(!ip.disguised_host);
        let decimal = one("http://3221225985/");
        assert_eq!(decimal.ip, Some("192.0.2.1".parse().unwrap()));
        assert!(decimal.disguised_host);
        let hex = one("http://0xC0.0x00.0x02.0x01/");
        assert!(hex.disguised_host);
        let encoded = one("http://%65xample.com/");
        assert!(encoded.disguised_host);
        assert_eq!(encoded.host, "example.com");
        let creds = one("https://paypal.com@evil.example/");
        assert!(creds.has_userinfo);
        assert_eq!(creds.host, "evil.example");
    }

    #[test]
    fn idns_decode_to_unicode() {
        let link = one("https://xn--pypal-4ve.com/");
        assert_eq!(link.host, "xn--pypal-4ve.com");
        assert_eq!(link.host_unicode, "p\u{430}ypal.com");
        assert_eq!(punycode_decode("mnchen-3ya").as_deref(), Some("münchen"));
        assert_eq!(punycode_decode("bcher-kva").as_deref(), Some("bücher"));
        assert_eq!(punycode_decode("!!!"), None);
        let unicode = one("https://münchen.de/");
        assert_eq!(unicode.host, "xn--mnchen-3ya.de");
        assert_eq!(unicode.host_unicode, "münchen.de");
    }

    #[test]
    fn text_extraction_is_bounded_and_trims_punctuation() {
        let mut out = Vec::new();
        extract_from_text(
            "Visit https://example.com/a, or www.example.org. Not:xhttp://no.example ñ http://b.example)",
            10,
            &mut out,
        );
        let hosts: Vec<&str> = out.iter().map(|l| l.host.as_str()).collect();
        assert_eq!(hosts, ["example.com", "www.example.org", "b.example"]);
        assert_eq!(out[0].path, "/a");
        let many = "http://a.example ".repeat(50);
        let mut out = Vec::new();
        extract_from_text(&many, 7, &mut out);
        assert_eq!(out.len(), 7);
    }

    #[test]
    fn domains_in_link_text_are_recognized() {
        assert_eq!(
            domain_in_text("www.PayPal.com").as_deref(),
            Some("www.paypal.com")
        );
        assert_eq!(
            domain_in_text("https://bank.example.com/login").as_deref(),
            Some("bank.example.com")
        );
        assert_eq!(domain_in_text("paypal.com").as_deref(), Some("paypal.com"));
        assert_eq!(domain_in_text("Click here"), None);
        assert_eq!(domain_in_text("report.pdf"), None);
        assert_eq!(normalize_domain("Example.COM."), Some("example.com".into()));
        assert_eq!(normalize_domain("localhost"), None);
        assert_eq!(normalize_domain("192.0.2.1"), None);
        assert_eq!(
            registrable_domain("a.b.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(registrable_domain("co.uk"), None);
        assert_eq!(
            registrable_domain("a.evil.example").as_deref(),
            Some("evil.example")
        );
        assert!(!known_suffix("report.pdf") && known_suffix("x.co.uk"));
    }
}
