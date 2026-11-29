//! Addresses: the `sieve-address` syntax of RFC 5228 §2.4.2.3 for
//! outbound addresses, a lenient RFC 5322 address-list reader (the
//! default for [`crate::Message::addresses_by_field`]), and address parts.

/// One address of a header field: `local@domain`, with the display name
/// if there was one. `domain` is empty for an address without a domain.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Address {
    pub local: String,
    pub domain: String,
    pub display: Option<String>,
}

impl Address {
    /// `local@domain`, or `local` when there is no domain.
    pub fn all(&self) -> String {
        if self.domain.is_empty() {
            self.local.clone()
        } else {
            format!("{}@{}", self.local, self.domain)
        }
    }
}

/// Reads the addresses of one header field value (RFC 5322 §3.4
/// `address-list`, leniently): groups are flattened, comments, routes and
/// quotes are removed. Text that holds no address yields nothing.
pub fn parse_addresses(value: &str) -> Vec<Address> {
    let mut out = Vec::new();
    for item in split_top_level(value) {
        // A group: "name: a, b;" — the members follow the first colon.
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if let Some(colon) =
            find_unquoted(item, ':').filter(|&c| find_unquoted(item, '<').is_none_or(|lt| c < lt))
        {
            let members =
                item[colon + 1..].trim_end_matches(|c: char| c == ';' || c.is_whitespace());
            for member in split_top_level(members) {
                if let Some(a) = mailbox(member) {
                    out.push(a);
                }
            }
            continue;
        }
        if let Some(a) = mailbox(item) {
            out.push(a);
        }
    }
    out
}

/// Splits at commas and semicolons outside quotes, comments and angle
/// brackets, keeping a group together (from its colon to its semicolon).
fn split_top_level(s: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let (mut quoted, mut escaped, mut comment, mut angle, mut group) =
        (false, false, 0u32, false, false);
    let mut start = 0;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted || comment > 0 => escaped = true,
            '"' if comment == 0 => quoted = !quoted,
            '(' if !quoted => comment += 1,
            ')' if !quoted && comment > 0 => comment -= 1,
            '<' if !quoted && comment == 0 => angle = true,
            '>' if !quoted && comment == 0 => angle = false,
            ':' if !quoted && comment == 0 && !angle => group = true,
            ';' if !quoted && comment == 0 && !angle && group => {
                items.push(&s[start..=i]);
                start = i + 1;
                group = false;
            }
            ',' if !quoted && comment == 0 && !angle && !group => {
                items.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    items.push(&s[start..]);
    items
}

fn find_unquoted(s: &str, wanted: char) -> Option<usize> {
    let (mut quoted, mut escaped, mut comment) = (false, false, 0u32);
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted || comment > 0 => escaped = true,
            '"' if comment == 0 => quoted = !quoted,
            '(' if !quoted => comment += 1,
            ')' if !quoted && comment > 0 => comment -= 1,
            c if c == wanted && !quoted && comment == 0 => return Some(i),
            _ => {}
        }
    }
    None
}

/// Removes comments and unquotes quoted strings; collapses whitespace
/// runs outside quotes into one space.
fn clean(s: &str) -> String {
    let mut out = String::new();
    let (mut quoted, mut escaped, mut comment) = (false, false, 0u32);
    let mut space = false;
    for c in s.chars() {
        if escaped {
            escaped = false;
            if comment == 0 {
                out.push(c);
            }
            continue;
        }
        match c {
            '\\' if quoted || comment > 0 => escaped = true,
            '"' if comment == 0 => quoted = !quoted,
            '(' if !quoted => comment += 1,
            ')' if !quoted && comment > 0 => comment -= 1,
            _ if comment > 0 => {}
            c if c.is_whitespace() && !quoted => space = true,
            c => {
                if space && !out.is_empty() {
                    out.push(' ');
                }
                space = false;
                out.push(c);
            }
        }
    }
    out
}

/// One `mailbox` (or a bare addr-spec).
fn mailbox(text: &str) -> Option<Address> {
    let text = text.trim();
    let (display, spec) = match (find_unquoted(text, '<'), text.rfind('>')) {
        (Some(lt), Some(gt)) if gt > lt => (Some(clean(&text[..lt])), &text[lt + 1..gt]),
        (Some(lt), None) => (Some(clean(&text[..lt])), &text[lt + 1..]),
        _ => (None, text),
    };
    let spec = clean(drop_route(spec));
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let (local, domain) = split_at_sign(spec);
    Some(Address {
        local: local.to_owned(),
        domain: domain.to_owned(),
        display: display.filter(|d| !d.is_empty()),
    })
}

/// `@a,@b:user@host` → `user@host` (RFC 5228 §5.4: tests drop source
/// routes).
fn drop_route(spec: &str) -> &str {
    let trimmed = spec.trim_start();
    if trimmed.starts_with('@')
        && let Some(colon) = trimmed.find(':')
    {
        return &trimmed[colon + 1..];
    }
    spec
}

fn split_at_sign(spec: &str) -> (&str, &str) {
    match spec.rfind('@') {
        Some(at) => (&spec[..at], &spec[at + 1..]),
        None => (spec, ""),
    }
}

/// An envelope address (`MAIL FROM`/`RCPT TO`), as a local part and a
/// domain. Angle brackets and a source route are removed. `None` for the
/// null reverse-path.
pub(crate) fn envelope_address(addr: &str) -> Option<(String, String)> {
    let addr = addr.trim();
    let addr = addr.strip_prefix('<').unwrap_or(addr);
    let addr = addr.strip_suffix('>').unwrap_or(addr);
    let addr = drop_route(addr).trim();
    if addr.is_empty() {
        return None;
    }
    let (local, domain) = split_at_sign(addr);
    let local = local
        .strip_prefix('"')
        .and_then(|l| l.strip_suffix('"'))
        .unwrap_or(local);
    Some((local.to_owned(), domain.to_owned()))
}

fn is_atext(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c) || !c.is_ascii()
}

fn is_dot_atom(s: &str) -> bool {
    !s.is_empty()
        && s.split('.')
            .all(|part| !part.is_empty() && part.chars().all(is_atext))
}

fn is_quoted_string(s: &str) -> bool {
    let Some(inner) = s.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return false;
    };
    let mut escaped = false;
    for c in inner.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' || c == '\r' || c == '\n' {
            return false;
        }
    }
    !escaped
}

/// RFC 5322 `addr-spec`: local-part "@" domain.
fn is_addr_spec(s: &str) -> bool {
    let Some(at) = s.rfind('@') else {
        return false;
    };
    let (local, domain) = (&s[..at], &s[at + 1..]);
    let local_ok = is_dot_atom(local) || is_quoted_string(local);
    let domain_ok = is_dot_atom(domain)
        || (domain.starts_with('[')
            && domain.ends_with(']')
            && domain.len() > 2
            && !domain[1..domain.len() - 1].contains(['[', ']', '\\']));
    local_ok && domain_ok
}

/// Checks `sieve-address` (`addr-spec` or `phrase "<" addr-spec ">"`)
/// and returns the addr-spec, or None when the text is not one.
pub(crate) fn sieve_address(s: &str) -> Option<String> {
    let s = s.trim();
    if s.contains(['\r', '\n']) {
        return None;
    }
    if let Some(inner) = s.strip_suffix('>') {
        let lt = find_unquoted(inner, '<')?;
        let phrase = inner[..lt].trim();
        let spec = inner[lt + 1..].trim();
        if phrase.contains(['<', '>']) && !phrase.starts_with('"') {
            return None;
        }
        return is_addr_spec(spec).then(|| spec.to_owned());
    }
    is_addr_spec(s).then(|| s.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(local: &str, domain: &str, display: Option<&str>) -> Address {
        Address {
            local: local.into(),
            domain: domain.into(),
            display: display.map(Into::into),
        }
    }

    #[test]
    fn reads_address_lists() {
        assert_eq!(
            parse_addresses("foo@example.com, baz@example.com"),
            vec![
                addr("foo", "example.com", None),
                addr("baz", "example.com", None)
            ]
        );
        assert_eq!(
            parse_addresses("\"Doe, Jane\" <jane@example.org> (work), Bob <bob@x.example>"),
            vec![
                addr("jane", "example.org", Some("Doe, Jane")),
                addr("bob", "x.example", Some("Bob"))
            ]
        );
        assert_eq!(
            parse_addresses("team: a@x.example, b@y.example; c@z.example"),
            vec![
                addr("a", "x.example", None),
                addr("b", "y.example", None),
                addr("c", "z.example", None)
            ]
        );
        assert_eq!(parse_addresses("undisclosed-recipients:;"), vec![]);
        assert_eq!(
            parse_addresses("<@relay.example:user@host.example>"),
            vec![addr("user", "host.example", None)]
        );
        assert_eq!(parse_addresses("root"), vec![addr("root", "", None)]);
        assert_eq!(
            parse_addresses("\"odd name\"@example.com"),
            vec![addr("odd name", "example.com", None)]
        );
        assert_eq!(parse_addresses(""), vec![]);
        assert_eq!(
            parse_addresses("Wile E. Coyote <coyote@desert.example.org>")[0]
                .display
                .as_deref(),
            Some("Wile E. Coyote")
        );
    }

    #[test]
    fn sieve_addresses() {
        assert_eq!(
            sieve_address("bart@example.com").as_deref(),
            Some("bart@example.com")
        );
        assert_eq!(
            sieve_address("Bart Simpson <bart@example.com>").as_deref(),
            Some("bart@example.com")
        );
        assert_eq!(
            sieve_address("\"Simpson, Bart\" <bart@example.com>").as_deref(),
            Some("bart@example.com")
        );
        assert_eq!(
            sieve_address(" \"a b\"@example.com ").as_deref(),
            Some("\"a b\"@example.com")
        );
        assert_eq!(
            sieve_address("user@[192.0.2.1]").as_deref(),
            Some("user@[192.0.2.1]")
        );
        assert_eq!(
            sieve_address("josé@exämple.com").as_deref(),
            Some("josé@exämple.com")
        );
        for bad in [
            "",
            "bart",
            "bart@",
            "@example.com",
            "a@b@c",
            "a b@example.com",
            "<@r:a@b.example>",
            "a@b.example, c@d.example",
            "group: a@b.example;",
            "a..b@example.com",
            "x@example.com\r\nBcc: y@example.com",
        ] {
            assert_eq!(sieve_address(bad), None, "{bad}");
        }
    }

    #[test]
    fn envelope_addresses() {
        assert_eq!(
            envelope_address("<tim@example.com>"),
            Some(("tim".into(), "example.com".into()))
        );
        assert_eq!(
            envelope_address("@a,@b:tim@example.com"),
            Some(("tim".into(), "example.com".into()))
        );
        assert_eq!(envelope_address(""), None);
        assert_eq!(envelope_address("<>"), None);
        assert_eq!(
            envelope_address("postmaster"),
            Some(("postmaster".into(), "".into()))
        );
    }
}
