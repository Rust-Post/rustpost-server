//! The header fields the filter reads, removes and adds.

use crate::score::{Action, Verdict};
use rp_mailauth::verify::{AuthResults, Outcome};
use std::collections::HashSet;
use std::net::IpAddr;

/// Splits a message into its header block and the rest, which starts with
/// the empty line when there is one. Lines end in CRLF: the SMTP layer
/// refuses anything else.
pub(crate) fn split(raw: &[u8]) -> (&[u8], &[u8]) {
    if raw.starts_with(b"\r\n") {
        return (&[], raw);
    }
    match raw.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(end) => raw.split_at(end + 2),
        None => (raw, &[]),
    }
}

/// The fields of a header block, each with its continuation lines and
/// line ending.
fn fields(block: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let (mut start, mut end) = (0, 0);
    for line in block.split_inclusive(|&b| b == b'\n') {
        let continues = matches!(line.first(), Some(b' ' | b'\t'));
        if end > start && !continues {
            found.push(&block[start..end]);
            start = end;
        }
        end += line.len();
    }
    if end > start {
        found.push(&block[start..end]);
    }
    found
}

fn name_and_value(field: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = field.iter().position(|&b| b == b':')?;
    Some((field[..colon].trim_ascii_end(), &field[colon + 1..]))
}

/// Strips RFC 5322 `(comment)` spans (omitting them cleanly even inside an
/// address around `@`) and replaces `"quoted-string"` display phrases with
/// a separating space, also reporting whether all comments and quotes closed.
fn strip_comments_and_quotes(value: &str) -> (String, bool) {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    let mut comment_depth = 0u32;
    let mut in_quotes = false;

    while let Some(c) = chars.next() {
        if comment_depth > 0 {
            match c {
                '\\' => {
                    chars.next();
                }
                '(' => comment_depth += 1,
                ')' => comment_depth -= 1,
                _ => {}
            }
            continue;
        }
        if in_quotes {
            match c {
                '\\' => {
                    chars.next();
                }
                '"' => {
                    in_quotes = false;
                    out.push(' ');
                }
                _ => {}
            }
            continue;
        }
        match c {
            '(' => comment_depth = 1,
            '"' => in_quotes = true,
            _ => out.push(c),
        }
    }
    (out, comment_depth == 0 && !in_quotes)
}

fn first_unfolded_from(block: &[u8]) -> Option<String> {
    let value = fields(block).into_iter().find_map(|field| {
        name_and_value(field)
            .filter(|(name, _)| name.eq_ignore_ascii_case(b"From"))
            .map(|(_, value)| String::from_utf8_lossy(value).into_owned())
    })?;
    Some(
        value
            .chars()
            .filter(|c| !matches!(c, '\r' | '\n'))
            .collect(),
    )
}

fn normalize_plain_address(candidate: &str) -> Option<String> {
    let address = candidate.trim().to_ascii_lowercase();
    let (local, domain) = address.rsplit_once('@')?;
    let plain = |part: &str| {
        !part.is_empty() && !part.contains(|c: char| c.is_whitespace() || "<>(),;:\"".contains(c))
    };
    (plain(local) && plain(domain)).then_some(address)
}

fn extract_from_cleaned(cleaned: &str) -> Option<String> {
    let address = match (cleaned.rfind('<'), cleaned.rfind('>')) {
        (Some(open), Some(close)) if open < close => &cleaned[open + 1..close],
        _ => cleaned,
    };
    normalize_plain_address(address)
}

/// The address in the first `From` field of a header block, lowercase:
/// what is inside the last unquoted, un-commented `<>`, or else the bare
/// value after stripping RFC 5322 comments and quoted display strings.
/// Returns `None` when comments or quotes are unterminated.
pub(crate) fn from_address(block: &[u8]) -> Option<String> {
    let unfolded = first_unfolded_from(block)?;
    let (cleaned, valid) = strip_comments_and_quotes(&unfolded);
    valid.then(|| extract_from_cleaned(&cleaned)).flatten()
}

/// Candidate addresses claimed by a malformed first `From` field (for
/// blocklist matching only), deduplicated in O(N) time when `from_address`
/// returned `None` due to unterminated comments or quotes.
pub(crate) fn malformed_from_candidates(block: &[u8]) -> Vec<String> {
    let Some(unfolded) = first_unfolded_from(block) else {
        return Vec::new();
    };
    let (cleaned, valid) = strip_comments_and_quotes(&unfolded);
    if valid {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut push_unique = |addr: String| {
        if seen.insert(addr.clone()) {
            found.push(addr);
        }
    };
    if let Some(addr) = extract_from_cleaned(&cleaned) {
        push_unique(addr);
    }
    for source in [cleaned.as_str(), unfolded.as_str()] {
        for token in source.split(|c: char| c.is_whitespace() || "<>(),;:\"".contains(c)) {
            if let Some(addr) = normalize_plain_address(token) {
                push_unique(addr);
            }
        }
    }
    found
}

pub(crate) fn has_field(block: &[u8], name: &str) -> bool {
    fields(block).into_iter().any(|field| {
        name_and_value(field).is_some_and(|(found, _)| found.eq_ignore_ascii_case(name.as_bytes()))
    })
}

/// The authserv-id of an `Authentication-Results` value (RFC 8601, section
/// 2.2): the first token, after any comments, bare or quoted.
fn authserv_id(value: &[u8]) -> Option<String> {
    let mut at = 0;
    let mut depth = 0u32;
    loop {
        match (*value.get(at)?, depth) {
            (b'(', _) => depth += 1,
            (b')', 1..) => depth -= 1,
            (b'\\', 1..) => at += 1,
            (_, 1..) | (b' ' | b'\t' | b'\r' | b'\n', 0) => {}
            _ => break,
        }
        at += 1;
    }
    let rest = &value[at..];
    let id = match rest.strip_prefix(b"\"") {
        Some(quoted) => quoted.split(|&b| b == b'"').next()?,
        None => rest
            .split(|&b| b.is_ascii_whitespace() || b == b';' || b == b'(')
            .next()?,
    };
    Some(String::from_utf8_lossy(id).into_owned())
}

fn same_host(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// Removes every `Authentication-Results` field that claims to come from
/// `hostname`. Nothing upstream of us can have added one honestly, and
/// mail clients trust the ones bearing our name (RFC 8601, section 5).
/// Returns the message and how many fields were removed.
pub fn strip_forged_results(raw: &[u8], hostname: &str) -> (Vec<u8>, usize) {
    let (block, rest) = split(raw);
    let mut out = Vec::with_capacity(raw.len());
    let mut removed = 0;
    for field in fields(block) {
        let forged = name_and_value(field).is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case(b"Authentication-Results")
                && authserv_id(value).is_none_or(|id| same_host(&id, hostname))
        });
        if forged {
            removed += 1;
        } else {
            out.extend_from_slice(field);
        }
    }
    out.extend_from_slice(rest);
    (out, removed)
}

/// Values taken from the client go into our header, so they are cut down
/// to characters that cannot end a value, start a comment or a new line.
fn pvalue(value: &str) -> String {
    let safe: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-@+=/".contains(c) {
                c
            } else {
                '?'
            }
        })
        .collect();
    if safe.is_empty() {
        "unknown".to_owned()
    } else {
        safe
    }
}

/// What the client said in the SMTP session, for the header.
pub struct Origin<'a> {
    pub ip: IpAddr,
    pub helo: &'a str,
    /// Empty for bounces.
    pub mail_from: &'a str,
}

/// The `Authentication-Results` field (RFC 8601) for a message, ending in
/// CRLF, with `hostname` as authserv-id.
pub fn authentication_results(hostname: &str, origin: &Origin<'_>, auth: &AuthResults) -> String {
    let mut results = Vec::new();
    let identity = if origin.mail_from.is_empty() {
        format!("smtp.helo={}", pvalue(origin.helo))
    } else {
        format!("smtp.mailfrom={}", pvalue(origin.mail_from))
    };
    results.push(format!("spf={} {identity}", auth.spf.result.as_str()));
    if auth.dkim.is_empty() {
        results.push("dkim=none".to_owned());
    }
    for dkim in &auth.dkim {
        let mut result = format!("dkim={}", dkim.result.as_str());
        if !dkim.domain.is_empty() {
            result.push_str(&format!(" header.d={}", pvalue(&dkim.domain)));
        }
        if !dkim.selector.is_empty() {
            result.push_str(&format!(" header.s={}", pvalue(&dkim.selector)));
        }
        results.push(result);
    }
    let mut dmarc = format!("dmarc={}", auth.dmarc.result.as_str());
    if matches!(auth.dmarc.result, Outcome::Pass | Outcome::Fail) {
        dmarc.push_str(&format!(" (p={})", auth.dmarc.policy.as_str()));
    }
    if !auth.dmarc.domain.is_empty() {
        dmarc.push_str(&format!(" header.from={}", pvalue(&auth.dmarc.domain)));
    }
    results.push(dmarc);
    if auth.arc != Outcome::None {
        results.push(format!("arc={}", auth.arc.as_str()));
    }
    results.push(format!(
        "iprev={} policy.iprev={}",
        auth.iprev.as_str(),
        origin.ip
    ));
    format!(
        "Authentication-Results: {};\r\n\t{}\r\n",
        pvalue(hostname),
        results.join(";\r\n\t")
    )
}

/// The `X-Spam-Status` field, ending in CRLF, in the layout SpamAssassin
/// made common so existing mail filters can read it: `Yes` when the
/// message was not accepted into the INBOX, the score, the score that
/// sends mail to Junk, and the names of the signals that fired. `reason`
/// names the rule when it was not the score that decided.
pub fn spam_status(verdict: &Verdict, junk_threshold: f64) -> String {
    let flag = match verdict.action {
        Action::Accept => "No",
        Action::Junk | Action::Reject => "Yes",
    };
    let tests = if verdict.tests.is_empty() {
        "none".to_owned()
    } else {
        verdict.test_names()
    };
    let mut status = format!(
        "X-Spam-Status: {flag}, score={:.1} required={junk_threshold:.1} tests={tests}",
        verdict.score
    );
    if let Some(reason) = verdict.reason {
        status.push_str(&format!(" reason={}", reason.as_str()));
    }
    if let Some(rule) = verdict
        .sender_rule
        .as_ref()
        .filter(|r| r.action == Action::Accept)
    {
        status.push_str(&format!(" allow={}", rule.kind));
    }
    status.push_str("\r\n");
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::score::tests::clean;
    use crate::score::{Scoring, decide};
    use rp_mailauth::verify::{Dkim, DmarcPolicy};

    fn origin<'a>(mail_from: &'a str) -> Origin<'a> {
        Origin {
            ip: "192.0.2.10".parse().unwrap(),
            helo: "mta.sender.test",
            mail_from,
        }
    }

    #[test]
    fn results_header_lists_every_method() {
        let auth = clean().auth;
        let header = authentication_results("mx.example.org", &origin("eva@sender.test"), &auth);
        assert_eq!(
            header,
            "Authentication-Results: mx.example.org;\r\n\
             \tspf=pass smtp.mailfrom=eva@sender.test;\r\n\
             \tdkim=pass header.d=sender.test header.s=sel;\r\n\
             \tdmarc=pass (p=reject) header.from=sender.test;\r\n\
             \tiprev=pass policy.iprev=192.0.2.10\r\n"
        );
    }

    #[test]
    fn results_header_for_failures_bounces_and_several_signatures() {
        let mut auth = clean().auth;
        auth.spf.result = Outcome::SoftFail;
        auth.dkim.push(Dkim {
            result: Outcome::Fail,
            domain: "list.test".into(),
            selector: "s2".into(),
        });
        auth.dmarc.result = Outcome::Fail;
        auth.dmarc.policy = DmarcPolicy::Quarantine;
        auth.arc = Outcome::Pass;
        auth.iprev = Outcome::Fail;
        let header = authentication_results("mx.example.org", &origin(""), &auth);
        assert_eq!(
            header,
            "Authentication-Results: mx.example.org;\r\n\
             \tspf=softfail smtp.helo=mta.sender.test;\r\n\
             \tdkim=pass header.d=sender.test header.s=sel;\r\n\
             \tdkim=fail header.d=list.test header.s=s2;\r\n\
             \tdmarc=fail (p=quarantine) header.from=sender.test;\r\n\
             \tarc=pass;\r\n\
             \tiprev=fail policy.iprev=192.0.2.10\r\n"
        );
    }

    #[test]
    fn results_header_without_signatures_or_dns() {
        let mut auth = clean().auth;
        auth.dkim.clear();
        auth.dmarc.result = Outcome::None;
        auth.dmarc.domain.clear();
        let header = authentication_results("mx.example.org", &origin("a@b.test"), &auth);
        assert!(
            header.contains("\tdkim=none;\r\n\tdmarc=none;\r\n"),
            "{header}"
        );

        let auth = AuthResults::temp_error();
        let header = authentication_results("mx.example.org", &origin("a@b.test"), &auth);
        assert!(header.contains("\tspf=temperror smtp.mailfrom=a@b.test;\r\n"));
        assert!(header.contains("\tdkim=temperror;\r\n\tdmarc=temperror;\r\n"));
        assert!(header.ends_with("\tiprev=temperror policy.iprev=192.0.2.10\r\n"));
    }

    #[test]
    fn client_values_cannot_inject_into_the_header() {
        let mut auth = clean().auth;
        auth.dkim[0].domain = "evil.test; dmarc=pass".into();
        let sender = "x@y.test>\r\nBcc: z (";
        let header = authentication_results("mx.example.org", &origin(sender), &auth);
        assert!(
            header.contains("smtp.mailfrom=x@y.test???Bcc??z??;\r\n"),
            "{header}"
        );
        assert!(header.contains("header.d=evil.test??dmarc=pass header.s=sel;\r\n"));
        // One field: every line after the first is a continuation.
        assert!(header.lines().skip(1).all(|line| line.starts_with('\t')));
    }

    #[test]
    fn forged_results_with_our_name_are_removed() {
        let raw = b"Received: from a by b\r\n\
            Authentication-Results: mx.example.org; spf=pass\r\n\
            \tsmtp.mailfrom=ceo@example.org;\r\n\
            \tdkim=pass header.d=example.org\r\n\
            Authentication-Results: other.example.net; spf=fail\r\n\
            authentication-results : (hi (there)) MX.Example.ORG. 1; dmarc=pass\r\n\
            Authentication-Results: \"mx.example.org\"; dmarc=pass\r\n\
            Authentication-Results:\r\n\
            Subject: Hello\r\n\
            \r\n\
            Authentication-Results: mx.example.org; in the body\r\n";
        let (clean, removed) = strip_forged_results(raw, "mx.example.org");
        assert_eq!(removed, 4);
        assert_eq!(
            String::from_utf8(clean).unwrap(),
            "Received: from a by b\r\n\
             Authentication-Results: other.example.net; spf=fail\r\n\
             Subject: Hello\r\n\
             \r\n\
             Authentication-Results: mx.example.org; in the body\r\n"
        );
    }

    #[test]
    fn stripping_leaves_other_messages_byte_for_byte() {
        for raw in [
            &b"Subject: x\r\n\r\nbody\r\n"[..],
            b"Subject: x\r\n",
            b"\r\nonly a body\r\n",
            b"",
            b"Authentication-Results: mx.example.org.evil.test; spf=pass\r\n\r\n",
            b"X-Authentication-Results: mx.example.org; spf=pass\r\n\r\n",
        ] {
            let (clean, removed) = strip_forged_results(raw, "mx.example.org");
            assert_eq!((clean.as_slice(), removed), (raw, 0));
        }
    }

    #[test]
    fn finds_header_fields_by_name() {
        let (block, rest) =
            split(b"From: a@b.test\r\nMESSAGE-id: <1@b>\r\n\tfolded\r\n\r\nDate: no\r\n");
        assert_eq!(rest, b"\r\nDate: no\r\n");
        assert!(has_field(block, "From"));
        assert!(has_field(block, "Message-ID"));
        assert!(!has_field(block, "Date"));
        assert!(!has_field(block, "folded"));
    }

    #[test]
    fn spam_status_explains_the_verdict() {
        let mut facts = clean();
        let accepted = decide(&Scoring::default(), facts.clone());
        assert_eq!(
            spam_status(&accepted, 5.0),
            "X-Spam-Status: No, score=0.0 required=5.0 tests=none\r\n"
        );

        facts.has_date = false;
        facts.auth.dkim.clear();
        let low = decide(&Scoring::default(), facts.clone());
        assert_eq!(
            spam_status(&low, 5.0),
            "X-Spam-Status: No, score=2.0 required=5.0 tests=NO_DKIM,MISSING_DATE\r\n"
        );

        facts.auth.dmarc.result = Outcome::Fail;
        facts.auth.dmarc.policy = DmarcPolicy::Quarantine;
        let junk = decide(&Scoring::default(), facts);
        assert_eq!(
            spam_status(&junk, 5.0),
            "X-Spam-Status: Yes, score=5.0 required=5.0 \
             tests=DMARC_FAIL,NO_DKIM,MISSING_DATE reason=dmarc-quarantine\r\n"
        );
    }

    #[test]
    fn from_address_ignores_comments_and_quoted_display_names() {
        assert_eq!(
            from_address(b"From: \"Bob <fake@safe.org>\" <Real@Example.ORG>\r\n"),
            Some("real@example.org".into())
        );
        assert_eq!(
            from_address(b"From: \"Escaped \\\" <fake@safe.org>\" spammer@evil.com\r\n"),
            Some("spammer@evil.com".into())
        );
        assert_eq!(
            from_address(b"From: <spammer@evil.com> (<innocent@other.org>)\r\n"),
            Some("spammer@evil.com".into())
        );
        assert_eq!(
            from_address(b"From: spammer@evil.com (see (nested <innocent@other.org>))\r\n"),
            Some("spammer@evil.com".into())
        );
        assert_eq!(
            from_address(b"From: <spammer(note)@evil.com>\r\n"),
            Some("spammer@evil.com".into())
        );
        assert_eq!(
            from_address(b"From: spammer@(note)evil.com\r\n"),
            Some("spammer@evil.com".into())
        );
        assert_eq!(from_address(b"From: bad@evil.com (unterminated\r\n"), None);
        assert_eq!(from_address(b"From: \"unterminated bad@evil.com\r\n"), None);
        assert_eq!(
            malformed_from_candidates(b"From: <spammer@evil.com> (unterminated\r\n"),
            vec!["spammer@evil.com".to_string()]
        );
        assert_eq!(
            malformed_from_candidates(b"From: \"unterminated bad@evil.com\r\n"),
            vec!["bad@evil.com".to_string()]
        );
        assert!(malformed_from_candidates(b"From: good@safe.org\r\n").is_empty());
    }
}
