//! The header fields the engine adds, and the removal of the ones that
//! claim to be ours (docs/spam-engine.md 6, "Header fields", rule 12).

use crate::decide::Decision;
use crate::score::ContentScore;
use crate::settings::Headers;

/// Whether a field name is one that only we may write.
fn ours(name: &[u8]) -> bool {
    let name = String::from_utf8_lossy(name).trim().to_ascii_lowercase();
    name.starts_with("x-spam-") || name.starts_with("x-rspamd-") || name == "x-spam"
}

/// Removes incoming `X-Spam-*` and `X-Rspamd-*` fields from the header;
/// the body is never touched. Returns the message and how many fields were
/// removed. Call after DKIM verification.
pub fn strip_incoming(raw: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(raw.len());
    let mut removed = 0;
    let mut dropping = false;
    let mut at = 0;
    while at < raw.len() {
        let end = raw[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(raw.len(), |p| at + p + 1);
        let line = &raw[at..end];
        if line == b"\r\n" || line == b"\n" {
            out.extend_from_slice(&raw[at..]);
            return (out, removed);
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if !dropping {
                out.extend_from_slice(line);
            }
        } else {
            let name = line.split(|&b| b == b':').next().unwrap_or_default();
            dropping = line.contains(&b':') && ours(name);
            if dropping {
                removed += 1;
            } else {
                out.extend_from_slice(line);
            }
        }
        at = end;
    }
    (out, removed)
}

/// Keeps a header value on one line, printable ASCII.
fn safe(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// The `X-Spam-*` fields for one recipient's decision, each ending in
/// CRLF, `X-Spam-Status` folded at 78 columns. `auth_tests` are the names
/// of the inbound filter's signals.
pub fn render(
    decision: &Decision,
    content: Option<&ContentScore>,
    auth_tests: &[&str],
    settings: &Headers,
) -> String {
    let mut out = String::new();
    let spam = decision.disposition.is_spam();
    let mut tests: Vec<String> = auth_tests.iter().map(|t| safe(t)).collect();
    if let Some(content) = content {
        tests.extend(content.counted().map(|s| safe(&s.rule)));
    }
    if settings.status {
        let tests = if tests.is_empty() {
            "none".to_owned()
        } else {
            tests.join(",")
        };
        let mut status = format!(
            "X-Spam-Status: {}, score={:.1} required={:.1} tests={tests}",
            if spam { "Yes" } else { "No" },
            decision.total,
            decision.policy.junk_threshold,
        );
        if decision.reason != "none" {
            status.push_str(&format!(" reason={}", decision.reason));
        }
        out.push_str(&fold(&status));
    }
    if settings.score {
        out.push_str(&format!("X-Spam-Score: {:.1}\r\n", decision.total));
    }
    if settings.flag && spam {
        out.push_str("X-Spam-Flag: YES\r\n");
    }
    if settings.report
        && let Some(content) = content
    {
        let parts: Vec<String> = content
            .counted()
            .map(|s| format!("{}={:.2}", safe(&s.rule), s.score))
            .collect();
        if !parts.is_empty() {
            out.push_str(&fold(&format!("X-Spam-Report: {}", parts.join(" "))));
        }
    }
    out
}

/// Folds a field at commas or spaces so no line passes 78 characters.
fn fold(field: &str) -> String {
    let mut out = String::new();
    let mut line = 0;
    for (i, piece) in field.split_inclusive([',', ' ']).enumerate() {
        if i > 0 && line + piece.len() > 76 {
            out.push_str("\r\n\t");
            line = 1;
        }
        out.push_str(piece);
        line += piece.len();
    }
    out.push_str("\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Category;
    use crate::decide::{Disposition, Policy};
    use crate::score::Signal;

    #[test]
    fn our_fields_are_removed_with_their_continuations() {
        let raw = b"Received: x\r\nX-Spam-Status: No,\r\n\tscore=-100\r\nx-spam-flag: NO\r\nX-Rspamd-Score: -5\r\nX-Spam: no\r\nX-Spamming: keep\r\nSubject: s\r\n\r\nX-Spam-Flag: body stays\r\n";
        let (out, removed) = strip_incoming(raw);
        assert_eq!(removed, 4);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Received: x\r\nX-Spamming: keep\r\nSubject: s\r\n\r\nX-Spam-Flag: body stays\r\n"
        );
    }

    #[test]
    fn fields_say_what_was_decided() {
        let decision = Decision {
            disposition: Disposition::Junk,
            reason: "score",
            auth_score: 1.0,
            content_score: 5.5,
            total: 6.5,
            policy: Policy {
                junk_threshold: 5.0,
                reject_threshold: 12.0,
                quarantine_threshold: None,
                content_reject: false,
            },
        };
        let content = ContentScore {
            score: 5.5,
            signals: vec![Signal {
                rule: "URL_LOOKALIKE".into(),
                analyzer: "urls",
                category: Category::Phishing,
                score: 3.0,
                explanation: "x".into(),
                evidence: vec![],
                duration_ms: 0.1,
                suppressed: None,
            }],
            ..ContentScore::default()
        };
        let all = Headers {
            report: true,
            ..Headers::default()
        };
        let text = render(&decision, Some(&content), &["NO_DKIM"], &all);
        let unfolded = text.replace("\r\n\t", "");
        assert!(unfolded.starts_with("X-Spam-Status: Yes, score=6.5 required=5.0 tests=NO_DKIM,URL_LOOKALIKE reason=score\r\n"), "{text}");
        for field in [
            "X-Spam-Score: 6.5\r\n",
            "X-Spam-Flag: YES\r\n",
            "X-Spam-Report: URL_LOOKALIKE=3.00\r\n",
        ] {
            assert!(text.contains(field), "{text}");
        }
        let none = Headers {
            status: false,
            score: false,
            flag: false,
            report: false,
            strip_incoming: true,
        };
        assert_eq!(render(&decision, Some(&content), &[], &none), "");
    }

    #[test]
    fn long_fields_fold() {
        let long = format!(
            "X-Spam-Status: No, tests={}",
            vec!["SOME_LONG_RULE_NAME"; 20].join(",")
        );
        let folded = fold(&long);
        assert!(folded.lines().all(|l| l.len() <= 78), "{folded}");
        assert_eq!(folded.replace("\r\n\t", ""), format!("{long}\r\n"));
    }
}
