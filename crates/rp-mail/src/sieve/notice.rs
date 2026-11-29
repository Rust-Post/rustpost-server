//! The messages filters send or store: redirected copies, automatic
//! replies, refusal notices (DSN for `ereject`, MDN for `reject`) and the
//! error notice in the user's INBOX.

use super::plan::{PlannedReply, Reject};
use rp_mime::{Body, Mailbox, Message};

/// Keeps a value on one line in printable ASCII, so it cannot add fields.
fn field(value: &str) -> String {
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

fn crlf(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut previous = '\0';
    for c in text.chars() {
        if c == '\n' && previous != '\r' {
            out.push('\r');
        }
        if previous == '\r' && c != '\n' {
            out.push('\n');
        }
        out.push(c);
        previous = c;
    }
    if previous == '\r' {
        out.push('\n');
    }
    out
}

/// The top-level header block of `raw`, without the blank line.
fn header_of(raw: &[u8]) -> &[u8] {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 2)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| i + 1))
        .unwrap_or(raw.len());
    &raw[..end]
}

/// The copy a redirect sends (docs/sieve.md 3.5): the stored bytes minus
/// our leading `Return-Path`, with `Delivered-To` and a `Received` field
/// on top. Nothing else changes, so the sender's DKIM signature holds.
pub(crate) fn redirect_copy(
    raw: &[u8],
    rcpt: &str,
    hostname: &str,
    targets: &[String],
    now: i64,
) -> Vec<u8> {
    let mut body = raw;
    if body.len() >= 12 && body[..12].eq_ignore_ascii_case(b"return-path:") {
        let end = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .map_or(body.len(), |i| i + 2);
        body = &body[end..];
        // Its continuation lines go with it.
        while matches!(body.first(), Some(b' ' | b'\t')) {
            let end = body
                .windows(2)
                .position(|w| w == b"\r\n")
                .map_or(body.len(), |i| i + 2);
            body = &body[end..];
        }
    }
    let target = match targets {
        [one] => field(one),
        _ => "multiple recipients".to_owned(),
    };
    let mut out = format!(
        "Delivered-To: {}\r\nReceived: by {} (RustPost filter)\r\n\tfor <{target}>; {}\r\n",
        field(rcpt),
        field(hostname),
        rp_mime::date_rfc5322(now),
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// An automatic reply (RFC 5230 §5, RFC 3834 §3).
pub(crate) fn reply_message(
    reply: &PlannedReply,
    hostname: &str,
    unique: &str,
    now: i64,
) -> Vec<u8> {
    let text = if reply.mime {
        String::new()
    } else {
        reply.body.clone()
    };
    let message = Message {
        from: vec![Mailbox {
            name: Some(reply.from_name.clone()).filter(|n| !n.is_empty()),
            email: reply.from.clone(),
        }],
        sender: None,
        to: vec![Mailbox {
            name: None,
            email: reply.to.clone(),
        }],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: Some(reply.subject.clone()),
        date: rp_mime::date_rfc5322(now),
        message_id: format!("{unique}@{}", field(hostname)),
        in_reply_to: reply.in_reply_to.iter().cloned().collect(),
        references: reply.references.clone(),
        body: Body::Text { html: false, text },
        boundary_seed: unique.to_owned(),
    };
    let built = rp_mime::build(&message);
    let mut out = b"Auto-Submitted: auto-replied\r\n".to_vec();
    if reply.mime {
        // The entity is used as given, after our header fields.
        let marker = b"MIME-Version: 1.0\r\n";
        let cut = built
            .windows(marker.len())
            .position(|w| w == marker)
            .unwrap_or(built.len());
        out.extend_from_slice(&built[..cut]);
        out.extend_from_slice(marker);
        out.extend_from_slice(crlf(&reply.body).as_bytes());
    } else {
        out.extend_from_slice(&built);
    }
    out
}

/// The notice a refusing recipient's sender gets when other recipients
/// accepted (docs/sieve.md 3.7): a DSN for `ereject`, an MDN for `reject`.
pub(crate) fn refusal_notice(
    reject: &Reject,
    original: &[u8],
    sender: &str,
    rcpt: &str,
    hostname: &str,
    unique: &str,
    now: i64,
) -> Vec<u8> {
    let boundary = format!("=_rustpost_{unique}");
    let mta = field(hostname);
    let date = rp_mime::date_rfc5322(now);
    let reason = reject.smtp_text();
    let (subject, report_type, human) = if reject.extended {
        (
            "Undelivered Mail Returned to Sender",
            "delivery-status",
            format!(
                "Your message was not delivered to <{}>: the recipient's mail filter \
                 refused it.\r\n\r\nReason: {reason}\r\n",
                field(rcpt)
            ),
        )
    } else {
        (
            "Message refused by the recipient",
            "disposition-notification",
            format!(
                "Your message to <{}> was refused by the recipient's mail filter and \
                 deleted unread.\r\n\r\nReason: {reason}\r\n",
                field(rcpt)
            ),
        )
    };
    let mut out = format!(
        "From: Mail Delivery System <MAILER-DAEMON@{mta}>\r\n\
         To: <{to}>\r\n\
         Subject: {subject}\r\n\
         Date: {date}\r\n\
         Message-ID: <{unique}@{mta}>\r\n\
         Auto-Submitted: auto-replied\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type={report_type};\r\n\
         \tboundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=us-ascii\r\n\
         Content-Transfer-Encoding: 7bit\r\n\
         \r\n\
         {human}\r\n\
         --{boundary}\r\n",
        to = field(sender),
        unique = field(unique),
    );
    if reject.extended {
        out.push_str(&format!(
            "Content-Type: message/delivery-status\r\n\r\n\
             Reporting-MTA: dns; {mta}\r\n\
             Arrival-Date: {date}\r\n\
             \r\n\
             Final-Recipient: rfc822; {rcpt}\r\n\
             Action: failed\r\n\
             Status: 5.7.1\r\n\
             Diagnostic-Code: smtp; 550 5.7.1 {reason}\r\n",
            rcpt = field(rcpt),
        ));
    } else {
        // RFC 5429 §2.2 and RFC 8098.
        out.push_str(&format!(
            "Content-Type: message/disposition-notification\r\n\r\n\
             Reporting-UA: {mta}; RustPost\r\n\
             Final-Recipient: rfc822; {rcpt}\r\n\
             Disposition: automatic-action/MDN-sent-automatically; deleted\r\n",
            rcpt = field(rcpt),
        ));
    }
    out.push_str(&format!(
        "\r\n--{boundary}\r\nContent-Type: text/rfc822-headers\r\n\r\n"
    ));
    let mut raw = out.into_bytes();
    raw.extend_from_slice(header_of(original));
    if !raw.ends_with(b"\r\n") {
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    raw
}

/// The notice stored in the INBOX when the active script failed
/// (docs/sieve.md 3.8). English until `rp-i18n`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn error_notice(
    to: &str,
    domain: &str,
    script: &str,
    error: &str,
    affected: u64,
    junk: bool,
    unique: &str,
    now: i64,
) -> Vec<u8> {
    let kept = if junk { "Junk" } else { "Inbox" };
    let text = format!(
        "Your mail filter \"{script}\" stopped with an error while sorting a message:\r\n\
         \r\n    {error}\r\n\r\n\
         It has failed on {affected} message(s) since the script was last changed. \
         Those messages were kept in your {kept}, and nothing else the script asked \
         for was done for them.\r\n\r\n\
         Open Settings, then Rules, to see the script and correct it. You get at most \
         one of these notices a day.\r\n"
    );
    let message = Message {
        from: vec![Mailbox {
            name: Some("Mail filter".into()),
            email: format!("postmaster@{domain}"),
        }],
        sender: None,
        to: vec![Mailbox {
            name: None,
            email: to.to_owned(),
        }],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: Some("Your mail filter failed".into()),
        date: rp_mime::date_rfc5322(now),
        message_id: format!("{unique}@{domain}"),
        in_reply_to: Vec::new(),
        references: Vec::new(),
        body: Body::Text { html: false, text },
        boundary_seed: unique.to_owned(),
    };
    let mut out = b"Auto-Submitted: auto-generated\r\n".to_vec();
    out.extend_from_slice(&rp_mime::build(&message));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sieve::plan::ReplySource;

    #[test]
    fn redirect_copy_drops_our_return_path_only() {
        let raw = b"Return-Path: <eva@remote.test>\r\nDKIM-Signature: v=1;\r\n b=x\r\nSubject: Hi\r\n\r\nBody\r\n";
        let copy = redirect_copy(
            raw,
            "ana@example.org",
            "mx.example.org",
            &["bo@else.test".into()],
            0,
        );
        let copy = String::from_utf8(copy).unwrap();
        assert!(copy.starts_with("Delivered-To: ana@example.org\r\nReceived: by mx.example.org (RustPost filter)\r\n\tfor <bo@else.test>; "));
        assert!(copy.ends_with("\r\nDKIM-Signature: v=1;\r\n b=x\r\nSubject: Hi\r\n\r\nBody\r\n"));
        assert!(!copy.contains("Return-Path"));
    }

    fn reply(mime: bool, body: &str) -> PlannedReply {
        PlannedReply {
            source: ReplySource::Script,
            to: "eva@remote.test".into(),
            from: "ana@example.org".into(),
            from_name: "Ana".into(),
            subject: "Auto: Caf\u{e9}".into(),
            body: body.into(),
            mime,
            in_reply_to: Some("1@remote.test".into()),
            references: vec!["1@remote.test".into()],
            tracking_key: "k".into(),
            interval_seconds: 86_400,
        }
    }

    #[test]
    fn replies_follow_rfc_3834() {
        let text = String::from_utf8(reply_message(
            &reply(false, "Away"),
            "mx.example.org",
            "u1",
            0,
        ))
        .unwrap();
        assert!(
            text.starts_with("Auto-Submitted: auto-replied\r\n"),
            "{text}"
        );
        assert!(text.contains("In-Reply-To: <1@remote.test>\r\n"));
        assert!(text.contains("Subject: =?utf-8?"), "{text}");
        assert!(text.contains("Message-ID: <u1@mx.example.org>"));
        let mime = reply(true, "Content-Type: text/plain\n\nHello\n");
        let text = String::from_utf8(reply_message(&mime, "mx", "u2", 0)).unwrap();
        assert!(
            text.ends_with("MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nHello\r\n"),
            "{text}"
        );
        assert_eq!(text.matches("MIME-Version").count(), 1);
    }

    #[test]
    fn refusal_notices_are_reports() {
        let original = b"From: eva@remote.test\r\nSubject: Hi\r\n\r\nsecret\r\n";
        let ereject = Reject {
            reason: "no thanks\r\nBcc: x".into(),
            extended: true,
        };
        let dsn = String::from_utf8(refusal_notice(
            &ereject,
            original,
            "eva@remote.test",
            "ana@example.org",
            "mx",
            "u",
            0,
        ))
        .unwrap();
        assert!(dsn.contains("report-type=delivery-status"));
        assert!(dsn.contains("Status: 5.7.1\r\n"));
        assert!(dsn.contains("Reason: no thanks Bcc: x\r\n"));
        assert!(!dsn.contains("secret"));
        let reject = Reject {
            reason: "go away".into(),
            extended: false,
        };
        let mdn = String::from_utf8(refusal_notice(
            &reject,
            original,
            "eva@remote.test",
            "ana@example.org",
            "mx",
            "u",
            0,
        ))
        .unwrap();
        assert!(mdn.contains("Disposition: automatic-action/MDN-sent-automatically; deleted\r\n"));
    }

    #[test]
    fn error_notice_says_what_failed() {
        let text = String::from_utf8(error_notice(
            "ana@example.org",
            "example.org",
            "rules",
            "line 4, column 9: budget",
            3,
            false,
            "u",
            0,
        ))
        .unwrap();
        assert!(text.starts_with("Auto-Submitted: auto-generated\r\n"));
        assert!(text.contains("From: Mail filter <postmaster@example.org>"));
        assert!(text.contains("Subject: Your mail filter failed"));
        assert!(text.contains("line 4, column 9: budget"));
    }
}
