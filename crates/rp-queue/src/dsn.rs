//! Delivery status notifications (RFC 3464) in a `multipart/report`
//! (RFC 6522). The human-readable part is English for now; localized text
//! comes with the server-side i18n catalogs.

use crate::outcome::Outcome;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The recipients failed for good.
    Failure,
    /// Still trying; the sender should know it is taking long.
    Delay,
}

pub struct Recipient<'a> {
    pub address: &'a str,
    pub outcome: &'a Outcome,
}

pub struct Report<'a> {
    /// Our host name, for `Reporting-MTA` and the From address.
    pub reporting_mta: &'a str,
    /// The original envelope sender, who receives the report. Never empty:
    /// a null sender gets no DSN (RFC 5321, section 4.5.5).
    pub to: &'a str,
    pub kind: Kind,
    pub arrival: i64,
    pub now: i64,
    /// For delays: when we give up.
    pub retry_until: Option<i64>,
    pub recipients: Vec<Recipient<'a>>,
    /// The original message; only its header goes back.
    pub original: &'a [u8],
    /// A unique token for the boundary and Message-ID.
    pub unique: &'a str,
}

fn date(seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|t| t.format(&Rfc2822).ok())
        .unwrap_or_else(|| "Thu, 01 Jan 1970 00:00:00 +0000".into())
}

/// Report fields come from remote servers and addresses; keep them on one
/// line and in ASCII so they cannot add fields or break the encoding.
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

/// The header block of `raw`, without the blank line that ends it.
fn header_of(raw: &[u8]) -> &[u8] {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 2)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| i + 1))
        .unwrap_or(raw.len());
    &raw[..end]
}

impl Report<'_> {
    pub fn build(&self) -> Vec<u8> {
        let boundary = format!("=_rustpost_{}", self.unique);
        let subject = match self.kind {
            Kind::Failure => "Undelivered Mail Returned to Sender",
            Kind::Delay => "Delayed Mail (still being retried)",
        };
        let mut out = String::new();
        out.push_str(&format!(
            "From: Mail Delivery System <MAILER-DAEMON@{mta}>\r\n\
             To: <{to}>\r\n\
             Subject: {subject}\r\n\
             Date: {date}\r\n\
             Message-ID: <{unique}@{mta}>\r\n\
             Auto-Submitted: auto-replied\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/report; report-type=delivery-status;\r\n\
             \tboundary=\"{boundary}\"\r\n\
             \r\n\
             This is a MIME-encapsulated delivery status notification.\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: text/plain; charset=us-ascii\r\n\
             Content-Transfer-Encoding: 7bit\r\n\
             \r\n",
            mta = field(self.reporting_mta),
            to = field(self.to),
            date = date(self.now),
            unique = field(self.unique),
        ));
        out.push_str(&format!(
            "This is the mail system at {}.\r\n\r\n",
            field(self.reporting_mta)
        ));
        match self.kind {
            Kind::Failure => out.push_str(
                "Your message could not be delivered to one or more recipients.\r\n\
                 It will not be retried. The reasons are below.\r\n\r\n",
            ),
            Kind::Delay => {
                out.push_str(
                    "Your message has not been delivered to one or more recipients yet.\r\n\
                     There is nothing you need to do: delivery is being retried",
                );
                if let Some(until) = self.retry_until {
                    out.push_str(&format!(" until {}", date(until)));
                }
                out.push_str(
                    ".\r\nYou will get another notice only if delivery finally fails.\r\n\r\n",
                );
            }
        }
        for rcpt in &self.recipients {
            out.push_str(&format!(
                "<{}>: {}\r\n",
                field(rcpt.address),
                field(&rcpt.outcome.detail)
            ));
        }

        out.push_str(&format!(
            "\r\n--{boundary}\r\n\
             Content-Type: message/delivery-status\r\n\
             \r\n\
             Reporting-MTA: dns; {}\r\n\
             Arrival-Date: {}\r\n",
            field(self.reporting_mta),
            date(self.arrival)
        ));
        let action = match self.kind {
            Kind::Failure => "failed",
            Kind::Delay => "delayed",
        };
        for rcpt in &self.recipients {
            let outcome = rcpt.outcome;
            out.push_str(&format!(
                "\r\nFinal-Recipient: rfc822; {}\r\nAction: {action}\r\nStatus: {}\r\n",
                field(rcpt.address),
                field(&outcome.status),
            ));
            if let Some(mta) = &outcome.remote_mta {
                out.push_str(&format!("Remote-MTA: dns; {}\r\n", field(mta)));
            }
            let kind = if outcome.smtp { "smtp" } else { "x-local" };
            out.push_str(&format!(
                "Diagnostic-Code: {kind}; {}\r\nLast-Attempt-Date: {}\r\n",
                field(&outcome.detail),
                date(self.now)
            ));
            if let (Kind::Delay, Some(until)) = (self.kind, self.retry_until) {
                out.push_str(&format!("Will-Retry-Until: {}\r\n", date(until)));
            }
        }

        out.push_str(&format!(
            "\r\n--{boundary}\r\nContent-Type: text/rfc822-headers\r\n\r\n"
        ));
        let mut raw = out.into_bytes();
        raw.extend_from_slice(header_of(self.original));
        if !raw.ends_with(b"\r\n") {
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        raw
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outcome::Outcome;

    const ORIGINAL: &[u8] = b"From: ana@example.org\r\nSubject: Hola\r\n\r\nsecret body\r\n";

    fn report<'a>(kind: Kind, recipients: Vec<Recipient<'a>>) -> Report<'a> {
        Report {
            reporting_mta: "mail.example.org",
            to: "ana@example.org",
            kind,
            arrival: 1_795_737_600,
            now: 1_795_741_200,
            retry_until: Some(1_796_169_600),
            recipients,
            original: ORIGINAL,
            unique: "abc123",
        }
    }

    #[test]
    fn failure_report_has_the_rfc3464_parts() {
        let rejected = Outcome {
            remote_mta: Some("mx.remote.test".into()),
            smtp: true,
            detail: "550 5.1.1 <eva@remote.test>: no such user\r\nBcc: injected".into(),
            ..Outcome::permanent("5.1.1", "unused")
        };
        let raw = report(
            Kind::Failure,
            vec![Recipient {
                address: "eva@remote.test",
                outcome: &rejected,
            }],
        )
        .build();
        let text = String::from_utf8(raw).unwrap();
        assert!(text.contains(
            "Content-Type: multipart/report; report-type=delivery-status;\r\n\
             \tboundary=\"=_rustpost_abc123\""
        ));
        assert!(text.starts_with("From: Mail Delivery System <MAILER-DAEMON@mail.example.org>"));
        assert!(text.contains("To: <ana@example.org>\r\n"));
        assert!(text.contains("Auto-Submitted: auto-replied\r\n"));
        assert!(text.contains("Content-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mail.example.org\r\nArrival-Date: Fri, 27 Nov 2026 00:00:00 +0000\r\n"));
        assert!(text.contains("\r\nFinal-Recipient: rfc822; eva@remote.test\r\nAction: failed\r\nStatus: 5.1.1\r\nRemote-MTA: dns; mx.remote.test\r\n"));
        // The remote text cannot inject a line.
        assert!(text.contains(
            "Diagnostic-Code: smtp; 550 5.1.1 <eva@remote.test>: no such user??Bcc: injected\r\n"
        ));
        assert!(!text.contains("\r\nBcc:"));
        assert!(text.contains("Content-Type: text/rfc822-headers\r\n\r\nFrom: ana@example.org\r\nSubject: Hola\r\n\r\n--=_rustpost_abc123--\r\n"));
        assert!(!text.contains("secret body"));
        assert!(!text.contains("Will-Retry-Until"));

        assert_eq!(text.matches("\r\n--=_rustpost_abc123\r\n").count(), 3);
    }

    #[test]
    fn delay_report_says_when_we_give_up() {
        let deferred = Outcome::temporary("4.4.1", "connection refused");
        let raw = report(
            Kind::Delay,
            vec![Recipient {
                address: "eva@remote.test",
                outcome: &deferred,
            }],
        )
        .build();
        let text = String::from_utf8(raw).unwrap();
        assert!(text.contains("Subject: Delayed Mail (still being retried)\r\n"));
        assert!(text.contains("Action: delayed\r\nStatus: 4.4.1\r\n"));
        assert!(text.contains("Diagnostic-Code: x-local; 451 4.4.1 connection refused\r\n"));
        assert!(text.contains("Will-Retry-Until: Wed, 02 Dec 2026 00:00:00 +0000\r\n"));
        assert!(!text.contains("Remote-MTA"));
    }
}
