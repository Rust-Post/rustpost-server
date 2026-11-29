//! The message trace behind the tracking center: one record per message
//! with its recipients and a timeline of events. The store keeps event
//! details and the filter verdict as opaque JSON; `rp-mail` gives them
//! their shape.

use rp_core::OrgId;

pub const TRACE_INBOUND: &str = "inbound";
pub const TRACE_OUTBOUND: &str = "outbound";

/// Trace and recipient states.
pub const TRACE_DELIVERED: &str = "delivered";
pub const TRACE_JUNK: &str = "junk";
pub const TRACE_REJECTED: &str = "rejected";
pub const TRACE_DEFERRED: &str = "deferred";
pub const TRACE_QUEUED: &str = "queued";
pub const TRACE_BOUNCED: &str = "bounced";
/// Every recipient's filter discarded or refused the message after it
/// was accepted (docs/sieve.md 3.9).
pub const TRACE_DISCARDED: &str = "discarded";

/// The state of an outbound trace, from the states of its recipients:
/// waiting for a retry beats not tried yet, which beats a final failure,
/// which beats success.
pub fn outbound_status<'a>(recipients: impl IntoIterator<Item = &'a str>) -> &'static str {
    let mut rank = 0;
    for status in recipients {
        rank = rank.max(match status {
            TRACE_DEFERRED => 3,
            TRACE_QUEUED => 2,
            TRACE_BOUNCED => 1,
            _ => 0,
        });
    }
    [TRACE_DELIVERED, TRACE_BOUNCED, TRACE_QUEUED, TRACE_DEFERRED][rank]
}

/// One envelope recipient of a traced message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceRcpt {
    /// Lowercase.
    pub rcpt: String,
    pub status: String,
    /// The last SMTP reply about this recipient.
    pub reply: Option<String>,
    pub next_attempt_at: Option<i64>,
}

/// One line of a trace's timeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEvent {
    pub at: i64,
    pub kind: String,
    /// Empty for events about the whole message.
    pub rcpt: String,
    /// JSON object with the fields of the kind.
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewTrace {
    /// 32 hex digits; for outbound mail, the queue id.
    pub id: String,
    pub org_id: Option<OrgId>,
    pub direction: String,
    pub at: i64,
    pub status: String,
    /// Lowercase; empty for a bounce.
    pub sender: String,
    pub size: Option<u64>,
    /// Without angle brackets.
    pub message_id: Option<String>,
    pub subject: Option<String>,
    /// `smtp` or `web`.
    pub source: String,
    pub client_ip: Option<String>,
    pub helo: Option<String>,
    pub tls: Option<bool>,
    pub account: Option<String>,
    pub spam_score: Option<f64>,
    /// JSON.
    pub verdict: Option<String>,
    pub recipients: Vec<TraceRcpt>,
    pub events: Vec<TraceEvent>,
}

/// More about a trace that exists: a recipient's new state, events, or
/// both. Unknown traces (purged, or never written) are skipped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceUpdate {
    pub trace_id: String,
    pub at: i64,
    /// The recipient's new state; the trace's own state follows from its
    /// recipients (see [`outbound_status`]).
    pub rcpt: Option<TraceRcpt>,
    pub events: Vec<TraceEvent>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum TraceWrite {
    New(Box<NewTrace>),
    Update(TraceUpdate),
}

/// A search, newest first. Filters combine with AND.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceQuery {
    /// Only traces whose sender or a recipient is in these domains.
    pub domains: Option<Vec<String>>,
    /// `from <= at < until`, Unix seconds.
    pub from: Option<i64>,
    pub until: Option<i64>,
    /// Case-insensitive substrings.
    pub sender: Option<String>,
    pub recipient: Option<String>,
    pub subject: Option<String>,
    pub direction: Option<String>,
    pub status: Option<String>,
    /// Exact, without angle brackets.
    pub message_id: Option<String>,
    /// `(at, id)` of the last trace of the previous page.
    pub after: Option<(i64, String)>,
    pub limit: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TraceSummary {
    pub id: String,
    pub direction: String,
    pub at: i64,
    pub status: String,
    pub sender: String,
    /// In envelope order.
    pub recipients: Vec<TraceRcpt>,
    pub subject: Option<String>,
    pub message_id: Option<String>,
    pub size: Option<u64>,
    pub spam_score: Option<f64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Trace {
    pub summary: TraceSummary,
    pub source: String,
    pub client_ip: Option<String>,
    pub helo: Option<String>,
    pub tls: Option<bool>,
    pub account: Option<String>,
    pub verdict: Option<String>,
    /// Oldest first.
    pub events: Vec<TraceEvent>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TracePage {
    pub items: Vec<TraceSummary>,
    /// What to pass as `after` for the next page, if there is one.
    pub next: Option<(i64, String)>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_status_follows_the_recipients() {
        assert_eq!(outbound_status([]), TRACE_DELIVERED);
        assert_eq!(outbound_status([TRACE_DELIVERED]), TRACE_DELIVERED);
        assert_eq!(
            outbound_status([TRACE_DELIVERED, TRACE_BOUNCED]),
            TRACE_BOUNCED
        );
        assert_eq!(outbound_status([TRACE_BOUNCED, TRACE_QUEUED]), TRACE_QUEUED);
        assert_eq!(
            outbound_status([TRACE_QUEUED, TRACE_DEFERRED, TRACE_BOUNCED]),
            TRACE_DEFERRED
        );
    }
}
