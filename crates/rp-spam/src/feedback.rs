//! Training events (docs/spam-engine.md 8). The feedback worker in
//! `rp-mail` decides that a message is to be learned as spam or ham and
//! tells every [`TrainingListener`]: the Bayesian classifier, the campaign
//! and reputation counters, the model corpus, Rspamd. Listeners do not
//! know about each other.

use crate::engine::BoxFuture;
use crate::message::MessageView;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Label {
    Spam,
    Ham,
}

impl Label {
    pub fn as_str(self) -> &'static str {
        match self {
            Label::Spam => "spam",
            Label::Ham => "ham",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "spam" => Some(Label::Spam),
            "ham" => Some(Label::Ham),
            _ => None,
        }
    }

    pub fn other(self) -> Self {
        match self {
            Label::Spam => Label::Ham,
            Label::Ham => Label::Spam,
        }
    }
}

/// Who asked for the training (docs/spam-engine.md rule 5, 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// A user moved the message into or out of Junk (IMAP, JMAP, webmail).
    User,
    /// An administrator trained from a mailbox or the console.
    Admin,
    /// An administrator imported EML or MBOX files.
    Import,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::User => "user",
            Source::Admin => "admin",
            Source::Import => "import",
        }
    }

    /// Administrator training may reach shared scopes; user feedback only
    /// when the settings allow it.
    pub fn is_admin(self) -> bool {
        self != Source::User
    }
}

/// One message to learn.
pub struct Trained<'a> {
    pub view: &'a MessageView,
    /// The message as stored.
    pub raw: &'a [u8],
    pub label: Label,
    /// The label this message was learned with before, for a correction.
    pub previous: Option<Label>,
    pub source: Source,
    /// The account whose action it was; `None` for imported files.
    pub account: Option<&'a str>,
    /// That account's organization and domain.
    pub org: Option<&'a str>,
    pub domain: Option<&'a str>,
    /// When the label was given: the user's action for feedback (an event
    /// told again later still carries it), the training's time for
    /// administrators and imports. A learner that keeps one label per
    /// message replaces it only with one given later in [`Given`]'s
    /// order, so a late retelling never undoes a newer action
    /// (docs/spam-engine.md 8, queue rule 10).
    pub given: Given,
}

/// When a label was given, totally ordered the way the feedback queue
/// orders its rows (by their UUIDv7 ids): `order` compares first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Given {
    /// The order key: the row's UUIDv7 as a number (Unix milliseconds in
    /// the top 48 bits, then the version and the UUID's counter and random
    /// bits), so two labels compare exactly as their rows do, even within
    /// one millisecond. Stored as 16 bytes, big-endian ([`Given::key`]),
    /// which compare the same way.
    pub order: u128,
    /// Unix seconds, for expiry and display.
    pub at: i64,
}

impl Given {
    /// A label given at `at` (Unix seconds), with nothing finer known: it
    /// orders before every label of a later second, after every earlier.
    pub fn secs(at: i64) -> Self {
        Self {
            order: (u128::from(at.max(0) as u64) * 1000) << 80,
            at,
        }
    }

    /// A label given now (administrator training, imports).
    pub fn now() -> Self {
        let id = uuid::Uuid::now_v7();
        Self {
            order: id.as_u128(),
            at: (id.as_u128() >> 80) as i64 / 1000,
        }
    }

    /// The label of a feedback row: from its UUIDv7 id, so it orders as
    /// the queue does; a row whose id is no UUIDv7 (a test's counter)
    /// orders by `created_at`, then by the number in its id.
    pub fn of_row(id: &str, created_at: i64) -> Self {
        match uuid::Uuid::parse_str(id) {
            Ok(uuid) if uuid.get_version_num() == 7 => Self {
                order: uuid.as_u128(),
                at: created_at,
            },
            _ => Self {
                order: Self::secs(created_at).order | u128::from(id.parse::<u64>().unwrap_or(0)),
                at: created_at,
            },
        }
    }

    /// The order key as stored: 16 bytes, big-endian.
    pub fn key(&self) -> [u8; 16] {
        self.order.to_be_bytes()
    }
}

/// Why a listener did not take an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Untaken {
    /// Not yet: something the event needs is still on its way (a
    /// delivery record in another node's write buffer). A fact about this
    /// event, not about the listener: the queue tells it again later, and
    /// spends no try and backs the listener off nowhere for it.
    NotYet(String),
    /// The listener failed.
    Failed(String),
}

impl std::fmt::Display for Untaken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotYet(why) => write!(f, "not yet: {why}"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

impl From<String> for Untaken {
    fn from(error: String) -> Self {
        Self::Failed(error)
    }
}

/// Something that learns from training events.
pub trait TrainingListener: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    /// Learns one message. Must be idempotent for the same message and
    /// label: the worker may repeat an event after a crash or a failure.
    /// Events may also arrive out of order (one told again late): a
    /// learner that keeps one label per message keeps the one with the
    /// latest [`Given`].
    fn trained<'a>(&'a self, event: &'a Trained<'a>) -> BoxFuture<'a, Result<(), Untaken>>;
}

#[cfg(test)]
mod tests {
    use super::Given;

    #[test]
    fn labels_order_as_their_rows_do() {
        // Row ids as Mail::spam_feedback makes them: UUIDv7, simple form.
        let ids: Vec<String> = (0..2000)
            .map(|_| uuid::Uuid::now_v7().simple().to_string())
            .collect();
        // The second of the first id: every label is given in or after it.
        let now = Given::now().at - 1;
        let given: Vec<Given> = ids.iter().map(|id| Given::of_row(id, now)).collect();
        for (a, b) in ids.windows(2).zip(given.windows(2)) {
            assert!(a[0] < a[1]);
            assert!(b[0] < b[1], "{} {}: {:?} {:?}", a[0], a[1], b[0], b[1]);
        }
        assert!(given.iter().all(|g| g.at == now));
        // Within one second, the later row wins, not the later arrival.
        let first = Given::of_row(&ids[0], now);
        let last = Given::of_row(&ids[1999], now);
        assert!(first < last && Given::secs(now) <= first);
        // Ids that are no UUIDv7: by second, then by the number.
        assert!(Given::of_row("00000002", 10) < Given::of_row("00000003", 10));
        assert!(Given::of_row("00000009", 10) < Given::of_row("00000001", 11));
        assert!(Given::now() > Given::secs(1_700_000_000));
        assert_eq!(Given::secs(5).key().len(), 16);
        assert!(Given::secs(5).key() < Given::secs(6).key());
        assert!(Given::of_row(&ids[0], now).key() < Given::of_row(&ids[1], now).key());
    }
}
