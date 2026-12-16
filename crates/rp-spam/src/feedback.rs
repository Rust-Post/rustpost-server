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
    /// When the label was given, Unix seconds: the user's action for
    /// feedback (an event told again later still carries it), the
    /// training's time for administrators and imports. A learner that
    /// keeps one label per message replaces it only with one given at the
    /// same time or later, so a late retelling never undoes a newer
    /// action (docs/spam-engine.md 8, queue rule 6).
    pub given_at: i64,
}

/// Something that learns from training events.
pub trait TrainingListener: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    /// Learns one message. Must be idempotent for the same message and
    /// label: the worker may repeat an event after a crash or a failure.
    /// Events may also arrive out of order (one told again late): a
    /// learner that keeps one label per message keeps the one with the
    /// latest `given_at`.
    fn trained<'a>(&'a self, event: &'a Trained<'a>) -> BoxFuture<'a, Result<(), String>>;
}
