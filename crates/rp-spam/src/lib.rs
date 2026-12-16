//! Content analysis for inbound mail (docs/spam-engine.md).
//!
//! The inbound filter of `rp-antispam` verifies who sent a message; this
//! crate looks at what the message says and how it is built. It runs
//! independent [`SpamAnalyzer`]s over one shared, bounded
//! [`MessageView`], weighs what they find into a content score
//! ([`score`]), and decides per recipient ([`decide`]). It does no
//! database I/O itself: analyzers that need stored statistics reach them
//! through traits implemented in `rp-mail`.

pub mod breaker;
pub mod buffer;
pub mod campaign;
pub mod catalog;
pub mod dataset;
pub mod decide;
pub mod engine;
pub mod evaluate;
pub mod feedback;
pub mod headers;
pub mod html;
pub mod lexicon;
pub mod message;
pub mod metrics;
pub mod reputation;
pub mod rspamd;
pub mod score;
pub mod settings;
pub mod simhash;
pub mod url;

pub use catalog::{Category, RULES, RuleDef};
pub use decide::{Decision, Disposition, DomainPolicy, Policy, Sensitivity, UserPreference};
pub use engine::{
    Analysis, BoxFuture, Engine, Envelope, Failure, Hit, Input, Kind, Output, Purpose, Recipient,
    Report, Request, SpamAnalyzer, Status,
};
pub use evaluate::{Evaluation, RecipientResult, evaluate};
pub use feedback::{Label, Source, Trained, TrainingListener};
pub use message::MessageView;
pub use metrics::Metrics;
pub use score::{ContentScore, Plan, Side, Signal};
pub use settings::{Mode, Settings};

/// The analyzers that need nothing but the message: no database, no
/// network. What the evaluation tool and the console's offline checks run.
pub fn offline_analyzers() -> Vec<std::sync::Arc<dyn SpamAnalyzer>> {
    Vec::new()
}
