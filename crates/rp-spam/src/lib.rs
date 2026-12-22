//! Content analysis for inbound mail (docs/spam-engine.md).
//!
//! The inbound filter of `rp-antispam` verifies who sent a message; this
//! crate looks at what the message says and how it is built. It runs
//! independent [`SpamAnalyzer`]s over one shared, bounded
//! [`MessageView`], weighs what they find into a content score
//! ([`score`]), and decides per recipient ([`decide`]). It does no
//! database I/O itself: analyzers that need stored statistics reach them
//! through traits implemented in `rp-mail`.

pub mod bayes;
pub mod breaker;
pub mod buffer;
pub mod campaign;
pub mod catalog;
pub mod classify;
pub mod dataset;
pub mod decide;
pub mod engine;
pub mod evaluate;
pub mod features;
pub mod feedback;
pub mod headers;
pub mod heuristics;
pub mod html;
pub mod lexicon;
pub mod links;
pub mod message;
pub mod metrics;
pub mod ml;
pub mod remote;
pub mod reputation;
pub mod rspamd;
pub mod score;
pub mod settings;
pub mod simhash;
#[cfg(test)]
mod test_support;
pub mod tokenize;
pub mod unicode;
pub mod url;
pub mod url_feeds;
pub mod url_lists;

pub use catalog::{Category, RULES, RuleDef};
pub use decide::{Decision, Disposition, DomainPolicy, Policy, Sensitivity, UserPreference};
pub use engine::{
    Analysis, BoxFuture, Engine, Envelope, Failure, Hit, Input, Kind, Output, Purpose, Recipient,
    Report, Request, SpamAnalyzer, Status,
};
pub use evaluate::{Evaluation, RecipientResult, evaluate};
pub use feedback::{Given, Label, Source, Trained, TrainingListener, Untaken};
pub use heuristics::heuristics;
pub use links::urls;
pub use message::MessageView;
pub use metrics::Metrics;
pub use score::{ContentScore, Plan, Side, Signal};
pub use settings::{Mode, Settings};
pub use url_feeds::url_feeds;
pub use url_lists::url_lists;

/// The analyzers that need nothing but the message: no database, no
/// network. What the evaluation tool and the console's offline checks run.
pub fn offline_analyzers() -> Vec<std::sync::Arc<dyn SpamAnalyzer>> {
    vec![heuristics(), urls()]
}
