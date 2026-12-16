//! Content analysis for inbound mail (docs/spam-engine.md).
//!
//! The inbound filter of `rp-antispam` verifies who sent a message; this
//! crate looks at what the message says and how it is built. It runs
//! independent [`SpamAnalyzer`]s over one shared, bounded
//! [`MessageView`], weighs what they find into a content score
//! ([`score`]), and decides per recipient ([`decide`]). It does no
//! database I/O itself: analyzers that need stored statistics reach them
//! through traits implemented in `rp-mail`.

pub mod catalog;
pub mod decide;
pub mod engine;
pub mod feedback;
pub mod headers;
pub mod heuristics;
pub mod html;
pub mod lexicon;
pub mod links;
pub mod message;
pub mod metrics;
pub mod score;
pub mod settings;
#[cfg(test)]
mod test_support;
pub mod unicode;
pub mod url;
pub mod url_lists;

pub use catalog::{Category, RULES, RuleDef};
pub use decide::{Decision, Disposition, DomainPolicy, Policy, Sensitivity, UserPreference};
pub use engine::{
    Analysis, Engine, Envelope, Failure, Hit, Input, Kind, Output, Purpose, Recipient, Report,
    Request, SpamAnalyzer, Status,
};
pub use feedback::{Label, Source, Trained, TrainingListener};
pub use heuristics::heuristics;
pub use links::urls;
pub use message::MessageView;
pub use metrics::Metrics;
pub use score::{ContentScore, Plan, Side, Signal};
pub use settings::{Mode, Settings};
pub use url_lists::url_lists;
