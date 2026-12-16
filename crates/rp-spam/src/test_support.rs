//! Helpers for the analyzers' unit tests.

use crate::engine::{Envelope, Input, Output, Purpose, Recipient};
use crate::message::MessageView;
use crate::settings::Settings;
use rp_antispam::AuthResults;
use std::sync::Arc;

/// The server's own domain in tests.
pub(crate) const LOCAL: &str = "rustpost.test";

/// An input for `raw` (LF line ends become CRLF), unauthenticated, with
/// the default settings.
pub(crate) fn input(raw: &str) -> Input {
    input_with(raw, None, Settings::default())
}

pub(crate) fn input_with(raw: &str, authenticated: Option<&str>, settings: Settings) -> Input {
    let raw = raw.replace("\r\n", "\n").replace('\n', "\r\n").into_bytes();
    let view = MessageView::parse(&raw, &settings.limits);
    Input {
        view: Arc::new(view),
        raw: Arc::new(raw),
        envelope: Envelope {
            recipients: vec![Recipient {
                address: format!("ana@{LOCAL}"),
                domain: LOCAL.into(),
                ..Recipient::default()
            }],
            ..Envelope::default()
        },
        auth: AuthResults::temp_error(),
        authenticated_domain: authenticated.map(str::to_owned),
        settings: Arc::new(settings),
        revision: 1,
        local_domains: Arc::new(vec![LOCAL.into()]),
        purpose: Purpose::Test,
    }
}

/// The rule ids of an output, in order.
pub(crate) fn rules(output: &Output) -> Vec<&str> {
    output.hits.iter().map(|h| h.rule.as_ref()).collect()
}
