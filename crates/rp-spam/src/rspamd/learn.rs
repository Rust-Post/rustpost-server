//! Rspamd learns from the same explicit feedback as the native
//! classifiers (docs/spam-engine.md 8), when `rspamd.learn` is on and the
//! mode uses Rspamd.
//!
//! 1. Nothing is sent unless both hold, read from the settings in effect
//!    when the event is handled.
//! 2. Rspamd's "already learned" (HTTP 208, or Rspamd 3's 404 saying so)
//!    is a success: the worker may repeat an event.
//! 3. Errors come back as `Err` for the worker to log; they name the host,
//!    never the message.
//! 4. Console tests (`Purpose::Test`) never produce training events, so
//!    they never reach Rspamd's learning.

use super::{Client, Learned};
use crate::engine::BoxFuture;
use crate::feedback::{Trained, TrainingListener};
use crate::metrics::Metrics;
use crate::settings::Settings;
use std::sync::Arc;

type CurrentSettings = dyn Fn() -> Arc<Settings> + Send + Sync;

pub struct RspamdLearner {
    client: Arc<Client>,
    metrics: Arc<Metrics>,
    settings: Box<CurrentSettings>,
}

impl RspamdLearner {
    /// `settings` returns the settings in effect, such as
    /// `move || engine.settings().0`.
    pub fn new(
        client: Arc<Client>,
        metrics: Arc<Metrics>,
        settings: impl Fn() -> Arc<Settings> + Send + Sync + 'static,
    ) -> Self {
        Self {
            client,
            metrics,
            settings: Box::new(settings),
        }
    }
}

impl TrainingListener for RspamdLearner {
    fn name(&self) -> &'static str {
        "rspamd"
    }

    fn trained<'a>(
        &'a self,
        event: &'a Trained<'a>,
    ) -> BoxFuture<'a, Result<(), crate::feedback::Untaken>> {
        Box::pin(async move {
            let settings = (self.settings)();
            if !settings.mode.uses_rspamd() || !settings.rspamd.learn {
                return Ok(());
            }
            match self
                .client
                .learn(&settings.rspamd, event.raw, event.label)
                .await
            {
                Ok(Learned::Done) => {
                    self.metrics.training("rspamd", 1);
                    Ok(())
                }
                Ok(Learned::Already) => Ok(()),
                Err(error) => Err(error.to_string().into()),
            }
        })
    }
}
