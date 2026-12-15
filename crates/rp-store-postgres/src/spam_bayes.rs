//! The SQL behind [`rp_store::BayesStore`] (docs/spam-engine.md 9). Lane B.

use crate::PostgresStore;
use async_trait::async_trait;

#[async_trait]
impl rp_store::BayesStore for PostgresStore {}
