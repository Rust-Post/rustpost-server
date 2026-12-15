//! The SQL behind [`rp_store::ReputationStore`] (docs/spam-engine.md 9). Lane C.

use crate::PostgresStore;
use async_trait::async_trait;

#[async_trait]
impl rp_store::ReputationStore for PostgresStore {}
