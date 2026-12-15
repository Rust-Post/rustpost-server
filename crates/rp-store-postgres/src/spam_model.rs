//! The SQL behind [`rp_store::ModelStore`] (docs/spam-engine.md 9). Lane E.

use crate::PostgresStore;
use async_trait::async_trait;

#[async_trait]
impl rp_store::ModelStore for PostgresStore {}
