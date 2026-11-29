//! Compiled scripts, per node (docs/sieve.md 2.7). The key carries the
//! script's modseq, so a change on any node makes a new key and a stale
//! entry is never used; it only ages out.

use rp_core::{AccountId, Seq};
use rp_sieve::Compiled;
use rp_store::sieve::ScriptId;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Entries kept; the least recently used goes first.
const CAPACITY: usize = 1000;

type Key = (AccountId, ScriptId, Seq);

#[derive(Default)]
pub(crate) struct Cache {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<Key, (Arc<Compiled>, u64)>,
    clock: u64,
}

impl Cache {
    pub fn new() -> Self {
        Self::default()
    }

    /// The compiled script, compiling it with `compile` on a miss. A
    /// script that does not compile is not cached.
    pub fn get_or_compile<E>(
        &self,
        key: Key,
        compile: impl FnOnce() -> Result<Compiled, E>,
    ) -> Result<Arc<Compiled>, E> {
        if let Ok(mut inner) = self.inner.lock() {
            inner.clock += 1;
            let now = inner.clock;
            if let Some((compiled, used)) = inner.entries.get_mut(&key) {
                *used = now;
                return Ok(compiled.clone());
            }
        }
        let compiled = Arc::new(compile()?);
        if let Ok(mut inner) = self.inner.lock() {
            if inner.entries.len() >= CAPACITY
                && let Some(oldest) = inner
                    .entries
                    .iter()
                    .min_by_key(|(_, (_, used))| *used)
                    .map(|(key, _)| *key)
            {
                inner.entries.remove(&oldest);
            }
            let now = inner.clock;
            inner.entries.insert(key, (compiled.clone(), now));
        }
        Ok(compiled)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.inner.lock().map(|i| i.entries.len()).unwrap_or(0)
    }
}
