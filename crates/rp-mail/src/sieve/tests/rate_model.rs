//! Model test of `RateCharge`'s rules (crate::outbound) on the two paths
//! that queue a message: a submission and a filter's redirect. A seeded
//! outside world delays the blob store, the queue's write (which may fail)
//! and the submission observer, and the caller goes away after a random
//! time, so the future is dropped before, during or after the write. After
//! every step: the rate given back means no row, a row means the rate
//! taken; a drop before the write gives it back, a failed write keeps it.

use super::*;
use crate::RateLimiter;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

/// Where the blob store was when the caller went away.
const IDLE: u8 = 0;
const IN_PUT: u8 = 1;
const PUT_DONE: u8 = 2;

/// A blob store that takes its time.
struct Slow {
    inner: FsBlobStore,
    delay_ms: AtomicU8,
    phase: Arc<AtomicU8>,
}

#[async_trait::async_trait]
impl rp_blob::BlobStore for Slow {
    async fn put(
        &self,
        org: rp_core::OrgId,
        data: Arc<Vec<u8>>,
    ) -> rp_blob::Result<rp_core::BlobHash> {
        self.phase.store(IN_PUT, Ordering::SeqCst);
        let delay = self.delay_ms.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
        let hash = self.inner.put(org, data).await;
        self.phase.store(PUT_DONE, Ordering::SeqCst);
        hash
    }

    async fn get(&self, org: rp_core::OrgId, hash: &rp_core::BlobHash) -> rp_blob::Result<Vec<u8>> {
        self.inner.get(org, hash).await
    }
}

/// An observer that takes its time, after the row is written.
struct SlowObserver(Arc<AtomicU8>);

#[async_trait::async_trait]
impl crate::SubmitObserver for SlowObserver {
    async fn submitted(&self, _: &Account, _: Vec<crate::SentRecipient>) {
        let delay = self.0.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Debug)]
struct Step {
    redirect: bool,
    /// The account's rate is already used up.
    spent: bool,
    blob_ms: u8,
    write_ms: u8,
    fail: bool,
    observer_ms: u8,
    cancel_ms: u64,
}

const STEPS: usize = 32;

#[tokio::test(flavor = "multi_thread")]
async fn the_rate_follows_the_queue_whenever_the_caller_goes_away() {
    let seed = std::env::var("RATE_MODEL_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
                | 1
        });
    let mut rng = Rng(seed);
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    store
        .execute_sql(
            "CREATE TABLE model_ctl (sleep float8 NOT NULL, fail bool NOT NULL); \
             INSERT INTO model_ctl VALUES (0, false); \
             CREATE FUNCTION model_queue() RETURNS trigger LANGUAGE plpgsql AS $$ \
             DECLARE c model_ctl; BEGIN \
             SELECT * INTO c FROM model_ctl; PERFORM pg_sleep(c.sleep); \
             IF c.fail THEN RAISE EXCEPTION 'injected failure'; END IF; \
             RETURN NEW; END $$; \
             CREATE TRIGGER model_queue BEFORE INSERT ON queue_message \
             FOR EACH ROW EXECUTE FUNCTION model_queue();",
        )
        .await;
    let phase = Arc::new(AtomicU8::new(IDLE));
    let blobs = Arc::new(Slow {
        inner: FsBlobStore::new(dir.path().join("blobs")),
        delay_ms: AtomicU8::new(0),
        phase: phase.clone(),
    });
    let observer_ms = Arc::new(AtomicU8::new(0));
    let limiter = Arc::new(crate::MemoryRateLimiter::new(1, Duration::from_secs(3600)));
    let policy = crate::OutboundPolicy {
        limiter: limiter.clone(),
        ..crate::OutboundPolicy::default()
    };
    let mail = Mail::new(store.clone(), blobs.clone())
        .with_outbound_policy(policy)
        .with_submit_observer(Arc::new(SlowObserver(observer_ms.clone())));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();

    let mut trace: Vec<String> = Vec::new();
    let mut accounts: Vec<Account> = Vec::new();
    let mut queued = Rows::default();
    let fail = |trace: &[String], why: String| -> ! {
        panic!(
            "seed {seed} (RATE_MODEL_SEED={seed}): {why}\ntrace:\n{}",
            trace.join("\n")
        )
    };
    // The rate given back: it can be taken again (and is put back).
    let given_back = |account: &Account| {
        let key = account.id.to_string();
        let free = limiter.try_acquire(&key, 1);
        if free {
            limiter.refund(&key, 1);
        }
        free
    };
    for step in 0..STEPS {
        let s = Step {
            redirect: rng.below(2) == 0,
            spent: rng.below(5) == 0,
            blob_ms: [0, 20, 40][rng.below(3) as usize],
            write_ms: [0, 20, 40][rng.below(3) as usize],
            fail: rng.below(3) == 0,
            observer_ms: [0, 20, 40][rng.below(3) as usize],
            // Mostly while the work runs; sometimes never.
            cancel_ms: if rng.below(4) == 0 {
                10_000
            } else {
                rng.below(250)
            },
        };
        let account = mail
            .create_user(
                org,
                &format!("u{step}@example.org"),
                "U",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        if s.redirect {
            activate(&mail, &account, "redirect \"bo@else.test\";\r\n").await;
        }
        store
            .execute_sql(&format!(
                "UPDATE model_ctl SET sleep = {}, fail = {}",
                f64::from(s.write_ms) / 1000.0,
                s.fail
            ))
            .await;
        blobs.delay_ms.store(s.blob_ms, Ordering::SeqCst);
        observer_ms.store(s.observer_ms, Ordering::SeqCst);
        phase.store(IDLE, Ordering::SeqCst);
        if s.spent {
            assert!(limiter.try_acquire(&account.id.to_string(), 1));
        }

        let cancel = Duration::from_millis(s.cancel_ms);
        let rcpt = format!("u{step}@example.org");
        let outcome: std::result::Result<std::result::Result<(), String>, _> = if s.redirect {
            tokio::time::timeout(cancel, async {
                mail.deliver_inbound(&account, &inbound(TO_ANA, "eva@remote.test", &rcpt))
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
        } else {
            let envelope = crate::SubmitEnvelope {
                mail_from: rcpt.clone(),
                rcpt_to: vec!["eva@remote.test".into()],
            };
            let raw = Arc::new(TO_ANA.to_vec());
            tokio::time::timeout(cancel, async {
                mail.submit(&account, envelope, raw)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
        };
        let at_drop = phase.load(Ordering::SeqCst);
        // A write the caller left keeps running at the server: look once it
        // has finished, whichever way.
        tokio::time::sleep(Duration::from_millis(u64::from(s.write_ms) + 150)).await;
        let rows = queued.of(&mail, &account).await;
        let back = given_back(&account);
        trace.push(format!(
            "{step}: {s:?} -> {outcome:?}, blob phase at drop {at_drop}, rows {rows}, given back {back}"
        ));
        if s.spent {
            // Refused by the rate (a redirect is kept with a note): nothing
            // queued, and nothing given back that was not taken.
            if rows > 0 || back {
                fail(
                    &trace,
                    format!("step {step}: past the rate, rows {rows}, given back {back}"),
                );
            }
            accounts.push(account);
            continue;
        }
        if back && rows > 0 {
            fail(
                &trace,
                format!("step {step}: a queued message's rate was given back"),
            );
        }
        if rows == 0 && !back && outcome.as_ref().is_err() && at_drop != PUT_DONE {
            fail(
                &trace,
                format!("step {step}: dropped before the write, the rate stays taken"),
            );
        }
        match &outcome {
            Ok(Ok(())) if s.redirect => {
                // A redirect may also be kept with a note; then nothing
                // queued and the rate is back.
                if rows == 0 && !back {
                    fail(&trace, format!("step {step}: nothing queued, rate taken"));
                }
            }
            Ok(Ok(())) => {
                if rows == 0 || back {
                    fail(
                        &trace,
                        format!("step {step}: sent, but rows {rows}, given back {back}"),
                    );
                }
            }
            Ok(Err(e)) if s.fail && e.contains("injected") => {
                // The write was sent and failed: it might have committed.
                if back {
                    fail(
                        &trace,
                        format!("step {step}: a failed write gave the rate back"),
                    );
                }
            }
            Ok(Err(e)) => fail(&trace, format!("step {step}: unexpected error {e}")),
            Err(_) => {}
        }
        accounts.push(account);
    }
    // Looked at again at the end: a write that committed late still finds
    // its rate taken.
    for (step, account) in accounts.iter().enumerate() {
        if queued.of(&mail, account).await > 0 && given_back(account) {
            fail(
                &trace,
                format!("at the end, step {step}: a queued message's rate was given back"),
            );
        }
    }
}

/// Queued recipients per account, read by leasing every due one: a lease
/// hides a row from the next read, so every row read is remembered.
#[derive(Default)]
struct Rows(std::collections::HashMap<rp_core::AccountId, usize>);

impl Rows {
    async fn of(&mut self, mail: &Mail, account: &Account) -> usize {
        let far = 4_000_000_000;
        let leased = mail
            .claim_deliveries("model", far, far * 2, 10_000)
            .await
            .unwrap();
        for rcpt in leased {
            let message = mail
                .queued_message(&rcpt.message_id)
                .await
                .unwrap()
                .unwrap();
            *self.0.entry(message.account_id).or_default() += 1;
        }
        self.0.get(&account.id).copied().unwrap_or(0)
    }
}
