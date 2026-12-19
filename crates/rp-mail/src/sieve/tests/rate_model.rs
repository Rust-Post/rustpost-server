//! Model test of `RateCharge`'s rules (crate::outbound) on the two paths
//! that queue a message: a submission and a filter's redirect (with or
//! without an automatic reply queued after it). A seeded outside world
//! delays the attachment scan, the blob store (whose puts may fail), the
//! queue's write (which may fail) and the submission observer, and the
//! caller goes away after a random time: the future is dropped during the
//! scan, a blob put, the reply's queueing, the write or after it. After
//! every step: the rate given back means no row, a row means the rate
//! taken; a submission's rate is kept once its scan started and given back
//! before; a redirect's is given back by any drop or failure before its
//! transaction; a known failure before the write gives it back, a failed
//! write keeps it.

use super::*;
use crate::RateLimiter;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

/// Where the blob store was when the caller went away.
const IDLE: u8 = 0;
const IN_PUT: u8 = 1;
const PUT_DONE: u8 = 2;

/// A blob store that takes its time, and fails the `fail_put`th put of a
/// step (counted in `puts`; 0 fails none).
struct Slow {
    inner: FsBlobStore,
    delay_ms: AtomicU8,
    phase: Arc<AtomicU8>,
    puts: AtomicU8,
    fail_put: AtomicU8,
}

#[async_trait::async_trait]
impl rp_blob::BlobStore for Slow {
    async fn put(
        &self,
        org: rp_core::OrgId,
        data: Arc<Vec<u8>>,
    ) -> rp_blob::Result<rp_core::BlobHash> {
        self.phase.store(IN_PUT, Ordering::SeqCst);
        let n = self.puts.fetch_add(1, Ordering::SeqCst) + 1;
        let delay = self.delay_ms.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
        if n == self.fail_put.load(Ordering::SeqCst) {
            self.phase.store(PUT_DONE, Ordering::SeqCst);
            return Err(rp_blob::BlobError::Backend("injected blob failure".into()));
        }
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
    /// The script also answers with an automatic reply, queued after the
    /// redirect is built.
    reply: bool,
    /// Time taken before the scan (signing, reading the policy).
    prepare_ms: u8,
    /// A redirect's delivery is local mail meeting the quota (docs/quota.md
    /// 1, rule 5): 1, no room at all (refused before anything is built);
    /// 2, room for one copy of the two it files (refused by the store's
    /// transaction, after the redirect's write was sent); 3, no room, and
    /// the redirect alone (it stores nothing, and passes; past the rate,
    /// its fallback copy is refused before its bytes are written).
    quota: u8,
    scan_ms: u8,
    fail_put: u8,
    /// The account's rate is already used up.
    spent: bool,
    blob_ms: u8,
    write_ms: u8,
    fail: bool,
    observer_ms: u8,
    cancel_ms: u64,
}

const STEPS: usize = 64;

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
        puts: AtomicU8::new(0),
        fail_put: AtomicU8::new(0),
    });
    // The scan: noted when it is handed to its thread (in the poll that
    // holds the charge) and when it starts there, and slow on purpose.
    let dispatched = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scanned = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scanning = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scan_ms = Arc::new(AtomicU8::new(0));
    let hook = {
        let (scanned, scanning, scan_ms) = (scanned.clone(), scanning.clone(), scan_ms.clone());
        Arc::new(move || {
            scanned.store(true, Ordering::SeqCst);
            scanning.store(true, Ordering::SeqCst);
            let ms = scan_ms.load(Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(u64::from(ms)));
            scanning.store(false, Ordering::SeqCst);
        })
    };
    let prepare_ms = Arc::new(AtomicU8::new(0));
    // Set while a message is being prepared (before its scan); a drop
    // there leaves it set.
    let preparing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observer_ms = Arc::new(AtomicU8::new(0));
    let limiter = Arc::new(crate::MemoryRateLimiter::new(1, Duration::from_secs(3600)));
    let policy = crate::OutboundPolicy {
        limiter: limiter.clone(),
        ..crate::OutboundPolicy::default()
    };
    let mail = Mail::new(store.clone(), blobs.clone())
        .with_outbound_policy(policy)
        .with_submit_observer(Arc::new(SlowObserver(observer_ms.clone())))
        .with_scan_hook(hook)
        .with_prepare_hook({
            let (prepare_ms, preparing) = (prepare_ms.clone(), preparing.clone());
            Arc::new(move || {
                let ms = prepare_ms.load(Ordering::SeqCst);
                let preparing = preparing.clone();
                Box::pin(async move {
                    preparing.store(true, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(u64::from(ms))).await;
                    preparing.store(false, Ordering::SeqCst);
                })
            })
        })
        .with_dispatch_hook({
            let dispatched = dispatched.clone();
            Arc::new(move || dispatched.store(true, Ordering::SeqCst))
        });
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
            reply: rng.below(3) != 0,
            prepare_ms: [0, 30, 60][rng.below(3) as usize],
            quota: [0, 0, 1, 2, 3][rng.below(5) as usize],
            scan_ms: [0, 30, 60][rng.below(3) as usize],
            // Often a put fails: in a delivery the first is the redirect's,
            // the second the message's (once the redirect is asked), the
            // third an automatic reply's; in a submission, the first.
            fail_put: if rng.below(2) == 0 {
                1 + rng.below(3) as u8
            } else {
                0
            },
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
            let mut script = String::from(
                "require [\"vacation\", \"copy\", \"fileinto\", \"imap4flags\", \"mailbox\"];\r\n",
            );
            if s.quota == 1 || s.quota == 2 {
                // A copy kept, and with room for one only, a second one.
                script.push_str("redirect :copy \"bo@else.test\";\r\nkeep;\r\n");
                script.push_str("fileinto :create :flags \"\\\\Seen\" \"Kept\";\r\n");
            } else {
                script.push_str("redirect \"bo@else.test\";\r\n");
            }
            if s.reply {
                script.push_str("vacation :addresses [\"ana@example.org\"] \"away\";\r\n");
            }
            activate(&mail, &account, &script).await;
            if s.quota > 0 {
                let used = mail.quota(account.id).await.unwrap().used;
                let size = TO_ANA.len() as u64;
                let room = if s.quota == 2 { size + size / 2 } else { 0 };
                let update = crate::admin::UserUpdate {
                    quota_bytes: Some(Some(used + room)),
                    ..Default::default()
                };
                mail.update_user(None, account.id, update).await.unwrap();
            }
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
        blobs.puts.store(0, Ordering::SeqCst);
        blobs.fail_put.store(s.fail_put, Ordering::SeqCst);
        scanned.store(false, Ordering::SeqCst);
        dispatched.store(false, Ordering::SeqCst);
        scan_ms.store(s.scan_ms, Ordering::SeqCst);
        prepare_ms.store(s.prepare_ms, Ordering::SeqCst);
        preparing.store(false, Ordering::SeqCst);
        if s.spent {
            assert!(limiter.try_acquire(&account.id.to_string(), 1));
        }

        let cancel = Duration::from_millis(s.cancel_ms);
        let rcpt = format!("u{step}@example.org");
        let outcome: std::result::Result<std::result::Result<(), String>, _> = if s.redirect {
            tokio::time::timeout(cancel, async {
                let source = if s.quota > 0 {
                    InboundSource::Local
                } else {
                    InboundSource::Smtp
                };
                let mail_in = Inbound {
                    source,
                    ..inbound(TO_ANA, "eva@remote.test", &rcpt)
                };
                mail.deliver_inbound(&account, &mail_in)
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
        let scan_started = scanned.load(Ordering::SeqCst);
        let scan_dispatched = dispatched.load(Ordering::SeqCst);
        let in_scan = scanning.load(Ordering::SeqCst);
        let in_prepare = preparing.load(Ordering::SeqCst);
        // A scan the caller left runs to its end; let it, before the next
        // step resets what it notes.
        tokio::time::sleep(Duration::from_millis(u64::from(s.scan_ms))).await;
        // A write the caller left keeps running at the server: look once it
        // has finished, whichever way.
        tokio::time::sleep(Duration::from_millis(u64::from(s.write_ms) + 150)).await;
        let rows = queued.of(&mail, &account).await;
        let back = given_back(&account);
        trace.push(format!(
            "{step}: {s:?} -> {outcome:?}, blob phase at drop {at_drop}, \
             scan dispatched {scan_dispatched}, started {scan_started}, in a scan {in_scan}, \
             rows {rows}, given back {back}"
        ));
        let blob_failed = matches!(&outcome, Ok(Err(e)) if e.contains("injected blob"));
        if s.spent {
            // Refused by the rate (a redirect is kept with a note): nothing
            // queued, and nothing given back that was not taken.
            if rows > 0 || back {
                fail(
                    &trace,
                    format!("step {step}: past the rate, rows {rows}, given back {back}"),
                );
            }
            // Past the rate with no room, the redirect's fallback copy is
            // refused for room before any bytes are written (docs/quota.md
            // 1, rule 3).
            let puts = blobs.puts.load(Ordering::SeqCst);
            if s.redirect
                && s.quota == 3
                && outcome.is_ok()
                && (puts > 0 || !matches!(&outcome, Ok(Err(e)) if e.contains("OverQuota")))
            {
                fail(
                    &trace,
                    format!("step {step}: a fallback without room, puts {puts}, {outcome:?}"),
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
        let dropped = outcome.is_err();
        if rows == 0 && blob_failed && !back {
            // A known failure before the write: nothing was written.
            fail(&trace, format!("step {step}: a blob failure kept the rate"));
        }
        if s.redirect {
            // A redirect takes the rate after its scan, and gives it back
            // when dropped before its transaction: during any blob put or
            // scan (its own, the reply's), or before them.
            if rows == 0 && dropped && (at_drop != PUT_DONE || in_scan || in_prepare) && !back {
                fail(
                    &trace,
                    format!("step {step}: a redirect dropped before its transaction kept the rate"),
                );
            }
        } else if dropped && rows == 0 {
            // A submission's rate pays for its scan: given back only when
            // dropped before the scan was handed to its thread (whether or
            // not the thread has started it).
            if back == scan_dispatched {
                fail(
                    &trace,
                    format!(
                        "step {step}: dropped with the scan dispatched {scan_dispatched}, \
                         given back {back}"
                    ),
                );
            }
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
            Ok(Err(_)) if blob_failed => {}
            Ok(Err(e)) if s.quota > 0 && e.contains("OverQuota") => {
                // Refused for room: nothing written, the redirect's rate
                // is back (RateCharge rule 3).
                if rows > 0 || !back {
                    fail(
                        &trace,
                        format!("step {step}: refused for room, rows {rows}, given back {back}"),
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

/// Queued recipients per account of the messages that take the rate (an
/// automatic reply, sent with a null sender, takes none), read by leasing
/// every due one: a lease hides a row from the next read, so every row
/// read is remembered.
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
            if !message.mail_from.is_empty() {
                *self.0.entry(message.account_id).or_default() += 1;
            }
        }
        self.0.get(&account.id).copied().unwrap_or(0)
    }
}
