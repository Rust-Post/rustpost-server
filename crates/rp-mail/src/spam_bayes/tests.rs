//! The feedback worker, training jobs, resets and the analyzer's adapter
//! against PostgreSQL and a blob store on disk.

use super::*;
use crate::Mail;
use rp_blob::FsBlobStore;
use rp_spam::Given;
use rp_spam::bayes::BayesAnalyzer;
use rp_spam::engine::{Envelope, Input, Purpose, Recipient, SpamAnalyzer};
use rp_spam::metrics::Metrics;
use rp_spam::settings::Settings;
use rp_store::Account;
use rp_store::spam::{
    FEEDBACK_DONE, FEEDBACK_GONE, FEEDBACK_LIMITED, FEEDBACK_SUPERSEDED, JOB_CANCELLED, JOB_DONE,
    JOB_FAILED,
};
use std::sync::Mutex as StdMutex;

/// Account, label, previous label, source, domain.
type Event = (Option<String>, Label, Option<Label>, Source, Option<String>);

/// Remembers every event.
#[derive(Default)]
struct Recorder(StdMutex<Vec<Event>>);

impl TrainingListener for Recorder {
    fn name(&self) -> &'static str {
        "recorder"
    }
    fn trained<'a>(
        &'a self,
        event: &'a Trained<'a>,
    ) -> BoxFuture<'a, std::result::Result<(), rp_spam::Untaken>> {
        self.0.lock().unwrap().push((
            event.account.map(str::to_owned),
            event.label,
            event.previous,
            event.source,
            event.domain.map(str::to_owned),
        ));
        Box::pin(async { Ok(()) })
    }
}

/// A password for a test account. Never used to sign in: generated, not
/// written here.
fn password() -> String {
    rp_core::AccountId::generate().to_string()
}

struct World {
    _dir: tempfile::TempDir,
    mail: Mail,
    bayes: Arc<SpamBayes>,
    engine: Arc<Engine>,
    recorder: Arc<Recorder>,
    ana: Account,
    ben: Account,
}

async fn world(settings: Settings) -> World {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    mail.enable_spam_learning();
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let other = mail.create_org("p").await.unwrap();
    mail.add_domain(other, "other.org").await.unwrap();
    let ana = mail
        .create_user(org, "ana@example.org", "Ana", password())
        .await
        .unwrap();
    let ben = mail
        .create_user(other, "ben@other.org", "Ben", password())
        .await
        .unwrap();
    let engine = Arc::new(Engine::new(
        settings,
        1,
        vec![],
        Arc::new(Metrics::default()),
    ));
    let recorder = Arc::new(Recorder::default());
    let listeners: Vec<Arc<dyn TrainingListener>> = vec![recorder.clone()];
    let bayes = SpamBayes::new(mail.clone(), engine.clone(), listeners, "node-a");
    World {
        _dir: dir,
        mail,
        bayes,
        engine,
        recorder,
        ana,
        ben,
    }
}

fn message(n: usize, spammy: bool) -> Arc<Vec<u8>> {
    let body = if spammy {
        "cheap pills casino winner claim your prize now viagra lottery"
    } else {
        "meeting agenda quarterly report lunch tomorrow project review"
    };
    Arc::new(
        format!(
            "Message-ID: <{n}-{spammy}@sender.test>\r\nFrom: someone@sender.test\r\n\
             Subject: note {n}\r\n\r\n{body} {n}\r\n"
        )
        .into_bytes(),
    )
}

fn user_scope(account: &Account) -> BayesScopeKey {
    key_of(&Scope::User(account.id.to_string()))
}

fn domain_scope(domain: &str) -> BayesScopeKey {
    key_of(&Scope::Domain(domain.into()))
}

async fn totals(w: &World, scope: &BayesScopeKey) -> (u64, u64) {
    w.mail
        .store
        .spam()
        .bayes_totals(std::slice::from_ref(scope))
        .await
        .unwrap()[0]
}

async fn rows(w: &World) -> Vec<SpamFeedbackRecord> {
    let store = &w.mail.store;
    let mut all = Vec::new();
    for row in store.spam().open_spam_feedback(1000).await.unwrap() {
        all.push(row);
    }
    all
}

async fn state(w: &World, id: &str) -> String {
    w.mail
        .store
        .spam()
        .spam_feedback_row(id)
        .await
        .unwrap()
        .unwrap()
        .state
}

#[test]
fn moves_teach_only_into_and_out_of_junk() {
    use Label::*;
    let cases = [
        (Some("inbox"), Some("junk"), Some(Spam)),
        (None, Some("junk"), Some(Spam)),
        (Some("trash"), Some("junk"), None),
        (Some("junk"), Some("inbox"), Some(Ham)),
        (Some("junk"), None, Some(Ham)),
        (Some("junk"), Some("trash"), None),
        (Some("junk"), Some("junk"), None),
        (Some("inbox"), Some("archive"), None),
    ];
    for (from, to, want) in cases {
        assert_eq!(label_for_move(from, to), want, "{from:?} -> {to:?}");
    }
}

#[test]
fn mailbox_changes_teach_like_moves() {
    use Label::*;
    let inbox = (1, Some("inbox"));
    let junk = (2, Some("junk"));
    let trash = (3, Some("trash"));
    let work = (4, None);
    type Case<'a> = (
        Vec<(i64, Option<&'a str>)>,
        Vec<(i64, Option<&'a str>)>,
        Option<Label>,
    );
    let cases: Vec<Case> = vec![
        (vec![inbox], vec![junk], Some(Spam)),
        (vec![inbox], vec![inbox, junk], Some(Spam)),
        (vec![trash], vec![junk], None),
        (vec![junk], vec![inbox], Some(Ham)),
        (vec![junk], vec![work], Some(Ham)),
        (vec![junk], vec![trash], None),
        (vec![junk, work], vec![work], None),
        (vec![inbox], vec![work], None),
        (vec![junk], vec![junk, work], None),
    ];
    for (before, after, want) in cases {
        assert_eq!(
            label_for_change(&before, &after).map(|(l, _)| l),
            want,
            "{before:?} -> {after:?}"
        );
    }
    assert_eq!(
        label_for_change(&[inbox], &[junk]).unwrap().1.as_deref(),
        Some("inbox")
    );
}

#[test]
fn reset_targets_parse() {
    assert_eq!(ResetTarget::parse("all"), Some(ResetTarget::All));
    assert_eq!(ResetTarget::parse("global"), Some(ResetTarget::Global));
    assert_eq!(
        ResetTarget::parse("domain:Example.org"),
        Some(ResetTarget::Domain("example.org".into()))
    );
    assert_eq!(
        ResetTarget::parse("user:Ana@example.org"),
        Some(ResetTarget::User("ana@example.org".into()))
    );
    for bad in ["", "user:ana", "domain:", "users:a@b", "everything"] {
        assert_eq!(ResetTarget::parse(bad), None, "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn user_feedback_trains_the_users_and_domains_scopes_only() {
    let w = world(Settings::default()).await;
    let spam = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    let ham = w.mail.deliver(&w.ana, message(2, false)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[spam.email_id], Label::Spam, Some("inbox"))
        .await;
    w.mail
        .spam_feedback(w.ana.id, &[ham.email_id], Label::Ham, Some("junk"))
        .await;
    let run = w.bayes.run_feedback().await.unwrap();
    assert_eq!((run.rows, run.trained), (2, 2));
    assert_eq!(totals(&w, &user_scope(&w.ana)).await, (1, 1));
    assert_eq!(totals(&w, &domain_scope("example.org")).await, (1, 1));
    assert_eq!(totals(&w, &key_of(&Scope::Global)).await, (0, 0));
    assert_eq!(totals(&w, &domain_scope("other.org")).await, (0, 0));
    assert_eq!(totals(&w, &user_scope(&w.ben)).await, (0, 0));
    assert!(rows(&w).await.is_empty());
    let snapshot = w.engine.metrics().snapshot();
    assert_eq!(snapshot.feedback.get("fn"), Some(&1));
    assert_eq!(snapshot.feedback.get("fp"), Some(&1));
    assert_eq!(snapshot.training.get("bayes"), Some(&4));
    let events = w.recorder.0.lock().unwrap().clone();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].0.as_deref(), Some(w.ana.id.to_string().as_str()));
    assert_eq!(
        (events[0].1, events[0].2, events[0].3),
        (Label::Spam, None, Source::User)
    );
    assert_eq!(events[0].4.as_deref(), Some("example.org"));

    // The user changes their mind: a correction, the listeners hear it.
    w.mail
        .spam_feedback(w.ana.id, &[spam.email_id], Label::Ham, Some("junk"))
        .await;
    w.bayes.run_feedback().await.unwrap();
    assert_eq!(totals(&w, &user_scope(&w.ana)).await, (0, 2));
    let events = w.recorder.0.lock().unwrap().clone();
    assert_eq!((events[2].1, events[2].2), (Label::Ham, Some(Label::Spam)));
}

#[tokio::test(flavor = "multi_thread")]
async fn global_learns_from_feedback_only_when_allowed() {
    let mut settings = Settings::default();
    settings.bayes.global_from_feedback = true;
    let w = world(settings).await;
    let spam = w.mail.deliver(&w.ben, message(1, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ben.id, &[spam.email_id], Label::Spam, None)
        .await;
    w.bayes.run_feedback().await.unwrap();
    assert_eq!(totals(&w, &key_of(&Scope::Global)).await, (1, 0));
    assert_eq!(totals(&w, &domain_scope("other.org")).await, (1, 0));
    assert_eq!(totals(&w, &domain_scope("example.org")).await, (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn later_actions_win_gone_messages_and_the_daily_limit_are_recorded() {
    let mut settings = Settings::default();
    settings.bayes.daily_user_limit = 2;
    let w = world(settings).await;
    let a = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    let b = w.mail.deliver(&w.ana, message(2, true)).await.unwrap();
    let c = w.mail.deliver(&w.ana, message(3, true)).await.unwrap();
    let d = w.mail.deliver(&w.ana, message(4, true)).await.unwrap();
    // Spam, then ham for the same email before the worker ran: only the
    // later action is learned.
    w.mail
        .spam_feedback(w.ana.id, &[a.email_id], Label::Spam, None)
        .await;
    w.mail
        .spam_feedback(w.ana.id, &[a.email_id], Label::Ham, Some("junk"))
        .await;
    // A message deleted before the worker read it.
    w.mail
        .spam_feedback(w.ana.id, &[b.email_id], Label::Spam, None)
        .await;
    w.mail
        .destroy_emails(w.ana.id, vec![b.email_id])
        .await
        .unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[c.email_id, d.email_id], Label::Spam, None)
        .await;
    let ids: Vec<String> = rows(&w).await.into_iter().map(|r| r.id).collect();
    w.bayes.run_feedback().await.unwrap();
    assert_eq!(state(&w, &ids[0]).await, FEEDBACK_SUPERSEDED);
    assert_eq!(state(&w, &ids[1]).await, FEEDBACK_DONE);
    assert_eq!(state(&w, &ids[2]).await, FEEDBACK_GONE);
    assert_eq!(state(&w, &ids[3]).await, FEEDBACK_DONE);
    // Two learned today: the fifth row is over the limit.
    assert_eq!(state(&w, &ids[4]).await, FEEDBACK_LIMITED);
    assert_eq!(totals(&w, &user_scope(&w.ana)).await, (1, 1));
    assert_eq!(w.recorder.0.lock().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_lease_holder_works_the_queue() {
    let w = world(Settings::default()).await;
    let other = SpamBayes::new(w.mail.clone(), w.engine.clone(), vec![], "node-b");
    let m = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    assert_eq!(w.bayes.run_feedback().await.unwrap().trained, 1);
    let m = w.mail.deliver(&w.ana, message(2, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    let run = other.run_feedback().await.unwrap();
    assert!(run.not_leader);
    assert_eq!(run.rows, 0);
    assert_eq!(rows(&w).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_row_left_trained_by_a_crash_is_told_again() {
    let w = world(Settings::default()).await;
    let m = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    let row = rows(&w).await.remove(0);
    // The training committed, then the node died before telling anyone.
    let raw = message(1, true);
    let view = MessageView::parse(&raw, &rp_spam::settings::Limits::default());
    let outcome = w
        .mail
        .store
        .spam()
        .bayes_train(BayesTraining {
            scopes: vec![user_scope(&w.ana)],
            digest: view.digest.to_vec(),
            label: "spam".into(),
            source: "user".into(),
            hashes: vec![1, 2, 3],
            now: unix_now(),
            feedback: Some(row.id.clone()),
        })
        .await
        .unwrap();
    assert!(matches!(outcome, BayesTrainOutcome::Trained(_)));
    w.bayes.run_feedback().await.unwrap();
    assert_eq!(state(&w, &row.id).await, FEEDBACK_DONE);
    let events = w.recorder.0.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, Label::Spam);
    // Learned once, not twice.
    assert_eq!(totals(&w, &user_scope(&w.ana)).await, (1, 0));
}

fn input(account: &Account, settings: Settings, raw: Arc<Vec<u8>>) -> Input {
    Input {
        view: Arc::new(MessageView::parse(&raw, &settings.limits)),
        raw,
        envelope: Envelope {
            recipients: vec![Recipient {
                address: account.login.clone(),
                domain: "example.org".into(),
                account: Some(account.id.to_string()),
                org: Some(account.org_id.to_string()),
            }],
            ..Envelope::default()
        },
        auth: rp_antispam::AuthResults::temp_error(),
        authenticated_domain: None,
        settings: Arc::new(settings),
        revision: 1,
        local_domains: Arc::new(vec![]),
        purpose: Purpose::Test,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_analyzer_reads_what_feedback_taught() {
    let mut settings = Settings::default();
    settings.bayes.min_spam = 5;
    settings.bayes.min_ham = 5;
    let w = world(settings.clone()).await;
    let analyzer = BayesAnalyzer::new(analyzer_data(&w.mail));
    // Nothing learned: neutral, and the test analysis made no key.
    let output = analyzer
        .analyze(&input(&w.ana, settings.clone(), message(99, true)))
        .await
        .unwrap();
    assert!(output.scoped.is_empty());
    assert_eq!(w.mail.store.spam().bayes_token_key().await.unwrap(), None);

    for n in 0..6 {
        for spammy in [true, false] {
            let m = w.mail.deliver(&w.ana, message(n, spammy)).await.unwrap();
            let label = if spammy { Label::Spam } else { Label::Ham };
            w.mail
                .spam_feedback(w.ana.id, &[m.email_id], label, None)
                .await;
        }
    }
    w.bayes.run_feedback().await.unwrap();
    let output = analyzer
        .analyze(&input(&w.ana, settings.clone(), message(99, true)))
        .await
        .unwrap();
    assert_eq!(output.scoped.len(), 1, "{:?}", output.facts);
    assert_eq!(output.scoped[0].1.rule, "BAYES_SPAM");
    assert_eq!(
        output.facts.as_ref().unwrap()["recipients"][0]["scope"],
        "user"
    );
    let output = analyzer
        .analyze(&input(&w.ana, settings, message(98, false)))
        .await
        .unwrap();
    assert_eq!(output.scoped[0].1.rule, "BAYES_HAM");
}

async fn wait_job(w: &World, id: &str) -> SpamJobRecord {
    for _ in 0..200 {
        let job = w.bayes.job(id).await.unwrap().unwrap();
        if job.state != rp_store::spam::JOB_RUNNING && job.state != rp_store::spam::JOB_QUEUED {
            return job;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("job {id} never ended");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_trains_global_and_the_accounts_domain() {
    let w = world(Settings::default()).await;
    let junk = w.mail.mailboxes(w.ana.id).await.unwrap();
    let junk = junk
        .iter()
        .find(|m| m.role.as_deref() == Some("junk"))
        .unwrap();
    for n in 0..120 {
        w.mail
            .append(&w.ana, junk.id, message(n, true), 0, None)
            .await
            .unwrap();
    }
    let job = w
        .bayes
        .start_mailbox_training(
            "Ana@example.org",
            &junk.name,
            Label::Spam,
            "admin@example.org",
        )
        .await
        .unwrap();
    assert_eq!(job.kind, JOB_TRAIN_MAILBOX);
    assert_eq!(w.bayes.run_jobs().await.unwrap(), 1);
    let job = w.bayes.job(&job.id).await.unwrap().unwrap();
    assert_eq!(job.state, JOB_DONE);
    let progress: serde_json::Value = serde_json::from_str(&job.progress).unwrap();
    assert_eq!(progress["processed"], 120);
    assert_eq!(progress["trained"], 120);
    assert_eq!(totals(&w, &key_of(&Scope::Global)).await, (120, 0));
    assert_eq!(totals(&w, &domain_scope("example.org")).await, (120, 0));
    assert_eq!(totals(&w, &user_scope(&w.ana)).await, (0, 0));
    let events = w.recorder.0.lock().unwrap().clone();
    assert!(events.iter().all(|e| e.3 == Source::Admin));
    // Again: nothing changes.
    let again = w
        .bayes
        .start_mailbox_training("ana@example.org", &junk.name, Label::Spam, "admin")
        .await
        .unwrap();
    w.bayes.run_jobs().await.unwrap();
    let again = w.bayes.job(&again.id).await.unwrap().unwrap();
    let progress: serde_json::Value = serde_json::from_str(&again.progress).unwrap();
    assert_eq!(progress["unchanged"], 120);
    assert_eq!(totals(&w, &key_of(&Scope::Global)).await, (120, 0));

    assert!(matches!(
        w.bayes
            .start_mailbox_training("nobody@example.org", "Junk", Label::Spam, "admin")
            .await,
        Err(BayesError::NotFound("account"))
    ));
    assert!(matches!(
        w.bayes
            .start_mailbox_training("ana@example.org", "Nope", Label::Spam, "admin")
            .await,
        Err(BayesError::NotFound("mailbox"))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_mailbox_job_does_not_run() {
    let w = world(Settings::default()).await;
    let job = w
        .bayes
        .start_mailbox_training("ana@example.org", "INBOX", Label::Ham, "admin")
        .await
        .unwrap();
    assert!(w.bayes.cancel_job(&job.id).await.unwrap());
    assert!(!w.bayes.cancel_job(&job.id).await.unwrap());
    assert_eq!(w.bayes.run_jobs().await.unwrap(), 0);
    assert_eq!(
        w.bayes.job(&job.id).await.unwrap().unwrap().state,
        JOB_CANCELLED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_trains_global_on_the_node_that_has_it() {
    let w = world(Settings::default()).await;
    let mut mbox = Vec::new();
    for n in 0..70 {
        mbox.extend_from_slice(b"From sender@test Mon Jan  1 00:00:00 2024\n");
        mbox.extend_from_slice(&message(n, false));
        mbox.extend_from_slice(b"\n");
    }
    let job = w
        .bayes
        .start_file_training(mbox, FileFormat::Mbox, Label::Ham, "admin")
        .await
        .unwrap();
    assert_eq!(job.kind, JOB_TRAIN_FILE);
    assert_eq!(job.owner.as_deref(), Some("node-a"));
    let job = wait_job(&w, &job.id).await;
    assert_eq!(job.state, JOB_DONE, "{:?}", job.error);
    let progress: serde_json::Value = serde_json::from_str(&job.progress).unwrap();
    assert_eq!(
        (progress["processed"].clone(), progress["total"].clone()),
        (70.into(), 70.into())
    );
    assert_eq!(totals(&w, &key_of(&Scope::Global)).await, (0, 70));
    assert_eq!(totals(&w, &domain_scope("example.org")).await, (0, 0));
    assert_eq!(w.bayes.held.load(std::sync::atomic::Ordering::SeqCst), 0);
    let events = w.recorder.0.lock().unwrap().clone();
    assert!(
        events
            .iter()
            .all(|e| e.3 == Source::Import && e.0.is_none())
    );

    let eml = message(500, true).to_vec();
    let job = w
        .bayes
        .start_file_training(eml, FileFormat::Eml, Label::Spam, "admin")
        .await
        .unwrap();
    assert_eq!(wait_job(&w, &job.id).await.state, JOB_DONE);
    assert_eq!(totals(&w, &key_of(&Scope::Global)).await, (1, 70));
    assert!(matches!(
        w.bayes
            .start_file_training(Vec::new(), FileFormat::Eml, Label::Spam, "admin")
            .await,
        Err(BayesError::Invalid { .. })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn file_bytes_held_on_a_node_are_bounded_and_lost_files_fail() {
    let w = world(Settings::default()).await;
    w.bayes
        .held
        .store(MAX_HELD_BYTES - 10, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        w.bayes
            .start_file_training(vec![b'x'; 11], FileFormat::Eml, Label::Spam, "admin")
            .await,
        Err(BayesError::Busy)
    ));
    w.bayes.held.store(0, std::sync::atomic::Ordering::SeqCst);
    // A file job whose node died: once its lease ran out, any node fails it.
    let now = unix_now();
    w.mail
        .store
        .spam()
        .create_spam_job(SpamJobRecord {
            id: "lost".into(),
            kind: JOB_TRAIN_FILE.into(),
            state: rp_store::spam::JOB_RUNNING.into(),
            params: "{}".into(),
            progress: "{}".into(),
            error: None,
            created_by: "admin".into(),
            created_at: now - 1000,
            updated_at: now - 1000,
            owner: Some("dead-node".into()),
            lease_until: Some(now - 1),
        })
        .await
        .unwrap();
    w.bayes.run_jobs().await.unwrap();
    let job = w.bayes.job("lost").await.unwrap().unwrap();
    assert_eq!(job.state, JOB_FAILED);
    assert!(job.error.unwrap().contains("send the file again"));
}

#[tokio::test(flavor = "multi_thread")]
async fn resets_forget_one_scope_or_all() {
    let w = world(Settings::default()).await;
    for (account, n) in [(&w.ana, 1), (&w.ben, 2)] {
        let m = w.mail.deliver(account, message(n, true)).await.unwrap();
        w.mail
            .spam_feedback(account.id, &[m.email_id], Label::Spam, None)
            .await;
    }
    w.bayes.run_feedback().await.unwrap();
    w.bayes
        .train_messages(vec![message(3, true).to_vec()], Label::Spam)
        .await
        .unwrap();
    let stats = w.bayes.stats(10).await.unwrap();
    assert_eq!(stats.top.len(), 5);
    assert_eq!(
        w.bayes
            .reset(&ResetTarget::User("ana@example.org".into()))
            .await
            .unwrap(),
        1
    );
    assert_eq!(totals(&w, &user_scope(&w.ana)).await, (0, 0));
    assert_eq!(totals(&w, &user_scope(&w.ben)).await, (1, 0));
    assert!(matches!(
        w.bayes
            .reset(&ResetTarget::User("nobody@example.org".into()))
            .await,
        Err(BayesError::NotFound("user"))
    ));
    assert_eq!(
        w.bayes
            .reset(&ResetTarget::Domain("other.org".into()))
            .await
            .unwrap(),
        1
    );
    assert_eq!(w.bayes.reset(&ResetTarget::Global).await.unwrap(), 1);
    assert_eq!(w.bayes.reset(&ResetTarget::All).await.unwrap(), 2);
    assert!(w.bayes.stats(10).await.unwrap().top.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn delivery_never_queues_feedback() {
    let w = world(Settings::default()).await;
    w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail.deliver_junk(&w.ana, message(2, true)).await.unwrap();
    assert!(rows(&w).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn cleanup_runs_once_a_day_per_node() {
    let w = world(Settings::default()).await;
    w.bayes
        .train_messages(vec![message(1, true).to_vec()], Label::Spam)
        .await
        .unwrap();
    // Nothing is old enough to go.
    assert_eq!(w.bayes.cleanup().await.unwrap(), 0);
    assert_eq!(totals(&w, &key_of(&Scope::Global)).await, (1, 0));
    assert_eq!(w.bayes.cleanup().await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn sieve_filing_into_junk_queues_no_feedback() {
    use crate::sieve::{Inbound, InboundSource, PutScript};
    let w = world(Settings::default()).await;
    w.mail
        .put_script(
            &w.ana,
            PutScript {
                id: None,
                name: Some("rules".into()),
                content: Some("require \"fileinto\";\r\nfileinto \"Junk\";\r\n".into()),
                activate: true,
            },
        )
        .await
        .unwrap()
        .unwrap();
    let outcome = w
        .mail
        .deliver_inbound(
            &w.ana,
            &Inbound {
                raw: message(1, true),
                envelope_from: "someone@sender.test",
                rcpt: "ana@example.org",
                source: InboundSource::Smtp,
                verdict: None,
                trace: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.trace.result, "filed");
    let junk = w.mail.mailbox(w.ana.id, "Junk").await.unwrap().unwrap();
    assert_eq!(junk.total, 1);
    assert!(rows(&w).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_running_file_job_stops_when_cancelled() {
    let w = world(Settings::default()).await;
    let mut mbox = Vec::new();
    for n in 0..3000 {
        mbox.extend_from_slice(b"From sender@test Mon Jan  1 00:00:00 2024\n");
        mbox.extend_from_slice(&message(n, true));
    }
    let job = w
        .bayes
        .start_file_training(mbox, FileFormat::Mbox, Label::Spam, "admin")
        .await
        .unwrap();
    assert!(w.bayes.cancel_job(&job.id).await.unwrap());
    let job = wait_job(&w, &job.id).await;
    assert_eq!(job.state, JOB_CANCELLED);
    // It stopped at a batch's end, long before the file's.
    for _ in 0..100 {
        if w.bayes.held.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(w.bayes.held.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(totals(&w, &key_of(&Scope::Global)).await.0 < 3000);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_row_with_an_unknown_label_fails_at_once() {
    let w = world(Settings::default()).await;
    let m = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail
        .store
        .spam()
        .add_spam_feedback(vec![SpamFeedbackRecord {
            id: "00".into(),
            account: w.ana.id,
            email: m.email_id,
            label: "maybe".into(),
            source: "user".into(),
            mailbox_role: None,
            created_at: 1,
            state: "pending".into(),
            attempts: 0,
            error: None,
            previous: None,
            processed_at: None,
        }])
        .await
        .unwrap();
    w.bayes.run_feedback().await.unwrap();
    assert_eq!(state(&w, "00").await, rp_store::spam::FEEDBACK_FAILED);
}

#[tokio::test(flavor = "multi_thread")]
async fn files_that_are_no_messages_are_skipped() {
    let w = world(Settings::default()).await;
    let counts = w
        .bayes
        .train_messages(
            vec![b"3 V1234 N1 G0123\n".to_vec(), message(1, true).to_vec()],
            Label::Spam,
        )
        .await
        .unwrap();
    assert_eq!(
        (counts.processed, counts.trained, counts.skipped),
        (2, 1, 1)
    );
}

/// Review finding: an outage of the blob store must not use up every
/// open row's tries in one round.
#[tokio::test(flavor = "multi_thread")]
async fn an_outage_costs_one_row_one_try_per_round() {
    let w = world(Settings::default()).await;
    for n in 0..3 {
        let m = w.mail.deliver(&w.ana, message(n, true)).await.unwrap();
        w.mail
            .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
            .await;
    }
    // Every stored message is now damaged: reading any of them fails.
    let mut stack = vec![w._dir.path().join("blobs")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                std::fs::write(path, b"damaged").unwrap();
            }
        }
    }
    w.bayes.run_feedback().await.unwrap();
    let attempts: Vec<i32> = rows(&w).await.iter().map(|r| r.attempts).collect();
    assert_eq!(attempts, [1, 0, 0]);
}

/// Review finding: without a worker, feedback rows piled up for ever.
/// Queueing is off until the worker starts, for every clone of `Mail`.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_queued_until_the_worker_starts() {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let ana = mail
        .create_user(org, "ana@example.org", "Ana", password())
        .await
        .unwrap();
    let m = mail.deliver(&ana, message(1, true)).await.unwrap();
    let hook = mail.clone();
    assert!(!hook.spam_learning());
    hook.spam_feedback(ana.id, &[m.email_id], Label::Spam, None)
        .await;
    assert!(
        mail.store
            .spam()
            .open_spam_feedback(10)
            .await
            .unwrap()
            .is_empty()
    );

    let engine = Arc::new(Engine::new(
        Settings::default(),
        1,
        vec![],
        Arc::new(Metrics::default()),
    ));
    let worker = spawn(SpamBayes::new(mail.clone(), engine, vec![], "node-a"));
    // Starting it is what turns queueing on; it need not run on.
    worker.abort();
    let _ = worker.await;
    assert!(hook.spam_learning());
    hook.spam_feedback(ana.id, &[m.email_id], Label::Spam, None)
        .await;
    assert_eq!(
        mail.store
            .spam()
            .open_spam_feedback(10)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// A learner that panics, or fails its first `failures` events.
struct Unruly {
    panics: bool,
    failures: std::sync::atomic::AtomicUsize,
    told: std::sync::atomic::AtomicUsize,
}

impl TrainingListener for Unruly {
    fn name(&self) -> &'static str {
        "unruly"
    }
    fn trained<'a>(
        &'a self,
        _: &'a Trained<'a>,
    ) -> BoxFuture<'a, std::result::Result<(), rp_spam::Untaken>> {
        use std::sync::atomic::Ordering::SeqCst;
        Box::pin(async move {
            if self.panics {
                panic!("this learner always panics");
            }
            self.told.fetch_add(1, SeqCst);
            let left = self.failures.load(SeqCst);
            if left > 0 {
                self.failures.store(left - 1, SeqCst);
                return Err(rp_spam::Untaken::Failed("not now".to_owned()));
            }
            Ok(())
        })
    }
}

async fn with_listener(listener: Arc<Unruly>) -> (World, Arc<SpamBayes>) {
    let w = world(Settings::default()).await;
    let bayes = SpamBayes::new(w.mail.clone(), w.engine.clone(), vec![listener], "node-u");
    (w, bayes)
}

/// Makes every learner to tell again due now, its back-off over: time
/// passes.
async fn time_passes(w: &World, bayes: &SpamBayes) -> Vec<(String, i32)> {
    let spam = w.mail.store.spam();
    let due = spam.due_spam_tells(i64::MAX, 100).await.unwrap();
    for d in &due {
        let due_now = rp_store::spam::SpamTellOutcome::Again {
            attempts: d.attempts,
            stalls: d.stalls,
            next_try: 0,
            error: String::new(),
        };
        spam.settle_spam_tell(&d.feedback.id, &d.listener, due_now)
            .await
            .unwrap();
        bayes.learners.lock().unwrap().told(&d.listener);
    }
    due.into_iter().map(|d| (d.listener, d.attempts)).collect()
}

/// Review finding: a panicking learner left its row `trained` and
/// panicked the worker in every round. Now a learner's panic is its own
/// failure: the row is learned and done, the learner is told again later
/// a bounded number of times, and the worker goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_panicking_learner_fails_only_itself() {
    let (w, bayes) = with_listener(Arc::new(Unruly {
        panics: true,
        failures: 0.into(),
        told: 0.into(),
    }))
    .await;
    let m = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    let id = rows(&w).await[0].id.clone();
    bayes.run_feedback().await.unwrap();
    assert_eq!(state(&w, &id).await, "done");
    assert_eq!(totals(&w, &user_scope(&w.ana)).await, (1, 0));
    let due = w
        .mail
        .store
        .spam()
        .due_spam_tells(i64::MAX, 10)
        .await
        .unwrap();
    assert_eq!((due.len(), due[0].attempts), (1, 1));
    // Told again until it is given up.
    for attempt in 1..feedback::MAX_TELLS {
        assert_eq!(
            time_passes(&w, &bayes).await,
            [("unruly".to_owned(), attempt)]
        );
        bayes.run_feedback().await.unwrap();
    }
    assert!(time_passes(&w, &bayes).await.is_empty());
}

/// Review finding: a learner that failed or timed out lost its event.
/// Now it is told again, from a record of its own, until it takes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_failing_learner_is_told_again_until_it_takes_the_event() {
    use std::sync::atomic::Ordering::SeqCst;
    let listener = Arc::new(Unruly {
        panics: false,
        failures: 2.into(),
        told: 0.into(),
    });
    let (w, bayes) = with_listener(listener.clone()).await;
    let m = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    let id = rows(&w).await[0].id.clone();
    bayes.run_feedback().await.unwrap();
    assert_eq!(state(&w, &id).await, "done");
    // Backing off: another round does not call it.
    bayes.run_feedback().await.unwrap();
    assert_eq!(listener.told.load(SeqCst), 1);
    for want in [
        vec![("unruly".to_owned(), 1)],
        vec![("unruly".to_owned(), 2)],
        vec![],
    ] {
        assert_eq!(time_passes(&w, &bayes).await, want);
        bayes.run_feedback().await.unwrap();
    }
    assert_eq!(listener.told.load(SeqCst), 3);
    // Learned once, however often it was told.
    assert_eq!(totals(&w, &user_scope(&w.ana)).await, (1, 0));
}

/// A learner that does not answer is waited for once, not for every row.
#[tokio::test(flavor = "multi_thread")]
async fn a_learner_that_hangs_is_waited_for_once_per_back_off() {
    let w = world(Settings::default()).await;
    struct Hangs(std::sync::atomic::AtomicUsize);
    impl TrainingListener for Hangs {
        fn name(&self) -> &'static str {
            "hangs"
        }
        fn trained<'a>(
            &'a self,
            _: &'a Trained<'a>,
        ) -> BoxFuture<'a, std::result::Result<(), rp_spam::Untaken>> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::pending())
        }
    }
    let hangs = Arc::new(Hangs(0.into()));
    let mut bayes = SpamBayes::new(
        w.mail.clone(),
        w.engine.clone(),
        vec![hangs.clone()],
        "node-h",
    );
    Arc::get_mut(&mut bayes).unwrap().listener_timeout = Duration::from_millis(300);
    let started = std::time::Instant::now();
    for n in 0..5 {
        let m = w.mail.deliver(&w.ana, message(n, true)).await.unwrap();
        w.mail
            .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
            .await;
    }
    bayes.run_feedback().await.unwrap();
    assert!(rows(&w).await.is_empty(), "every row learned and done");
    assert_eq!(totals(&w, &user_scope(&w.ana)).await, (5, 0));
    assert_eq!(hangs.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let due = w
        .mail
        .store
        .spam()
        .due_spam_tells(i64::MAX, 10)
        .await
        .unwrap();
    assert_eq!(due.len(), 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panicking_learner_fails_a_mailbox_job_not_the_jobs_loop() {
    let (w, bayes) = with_listener(Arc::new(Unruly {
        panics: true,
        failures: 0.into(),
        told: 0.into(),
    }))
    .await;
    let junk = w.mail.mailbox(w.ana.id, "Junk").await.unwrap().unwrap();
    w.mail
        .append(&w.ana, junk.id, message(1, true), 0, None)
        .await
        .unwrap();
    let job = bayes
        .start_mailbox_training("ana@example.org", "Junk", Label::Spam, "admin")
        .await
        .unwrap();
    assert_eq!(bayes.run_jobs().await.unwrap(), 1);
    let job = bayes.job(&job.id).await.unwrap().unwrap();
    assert_eq!(job.state, JOB_FAILED);
    assert!(job.error.unwrap().contains("panicked"));
}

/// Another lane's job is never touched by this worker, whatever its lease
/// says: only file trainings are failed when their node is gone.
#[tokio::test(flavor = "multi_thread")]
async fn other_kinds_of_jobs_are_left_alone() {
    let w = world(Settings::default()).await;
    let now = unix_now();
    for (id, state) in [
        ("model-running", rp_store::spam::JOB_RUNNING),
        ("model-queued", rp_store::spam::JOB_QUEUED),
    ] {
        w.mail
            .store
            .spam()
            .create_spam_job(SpamJobRecord {
                id: id.into(),
                kind: rp_store::spam::JOB_TRAIN_MODEL.into(),
                state: state.into(),
                params: "{}".into(),
                progress: "{}".into(),
                error: None,
                created_by: "admin".into(),
                created_at: now - 1000,
                updated_at: now - 1000,
                owner: Some("dead-node".into()),
                lease_until: Some(now - 1),
            })
            .await
            .unwrap();
    }
    assert_eq!(w.bayes.run_jobs().await.unwrap(), 0);
    for (id, state) in [("model-running", "running"), ("model-queued", "queued")] {
        let job = w.mail.store.spam().spam_job(id).await.unwrap().unwrap();
        assert_eq!((job.state.as_str(), job.error), (state, None), "{id}");
        // Nor can the Bayes job calls see or cancel it.
        assert!(w.bayes.job(id).await.unwrap().is_none());
        assert!(!w.bayes.cancel_job(id).await.unwrap());
    }
    assert!(w.bayes.jobs(10).await.unwrap().is_empty());
}

/// Review finding D4: one learner that is down (Rspamd with rspamd.learn
/// on, say) must not stop Bayes learning other users' rows.
#[tokio::test(flavor = "multi_thread")]
async fn a_learner_that_is_down_does_not_stall_the_queue() {
    let (w, bayes) = with_listener(Arc::new(Unruly {
        panics: false,
        failures: usize::MAX.into(),
        told: 0.into(),
    }))
    .await;
    // 1. Ana and then Ben move a message into Junk.
    let a = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[a.email_id], Label::Spam, None)
        .await;
    let b = w.mail.deliver(&w.ben, message(2, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ben.id, &[b.email_id], Label::Spam, None)
        .await;
    // 2. Ten worker rounds (50 s at WORK_EVERY) while the learner is down.
    for _ in 0..10 {
        bayes.run_feedback().await.unwrap();
    }
    // 3. Ben's lesson should have reached Bayes by now.
    assert_eq!(
        totals(&w, &user_scope(&w.ben)).await,
        (1, 0),
        "Ben's row waits behind Ana's for {} rounds",
        feedback::MAX_ATTEMPTS
    );
}

/// Makes every record due without ending the learners' back-off in
/// memory (the database's clock moved, this worker's did not).
async fn records_due(w: &World) -> Vec<(String, i32, i64)> {
    let spam = w.mail.store.spam();
    let due = spam.due_spam_tells(i64::MAX, 100).await.unwrap();
    for d in &due {
        let due_now = rp_store::spam::SpamTellOutcome::Again {
            attempts: d.attempts,
            stalls: d.stalls,
            next_try: 0,
            error: String::new(),
        };
        spam.settle_spam_tell(&d.feedback.id, &d.listener, due_now)
            .await
            .unwrap();
    }
    due.into_iter()
        .map(|d| (d.listener, d.attempts, d.next_try))
        .collect()
}

async fn records(w: &World) -> Vec<(String, i32, i64)> {
    w.mail
        .store
        .spam()
        .due_spam_tells(i64::MAX, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|d| (d.feedback.id, d.attempts, d.next_try))
        .collect()
}

/// Overwrites the stored copy of `raw`: reading it fails from now on.
fn damage(w: &World, raw: &[u8]) {
    let mut stack = vec![w._dir.path().join("blobs")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if std::fs::read(&path).unwrap() == raw {
                std::fs::write(path, b"damaged").unwrap();
            }
        }
    }
}

fn unruly(failures: usize) -> Arc<Unruly> {
    Arc::new(Unruly {
        panics: false,
        failures: failures.into(),
        told: 0.into(),
    })
}

/// Ana and Cid, of one organization, mark the same newsletter: Ana spam
/// at `ana_at`, Cid ham at `cid_at`, Cid's row made after Ana's. Ana's
/// lesson is told again after Cid's; returns what a learner that keeps
/// the last label given (as the corpus does) keeps, and what it heard.
async fn retold_across_an_organization(ana_at: i64, cid_at: i64) -> (Label, Vec<Label>) {
    use std::sync::Mutex as Lock;
    /// Fails its first event; keeps (label, given) per digest as the
    /// corpus does, and everything it heard.
    struct Corpus {
        failed: std::sync::atomic::AtomicBool,
        kept: Lock<HashMap<[u8; 32], (Label, Given)>>,
        heard: Lock<Vec<Label>>,
    }
    impl TrainingListener for Corpus {
        fn name(&self) -> &'static str {
            "corpus"
        }
        fn trained<'a>(
            &'a self,
            event: &'a Trained<'a>,
        ) -> BoxFuture<'a, std::result::Result<(), rp_spam::Untaken>> {
            Box::pin(async move {
                if !self.failed.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return Err(rp_spam::Untaken::Failed("blip".into()));
                }
                self.heard.lock().unwrap().push(event.label);
                let mut kept = self.kept.lock().unwrap();
                let entry = kept
                    .entry(event.view.digest)
                    .or_insert((event.label, event.given));
                if entry.1 <= event.given {
                    *entry = (event.label, event.given);
                }
                Ok(())
            })
        }
    }
    let w = world(Settings::default()).await;
    let corpus = Arc::new(Corpus {
        failed: false.into(),
        kept: Lock::new(HashMap::new()),
        heard: Lock::new(Vec::new()),
    });
    let bayes = SpamBayes::new(
        w.mail.clone(),
        w.engine.clone(),
        vec![corpus.clone()],
        "node-c",
    );
    let cid = w
        .mail
        .create_user(w.ana.org_id, "cid@example.org", "Cid", password())
        .await
        .unwrap();
    let newsletter = message(7, true);
    let a = w.mail.deliver(&w.ana, newsletter.clone()).await.unwrap();
    let c = w.mail.deliver(&cid, newsletter.clone()).await.unwrap();
    // Ids as Mail::spam_feedback makes them: UUIDv7, Cid's after Ana's.
    let (ana_id, cid_id) = (
        uuid::Uuid::now_v7().simple().to_string(),
        uuid::Uuid::now_v7().simple().to_string(),
    );
    let row = |id: &str, account: &Account, email, label: &str, at| SpamFeedbackRecord {
        id: id.into(),
        account: account.id,
        email,
        label: label.into(),
        source: "user".into(),
        mailbox_role: None,
        created_at: at,
        state: "pending".into(),
        attempts: 0,
        error: None,
        previous: None,
        processed_at: None,
    };
    // 1. Ana marks it spam; the corpus blips.
    w.mail
        .store
        .spam()
        .add_spam_feedback(vec![row(&ana_id, &w.ana, a.email_id, "spam", ana_at)])
        .await
        .unwrap();
    bayes.run_feedback().await.unwrap();
    // 2. Her back-off ends; Cid marks it ham.
    time_passes(&w, &bayes).await;
    w.mail
        .store
        .spam()
        .add_spam_feedback(vec![row(&cid_id, &cid, c.email_id, "ham", cid_at)])
        .await
        .unwrap();
    // 3. Cid's row is told first, then Ana's again.
    bayes.run_feedback().await.unwrap();
    // Bayes ends where the queue does: Cid's ham in the domain.
    let domain = key_of(&Scope::Domain("example.org".into()));
    assert_eq!(totals(&w, &domain).await, (0, 1));
    let view = MessageView::parse(&newsletter, &rp_spam::settings::Limits::default());
    let kept = corpus.kept.lock().unwrap()[&view.digest].0;
    let heard = corpus.heard.lock().unwrap().clone();
    (kept, heard)
}

/// Review finding D3: Ana's spam, told again late, does not replace Cid's
/// later ham: the event carries when Ana gave her label.
#[tokio::test(flavor = "multi_thread")]
async fn a_retold_label_carries_when_it_was_given() {
    let now = unix_now();
    let (kept, heard) = retold_across_an_organization(now - 120, now - 10).await;
    assert_eq!(heard, [Label::Ham, Label::Spam]);
    assert_eq!(kept, Label::Ham, "the organization's last label is Cid's");
}

/// Review finding D3, ties: given in the same second, the labels still
/// compare as their rows do in the queue, so Cid's, made later, is kept.
#[tokio::test(flavor = "multi_thread")]
async fn labels_given_in_one_second_compare_as_their_rows() {
    let now = unix_now();
    let (kept, heard) = retold_across_an_organization(now - 120, now - 120).await;
    assert_eq!(heard, [Label::Ham, Label::Spam]);
    assert_eq!(kept, Label::Ham, "Cid's row came later");
}

/// Review finding (a): an error reading the message to tell again is no
/// fact about the learner: no try is spent, and the learner is not backed
/// off for the rows that follow.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_that_cannot_be_read_spends_no_learners_try() {
    use std::sync::atomic::Ordering::SeqCst;
    let listener = unruly(1);
    let (w, bayes) = with_listener(listener.clone()).await;
    let first = message(1, true);
    let m = w.mail.deliver(&w.ana, first.clone()).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    bayes.run_feedback().await.unwrap();
    assert_eq!(listener.told.load(SeqCst), 1);
    // The blobs fail for that message when it is due again.
    damage(&w, &first);
    time_passes(&w, &bayes).await;
    bayes.run_feedback().await.unwrap();
    let left = records(&w).await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].1, 1, "no try spent: {left:?}");
    assert!(left[0].2 > 0, "tried again later: {left:?}");
    // The learner was not backed off: the next row tells it at once.
    let m = w.mail.deliver(&w.ana, message(2, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    bayes.run_feedback().await.unwrap();
    assert_eq!(listener.told.load(SeqCst), 2);
}

/// Review finding (b): a row that keeps failing does not starve the
/// learners due to be told again.
#[tokio::test(flavor = "multi_thread")]
async fn a_failing_row_does_not_starve_learners_told_again() {
    use std::sync::atomic::Ordering::SeqCst;
    let listener = unruly(1);
    let (w, bayes) = with_listener(listener.clone()).await;
    let m = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    bayes.run_feedback().await.unwrap();
    // A poison row: its message cannot be read.
    let poison = message(2, true);
    let p = w.mail.deliver(&w.ana, poison.clone()).await.unwrap();
    damage(&w, &poison);
    w.mail
        .spam_feedback(w.ana.id, &[p.email_id], Label::Spam, None)
        .await;
    time_passes(&w, &bayes).await;
    let run = bayes.run_feedback().await.unwrap();
    assert!(run.failed);
    assert_eq!(run.told_again, 1);
    assert_eq!(listener.told.load(SeqCst), 2);
    assert!(records(&w).await.is_empty());
}

/// A learner backing off in this worker's memory is not called by the
/// retelling either, even when its record is due by the store's clock;
/// no try is spent.
#[tokio::test(flavor = "multi_thread")]
async fn telling_again_waits_for_the_learners_back_off() {
    use std::sync::atomic::Ordering::SeqCst;
    let listener = unruly(usize::MAX);
    let (w, bayes) = with_listener(listener.clone()).await;
    let m = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    bayes.run_feedback().await.unwrap();
    assert_eq!(listener.told.load(SeqCst), 1);
    records_due(&w).await;
    bayes.run_feedback().await.unwrap();
    assert_eq!(
        listener.told.load(SeqCst),
        1,
        "not called while backing off"
    );
    let left = records(&w).await;
    assert_eq!(left[0].1, 1, "no try spent: {left:?}");
    assert!(
        left[0].2 > unix_now(),
        "put off to the back-off's end: {left:?}"
    );
}

/// A learner that failed a retelling backs off for the rows that follow,
/// as one that failed a first telling does.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_retelling_backs_the_learner_off() {
    use std::sync::atomic::Ordering::SeqCst;
    let listener = unruly(usize::MAX);
    let (w, bayes) = with_listener(listener.clone()).await;
    let m = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    bayes.run_feedback().await.unwrap();
    time_passes(&w, &bayes).await;
    // Told again, and failing again.
    bayes.run_feedback().await.unwrap();
    assert_eq!(listener.told.load(SeqCst), 2);
    // The next row does not wait for it.
    let m = w.mail.deliver(&w.ana, message(2, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    bayes.run_feedback().await.unwrap();
    assert_eq!(listener.told.load(SeqCst), 2);
    assert_eq!(records(&w).await.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn learners_told_again_and_given_up_are_counted() {
    let listener = unruly(1);
    let (w, bayes) = with_listener(listener).await;
    let m = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    bayes.run_feedback().await.unwrap();
    time_passes(&w, &bayes).await;
    bayes.run_feedback().await.unwrap();
    let snapshot = w.engine.metrics().snapshot();
    assert_eq!(snapshot.learner_retold.get("unruly"), Some(&1));
    assert!(
        w.engine
            .metrics()
            .prometheus()
            .contains("rustpost_spam_learner_retold_total{learner=\"unruly\"} 1")
    );
    // One that never takes it is given up, and counted.
    let (w, bayes) = with_listener(unruly(usize::MAX)).await;
    let m = w.mail.deliver(&w.ana, message(1, true)).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    bayes.run_feedback().await.unwrap();
    for _ in 1..feedback::MAX_TELLS {
        time_passes(&w, &bayes).await;
        bayes.run_feedback().await.unwrap();
    }
    let snapshot = w.engine.metrics().snapshot();
    assert_eq!(snapshot.learner_given_up.get("unruly"), Some(&1));
}

/// Review: a message that can never be read again is not retried every
/// minute until its row is purged: each stall waits longer, and after
/// MAX_STALLS the learner is given up for it, and counted.
#[tokio::test(flavor = "multi_thread")]
async fn a_retelling_whose_message_stays_unreadable_is_given_up() {
    use std::sync::atomic::Ordering::SeqCst;
    let listener = unruly(1);
    let (w, bayes) = with_listener(listener.clone()).await;
    let lost = message(1, true);
    let m = w.mail.deliver(&w.ana, lost.clone()).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    bayes.run_feedback().await.unwrap();
    damage(&w, &lost);
    let mut waits = Vec::new();
    for stall in 1..feedback::MAX_STALLS {
        time_passes(&w, &bayes).await;
        // The wall clock may tick during the round (CI is slow), so each
        // wait is known only between the times read before and after it.
        let before = unix_now();
        bayes.run_feedback().await.unwrap();
        let after = unix_now();
        let left = records(&w).await;
        assert_eq!(left.len(), 1, "stall {stall}");
        waits.push((left[0].2 - after, left[0].2 - before));
    }
    assert!(
        waits.windows(2).all(|w| w[0].0 <= w[1].1),
        "the waits never shrink: {waits:?}"
    );
    assert!(
        waits[0].0 < 120 && waits.last().unwrap().1 >= 3000,
        "{waits:?}"
    );
    time_passes(&w, &bayes).await;
    bayes.run_feedback().await.unwrap();
    assert!(records(&w).await.is_empty());
    assert_eq!(
        listener.told.load(SeqCst),
        1,
        "never asked while unreadable"
    );
    let snapshot = w.engine.metrics().snapshot();
    assert_eq!(snapshot.learner_given_up.get("unruly"), Some(&1));
    let stats = bayes.learner_stats().await.unwrap();
    assert_eq!((stats[0].given_up, stats[0].retrying), (1, 0));
}

/// Review: once its message reads again and only the learner fails, a
/// record is no longer shown as stalled; stalls count in a row.
#[tokio::test(flavor = "multi_thread")]
async fn a_readable_retelling_is_not_counted_stalled() {
    let listener = unruly(5);
    let (w, bayes) = with_listener(listener.clone()).await;
    let raw = message(1, true);
    let m = w.mail.deliver(&w.ana, raw.clone()).await.unwrap();
    w.mail
        .spam_feedback(w.ana.id, &[m.email_id], Label::Spam, None)
        .await;
    bayes.run_feedback().await.unwrap();
    damage(&w, &raw);
    time_passes(&w, &bayes).await;
    bayes.run_feedback().await.unwrap();
    let stats = bayes.learner_stats().await.unwrap();
    assert_eq!((stats[0].retrying, stats[0].stalled), (1, 1), "it stalled");
    // Repaired: the message reads again, the learner still fails.
    let mut stack = vec![w._dir.path().join("blobs")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if std::fs::read(&path).unwrap() == b"damaged" {
                std::fs::write(path, raw.as_slice()).unwrap();
            }
        }
    }
    time_passes(&w, &bayes).await;
    bayes.run_feedback().await.unwrap();
    assert_eq!(
        listener.told.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "asked again"
    );
    let stats = bayes.learner_stats().await.unwrap();
    assert_eq!(
        (stats[0].retrying, stats[0].stalled),
        (1, 0),
        "read fine, the learner failed: not stalled"
    );
}
