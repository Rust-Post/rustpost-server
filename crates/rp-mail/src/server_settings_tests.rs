use super::*;
use rp_blob::FsBlobStore;
use std::sync::{Arc, Mutex};

async fn mail() -> (tempfile::TempDir, Mail) {
    let dir = tempfile::tempdir().unwrap();
    let store = rp_store_postgres::testing::store().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(Arc::new(store), Arc::new(blobs));
    (dir, mail)
}

fn with_rate(rate: u32) -> ServerSettings {
    ServerSettings {
        max_recipients_per_hour: rate,
        ..ServerSettings::default()
    }
}

fn network(network: &str) -> TrustedNetwork {
    TrustedNetwork {
        network: network.into(),
        note: " office ".into(),
    }
}

fn errors(settings: ServerSettings) -> Vec<(String, &'static str)> {
    match settings.checked() {
        Err(SettingsError::Invalid(errors)) => {
            errors.into_iter().map(|e| (e.field, e.code)).collect()
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn settings_are_normalised_or_every_wrong_field_is_named() {
    let good = ServerSettings {
        trusted_networks: vec![network(" 192.0.2.7/24 "), network("2001:db8::/32")],
        ..ServerSettings::default()
    };
    let checked = good.checked().unwrap();
    assert_eq!(checked.trusted_networks[0].network, "192.0.2.0/24");
    assert_eq!(checked.trusted_networks[0].note, "office");
    assert_eq!(checked.networks().len(), 2);

    let mut bad = with_rate(0);
    bad.failed_logins.per_user = 2;
    bad.failed_logins.per_client = 10_001;
    bad.failed_logins.window_minutes = 241;
    bad.connections_per_client = ConnectionsPerClient {
        imap: 4,
        smtp: 1,
        submission: 513,
        managesieve: 0,
    };
    bad.trusted_networks = vec![
        network("nonsense"),
        network("0.0.0.0/0"),
        network("2001::/15"),
        network("192.0.2.1/24"),
        network("192.0.2.9/24"),
        TrustedNetwork {
            network: "192.0.3.0/24".into(),
            note: "x".repeat(201),
        },
        TrustedNetwork {
            network: "192.0.4.0/24".into(),
            note: "a\tb".into(),
        },
    ];
    let range = |field: &str| (field.to_owned(), "value.range");
    let at = |n: usize, code| (format!("trustedNetworks[{n}].network"), code);
    assert_eq!(
        errors(bad),
        vec![
            range("failedLogins.perUser"),
            range("failedLogins.perClient"),
            range("failedLogins.windowMinutes"),
            range("connectionsPerClient.imap"),
            range("connectionsPerClient.smtp"),
            range("connectionsPerClient.submission"),
            range("connectionsPerClient.managesieve"),
            range("maxRecipientsPerHour"),
            at(0, "cidr.invalid"),
            at(1, "network.too_wide"),
            at(2, "network.too_wide"),
            at(4, "network.duplicate"),
            ("trustedNetworks[5].note".into(), "value.invalid"),
            ("trustedNetworks[6].note".into(), "value.invalid"),
        ]
    );
    let many = ServerSettings {
        trusted_networks: (0..=MAX_NETWORKS)
            .map(|n| network(&format!("10.0.{}.{}", n / 250, n % 250)))
            .collect(),
        ..ServerSettings::default()
    };
    assert_eq!(
        errors(many),
        vec![("trustedNetworks".into(), "network.limit")]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_file_applies_until_the_first_save_and_saves_do_not_overwrite_each_other() {
    let (_dir, mail) = mail().await;
    let mail = mail.with_server_settings_defaults(with_rate(77));
    let first = mail.server_settings().await.unwrap();
    assert_eq!(
        (first.settings.max_recipients_per_hour, first.revision),
        (77, 0)
    );

    // Two saves at once from the same revision: one wins, before the first
    // save and after it.
    for expected in [0, 1] {
        let (a, b) = tokio::join!(
            mail.update_server_settings(with_rate(100), expected),
            mail.update_server_settings(with_rate(200), expected),
        );
        let (won, lost) = if a.is_ok() { (a, b) } else { (b, a) };
        let won = won.unwrap();
        assert_eq!(won.revision, expected + 1);
        assert!(matches!(lost, Err(SettingsError::Changed)), "{lost:?}");
        assert_eq!(mail.server_settings().await.unwrap(), won);
    }
    // Stored settings win over another file.
    let other = mail.clone().with_server_settings_defaults(with_rate(5));
    assert_ne!(
        other
            .server_settings()
            .await
            .unwrap()
            .settings
            .max_recipients_per_hour,
        5
    );
    let refused = mail.update_server_settings(with_rate(0), 2).await;
    assert!(matches!(refused, Err(SettingsError::Invalid(_))));
    assert_eq!(mail.server_settings().await.unwrap().revision, 2);
}

/// A document of another version: what it lacks has the default, and what
/// this version does not know is no error.
#[test]
fn documents_of_other_versions_are_read() {
    let read: ServerSettings =
        serde_json::from_str(r#"{"failedLogins":{"perUser":4},"later":true}"#).unwrap();
    assert_eq!(read.failed_logins.per_user, 4);
    assert_eq!(read.failed_logins.per_client, 30);
    assert!(read.trust_microsoft);
}

type Seen = Arc<Mutex<Vec<u32>>>;

/// Records the sending limit of everything `mail` applies.
async fn record(mail: &Mail) -> Seen {
    let seen = Seen::default();
    let sink = seen.clone();
    mail.apply_server_settings(move |settings| {
        sink.lock().unwrap().push(settings.max_recipients_per_hour);
    })
    .await;
    seen
}

#[tokio::test(flavor = "multi_thread")]
async fn a_save_applies_before_it_is_answered_and_on_other_nodes_by_polling() {
    let (dir, mail) = mail().await;
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let other = Mail::new(mail.store.clone(), Arc::new(blobs));
    let (own, polled) = (record(&mail).await, record(&other).await);
    let poll = Duration::from_millis(50);
    let task = tokio::spawn(other.sync_server_settings(poll));
    for (revision, rate) in [(0, 10), (1, 20)] {
        mail.update_server_settings(with_rate(rate), revision)
            .await
            .unwrap();
        assert_eq!(own.lock().unwrap().last(), Some(&rate));
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            while polled.lock().unwrap().last() != Some(&rate) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        waited.await.expect("the save was not applied");
    }
    // Applied once each, and not again at every poll.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(*own.lock().unwrap(), vec![1000, 10, 20]);
    assert_eq!(*polled.lock().unwrap(), vec![1000, 10, 20]);
    task.abort();
    // A node that starts has them before it goes on.
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let started = record(&Mail::new(mail.store.clone(), Arc::new(blobs))).await;
    assert_eq!(*started.lock().unwrap(), vec![1000, 20]);
}

/// The database of the model. Each save stores another rate.
#[derive(Default)]
struct World {
    rate: u32,
    revision: i64,
    saves: u32,
    /// What was stored before: copies that can be restored.
    copies: Vec<(u32, i64)>,
    /// Counts what happens, to tell which answer is newer.
    clock: u32,
}

impl World {
    fn save(&mut self) {
        self.copies.push((self.rate, self.revision));
        self.saves += 1;
        self.revision += 1;
        self.rate = self.saves;
    }

    fn answer(&self) -> CurrentSettings {
        CurrentSettings {
            settings: with_rate(self.rate),
            revision: self.revision,
            updated_at: i64::from(self.clock),
        }
    }
}

/// Rules 3 to 5: saves and reads of one node that overlap, fail before or
/// after the database acted, or are given up, while other nodes save and
/// old copies are restored.
#[test]
fn what_applies_follows_the_database_in_any_order() {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::task::{Context, Poll, Waker};
    for seed in 1..=3000u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut below = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        let mut cx = Context::from_waker(Waker::noop());
        let applied = Applied::default();
        let seen = Seen::default();
        let sink = seen.clone();
        let apply: Apply = Box::new(move |settings| {
            sink.lock().unwrap().push(settings.max_recipients_per_hour);
        });
        let start = std::pin::pin!(applied.start(with_rate(0), apply)).poll(&mut cx);
        assert!(start.is_ready());
        let world = Rc::new(RefCell::new(World::default()));
        let (mut running, mut newest) = (Vec::new(), 0);
        let mut trace = Vec::new();
        for step in 0..60 {
            world.borrow_mut().clock += 1;
            let before = seen.lock().unwrap().clone();
            let mut ended = None;
            match below(8) {
                0 | 1 => {
                    let (saves, fails) = (below(2) == 0, below(6));
                    trace.push(format!("{step} begins: saves {saves}, fails {fails}"));
                    let (world, turns) = (world.clone(), Rc::new(Cell::new(0)));
                    let turn = turns.clone();
                    let wait = move |n| {
                        let turn = turn.clone();
                        std::future::poll_fn(move |_| {
                            if turn.get() >= n {
                                Poll::Ready(())
                            } else {
                                Poll::Pending
                            }
                        })
                    };
                    let ask = async move {
                        wait(1).await;
                        if fails == 0 {
                            return Err("before");
                        }
                        if saves {
                            world.borrow_mut().save();
                        }
                        let answer = world.borrow().answer();
                        wait(2).await;
                        if fails == 1 { Err("after") } else { Ok(answer) }
                    };
                    running.push((step, turns, Box::pin(applied.follow(ask))));
                }
                2 => {
                    world.borrow_mut().save();
                    trace.push(format!("another node saves {}", world.borrow().rate));
                }
                3 if !world.borrow().copies.is_empty() => {
                    let mut world = world.borrow_mut();
                    let at = below(world.copies.len());
                    (world.rate, world.revision) = world.copies[at];
                    trace.push(format!("{} is restored", world.rate));
                }
                4 if !running.is_empty() && below(3) == 0 => {
                    let (id, ..) = running.swap_remove(below(running.len()));
                    trace.push(format!("{id} is given up"));
                }
                _ if !running.is_empty() => {
                    let at = below(running.len());
                    let (id, turns, ask) = &mut running[at];
                    turns.set(turns.get() + 1);
                    trace.push(format!("{id} goes on"));
                    if let Poll::Ready(answer) = ask.as_mut().poll(&mut cx) {
                        trace.push(format!("{id} ends: {answer:?}"));
                        drop(running.swap_remove(at));
                        ended = answer.ok();
                    }
                }
                _ => {}
            }
            let seen = seen.lock().unwrap();
            let fail = || format!("seed {seed}: applied {seen:?} {trace:#?}");
            if let Some(answer) = ended {
                let rate = answer.settings.max_recipients_per_hour;
                assert_eq!(seen.last(), Some(&rate), "{}", fail());
                assert!(answer.updated_at >= newest, "{}", fail());
                newest = answer.updated_at;
            } else {
                assert_eq!(*seen, before, "{}", fail());
            }
            assert!(seen.windows(2).all(|two| two[0] != two[1]), "{}", fail());
        }
    }
}

/// Rule 3: a copy restored under a running node, and then a save that gets
/// the revision which applies already.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_database_applies_and_so_does_the_save_after_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
    let seen = record(&mail).await;
    mail.update_server_settings(with_rate(10), 0).await.unwrap();
    let copy = mail.store.server_settings().await.unwrap().unwrap();
    mail.update_server_settings(with_rate(20), 1).await.unwrap();
    store.restore_server_settings(&copy).await;
    let saved = mail.update_server_settings(with_rate(30), 1).await.unwrap();
    assert_eq!(saved.revision, 2);
    assert_eq!(*seen.lock().unwrap(), vec![1000, 10, 20, 30]);
    store.restore_server_settings(&copy).await;
    mail.read_server_settings().await;
    assert_eq!(*seen.lock().unwrap(), vec![1000, 10, 20, 30, 10]);
}

/// Rule 5: a database that hangs holds neither a read nor a save.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_that_hangs_is_given_up() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
    let held = store.hold_server_settings().await;
    let (read, saved) = tokio::time::timeout(Duration::from_secs(25), async {
        tokio::join!(
            mail.server_settings(),
            mail.update_server_settings(with_rate(10), 0)
        )
    })
    .await
    .expect("the database was waited for");
    assert!(read.is_err());
    assert!(matches!(saved, Err(SettingsError::Mail(_))), "{saved:?}");
    drop(held);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_value_of_the_file_that_cannot_be_saved_is_brought_into_range() {
    let (_dir, mail) = mail().await;
    for (configured, used) in [(0, 1), (2_000_000, 1_000_000)] {
        let mail = mail
            .clone()
            .with_server_settings_defaults(with_rate(configured));
        let mut settings = mail.server_settings().await.unwrap().settings;
        assert_eq!(settings.max_recipients_per_hour, used);
        settings.trust_microsoft = false;
        settings.checked().expect("another setting can be changed");
    }
}

/// Rule 5: neither a document nobody can read nor a database that fails
/// changes what applies.
#[tokio::test(flavor = "multi_thread")]
async fn settings_that_cannot_be_read_leave_what_applies() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail =
        Mail::new(store.clone(), Arc::new(blobs)).with_server_settings_defaults(with_rate(5));
    store.break_server_settings(true).await;
    let seen = record(&mail).await;
    assert_eq!(*seen.lock().unwrap(), vec![5], "the defaults");
    store.break_server_settings(false).await;
    mail.update_server_settings(with_rate(10), 0).await.unwrap();
    let unreadable = "{\"maxRecipientsPerHour\":\"many\"}".to_owned();
    let saved = mail.store.save_server_settings(unreadable, 1, 1).await;
    assert!(saved.unwrap().is_some());
    mail.read_server_settings().await;
    store.break_server_settings(true).await;
    mail.read_server_settings().await;
    store.break_server_settings(false).await;
    assert_eq!(*seen.lock().unwrap(), vec![5, 10]);
    mail.update_server_settings(with_rate(30), 2).await.unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![5, 10, 30]);
}
