//! The model test of the category worker (rustmail/CLAUDE.md, "Code that
//! can go wrong by timing"): two or more workers against a fake store,
//! with deliveries, user keyword edits, moves to Junk, deletions, settings
//! changes, model loads, clock jumps, failed and lost answers and worker
//! crashes interleaved by a seeded random number generator. Every rule of
//! `classify.rs` is checked after every step; a failure prints the seed
//! and the trace.
//!
//! The fake decides applications with the store's own `plan_apply`, and
//! checks what it is asked to execute independently of it.
//!
//! `RP_CLASSIFY_SEEDS=from..to` runs other seeds.

use super::*;
use rp_spam::classify::LabelSettings;
use rp_store::MAX_KEYWORDS;
use rp_store::spam_classify::{
    ApplyPlan, CLASSIFY_DONE, CLASSIFY_FAILED, CLASSIFY_PENDING, CLASSIFY_SKIPPED, EmailState,
    RowState, plan_apply,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

struct Email {
    keywords: BTreeSet<String>,
    junk: bool,
}

struct Row {
    state: &'static str,
    lease: Option<String>,
    until: Option<i64>,
    attempts: i64,
    /// Claims that the world made fail: an error or lost answer while the
    /// row was held, a crash of its holder, a lease that ran out.
    faults: i64,
}

struct World {
    rng: Rng,
    now: i64,
    settings: Arc<Settings>,
    model_ready: bool,
    faults: bool,
    next_email: EmailId,
    emails: BTreeMap<EmailId, Email>,
    rows: BTreeMap<EmailId, Row>,
    job: Option<(String, i64)>,
    applies: BTreeMap<EmailId, usize>,
    /// Keywords the classifier added and the user removed since.
    removed: HashSet<(EmailId, String)>,
    added: HashSet<(EmailId, String)>,
    trace: Vec<String>,
    violations: Vec<String>,
}

type Shared = Arc<Mutex<World>>;

fn lock(world: &Shared) -> std::sync::MutexGuard<'_, World> {
    match world.lock() {
        Ok(w) => w,
        Err(p) => p.into_inner(),
    }
}

fn labels_b() -> Vec<LabelSettings> {
    ["RP-X1", "RP-X2", "RP-X3", "RP-X4"]
        .iter()
        .map(|k| LabelSettings {
            keyword: (*k).into(),
            hypothesis_en: "This is x.".into(),
            hypothesis_es: "Esto es x.".into(),
            threshold: 0.8,
        })
        .collect()
}

const ACCOUNT: &str = "00000000-0000-7000-8000-000000000001";

fn account() -> AccountId {
    ACCOUNT.parse().unwrap()
}

/// Lets other tasks run a random number of times.
async fn pause(world: &Shared) {
    let n = lock(world).rng.below(4);
    for _ in 0..n {
        tokio::task::yield_now().await;
    }
}

/// Whether an operation fails before acting, and whether its answer is
/// lost after acting.
fn fault(world: &Shared) -> (bool, bool) {
    let mut w = lock(world);
    if !w.faults {
        return (false, false);
    }
    (w.rng.chance(4), w.rng.chance(4))
}

/// Charges a failure to the rows held by a claim, or by every claim of a
/// worker when `prefix` ends in `#`.
fn charge_fault(w: &mut World, prefix: &str) {
    for row in w.rows.values_mut() {
        if row.state == CLASSIFY_PENDING
            && row
                .lease
                .as_deref()
                .is_some_and(|l| l == prefix || (prefix.ends_with('#') && l.starts_with(prefix)))
        {
            row.faults += 1;
        }
    }
}

struct FakeIo(Shared);

#[async_trait]
impl ClassifyIo for FakeIo {
    async fn claim_job(&self, owner: &str, now: i64, until: i64) -> Result<bool, String> {
        pause(&self.0).await;
        let (before, after) = fault(&self.0);
        if before || after {
            charge_fault(&mut lock(&self.0), &format!("{owner}#"));
        }
        if before {
            return Err("claim_job: unreachable".into());
        }
        let got = {
            let mut w = lock(&self.0);
            let free = match &w.job {
                None => true,
                Some((holder, expires)) => holder == owner || *expires <= now,
            };
            if free {
                w.job = Some((owner.to_owned(), until));
            }
            free
        };
        pause(&self.0).await;
        if after {
            return Err("claim_job: answer lost".into());
        }
        Ok(got)
    }

    async fn claim(
        &self,
        token: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> Result<Vec<ClassifyRow>, String> {
        pause(&self.0).await;
        let (before, after) = fault(&self.0);
        if before {
            return Err("claim: unreachable".into());
        }
        let claimed = {
            let mut w = lock(&self.0);
            let due = |row: &Row| {
                row.state == CLASSIFY_PENDING && row.until.is_none_or(|until| until <= now)
            };
            for row in w.rows.values_mut() {
                if due(row) && row.attempts >= MAX_ATTEMPTS {
                    row.state = CLASSIFY_FAILED;
                    row.lease = None;
                    row.until = None;
                }
            }
            let mut claimed = Vec::new();
            for (email, row) in w.rows.iter_mut() {
                if claimed.len() as i64 >= limit {
                    break;
                }
                if due(row) {
                    if row.lease.is_some() {
                        // Its holder's lease ran out.
                        row.faults += 1;
                    }
                    row.lease = Some(token.to_owned());
                    row.until = Some(lease_until);
                    row.attempts += 1;
                    claimed.push(ClassifyRow {
                        account: account(),
                        email: *email,
                        attempts: row.attempts,
                    });
                }
            }
            w.trace.push(format!(
                "{token} claims {:?}",
                claimed.iter().map(|r| r.email).collect::<Vec<_>>()
            ));
            if after {
                // The rows stay leased until the lease ends: count it.
                charge_fault(&mut w, token);
            }
            claimed
        };
        pause(&self.0).await;
        if after {
            return Err("claim: answer lost".into());
        }
        Ok(claimed)
    }

    async fn text(
        &self,
        _account: AccountId,
        email: EmailId,
    ) -> Result<Option<(String, String)>, String> {
        pause(&self.0).await;
        let (before, _) = fault(&self.0);
        if before {
            if let Some(row) = lock(&self.0).rows.get_mut(&email) {
                row.faults += 1;
            }
            return Err("text: blob store unreachable".into());
        }
        let w = lock(&self.0);
        Ok(w.emails
            .contains_key(&email)
            .then(|| (format!("message {email}"), String::new())))
    }

    async fn apply(
        &self,
        token: &str,
        _account: AccountId,
        email: EmailId,
        keywords: Vec<String>,
        _now: i64,
    ) -> Result<ClassifyApplied, String> {
        // A request carries the state of the moment it was sent: the
        // settings the worker applied under are those of now, not of when
        // the store gets to it.
        let sent_under = lock(&self.0).settings.clone();
        pause(&self.0).await;
        let (before, after) = fault(&self.0);
        if before {
            charge_fault(&mut lock(&self.0), token);
            return Err("apply: unreachable".into());
        }
        let applied = {
            let mut w = lock(&self.0);
            let row = w.rows.get(&email).map(|r| RowState {
                state: r.state.to_owned(),
                lease: r.lease.clone(),
            });
            let state = w.emails.get(&email).map(|e| EmailState {
                keywords: e.keywords.iter().cloned().collect(),
                roles: vec![Some(if e.junk { "junk" } else { "inbox" }.to_owned())],
            });
            let plan = plan_apply(row.as_ref(), token, state.as_ref(), &keywords);
            w.trace
                .push(format!("{token} applies {keywords:?} to {email}: {plan:?}"));
            let applied = match plan {
                ApplyPlan::Gone => ClassifyApplied::Gone,
                ApplyPlan::LeaseLost => ClassifyApplied::LeaseLost,
                ApplyPlan::Skip(why) => {
                    check_finish(&mut w, token, email);
                    if let Some(row) = w.rows.get_mut(&email) {
                        row.state = CLASSIFY_SKIPPED;
                        row.lease = None;
                    }
                    ClassifyApplied::Skipped(why)
                }
                ApplyPlan::Add(add) => {
                    check_finish(&mut w, token, email);
                    check_add(&mut w, email, &add, &sent_under);
                    if let Some(e) = w.emails.get_mut(&email) {
                        e.keywords.extend(add.iter().cloned());
                    }
                    for k in &add {
                        w.added.insert((email, k.clone()));
                    }
                    *w.applies.entry(email).or_default() += 1;
                    if let Some(row) = w.rows.get_mut(&email) {
                        row.state = CLASSIFY_DONE;
                        row.lease = None;
                    }
                    ClassifyApplied::Added(add)
                }
            };
            if after {
                charge_fault(&mut w, token);
            }
            applied
        };
        pause(&self.0).await;
        if after {
            return Err("apply: answer lost".into());
        }
        Ok(applied)
    }

    async fn retry(
        &self,
        token: &str,
        _account: AccountId,
        email: EmailId,
        retry_at: i64,
        _error: &str,
    ) -> Result<bool, String> {
        pause(&self.0).await;
        let mut w = lock(&self.0);
        let Some(row) = w.rows.get_mut(&email) else {
            return Ok(false);
        };
        if row.state != CLASSIFY_PENDING || row.lease.as_deref() != Some(token) {
            return Ok(false);
        }
        row.lease = None;
        row.until = Some(retry_at);
        w.trace.push(format!("{token} gives {email} back"));
        Ok(true)
    }

    async fn release(&self, token: &str) -> Result<u64, String> {
        pause(&self.0).await;
        let mut w = lock(&self.0);
        let mut n = 0;
        for row in w.rows.values_mut() {
            if row.state == CLASSIFY_PENDING && row.lease.as_deref() == Some(token) {
                row.lease = None;
                row.until = None;
                row.attempts = (row.attempts - 1).max(0);
                n += 1;
            }
        }
        w.trace.push(format!("{token} releases {n}"));
        Ok(n)
    }
}

/// Rule 2, checked apart from `plan_apply`: only the holder of a pending
/// row finishes it, and only once.
fn check_finish(w: &mut World, token: &str, email: EmailId) {
    let ok = w
        .rows
        .get(&email)
        .is_some_and(|r| r.state == CLASSIFY_PENDING && r.lease.as_deref() == Some(token));
    if !ok {
        w.violations.push(format!(
            "rule 2: {token} finished {email}, which it does not hold"
        ));
    }
}

/// Rules 3, 4 and 6 for an addition.
fn check_add(w: &mut World, email: EmailId, add: &[String], settings: &Settings) {
    let mut bad = Vec::new();
    if w.applies.get(&email).copied().unwrap_or(0) >= 1 {
        bad.push(format!("rule 3: {email} applied twice"));
    }
    match w.emails.get(&email) {
        None => bad.push(format!("rule 4: keywords for the deleted {email}")),
        Some(e) if e.junk => bad.push(format!("rule 4: keywords for {email} in Junk")),
        Some(e) => {
            if e.keywords.len() + add.len() > MAX_KEYWORDS {
                bad.push(format!("rule 3: {email} over the keyword limit"));
            }
        }
    }
    let c = &settings.classify;
    if !c.enabled {
        bad.push(format!("rule 6: {email} classified while off"));
    }
    if add.len() > c.max_per_message {
        bad.push(format!("rule 6: {email} got {} keywords", add.len()));
    }
    let labels: Vec<String> = c
        .labels
        .iter()
        .map(|l| l.keyword.to_ascii_lowercase())
        .collect();
    for k in add {
        if !labels.contains(k) {
            bad.push(format!("rule 6: {email} got {k} of other settings"));
        }
        if w.removed.contains(&(email, k.clone())) {
            bad.push(format!("rule 3: {k} added again to {email}"));
        }
    }
    w.violations.extend(bad);
}

struct FakeCategorizer(Shared);

#[async_trait]
impl Categorizer for FakeCategorizer {
    fn ready(&self) -> bool {
        lock(&self.0).model_ready
    }

    async fn categorize(
        &self,
        subject: String,
        _body: String,
        settings: ClassifySettings,
    ) -> Result<Vec<String>, String> {
        // A long inference: other things happen meanwhile.
        let n = lock(&self.0).rng.below(12);
        for _ in 0..n {
            tokio::task::yield_now().await;
        }
        let mut w = lock(&self.0);
        if !w.model_ready {
            return Err("the zero-shot model is not loaded".into());
        }
        let id: usize = subject.trim_start_matches("message ").parse().unwrap_or(0);
        if w.faults && w.rng.chance(8) {
            if let Some(row) = w.rows.get_mut(&(id as EmailId)) {
                row.faults += 1;
            }
            return Err("timed out".into());
        }
        let labels = &settings.labels;
        let mut out: Vec<String> = [id, id / 2, id / 3, id / 5]
            .iter()
            .map(|i| labels[i % labels.len()].keyword.to_ascii_lowercase())
            .collect();
        out.dedup();
        out.truncate(settings.max_per_message);
        Ok(out)
    }
}

fn spawn_worker(world: &Shared, generation: usize, index: usize) -> tokio::task::JoinHandle<()> {
    let settings_world = world.clone();
    let clock_world = world.clone();
    let worker = Worker::new(
        Arc::new(FakeIo(world.clone())),
        Arc::new(FakeCategorizer(world.clone())),
        Arc::new(move || lock(&settings_world).settings.clone()),
        Arc::new(move || lock(&clock_world).now),
        format!("node{index}.{generation}"),
    );
    let world = world.clone();
    tokio::spawn(async move {
        loop {
            let _ = worker.run_once().await;
            pause(&world).await;
            tokio::task::yield_now().await;
        }
    })
}

fn settings_variant(rng: &mut Rng, current: &Settings) -> Settings {
    let mut s = current.clone();
    match rng.below(4) {
        0 => s.classify.enabled = !s.classify.enabled,
        1 => {
            s.classify.labels = if s.classify.labels.len() == 4 {
                rp_spam::classify::default_labels()
            } else {
                labels_b()
            }
        }
        2 => s.classify.max_per_message = 1 + rng.below(3) as usize,
        _ => s.classify.batch_size = 1 + rng.below(5) as usize,
    }
    s
}

fn fail(seed: u64, world: &World, what: &str) -> ! {
    let start = world.trace.len().saturating_sub(60);
    panic!(
        "seed {seed}: {what}\nviolations: {:?}\ntrace (last {}):\n  {}",
        world.violations,
        world.trace.len() - start,
        world.trace[start..].join("\n  ")
    );
}

async fn run(seed: u64, steps: usize) {
    let mut settings = Settings::default();
    settings.classify.enabled = true;
    settings.classify.batch_size = 3;
    let world: Shared = Arc::new(Mutex::new(World {
        rng: Rng(seed),
        now: 1_000_000,
        settings: Arc::new(settings),
        model_ready: true,
        faults: true,
        next_email: 1,
        emails: BTreeMap::new(),
        rows: BTreeMap::new(),
        job: None,
        applies: BTreeMap::new(),
        removed: HashSet::new(),
        added: HashSet::new(),
        trace: Vec::new(),
        violations: Vec::new(),
    }));
    let mut workers: Vec<tokio::task::JoinHandle<()>> =
        (0..2).map(|i| spawn_worker(&world, 0, i)).collect();
    let mut owners: Vec<String> = (0..2).map(|i| format!("node{i}.0")).collect();
    let mut generation = 1;
    for _ in 0..steps {
        {
            let mut w = lock(&world);
            let w = &mut *w;
            let action = w.rng.below(100);
            let pick = |w: &mut World| -> Option<EmailId> {
                let ids: Vec<EmailId> = w.emails.keys().copied().collect();
                (!ids.is_empty()).then(|| ids[w.rng.below(ids.len() as u64) as usize])
            };
            match action {
                // A delivery; queued only when on and not to Junk (rule 1
                // is the caller's).
                0..=24 => {
                    let id = w.next_email;
                    w.next_email += 1;
                    let junk = w.rng.chance(15);
                    w.emails.insert(
                        id,
                        Email {
                            keywords: BTreeSet::new(),
                            junk,
                        },
                    );
                    if !junk && w.settings.classify.enabled {
                        w.rows.insert(
                            id,
                            Row {
                                state: CLASSIFY_PENDING,
                                lease: None,
                                until: None,
                                attempts: 0,
                                faults: 0,
                            },
                        );
                    }
                    w.trace.push(format!("deliver {id} junk={junk}"));
                }
                // The user adds a keyword, sometimes one of ours.
                25..=34 => {
                    if let Some(id) = pick(w) {
                        let keyword = match w.rng.below(3) {
                            0 => "rp-finance".to_owned(),
                            1 => "rp-x1".to_owned(),
                            _ => format!("user{}", w.rng.below(40)),
                        };
                        let e = w.emails.get_mut(&id).unwrap();
                        if e.keywords.len() < MAX_KEYWORDS {
                            e.keywords.insert(keyword.clone());
                            w.removed.remove(&(id, keyword.clone()));
                            w.trace.push(format!("user adds {keyword} to {id}"));
                        }
                    }
                }
                // The user removes one.
                35..=44 => {
                    if let Some(id) = pick(w) {
                        let e = w.emails.get_mut(&id).unwrap();
                        let list: Vec<String> = e.keywords.iter().cloned().collect();
                        if !list.is_empty() {
                            let k = list[w.rng.below(list.len() as u64) as usize].clone();
                            w.emails.get_mut(&id).unwrap().keywords.remove(&k);
                            if w.added.contains(&(id, k.clone())) {
                                w.removed.insert((id, k.clone()));
                            }
                            w.trace.push(format!("user removes {k} from {id}"));
                        }
                    }
                }
                // Into or out of Junk.
                45..=51 => {
                    if let Some(id) = pick(w) {
                        let e = w.emails.get_mut(&id).unwrap();
                        e.junk = !e.junk;
                        w.trace.push(format!("move {id} junk={}", e.junk));
                    }
                }
                // Deleted, with its row (cascade).
                52..=57 => {
                    if let Some(id) = pick(w) {
                        w.emails.remove(&id);
                        w.rows.remove(&id);
                        w.trace.push(format!("delete {id}"));
                    }
                }
                // A full keyword list.
                58..=59 => {
                    if let Some(id) = pick(w) {
                        let e = w.emails.get_mut(&id).unwrap();
                        let mut i = 0;
                        while e.keywords.len() < MAX_KEYWORDS - 1 {
                            e.keywords.insert(format!("filler{i}"));
                            i += 1;
                        }
                        w.trace.push(format!("fill {id}"));
                    }
                }
                60..=71 => {
                    let jump = 1 + w.rng.below(400) as i64;
                    w.now += jump;
                    w.trace.push(format!("clock +{jump}"));
                }
                72..=77 => {
                    let next = settings_variant(&mut w.rng, &w.settings);
                    w.trace.push(format!(
                        "settings enabled={} labels={} max={}",
                        next.classify.enabled,
                        next.classify.labels.len(),
                        next.classify.max_per_message
                    ));
                    w.settings = Arc::new(next);
                }
                78..=79 => {
                    w.model_ready = !w.model_ready;
                    w.trace.push(format!("model ready={}", w.model_ready));
                }
                80..=84 => {
                    let i = w.rng.below(workers.len() as u64) as usize;
                    workers[i].abort();
                    let owner = owners[i].clone();
                    charge_fault(w, &format!("{owner}#"));
                    w.trace.push(format!("crash worker {owner}"));
                }
                _ => {}
            }
        }
        // A crashed worker's node starts again under a new name.
        for (i, handle) in workers.iter_mut().enumerate() {
            if handle.is_finished() {
                *handle = spawn_worker(&world, generation, i);
                owners[i] = format!("node{i}.{generation}");
                generation += 1;
            }
        }
        let n = lock(&world).rng.below(8);
        for _ in 0..n {
            tokio::task::yield_now().await;
        }
        let w = lock(&world);
        if !w.violations.is_empty() {
            fail(seed, &w, "a rule broke");
        }
    }

    // Liveness: with the faults gone, everything queued ends.
    {
        let mut w = lock(&world);
        w.faults = false;
        w.model_ready = true;
        let mut s = (*w.settings).clone();
        s.classify.enabled = true;
        w.settings = Arc::new(s);
        w.trace.push("faults stop".into());
    }
    for _ in 0..400 {
        lock(&world).now += 300;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        if lock(&world)
            .rows
            .values()
            .all(|r| r.state != CLASSIFY_PENDING)
        {
            break;
        }
    }
    for handle in &workers {
        handle.abort();
    }
    let w = lock(&world);
    if !w.violations.is_empty() {
        fail(seed, &w, "a rule broke");
    }
    if let Some((id, _)) = w.rows.iter().find(|(_, r)| r.state == CLASSIFY_PENDING) {
        fail(seed, &w, &format!("rule 5: {id} never ended"));
    }
    // A row fails only after its claims ran out on failures of the world,
    // not on releases (rule 6) or claims the worker dropped itself.
    for (id, row) in &w.rows {
        if row.state == CLASSIFY_FAILED && row.faults < MAX_ATTEMPTS {
            fail(
                seed,
                &w,
                &format!("rule 5: {id} failed after {} failures", row.faults),
            );
        }
    }
}

fn seeds() -> std::ops::Range<u64> {
    std::env::var("RP_CLASSIFY_SEEDS")
        .ok()
        .and_then(|s| {
            let (a, b) = s.split_once("..")?;
            Some(a.parse().ok()?..b.parse().ok()?)
        })
        .unwrap_or(0..300)
}

#[test]
fn the_worker_keeps_its_rules_under_any_interleaving() {
    for seed in seeds() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(run(seed, 300));
    }
}

/// Direct cases, one per finding.
mod direct {
    use super::*;

    fn world(settings: Settings) -> Shared {
        Arc::new(Mutex::new(World {
            rng: Rng(1),
            now: 1_000_000,
            settings: Arc::new(settings),
            model_ready: true,
            faults: false,
            next_email: 2,
            emails: BTreeMap::from([(
                1,
                Email {
                    keywords: BTreeSet::new(),
                    junk: false,
                },
            )]),
            rows: BTreeMap::from([(
                1,
                Row {
                    state: CLASSIFY_PENDING,
                    lease: None,
                    until: None,
                    attempts: 0,
                    faults: 0,
                },
            )]),
            job: None,
            applies: BTreeMap::new(),
            removed: HashSet::new(),
            added: HashSet::new(),
            trace: Vec::new(),
            violations: Vec::new(),
        }))
    }

    fn on() -> Settings {
        let mut s = Settings::default();
        s.classify.enabled = true;
        s
    }

    fn worker(world: &Shared, categorizer: Arc<dyn Categorizer>) -> Worker {
        let (a, b) = (world.clone(), world.clone());
        Worker::new(
            Arc::new(FakeIo(world.clone())),
            categorizer,
            Arc::new(move || lock(&a).settings.clone()),
            Arc::new(move || lock(&b).now),
            "node".into(),
        )
    }

    /// Changes the settings while the model answers.
    struct Switching(Shared, Settings);

    #[async_trait]
    impl Categorizer for Switching {
        fn ready(&self) -> bool {
            true
        }
        async fn categorize(
            &self,
            _: String,
            _: String,
            _: ClassifySettings,
        ) -> Result<Vec<String>, String> {
            lock(&self.0).settings = Arc::new(self.1.clone());
            Ok(vec!["rp-finance".into()])
        }
    }

    #[tokio::test]
    async fn an_answer_under_replaced_settings_is_not_applied_and_the_claim_not_counted() {
        let w = world(on());
        let mut other = on();
        other.classify.labels = labels_b();
        let round = worker(&w, Arc::new(Switching(w.clone(), other)))
            .run_once()
            .await
            .unwrap();
        assert!(round.stopped);
        let w = lock(&w);
        assert!(w.emails[&1].keywords.is_empty());
        assert_eq!(w.rows[&1].attempts, 0);
        assert_eq!(w.rows[&1].lease, None);
    }

    #[tokio::test]
    async fn switched_off_mid_batch_applies_nothing() {
        let w = world(on());
        let round = worker(&w, Arc::new(Switching(w.clone(), Settings::default())))
            .run_once()
            .await
            .unwrap();
        assert!(round.stopped);
        assert!(lock(&w).emails[&1].keywords.is_empty());
    }

    #[tokio::test]
    async fn switched_off_the_queue_is_not_touched() {
        let w = world(Settings::default());
        let round = worker(&w, Arc::new(FakeCategorizer(w.clone())))
            .run_once()
            .await
            .unwrap();
        assert!(round.idle);
        let w = lock(&w);
        assert_eq!(w.job, None);
        assert_eq!(w.rows[&1].attempts, 0);
    }

    #[tokio::test]
    async fn without_a_model_nothing_is_claimed() {
        let w = world(on());
        lock(&w).model_ready = false;
        let round = worker(&w, Arc::new(FakeCategorizer(w.clone())))
            .run_once()
            .await
            .unwrap();
        assert!(round.idle);
        assert_eq!(lock(&w).rows[&1].attempts, 0);
    }

    #[tokio::test]
    async fn a_failed_answer_waits_before_the_next_claim() {
        struct Failing;
        #[async_trait]
        impl Categorizer for Failing {
            fn ready(&self) -> bool {
                true
            }
            async fn categorize(
                &self,
                _: String,
                _: String,
                _: ClassifySettings,
            ) -> Result<Vec<String>, String> {
                Err("timed out".into())
            }
        }
        let w = world(on());
        let worker = worker(&w, Arc::new(Failing));
        assert_eq!(worker.run_once().await.unwrap().retried, 1);
        assert_eq!(worker.run_once().await.unwrap().claimed, 0);
        lock(&w).now += backoff(1);
        assert_eq!(worker.run_once().await.unwrap().claimed, 1);
    }

    #[tokio::test]
    async fn another_node_holding_the_job_keeps_this_one_out() {
        let w = world(on());
        lock(&w).job = Some(("other".into(), 2_000_000));
        let round = worker(&w, Arc::new(FakeCategorizer(w.clone())))
            .run_once()
            .await
            .unwrap();
        assert!(round.not_holder);
        assert_eq!(lock(&w).rows[&1].attempts, 0);
    }
}
