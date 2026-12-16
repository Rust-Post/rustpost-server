//! The model test of [`super::control`]: three nodes reload, train and
//! activate against a fake store whose every call is sent, reaches the
//! store (or not) and is answered (or lost) in an order a seeded random
//! number generator picks, while other processes activate versions, add
//! broken ones, delete old ones and cancel jobs. Flows are dropped at
//! random, as a time limit would; what they sent may still reach the
//! store. The rules of `control` are checked after every step; a failure
//! prints the seed and the trace.
//!
//! `RP_MODEL_SEEDS` sets the number of seeds (default 500),
//! `RP_MODEL_SEED` runs one.

use super::control::{
    self, Fit, FitRequest, Head, Lease, NewVersion, Node, Port, PortError, PortResult, Refusal,
    Reloaded, TrainFailure, TrainOptions, TrainReport,
};
use rp_spam::Label;
use rp_spam::engine::BoxFuture;
use rp_spam::features::FeatureKey;
use rp_spam::metrics::Metrics;
use rp_spam::ml::train::XorShift;
use rp_spam::ml::{Evaluation, LogisticModel, MlAnalyzer, Model, TrainConfig, TrainError};
use rp_store::spam::{Activation, ActiveGuard, CorpusCounts, CorpusCursor, CorpusSample, JobFence};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

const BITS: u8 = 10;
const NODES: usize = 3;
const STEPS: usize = 400;
const MIN_SAMPLES: u64 = 5;

#[derive(Clone, Debug)]
enum CallKind {
    Active,
    Head(String),
    Weights(String),
    Counts,
    Page(bool),
    Fit(bool),
    /// With the job its fence names.
    Insert(Option<usize>),
    Activate(String, ActiveGuard, Option<usize>),
    Renew(usize),
}

#[derive(Clone, Debug)]
enum Reply {
    Head(Option<Head>),
    Weights(Option<Vec<u8>>),
    Counts(CorpusCounts),
    Page(Vec<CorpusSample>),
    Fit(Box<Result<Fit, TrainError>>),
    Inserted(Option<Head>),
    Activation(Activation),
    Renewed(bool),
}

#[derive(Clone, Debug)]
enum State {
    Sent,
    Applied(Reply),
    Answered(Result<Reply, PortError>),
    Taken,
}

#[derive(Debug)]
struct Call {
    flow: usize,
    kind: CallKind,
    state: State,
    applied: Option<usize>,
    answered: Option<usize>,
}

struct StoredModel {
    id: String,
    version: i64,
    bits: i64,
    bytes: Vec<u8>,
    /// What strict loading says.
    usable: bool,
    deleted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlowKind {
    Reload,
    Train(usize),
    Admin,
}

struct Flow {
    kind: FlowKind,
    node: usize,
    admin_id: Option<String>,
    done: bool,
    /// The training's first answer about the active version.
    snapshot: Option<Option<Head>>,
    /// The version the training's fit compared against.
    compared: Option<Option<i64>>,
    fit: Option<Fit>,
    fit_answered: Option<usize>,
    inserted: Option<(Head, usize)>,
    /// The activation's outcome and when it reached the store.
    activation: Option<(Activation, usize)>,
    activation_answered: bool,
    /// Lease renewals answered: when sent, and whether the answer was yes.
    renewals: Vec<(usize, bool)>,
    /// The corpus counts the training was told.
    counts: Option<CorpusCounts>,
}

struct World {
    step: usize,
    rng: XorShift,
    models: Vec<StoredModel>,
    next_version: i64,
    active: Option<String>,
    /// The number of the current activation (rule 5's guard).
    activation: Option<i64>,
    next_activation: i64,
    /// When the active version last changed.
    last_change: usize,
    corpus: CorpusCounts,
    cancelled: Vec<bool>,
    calls: Vec<Call>,
    flows: Vec<Flow>,
    /// Per node: when the newest completed reload read the active version.
    synced: [Option<usize>; NODES],
    trace: Vec<String>,
    violation: Option<String>,
    /// What happened how often, to show the run covers the cases.
    coverage: BTreeMap<&'static str, u64>,
}

impl World {
    fn count(&mut self, what: &'static str) {
        *self.coverage.entry(what).or_default() += 1;
    }

    fn note(&mut self, line: String) {
        let step = self.step;
        self.trace.push(format!("{step:4} {line}"));
    }

    fn fail(&mut self, why: String) {
        if self.violation.is_none() {
            self.note(format!("VIOLATION: {why}"));
            self.violation = Some(why);
        }
    }

    fn model(&self, id: &str) -> Option<&StoredModel> {
        self.models.iter().find(|m| m.id == id && !m.deleted)
    }

    fn head(&self, id: &str) -> Option<Head> {
        self.model(id).map(|m| Head {
            id: m.id.clone(),
            version: m.version,
            bits: m.bits,
            feature_space: 1,
            activation: if self.active.as_deref() == Some(id) {
                self.activation
            } else {
                None
            },
        })
    }

    /// The version a node must use when it is in step: the active one if
    /// it can be used, else none.
    fn expected(&self) -> Option<i64> {
        let id = self.active.as_ref()?;
        let model = self.models.iter().find(|m| &m.id == id)?;
        model.usable.then_some(model.version)
    }

    fn add_model(&mut self, bits: u8, broken: u8) -> String {
        let version = self.next_version;
        self.next_version += 1;
        let id = format!("m{version}");
        let model = LogisticModel::zeros(bits, &fake_key()).with_version(version);
        let (bytes, usable) = match broken {
            1 => {
                let mut bytes = model.to_bytes();
                let at = bytes.len() / 2;
                bytes[at] ^= 0x40;
                (bytes, false)
            }
            2 => (
                model
                    .with_extractor_version(rp_spam::features::EXTRACTOR_VERSION + 1)
                    .to_bytes(),
                false,
            ),
            // Trained before the installation secret changed.
            3 => (
                LogisticModel::zeros(bits, &FeatureKey::from_secret(&[10; 32]))
                    .with_version(version)
                    .to_bytes(),
                false,
            ),
            _ => (model.to_bytes(), true),
        };
        self.models.push(StoredModel {
            id: id.clone(),
            version,
            bits: i64::from(bits),
            bytes,
            usable,
            deleted: false,
        });
        id
    }

    fn set_active(&mut self, id: Option<String>) {
        if self.active != id {
            self.activation = id.as_ref().map(|_| {
                self.next_activation += 1;
                self.next_activation
            });
            self.active = id;
            self.last_change = self.step;
        }
    }

    fn random_metrics(&mut self) -> Evaluation {
        Evaluation {
            samples: 20,
            log_loss: 0.05 + self.rng.unit() * 0.3,
            false_positive_rate: self.rng.unit() * 0.02,
            ..Evaluation::default()
        }
    }

    /// The store acts on a call, with what it holds now.
    fn apply(&mut self, index: usize) {
        let flow = self.calls[index].flow;
        let kind = self.calls[index].kind.clone();
        let reply = match &kind {
            CallKind::Active => Reply::Head(self.active.clone().and_then(|id| self.head(&id))),
            CallKind::Head(id) => Reply::Head(self.head(id)),
            CallKind::Weights(id) => Reply::Weights(self.model(id).map(|m| m.bytes.clone())),
            CallKind::Counts => Reply::Counts(self.corpus),
            CallKind::Page(first) => Reply::Page(if *first {
                (0..6u8)
                    .map(|i| CorpusSample {
                        digest: vec![i; 32],
                        label: "spam".into(),
                        source: "admin".into(),
                        feature_space: 1,
                        features: Vec::new(),
                        org: None,
                        account: None,
                        created_at: i64::from(10 - i),
                        label_order: Vec::new(),
                    })
                    .collect()
            } else {
                Vec::new()
            }),
            CallKind::Fit(with_active) => {
                if self.rng.below(20) == 0 {
                    Reply::Fit(Box::new(Err(TrainError::EmptySplit)))
                } else {
                    let validation = self.random_metrics();
                    let active_validation = with_active.then(|| self.random_metrics());
                    Reply::Fit(Box::new(Ok(Fit {
                        model: LogisticModel::zeros(BITS, &fake_key()),
                        validation,
                        active_validation,
                        training_samples: 16,
                        validation_samples: 4,
                        epochs: 1,
                        best_epoch: 1,
                    })))
                }
            }
            CallKind::Insert(fence) => {
                if self.fenced(flow, *fence) {
                    Reply::Inserted(None)
                } else {
                    let id = self.add_model(BITS, 0);
                    Reply::Inserted(self.head(&id))
                }
            }
            CallKind::Activate(id, guard, fence) => {
                let outcome = if self.fenced(flow, *fence) {
                    Activation::Fenced
                } else if self.model(id).is_none() {
                    Activation::NotFound
                } else if matches!(guard, ActiveGuard::Expect(e) if *e != self.activation) {
                    Activation::Changed {
                        active: self.active.clone(),
                    }
                } else {
                    Activation::Activated
                };
                if let FlowKind::Train(_) = self.flows[flow].kind
                    && outcome == Activation::Activated
                {
                    // Rule 5: what it displaces is the activation it
                    // compared against.
                    let snapshot = self.flows[flow].snapshot.clone().flatten();
                    let read = snapshot.as_ref().and_then(|h| h.activation);
                    if self.activation != read {
                        let why = format!(
                            "flow {flow}: a training activates over {:?} (activation {:?}), \
                             it read {:?}",
                            self.active, self.activation, snapshot
                        );
                        self.fail(why);
                    }
                    self.flows[flow].activation = Some((outcome.clone(), self.step));
                }
                if outcome == Activation::Activated {
                    self.set_active(Some(id.clone()));
                }
                Reply::Activation(outcome)
            }
            CallKind::Renew(job) => Reply::Renewed(!self.cancelled[*job]),
        };
        self.note(format!(
            "store acts on call {index} of flow {flow}: {kind:?}"
        ));
        let call = &mut self.calls[index];
        call.applied = Some(self.step);
        call.state = State::Applied(reply);
    }

    /// Whether the store refuses a write for `fence`'s job; and rule 6:
    /// a training's write that goes through while its job is cancelled.
    fn fenced(&mut self, flow: usize, fence: Option<usize>) -> bool {
        if let Some(job) = fence
            && self.cancelled[job]
        {
            return true;
        }
        if let FlowKind::Train(job) = self.flows[flow].kind
            && self.cancelled[job]
        {
            self.fail(format!("flow {flow}: writes while job {job} is cancelled"));
        }
        false
    }

    /// Checks made when a flow sends a call (rules 5-7).
    fn on_send(&mut self, flow: usize, kind: &CallKind) {
        let FlowKind::Train(_) = self.flows[flow].kind else {
            return;
        };
        // Rule 6: nothing more after a renewal that said no.
        if self.flows[flow].renewals.iter().any(|(_, ok)| !ok) {
            self.fail(format!("flow {flow}: goes on after its lease said no"));
        }
        // Rule 7: below the minimum, nothing is loaded or trained.
        if matches!(kind, CallKind::Page(_) | CallKind::Fit(_)) {
            let enough = self.flows[flow]
                .counts
                .is_some_and(|c| c.spam >= MIN_SAMPLES as i64 && c.ham >= MIN_SAMPLES as i64);
            if !enough {
                self.fail(format!(
                    "flow {flow}: loads or trains with {:?}",
                    self.flows[flow].counts
                ));
            }
        }
        match kind {
            CallKind::Activate(..) => {
                if let Some(fit) = &self.flows[flow].fit
                    && !not_worse(fit)
                {
                    self.fail(format!("flow {flow}: activates a worse model"));
                }
            }
            CallKind::Fit(with_active) => {
                let snapshot = self.flows[flow].snapshot.clone().flatten();
                let usable = snapshot
                    .as_ref()
                    .and_then(|h| self.models.iter().find(|m| m.id == h.id))
                    .filter(|m| m.usable)
                    .map(|m| m.version);
                let compared = self.flows[flow].compared.flatten();
                if compared != usable || *with_active != usable.is_some() {
                    self.fail(format!(
                        "flow {flow}: trains against {compared:?}, read {usable:?}"
                    ));
                }
            }
            _ => {}
        }
    }
}

/// Rule 5's comparison, written again here so a change to
/// [`control::judge`] shows.
fn not_worse(fit: &Fit) -> bool {
    match &fit.active_validation {
        None => true,
        Some(active) => {
            fit.validation.log_loss <= active.log_loss * 1.02 + 1e-12
                && fit.validation.false_positive_rate <= active.false_positive_rate + 0.005
        }
    }
}

type Shared = Arc<Mutex<World>>;

fn lock(world: &Shared) -> MutexGuard<'_, World> {
    match world.lock() {
        Ok(w) => w,
        Err(p) => p.into_inner(),
    }
}

struct CallFuture {
    world: Shared,
    index: usize,
}

impl Future for CallFuture {
    type Output = Result<Reply, PortError>;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        let mut world = lock(&self.world);
        let call = &mut world.calls[self.index];
        match std::mem::replace(&mut call.state, State::Taken) {
            State::Answered(result) => Poll::Ready(result),
            other => {
                call.state = other;
                Poll::Pending
            }
        }
    }
}

/// The port of one flow: every call is recorded as that flow's.
struct FakePort {
    world: Shared,
    flow: usize,
}

impl FakePort {
    fn send(&self, kind: CallKind) -> CallFuture {
        let mut world = lock(&self.world);
        world.on_send(self.flow, &kind);
        world.calls.push(Call {
            flow: self.flow,
            kind: kind.clone(),
            state: State::Sent,
            applied: None,
            answered: None,
        });
        let index = world.calls.len() - 1;
        world.note(format!("flow {} sends call {index}: {kind:?}", self.flow));
        CallFuture {
            world: self.world.clone(),
            index,
        }
    }
}

macro_rules! expect {
    ($reply:expr, $variant:ident) => {
        match $reply? {
            Reply::$variant(value) => Ok(value),
            other => panic!("unexpected reply {other:?}"),
        }
    };
}

/// The installation's key in the model test; never changes.
fn fake_key() -> FeatureKey {
    FeatureKey::from_secret(&[9; 32])
}

impl Port for FakePort {
    fn key(&self) -> BoxFuture<'_, PortResult<FeatureKey>> {
        Box::pin(std::future::ready(Ok(fake_key())))
    }

    fn active(&self) -> BoxFuture<'_, PortResult<Option<Head>>> {
        let call = self.send(CallKind::Active);
        let world = self.world.clone();
        let flow = self.flow;
        Box::pin(async move {
            let head = expect!(call.await, Head)?;
            let mut world = lock(&world);
            if world.flows[flow].snapshot.is_none() {
                world.flows[flow].snapshot = Some(head.clone());
            }
            Ok(head)
        })
    }

    fn head<'a>(&'a self, id: &'a str) -> BoxFuture<'a, PortResult<Option<Head>>> {
        let call = self.send(CallKind::Head(id.to_owned()));
        Box::pin(async move { expect!(call.await, Head) })
    }

    fn weights<'a>(&'a self, id: &'a str) -> BoxFuture<'a, PortResult<Option<Vec<u8>>>> {
        let call = self.send(CallKind::Weights(id.to_owned()));
        Box::pin(async move { expect!(call.await, Weights) })
    }

    fn counts(&self) -> BoxFuture<'_, PortResult<CorpusCounts>> {
        let call = self.send(CallKind::Counts);
        let world = self.world.clone();
        let flow = self.flow;
        Box::pin(async move {
            let counts = expect!(call.await, Counts)?;
            lock(&world).flows[flow].counts = Some(counts);
            Ok(counts)
        })
    }

    fn page(
        &self,
        _: Label,
        after: Option<CorpusCursor>,
        _: i64,
    ) -> BoxFuture<'_, PortResult<Vec<CorpusSample>>> {
        let call = self.send(CallKind::Page(after.is_none()));
        Box::pin(async move { expect!(call.await, Page) })
    }

    fn fit(&self, request: FitRequest) -> BoxFuture<'_, PortResult<Result<Fit, TrainError>>> {
        {
            let mut world = lock(&self.world);
            world.flows[self.flow].compared = Some(request.active.as_ref().map(|m| m.version()));
        }
        let call = self.send(CallKind::Fit(request.active.is_some()));
        let world = self.world.clone();
        let flow = self.flow;
        Box::pin(async move {
            let fit = *expect!(call.await, Fit)?;
            let mut world = lock(&world);
            let step = world.step;
            world.flows[flow].fit = fit.as_ref().ok().cloned();
            world.flows[flow].fit_answered = Some(step);
            Ok(fit)
        })
    }

    fn insert(
        &self,
        _: NewVersion,
        fence: Option<JobFence>,
    ) -> BoxFuture<'_, PortResult<Option<Head>>> {
        let call = self.send(CallKind::Insert(job_of(fence)));
        let world = self.world.clone();
        let flow = self.flow;
        Box::pin(async move {
            let head = expect!(call.await, Inserted)?;
            if let Some(head) = &head {
                let mut world = lock(&world);
                let step = world.step;
                world.flows[flow].inserted = Some((head.clone(), step));
            }
            Ok(head)
        })
    }

    fn activate<'a>(
        &'a self,
        id: &'a str,
        guard: ActiveGuard,
        fence: Option<JobFence>,
    ) -> BoxFuture<'a, PortResult<Activation>> {
        let call = self.send(CallKind::Activate(id.to_owned(), guard, job_of(fence)));
        let world = self.world.clone();
        let flow = self.flow;
        Box::pin(async move {
            let outcome = expect!(call.await, Activation)?;
            lock(&world).flows[flow].activation_answered = true;
            Ok(outcome)
        })
    }
}

fn job_of(fence: Option<JobFence>) -> Option<usize> {
    fence.map(|f| f.job.parse().expect("a job index"))
}

struct FakeLease {
    port: FakePort,
    job: usize,
}

impl Lease for FakeLease {
    fn renew<'a>(&'a self, _: &'a str) -> BoxFuture<'a, PortResult<bool>> {
        let call = self.port.send(CallKind::Renew(self.job));
        let sent = lock(&self.port.world).step;
        let world = self.port.world.clone();
        let flow = self.port.flow;
        Box::pin(async move {
            let reply = call.await;
            // Recorded whatever came back: a failed renewal is not a yes.
            let yes = matches!(reply, Ok(Reply::Renewed(true)));
            lock(&world).flows[flow].renewals.push((sent, yes));
            expect!(reply, Renewed)
        })
    }

    fn fence(&self) -> JobFence {
        JobFence {
            job: self.job.to_string(),
            owner: "fake".into(),
        }
    }
}

// Test-only, a few hundred at a time.
#[allow(clippy::large_enum_variant)]
enum Outcome {
    Reload(PortResult<Reloaded>),
    Train(Result<TrainReport, TrainFailure>),
    Admin(PortResult<Result<Reloaded, Refusal>>),
}

type Running = Pin<Box<dyn Future<Output = Outcome> + Send>>;

struct Run {
    world: Shared,
    nodes: Vec<Arc<Node>>,
    running: Vec<Option<Running>>,
}

fn options() -> TrainOptions {
    TrainOptions {
        config: TrainConfig {
            bits: BITS,
            epochs: 1,
            learning_rate: 0.1,
            l2: 0.0,
            min_samples: MIN_SAMPLES,
            patience: 1,
            seed: 1,
        },
        max_per_class: 100,
        budget_bytes: 1 << 20,
        page: 10,
        created_by: "test".into(),
    }
}

impl Run {
    fn new(seed: u64) -> Self {
        let mut world = World {
            step: 0,
            rng: XorShift::new(seed),
            models: Vec::new(),
            next_version: 1,
            active: None,
            activation: None,
            next_activation: 0,
            last_change: 0,
            corpus: CorpusCounts {
                spam: 10,
                ham: 10,
                newest: Some(1),
            },
            cancelled: Vec::new(),
            calls: Vec::new(),
            flows: Vec::new(),
            synced: [None; NODES],
            trace: Vec::new(),
            violation: None,
            coverage: BTreeMap::new(),
        };
        world.add_model(BITS, 0);
        let nodes = (0..NODES)
            .map(|_| {
                Arc::new(Node::new(
                    Arc::new(MlAnalyzer::new()),
                    Arc::new(Metrics::default()),
                ))
            })
            .collect();
        Self {
            world: Arc::new(Mutex::new(world)),
            nodes,
            running: Vec::new(),
        }
    }

    fn start(&mut self, kind: FlowKind, node: usize, admin_id: Option<String>) {
        let flow = {
            let mut world = lock(&self.world);
            world.flows.push(Flow {
                kind,
                node,
                admin_id: admin_id.clone(),
                done: false,
                snapshot: None,
                compared: None,
                fit: None,
                fit_answered: None,
                inserted: None,
                activation: None,
                activation_answered: false,
                renewals: Vec::new(),
                counts: None,
            });
            let flow = world.flows.len() - 1;
            world.note(format!(
                "flow {flow} starts: {kind:?} on node {node} {admin_id:?}"
            ));
            flow
        };
        let port = FakePort {
            world: self.world.clone(),
            flow,
        };
        let node = self.nodes[node].clone();
        let running: Running = match kind {
            FlowKind::Reload => Box::pin(async move { Outcome::Reload(node.reload(&port).await) }),
            FlowKind::Train(job) => Box::pin(async move {
                let lease = FakeLease {
                    port: FakePort {
                        world: port.world.clone(),
                        flow: port.flow,
                    },
                    job,
                };
                Outcome::Train(control::train(&port, &lease, &options()).await)
            }),
            FlowKind::Admin => {
                let id = admin_id.unwrap_or_default();
                Box::pin(
                    async move { Outcome::Admin(control::activate(&node, &port, &id, BITS).await) },
                )
            }
        };
        self.running.push(Some(running));
    }

    fn poll_all(&mut self) {
        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..3 {
            for flow in 0..self.running.len() {
                let Some(running) = self.running[flow].as_mut() else {
                    continue;
                };
                if let Poll::Ready(outcome) = running.as_mut().poll(&mut context) {
                    self.running[flow] = None;
                    self.finished(flow, outcome);
                }
            }
        }
    }

    /// Checks made when a flow returns (rules 2, 8; the report).
    fn finished(&mut self, flow: usize, outcome: Outcome) {
        let mut world = lock(&self.world);
        world.flows[flow].done = true;
        let node = world.flows[flow].node;
        let read = world
            .calls
            .iter()
            .filter(|c| c.flow == flow && matches!(c.kind, CallKind::Active))
            .filter_map(|c| c.applied)
            .max();
        let summary = match &outcome {
            Outcome::Reload(r) => format!("{r:?}"),
            Outcome::Train(r) => format!("{r:?}"),
            Outcome::Admin(r) => format!("{r:?}"),
        };
        world.note(format!("flow {flow} returns {summary}"));
        let what = match &outcome {
            Outcome::Reload(Ok(Reloaded::Installed(_))) => "reload installed",
            Outcome::Reload(Ok(Reloaded::Cleared(_))) => "reload cleared",
            Outcome::Reload(Ok(Reloaded::Unchanged)) => "reload unchanged",
            Outcome::Reload(Err(_)) => "reload failed",
            Outcome::Train(Ok(r)) if r.activated => "training activated",
            Outcome::Train(Ok(r)) if r.reason.contains("another version") => {
                "training lost to another activation"
            }
            Outcome::Train(Ok(_)) => "training kept inactive",
            Outcome::Train(Err(TrainFailure::Stale)) => "training stale",
            Outcome::Train(Err(TrainFailure::NotEnoughSamples { .. })) => "training too few",
            Outcome::Train(Err(_)) => "training failed",
            Outcome::Admin(Ok(Ok(_))) => "admin activated",
            Outcome::Admin(Ok(Err(Refusal::DimensionBits { .. }))) => "admin refused bits",
            Outcome::Admin(Ok(Err(Refusal::Unusable(_)))) => "admin refused unusable",
            Outcome::Admin(Ok(Err(Refusal::NotFound))) => "admin not found",
            Outcome::Admin(Err(_)) => "admin failed",
        };
        world.count(what);
        let synced = match &outcome {
            Outcome::Reload(Ok(_)) | Outcome::Admin(Ok(Ok(_))) => read,
            _ => None,
        };
        if let Some(read) = synced {
            let slot = &mut world.synced[node];
            *slot = Some(slot.map_or(read, |s| s.max(read)));
        }
        match outcome {
            Outcome::Admin(Ok(Ok(_))) => {
                // Rule 8: the node that activated uses it, unless another
                // activation came after.
                let id = world.flows[flow].admin_id.clone();
                let activated_at = world
                    .calls
                    .iter()
                    .filter(|c| c.flow == flow && matches!(c.kind, CallKind::Activate(..)))
                    .filter_map(|c| c.applied)
                    .max();
                let expected = world.expected();
                let installed = self.nodes[node].analyzer().version();
                if world.active == id
                    && activated_at.is_some_and(|at| world.last_change <= at)
                    && installed != expected
                {
                    world.fail(format!(
                        "flow {flow}: node {node} activated {id:?} and holds {installed:?}"
                    ));
                }
            }
            Outcome::Train(Ok(report)) => {
                let applied = matches!(
                    &world.flows[flow].activation,
                    Some((Activation::Activated, _))
                ) && world.flows[flow].activation_answered;
                if report.activated != applied {
                    world.fail(format!(
                        "flow {flow}: reports activated={} but the store says {applied}",
                        report.activated
                    ));
                }
                // A model that is not worse is offered for activation.
                let offered = world
                    .calls
                    .iter()
                    .any(|c| c.flow == flow && matches!(c.kind, CallKind::Activate(..)));
                if let Some(fit) = &world.flows[flow].fit
                    && not_worse(fit)
                    && !offered
                {
                    world.fail(format!("flow {flow}: keeps a model that is not worse"));
                }
                let inserted = world.flows[flow].inserted.as_ref().map(|i| i.0.version);
                if inserted != Some(report.version) {
                    world.fail(format!("flow {flow}: reports version {}", report.version));
                }
            }
            _ => {}
        }
    }

    /// Rules 2 and 4, after every step.
    fn check(&mut self) {
        let mut world = lock(&self.world);
        for (k, node) in self.nodes.iter().enumerate() {
            let model = node.analyzer().model();
            if let Some(model) = &model {
                let stored = world.models.iter().find(|m| m.version == model.version());
                let fine = stored.is_some_and(|m| m.usable);
                if !fine {
                    world.fail(format!(
                        "node {k} uses version {} which does not load",
                        model.version()
                    ));
                }
            }
            if let Some(read) = world.synced[k]
                && read > world.last_change
            {
                let expected = world.expected();
                let installed = model.map(|m| m.version());
                let change = world.last_change;
                world.count("convergence checked");
                if installed != expected {
                    world.fail(format!(
                        "node {k} read the active version at step {read} after the last \
                         change at {change}, and holds {installed:?} instead of {expected:?}"
                    ));
                }
            }
        }
    }

    fn step(&mut self) {
        let roll = {
            let mut world = lock(&self.world);
            world.step += 1;
            world.rng.below(100)
        };
        match roll {
            0..=39 => self.deliver(),
            40..=76 => self.answer(),
            77..=81 => {
                let node = lock(&self.world).rng.below(NODES);
                self.start(FlowKind::Reload, node, None);
            }
            82..=86 => {
                let (node, job) = {
                    let mut world = lock(&self.world);
                    world.cancelled.push(false);
                    (world.rng.below(NODES), world.cancelled.len() - 1)
                };
                self.start(FlowKind::Train(job), node, None);
            }
            87..=89 => {
                let (node, id) = {
                    let mut world = lock(&self.world);
                    let node = world.rng.below(NODES);
                    let id = if world.rng.below(20) == 0 {
                        "missing".to_owned()
                    } else {
                        // Mostly the newest versions, as a console shows.
                        let n = world.models.len();
                        let back = world.rng.below(n.min(4));
                        world.models[n - 1 - back].id.clone()
                    };
                    (node, id)
                };
                self.start(FlowKind::Admin, node, Some(id));
            }
            90 => {
                // Another process activates any version, broken or not.
                let mut world = lock(&self.world);
                let live: Vec<String> = world
                    .models
                    .iter()
                    .filter(|m| !m.deleted)
                    .map(|m| m.id.clone())
                    .collect();
                if world.rng.below(4) == 0 {
                    // Rare, but rule 2 covers it.
                    world.note("someone deactivates every version".into());
                    world.set_active(None);
                } else if !live.is_empty() {
                    let id = live[world.rng.below(live.len())].clone();
                    world.note(format!("someone activates {id}"));
                    world.set_active(Some(id));
                }
            }
            91..=92 => {
                let mut world = lock(&self.world);
                // 0 sound, 1 corrupt, 2 another extractor, 3 another key,
                // 4 sound with other dimension bits.
                let kind = world.rng.below(5) as u8;
                let bits = if kind == 4 { BITS + 2 } else { BITS };
                let id = world.add_model(bits, kind.min(3));
                world.note(format!("someone stores {id} (kind {kind})"));
            }
            93 => {
                let mut world = lock(&self.world);
                if !world.cancelled.is_empty() {
                    let job = {
                        let n = world.cancelled.len();
                        world.rng.below(n)
                    };
                    world.cancelled[job] = true;
                    world.note(format!("job {job} is cancelled"));
                }
            }
            94 => {
                let mut world = lock(&self.world);
                let spam = 2 + world.rng.below(20) as i64;
                let ham = 2 + world.rng.below(20) as i64;
                world.corpus = CorpusCounts {
                    spam,
                    ham,
                    newest: Some(1),
                };
                world.note(format!("corpus now {spam} spam, {ham} ham"));
            }
            95..=96 => {
                // Old inactive versions are deleted.
                let mut world = lock(&self.world);
                let at = {
                    let n = world.models.len();
                    world.rng.below(n)
                };
                if world.active.as_ref() != Some(&world.models[at].id) && !world.models[at].deleted
                {
                    world.models[at].deleted = true;
                    let id = world.models[at].id.clone();
                    world.note(format!("{id} is deleted"));
                }
            }
            _ => {
                // A flow runs out of time and is dropped.
                let live: Vec<usize> = (0..self.running.len())
                    .filter(|f| self.running[*f].is_some())
                    .collect();
                if !live.is_empty() {
                    let flow = live[lock(&self.world).rng.below(live.len())];
                    self.running[flow] = None;
                    lock(&self.world).note(format!("flow {flow} is dropped"));
                }
            }
        }
        self.poll_all();
        self.check();
    }

    /// A sent call reaches the store, or fails on the way.
    fn deliver(&mut self) {
        let mut world = lock(&self.world);
        let sent: Vec<usize> = (0..world.calls.len())
            .filter(|i| matches!(world.calls[*i].state, State::Sent))
            .collect();
        if sent.is_empty() {
            return;
        }
        let index = sent[world.rng.below(sent.len())];
        if world.rng.below(20) == 0 {
            world.calls[index].state = State::Answered(Err(PortError("failed on the way".into())));
            let step = world.step;
            world.calls[index].answered = Some(step);
            world.note(format!("call {index} fails before the store"));
        } else {
            world.apply(index);
        }
    }

    /// An applied call's answer arrives, or is lost.
    fn answer(&mut self) {
        let mut world = lock(&self.world);
        let applied: Vec<usize> = (0..world.calls.len())
            .filter(|i| matches!(world.calls[*i].state, State::Applied(_)))
            .collect();
        if applied.is_empty() {
            return;
        }
        let index = applied[world.rng.below(applied.len())];
        let lost = world.rng.below(20) == 0;
        let State::Applied(reply) = std::mem::replace(&mut world.calls[index].state, State::Sent)
        else {
            unreachable!()
        };
        world.calls[index].state = if lost {
            State::Answered(Err(PortError("answer lost".into())))
        } else {
            State::Answered(Ok(reply))
        };
        let step = world.step;
        world.calls[index].answered = Some(step);
        world.note(format!(
            "call {index} answered{}",
            if lost { " (lost)" } else { "" }
        ));
    }
}

fn run(seed: u64) -> Result<BTreeMap<&'static str, u64>, String> {
    let mut run = Run::new(seed);
    for _ in 0..STEPS {
        run.step();
        let world = lock(&run.world);
        if let Some(why) = &world.violation {
            let tail: Vec<&String> = world.trace.iter().rev().take(80).collect();
            let trace: Vec<&str> = tail.into_iter().rev().map(String::as_str).collect();
            return Err(format!(
                "seed {seed}: {why}\ntrace (last 80 events):\n{}",
                trace.join("\n")
            ));
        }
    }
    Ok(std::mem::take(&mut lock(&run.world).coverage))
}

#[test]
fn model_reload_training_and_activation_keep_the_rules_in_any_order() {
    if let Ok(seed) = std::env::var("RP_MODEL_SEED") {
        let seed: u64 = seed.parse().expect("RP_MODEL_SEED is a number");
        if let Err(failure) = run(seed) {
            panic!("{failure}");
        }
        return;
    }
    let seeds: u64 = std::env::var("RP_MODEL_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let mut coverage: BTreeMap<&'static str, u64> = BTreeMap::new();
    for seed in 0..seeds {
        match run(seed) {
            Ok(counts) => {
                for (what, n) in counts {
                    *coverage.entry(what).or_default() += n;
                }
            }
            Err(failure) => panic!("{failure}"),
        }
    }
    println!("{seeds} seeds × {STEPS} steps: {coverage:#?}");
    if seeds >= 100 {
        for what in [
            "reload installed",
            "reload cleared",
            "training activated",
            "training lost to another activation",
            "training kept inactive",
            "training stale",
            "training too few",
            "admin activated",
            "admin refused bits",
            "admin refused unusable",
            "convergence checked",
        ] {
            assert!(
                coverage.get(what).copied().unwrap_or(0) > 0,
                "never: {what}"
            );
        }
    }
}
