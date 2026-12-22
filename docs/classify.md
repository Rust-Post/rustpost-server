# Local models: phishing score and mail categories

Status: built, as part of the content filter ([spam-engine.md](spam-engine.md)).
The published image is built without model support, so it cannot run these
models; section 6 says how to build one that can.

Two optional transformer models run on the server's CPU, in the server
process:

- **Horizon Labs Phishing & Scam Detector** (`phishing-scam-detector-base`)
  scores every inbound message while the content filter analyzes it. It is
  one more content signal (the `llm` analyzer), never a verdict of its own.
- **Horizon Labs Multilingual Zero-Shot Small**
  (`multilingual-zeroshot-small`) files delivered mail into categories,
  shown in every mail client as IMAP keywords (`RP-Finance`, `RP-Work`, ...)
  and in JMAP as the same keywords.

Everything is off by default. The server works without the model files and
never downloads anything itself. The models run only on the nodes whose
bootstrap config says so (the "AI nodes": `[classify] models = true`, or
no `[classify]` section at all, as on a single server); the
other nodes send the text the phishing model reads to an AI node of the same
cluster. Message text travels only between nodes of the same cluster, over
their internal endpoint, and never leaves it.

## 1. What runs where

The models take about 2 GB of memory (section 7), the mail server alone
about 30 MB. A cluster therefore keeps them on one or two **AI nodes** and
scales every other node freely. Which node is which is part of each node's
bootstrap config (`rustpost.toml`, section 5); the models' settings
(`classify.*`, `analyzers.llm`) stay in the database, the same for the
whole cluster.

```
node without models (any number)              AI node (1 or 2)
────────────────────────────────              ─────────────────
SMTP DATA ──► content filter                  [classify] models = true
                └─ llm analyzer (Io) ──HTTPS──► internal endpoint
                     subject + body text        ([classify] listen)
                     ≤ phishingMaxTokens          └─ phishing model
                     ◄── P(fraud), P(spam) ──────    (blocking pool,
                     → LLM_PHISHING, LLM_SPAM         maxConcurrent)
                                                SMTP DATA of its own:
                                                  llm analyzer (Cpu), local

delivery to a mailbox other than Junk (any node)
     └─► spam_classify_queue (PostgreSQL, one row per email)
            └─ category worker: AI nodes only, one at a time
                 zero-shot model, one pass per label
                 → adds up to 3 keywords to the stored email
```

| | AI node (`models = true`) | Node without models |
|---|---|---|
| Loads the models | the ones the settings want | never |
| `llm` analyzer | runs the phishing model itself | asks an AI node (below) |
| Internal endpoint | with `listen` | none |
| Category worker | yes (job lease: one AI node at a time) | never claims a row |
| Statistical model, Bayes, every other analyzer | yes | yes |

**Categories** need no network call: every node queues delivered mail in
PostgreSQL (`spam_classify_queue`), and only AI nodes take rows from it.
With no AI node, rows wait until one starts. The categories are not
computed on the SMTP path: the zero-shot model needs one inference per
label (nine by default), 0.24–0.45 s per message on a fast CPU, which
delivery must not wait for.

**The phishing score** of a node without models comes from an AI node
(`rp_spam::remote`). The node prepares the text exactly as the local
analyzer would (subject and visible body text, at most
`classify.phishingMaxTokens` tokens), and sends it to an AI node of its
`[classify] ai_nodes` list. Rules of that client:

1. A node without models never loads or runs one: its `llm` analyzer asks
   the AI nodes of its bootstrap config, or reports itself skipped when it
   lists none.
2. An analysis never waits past its budget: what the engine gives the
   analyzer (`limits.analyzerTimeoutMs`, or less when
   `limits.totalTimeoutMs` ends first) less a tenth of it, at most 200 ms,
   so the engine never has to cut it. Each attempt gets an equal share of
   what remains for the attempts that may still follow (AI nodes whose
   breaker is not open).
3. When no AI node answers with a score in time (all down, too slow,
   refusing, busy), the signal is simply absent, as when the analyzer times
   out: the analyzer reports itself skipped, adds no hit, and the rest of
   the content filter and of the antispam goes on. Mail is never held up
   or refused because of it.
4. Each AI node has its own circuit breaker (the one in front of Rspamd,
   docs/spam-engine.md 7): 3 failures in a row open it for 30 seconds, then
   one probe request decides; the probe may take as long as any request
   can, so an AI node that answers slowly but in time is not kept out. A node whose breaker is open is not asked.
   One message asks at most 2 AI nodes, each at most once, so with every AI
   node down a message costs at most 2 requests until the breakers open,
   and none while they are open but each breaker's probe: no retry storm.
5. Load is spread: each message starts at the next AI node in turn
   (round robin), passing over those whose breaker is open.
6. An authenticated answer, even "busy" or "no model loaded", proves the
   AI node is up. No connection, no answer in time, an HTTP error, or an
   answer too large, unreadable or not signed with the cluster's key is a
   failure. A request abandoned because the analysis itself was dropped
   (the engine's deadline) does not count, nor does a timeout when this
   node's own load (waiting for the engine's CPU gate) left the message
   less than half the budget the settings give.
7. A score is taken only from the answer to this request: answers are
   signed over the request's MAC, and an answer that arrives after its
   attempt's share is never read.
8. A test from the console asks without the breakers: it neither waits for
   them nor changes them.
9. A message left without the signal (no AI node answered, or the node
   lists none) is counted and logged as a warning at most once a minute,
   with the count of messages since the last warning, so an outage does
   not flood the log. The warning names each AI node's failure, including
   the TLS error when its certificate does not match. The metrics count every request and every
   message without the signal (section 5, "Status and metrics").

The client's model test (`rp-spam/src/remote/model_tests.rs`) runs 300
seeded interleavings of analyses against three fake AI nodes that answer in
any order, late or never, refuse, get busy, fail and come back, with
analyses abandoned midway, and checks these rules after every step.

**The internal endpoint** of an AI node (`POST /v1/phishing` on
`[classify] listen`) is served on its own listener, never on the public
HTTP listener, and only by a node with `models = true`. Use HTTPS with
the node's `[tls]` certificate files: the URL in `ai_nodes` must name a
host that certificate covers, and the asking nodes must trust its issuer
(a public authority, or an internal one added to their system trust
store). Add the name to the nodes' `/etc/hosts` or internal DNS when it
does not resolve to the AI node's internal address. A managed certificate
(`[tls] managed = true`, docs/acme.md) covers only the cluster's public
names, so it fits only when the AI nodes are reached by one of those. Or
use plain `http://` on an address only the cluster reaches. The node logs a warning when it serves
plain HTTP, and each node without models warns about every `http://` AI
node not on loopback.

1. A request without the time and MAC headers, or with a time too far
   off, is refused (401) before its body is read; a body over 64 KiB is
   refused (413), and one that takes over 10 seconds to arrive (408). At
   most 32 bodies are read at once on the listener before their MAC is
   checked (2 MiB at most); one more is refused at once (503). The
   listener speaks HTTP/1.1 only, so a connection carries one request at
   a time, and at most 256 connections are open.
2. Every request carries the time and an HMAC-SHA-256 over the time, the
   path and the body, with a key derived from the installation secret
   (the one in PostgreSQL that the learners derive their keys from) for
   this purpose alone. A request without it, with another key, or with a
   time more than 60 seconds from the AI node's clock is refused (401)
   before its body is parsed; MACs are compared in constant time. Keep the
   nodes' clocks synchronized (NTP).
3. An authenticated request that asks for more than 384 tokens or is not
   the expected JSON is refused (400).
4. The model runs under the same bound as the AI node's own messages
   (`classify.maxConcurrent`): when that many inferences run, it answers
   "skipped: busy" at once and the client tries the next AI node.
5. Every answer is signed over the request's MAC: no answer can be
   replayed to another request, and a node that is not the cluster's
   cannot answer.

There is no nonce: whoever records a request (on a plain HTTP network)
can send it again within the 60 seconds and make the AI node run the
model once more. That gains them nothing they did not already see, and
costs at most one inference under `classify.maxConcurrent`.

## 2. Getting the models

The models are files the administrator puts on disk. `rustpost models fetch`
downloads them from Hugging Face when you run it; the server never does:

```sh
rustpost models fetch Horizon-Labs/phishing-scam-detector-base /var/lib/rustpost/models
rustpost models fetch Horizon-Labs/multilingual-zeroshot-small /var/lib/rustpost/models
```

Each model goes to `<dir>/<name>`: `config.json`, `tokenizer.json`,
`tokenizer_config.json`, `special_tokens_map.json`, `LICENSE`, `NOTICE`,
`README.md`, `SHA256SUMS` and `onnx/model_quantized.onnx` (`--full`:
`onnx/model.onnx`, fp32). The files come from the commit the revision
(`--revision`, default `main`) resolves to, recorded in `REVISION`. Every
file is checked against the SHA-256 Hugging Face lists for it and against
the repository's `SHA256SUMS`, and the sums are printed. To pin the versions
this document was measured with:

| Model | Commit |
|---|---|
| `Horizon-Labs/multilingual-zeroshot-small` | `414e20d3dcea7913b217342cb7913bfde65a6537` |
| `Horizon-Labs/phishing-scam-detector-base` | `a2fb6db407da057a977e2c669e31c11184120f0f` |

Every AI node needs the same files at the same path (`classify.modelDir`);
nodes without models need none. A server without internet access can copy
the directory from another machine.

### Licences and facts (checked on the model pages, December 2026)

| | Zero-shot small | Phishing & Scam Detector base |
|---|---|---|
| Licence | Apache-2.0 (fine-tune of mmBERT-small, MIT) | Apache-2.0 (fine-tune of mmBERT-base, MIT) |
| Architecture | ModernBERT, 141M parameters, 22 layers, hidden 384 | ModernBERT, 307M parameters, 22 layers, hidden 768 |
| Classes (`id2label`) | 0 `not_entailment`, 1 `entailment` | 0 `legitimate`, 1 `spam`, 2 `fraud` |
| Input | pair: text, hypothesis (`<bos> text <eos> hypothesis <eos>`) | one text (`<bos> text <eos>`) |
| Trained length | up to 1,024 tokens (8k context) | 384 tokens |
| `onnx/model_quantized.onnx` | 268,409,234 bytes, `0ac39494…c05512` | 641,128,988 bytes, `93b2e8e5…6509e0` |
| `onnx/model.onnx` (fp32) | 563,101,474 bytes, `d1301300…b34b4e` | 1,230,733,228 bytes, `b564e766…19b` |
| `tokenizer.json` | 34 MB, BPE (Gemma vocabulary, 256,000 tokens) | the same |

Both ONNX graphs are opset 17 with standard operators only; the quantized
ones keep int8 embeddings (`DequantizeLinear` + `Gather`), everything else
fp32. The `fraud` class covers phishing and scams alike (fake bank,
delivery and tax messages, prizes, fake jobs, credential and payment
requests); `spam` is unwanted advertising. The model cannot tell phishing
from a scam, so there is one rule for `fraud` and one for `spam`.

**Known weakness.** The model card reports, on a real Turkish inbox
(bulwark-bench-tr), that the phishing model flags about half of genuine
institutional messages (bank alerts, one-time codes, parcel tracking,
e-invoices) as unwanted at 0.5, 15% at 0.9 and 9% at 0.95, and that it
catches only 32% of Portuguese smishing at 0.5. It sees only text: not the
sender, the links' reputation or the headers. It is a weak signal here: a
threshold of 0.9, a weight below the Junk threshold, and in the same
correlation group as Bayes and the logistic model, so it never adds to
them (section 3).

## 3. The `llm` analyzer

Rules (catalog, `rp_spam::catalog`):

| Rule | Category | Weight | Fires when |
|---|---|---|---|
| `LLM_PHISHING` | phishing | 2.0 | `P(fraud) ≥ classify.phishingThreshold` (0.9) |
| `LLM_SPAM` | content | 1.5 | `P(spam) ≥ classify.phishingThreshold` |

The hit's factor grows linearly from 0.5 at the threshold to 1 at
certainty. Both rules are in the group `statistical-spam` with `BAYES_SPAM`
and `ML_SPAM`: three classifiers reading the same words should not count
three times, so only the strongest counts. The model is useful most while
Bayes and the logistic model are cold (rule 8 of spam-engine.md).

The analyzer is off by default. Unsaved, `analyzers.llm` reads as
`{ "enabled": false, "observe": true }`: switching it on from the console
keeps it in observation, where its signals are traced but not counted.
Watch the traces for a while (false alarms on your own notifications)
before turning `observe` off.

It reads the subject and the visible body text (plain text, or the HTML's
visible text), whitespace collapsed, links reduced to `scheme://host/…`,
invisible and bidirectional control characters removed, at most
`classify.phishingMaxTokens` tokens (256). It runs on the blocking pool with
the other CPU analyzers, under the engine's time limits; at most
`classify.maxConcurrent` inferences (2) run at once on an AI node, its own
messages and other nodes' requests together, and a message that finds them
all busy skips the analyzer rather than wait. Without the model loaded it
reports itself skipped. Nothing it says trains anything. On a node without
models the same text goes to an AI node (section 1); the thresholds and
the hits are computed on the asking node, from the same settings.

## 4. Categories

After a delivery to a mailbox other than Junk, the email is queued
(`Mail::queue_for_categories`) while `classify.enabled` is on. The worker
(`Mail::run_classify`) takes queued emails, runs the zero-shot model once per
label with that label's hypothesis, and adds the keywords of every label
whose entailment probability reaches the label's `threshold` (0.8), most
probable first, at most `classify.maxPerMessage` (3).

Keywords are case-insensitive in IMAP and JMAP and this server stores them in
lower case, as it does every keyword: `RP-Finance` is `rp-finance` on the
wire. Mail clients show it as the server sends it.

| Keyword | Hypothesis (English, the default) |
|---|---|
| `RP-Finance` | This email is about banking, payments or personal finances. |
| `RP-Shopping` | This email is about an online order, a purchase or a delivery. |
| `RP-Personal` | This email is a personal message from a friend or a relative. |
| `RP-Work` | This email is about a business meeting or a project at work. |
| `RP-Development` | This email is about writing or fixing software. |
| `RP-Promotions` | This email is an advertisement, a promotion or a newsletter. |
| `RP-Travel` | This email is about travel, flights or hotel bookings. |
| `RP-Invoices` | This email is an invoice or a bill to pay. |
| `RP-ActionRequired` | This email asks the reader to do something by a deadline. |

Each label also has a Spanish hypothesis. `classify.hypothesisLanguage`
`en` (default) uses English for every message; `auto` uses the Spanish one
for messages that look Spanish. Measured on the samples of section 7,
English hypotheses classify Spanish mail as well as or better than Spanish
ones: with the Spanish hypotheses the Spanish invoice and the Spanish work
message both also got `RP-Finance`, and with the English ones they did not
(the work message got `RP-ActionRequired` instead, which it asks for). This
matches the model card ("labels and the hypothesis template stay in
English"). The hypotheses were
tuned on those samples; tune them, and the thresholds, on your own mail
with the test endpoint.

### Rules of the queue and the worker

1. Only mail delivered while classification is on, to a mailbox other than
   Junk, is queued, once per email; the row stays while the email does
   (migration 0034, `spam_classify_queue`, deleted with the email).
2. One node works the queue at a time (job lease `spam-classify`), and each
   claim leases its rows to a token of its own. A result is applied only
   while its row is pending and held by that token, in the transaction that
   adds the keywords, so a late answer of a stalled or restarted worker is
   dropped.
3. Keywords are only added, only those the email lacks and that fit
   (30 keywords per email); an email is applied at most once, so a keyword
   the user removes is never added again.
4. An email that is gone is dropped; one now only in Junk or Trash is
   finished without keywords.
5. Each message has a time limit (120 s). A failure gives the row back
   with a growing delay (1, 2, 4, ... 32 minutes); claims are counted, so a
   message that fails or crashes the worker every time fails for good after
   five claims. Without the model loaded nothing is claimed.
6. A batch runs under the classification settings it started with: when
   they change or classification is switched off, it stops, its rows go
   back without counting the claim, and the answer in hand is not applied.
7. At most `classify.batchSize` (20) rows are claimed at a time, one message
   is classified at a time, its text bounded by `classify.maxTokens` (256).
8. Nothing here trains Bayes or the logistic model (spam-engine.md rule 5).

The worker's model test (`rp-mail/src/classify_model_tests.rs`) runs 300
seeded interleavings of two workers with deliveries, keyword edits, moves to
Junk, deletions, settings changes, model loads, clock jumps, failed and lost
answers and crashes, and checks every rule after every step. Removing any
one of the 15 guards of the worker and of `plan_apply` makes the tests fail.

## 5. Settings

### Bootstrap config: which node holds the models

The `[classify]` section of each node's `rustpost.toml` says only where the
models live; it is read at start.

| Key | Default | Meaning |
|---|---|---|
| `models` | unset | This node is an AI node: it loads the models the settings want, runs the phishing model for its own mail and for other nodes, and works the category queue. Unset: `true` when `ai_nodes` is empty, `false` when it lists AI nodes. |
| `listen` | absent | AI nodes only: `ip:port` of the internal endpoint (section 1). Absent: no other node can ask this one. Bind it to an internal address. |
| `ai_nodes` | `[]` | Nodes without models only: the AI nodes to ask, `https://name:port` (or `http://` on a network only the cluster reaches), at most 16. |

So a node without a `[classify]` section holds the models, as every node
did before AI nodes existed, and a single server needs nothing. A node
that lists `ai_nodes` holds none. `models = true` with `ai_nodes`, or
`listen` on a node without models, is a configuration error. `models =
false` without `ai_nodes` is a node that neither holds nor asks: its `llm`
analyzer reports itself skipped, with one warning a minute naming
`[classify]`.

### Engine settings

The `classify` section of the engine settings (`PUT /settings`):

| Field | Default | Range |
|---|---|---|
| `enabled` | `false` | categories for delivered mail |
| `modelDir` | `/var/lib/rustpost/models` | absolute, no `..` |
| `zeroShotModel` | `multilingual-zeroshot-small` | a directory name |
| `phishingModel` | `phishing-scam-detector-base` | a directory name |
| `quantized` | `true` | `onnx/model_quantized.onnx` or `onnx/model.onnx` |
| `threads` | 1 | 1–16, threads of one inference |
| `maxConcurrent` | 2 | 1–16, inferences of the analyzer at once |
| `maxTokens` | 256 | 32–1024, zero-shot input |
| `phishingMaxTokens` | 256 | 32–384, phishing input |
| `phishingThreshold` | 0.9 | 0.5–0.999 |
| `hypothesisLanguage` | `en` | `en`, `auto` |
| `labels` | the nine above | at most 20; `keyword` an IMAP atom of up to 64 characters not starting with `$`, unique ignoring case; hypotheses 3–300 characters; `threshold` 0.5–0.999 |
| `maxPerMessage` | 3 | 1–5 |
| `batchSize` | 20 | 1–200 |

On an AI node, the phishing model is in memory only while
`analyzers.llm.enabled`, the zero-shot model only while `classify.enabled`;
a model no longer wanted is dropped. Models load in the background on each
AI node within ten seconds of a change, one at a time; a load that failed
is retried after five minutes or when the settings change. Nodes without
models never load one, whatever the settings say.

### Status and metrics

`GET /api/admin/antispam/engine/classify` (docs/admin-api.md) shows, besides
the models and the queue: `holdsModels` for the node answering, `aiNodes`
(the AI nodes it asks and each breaker: `closed`, `halfOpen` or `open`),
and `nodes`, every node seen in the last two minutes with its role and its
models or AI nodes. Every node writes its row in `spam_classify_nodes`
(migration 0036) every ten seconds.

The Prometheus metrics of a node without models (`GET /metrics`):

| Metric | Meaning |
|---|---|
| `rustpost_spam_ai_node_requests_total{node,result}` | requests to each AI node: `ok` (a score), `skipped` (busy or no model), `failed` |
| `rustpost_spam_ai_node_breaker_state{node}` | 0 closed, 1 half-open, 2 open |
| `rustpost_spam_ai_unavailable_total` | messages analyzed without the phishing model because no AI node answered |

The `llm` analyzer's own numbers (`rustpost_spam_analyzer_seconds`,
skipped counts) are there as on any node.

### Enabling, step by step

1. Choose the AI nodes and give them `[classify] models = true` (section
   8). Build them with model support (section 6) and fetch the models
   (section 2) on them.
2. Set `classify.modelDir`, and enable `analyzers.llm` with
   `observe: true`.
3. `GET /api/admin/antispam/engine/classify` on an AI node: both slots
   `loaded`, no `error`; on another node, every AI node `closed`. Try
   messages with `POST .../classify/test`.
4. Turn on `classify.enabled`. New mail gets keywords within seconds;
   mail already stored is not classified.
5. After a week of traces, decide whether `LLM_PHISHING` may count
   (`observe: false`).

## 6. Building with model support

Inference uses [tract](https://github.com/sonos/tract) (pure Rust, MIT or
Apache-2.0) behind the `onnx` feature of the `rustpost` crate, off by
default:

```sh
cargo build --release -p rustpost --features onnx
```

For the Docker image, add `--features onnx` to the `cargo build` line of
the build stage. Measured on this branch (Apple M4 Pro, release profile):
the binary grows from 50.5 MB to 81.0 MB, and the build adds 50 crates
(tract, ndarray, rayon, prost, rustfft and their dependencies; licences
MIT, Apache-2.0, BSD-2-Clause, Unlicense-or-MIT, BlueOak-or-MIT-or-Apache).
The models are not in the image: mount the model directory. Without the
feature, `available` is `false` in the status, loads fail with "built
without model support", the analyzer reports itself skipped and the worker
claims nothing.

Why tract and not ONNX Runtime: tract runs both graphs as they are
(ModernBERT's operators, opset 17, int8 embeddings) once the graphs' shape
annotations are ignored and the inputs fixed to `[1, sequence]`, and its
logits match ONNX Runtime 1.32 to about 1e-5. It needs no native library.
ONNX Runtime is 2–5 times faster on long inputs, uses about the same memory,
and would bring a C++ library into a statically built server.

The tokenizer is RustPost's own (`rp_classify::tokenizer`, about 370 lines without its tests): it
implements exactly the configuration of these models' `tokenizer.json`
(BPE with byte fallback, Metaspace, the added tokens) and refuses any other.
It gives the same ids as the Hugging Face `tokenizers` library on 3,321 test
texts in many scripts. Unlike the library it treats special tokens written
in a message (`<bos>`, `<eos>`, `<mask>`) as text, so a sender cannot inject
separators into the pair the model sees.

## 7. Memory and speed

Measured on an Apple M4 Pro (14 cores, macOS), release build, quantized
models, with the 19 samples of `rp-spam/tests/real_models.rs` (English and
Spanish: finance, shopping, travel, invoice, action required, personal,
work, development, promotion, phishing, a genuine password reset), run
twice each:

| | 1 thread | 4 threads |
|---|---|---|
| RSS with both models loaded | 1,790 MB | 1,653 MB |
| phishing score per message, p50 / p95 | 54 / 78 ms | 36 / 52 ms |
| categories per message (9 labels), p50 / p95 | 340 / 411 ms | 238 / 447 ms |

Each model alone (tract, after loading): the phishing model about 1,060 MB
RSS, the zero-shot model about 620 MB (ONNX Runtime: 1,054 MB and 529 MB).
Loading takes 1.5 s and 0.9 s. The fp32 graphs need about twice the memory
(peak 3.3 GB for the phishing model) for answers within 1% of the quantized
ones. A long input costs more: the phishing model needs about 300 ms for 384
tokens on one thread.

Peak memory of the process (maximum resident set size), measured on the
same machine with a probe that loads the quantized models and runs
inferences at once on a 2,400-word message:

| Models | `maxConcurrent` | `maxTokens` | `threads` | Peak |
|---|---|---|---|---|
| phishing only | 1 | 256 | 1 | 1,571 MB |
| categories only | 1 | 256 | 1 | 744 MB |
| both (defaults) | 2 | 256 | 1 | 1,748 MB |
| both | 2 | 1,024 | 1 | 1,752 MB |
| both | 8 | 1,024 | 1 | 1,946 MB |
| both (largest allowed) | 16 | 1,024 | 4 | 2,313 MB |

The peak is above the resident size after loading (loading briefly holds
more), and grows with concurrent inferences. These figures are for Apple
silicon; other CPUs were not measured.

**These models do not fit a small server.** With both loaded, plan on 2 GB
of RAM for them alone, on top of the mail server and PostgreSQL. On a 1–2
GB machine leave both off, or enable only the zero-shot model (about
650 MB) for categories.

Memory per role, from these measurements and docs/spam-engine.md 13 (the
mail server alone about 20 MB idle, about 31 MB at its peak while 8 SMTP
clients delivered 800 messages):

| Role | Models in memory | Plan for |
|---|---|---|
| Node without models | none (a pooled HTTP client to the AI nodes) | about 30 MB for RustPost, as without models |
| AI node, phishing only | 1,571 MB peak | about 1.6 GB + 30 MB |
| AI node, categories only | 744 MB peak | about 0.8 GB + 30 MB |
| AI node, both (defaults) | 1,748 MB peak | about 1.8 GB + 30 MB; 2.3 GB at the largest settings |

An AI node also serves the other nodes' requests: its memory grows with
`classify.maxConcurrent` (the table above), not with the number of nodes
asking, since requests beyond that bound are answered "busy" at once.

What the samples gave (English hypotheses): every sample got its expected
category; the English invoice also got `RP-Finance`, the Spanish work
message also `RP-ActionRequired`. Both phishing samples scored
`P(fraud)` = 1.000; the genuine password reset 0.296 (below the threshold);
the promotion `P(spam)` = 0.977. To run them:

```sh
RUSTPOST_MODEL_DIR=/var/lib/rustpost/models cargo test -p rp-spam \
    --features real-models --release --test real_models -- --ignored --nocapture
RUSTPOST_MODEL_DIR=/var/lib/rustpost/models cargo test -p rp-classify \
    --features onnx --release --test real_models -- --ignored
```

## 8. Deployment with AI nodes

A cluster of five nodes sharing one PostgreSQL: three mail nodes without
models, and two AI nodes (two, so one can restart while the other answers;
one is enough when a gap in the phishing signal during its restarts is
acceptable). The AI nodes may receive mail too; here they sit on the
internal network only.

`ai1` and `ai2` (8 GB of RAM each, model files in `/var/lib/rustpost/models`,
built with `--features onnx`):

```toml
hostname = "ai1.example.org"      # ai2.example.org on the other

[tls]                             # files: a certificate for ai1.example.org
cert = "/etc/rustpost/ai1.pem"    # (and ai2), from a public or internal
key = "/etc/rustpost/ai1.key"     # authority the mail nodes trust

[classify]
models = true
listen = "10.0.0.5:8091"          # 10.0.0.6:8091 on ai2: internal only
```

`mx1`, `mx2`, `mx3` (1 GB of RAM each is plenty; no model files, no
`onnx` feature needed):

```toml
hostname = "mx1.example.org"

[classify]
ai_nodes = ["https://ai1.example.org:8091", "https://ai2.example.org:8091"]
```

and, where the internal DNS does not already say so, `/etc/hosts` entries
`10.0.0.5 ai1.example.org` and `10.0.0.6 ai2.example.org` on the mail nodes.
Only the mail nodes and the AI nodes may reach port 8091 (a security group
or a firewall rule); the endpoint refuses anything not signed with the
cluster's key anyway.

Then, in the console: set `classify.modelDir`, enable `analyzers.llm` in
observation and, when wanted, `classify.enabled`. The AI nodes load the
models within ten seconds; the status of any node lists all five, the
mail nodes with both AI nodes `closed`. Stopping `ai1` sends every request
to `ai2` within three failed requests per mail node (a refused connection
fails at once; an AI node that goes silent costs each of those three
messages half the budget, about 1.4 s, first); stopping both leaves
mail flowing without the phishing signal, one warning a minute per node,
and `rustpost_spam_ai_unavailable_total` counting the messages.

Without the `onnx` feature a node can still be a node without models: it
asks the AI nodes as above. A node built without it that says
`models = true` warns at start and loads nothing; one with `models` unset
reports, as before, that it was built without model support.

**Upgrading** from a version where every node loaded the models needs no
change: without a `[classify]` section a node still holds them. To move
a cluster to AI nodes, give the mail nodes `ai_nodes` (and the AI nodes
`listen`); each node changes role when it restarts with its new section.

## 9. Limitations

- Mail delivered before classification was switched on is not classified,
  nor is mail moved out of Junk later.
- An email is classified once: changing the labels does not reclassify
  stored mail.
- The phishing model's false alarms on genuine automated notifications
  (section 2) are why it stays a weak, grouped signal; keep it in
  observation until your traces say otherwise.
- Only the text is read: attachments, images and the HTML structure are the
  other analyzers' business.
- A model is loaded per AI node; an AI node without the files reports the
  load error and answers other nodes "skipped".
- Message text goes from nodes without models to the AI nodes; over plain
  HTTP it crosses the internal network in clear (section 1).
- The AI nodes are a static list; a node does not discover new ones until
  it restarts with them in its config.
