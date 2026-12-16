# Local models: phishing score and mail categories

Status: lane F of the content filter ([spam-engine.md](spam-engine.md)),
branch `feature/spam-classify`.

Two optional transformer models run on the server's CPU, in the server
process:

- **Horizon Labs Phishing & Scam Detector** (`phishing-scam-detector-base`)
  scores every inbound message while the content filter analyzes it. It is
  one more content signal (the `llm` analyzer), never a verdict of its own.
- **Horizon Labs Multilingual Zero-Shot Small**
  (`multilingual-zeroshot-small`) files delivered mail into categories,
  shown in every mail client as IMAP keywords (`RP-Finance`, `RP-Work`, ...)
  and in JMAP as the same keywords.

Everything is off by default. The server works without the model files, never
downloads anything itself, and no message text leaves the server.

## 1. What runs where

```
SMTP DATA ──► content filter (rp_spam::Engine)
                └─ llm analyzer (Cpu, blocking pool)
                     phishing model on subject + body text (≤ 256 tokens)
                     → LLM_PHISHING (P(fraud)), LLM_SPAM (P(spam))

delivery to a mailbox other than Junk
     └─► spam_classify_queue (one row per email)
            └─ category worker (one node at a time, background)
                 zero-shot model, one pass per label
                 → adds up to 3 keywords to the stored email
```

The categories are not computed on the SMTP path: the zero-shot model needs
one inference per label (nine by default), 0.24–0.45 s per message on a fast
CPU, which delivery must not wait for.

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

Every node that runs the content filter needs the same files at the same
path (`classify.modelDir`). A server without internet access can copy the
directory from another machine.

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
`classify.maxConcurrent` inferences (2) run at once, and a message that
finds them all busy skips the analyzer rather than wait. Without the model
loaded it reports itself skipped. Nothing it says trains anything.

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

The phishing model is in memory only while `analyzers.llm.enabled`, the
zero-shot model only while `classify.enabled`; a model no longer wanted is
dropped. Models load in the background on every node within ten seconds of
a change (`Mail::run_classify` runs on every node), one at a time; a load
that failed is retried after five minutes or when the settings change.

### Enabling, step by step

1. Build with model support (section 6) and fetch the models (section 2).
2. Set `classify.modelDir`, and enable `analyzers.llm` with
   `observe: true`.
3. `GET /api/admin/antispam/engine/classify`: both slots `loaded`, no
   `error`. Try messages with `POST .../classify/test`.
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

## 8. Limitations

- Mail delivered before classification was switched on is not classified,
  nor is mail moved out of Junk later.
- An email is classified once: changing the labels does not reclassify
  stored mail.
- The phishing model's false alarms on genuine automated notifications
  (section 2) are why it stays a weak, grouped signal; keep it in
  observation until your traces say otherwise.
- Only the text is read: attachments, images and the HTML structure are the
  other analyzers' business.
- A model is loaded per node; nodes without the files report the load
  error and skip the analyzer.
