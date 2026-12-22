# Content filter engine: implementation checklist

Design: [spam-engine.md](spam-engine.md). Merged, and part of
0.1.0-alpha.1. It was built on the branches `feature/spam-engine` of the
server and the web repositories. Migrations 0030-0033 are reserved for this work
(0023-0025 belong to ACME).

Lanes run as separate branches merged into `feature/spam-engine`:
A heuristics + URLs, B Bayes + feedback, C reputation + campaigns,
D Rspamd, E logistic regression, F local models, W web console.

## Phase 1: architecture, scoring, tracing, Rspamd, shadow mode
- [x] Design document with rules, schema, API (docs/spam-engine.md)
- [x] `rp-spam` crate: catalog, settings, engine runner, scoring, decisions, headers, metrics
- [x] Shared bounded message view: MIME walk, HTML reader, URL extraction, attachments
- [x] Store scaffolding: `SpamStore` sub-traits, migration 0030 (settings, domain policies, user preferences, quarantine, disagreements, jobs)
- [x] Settings persistence and hot reload through the antispam revision
- [x] SMTP integration: per-recipient decisions, headers, quarantine, tempfail
- [x] Message trace: signals, scores, timings, decision, shadow disagreement
- [x] Rspamd client, circuit breaker (model test), modes (lane D): `rp_spam::breaker`,
  `rp_spam::rspamd` (client, `RspamdAnalyzer`, `RspamdLearner`, scripted fake),
  `POST /api/admin/antispam/engine/rspamd/test`, interop/rspamd.py (Rspamd 3.13.2
  in Docker), docs/rspamd.md. Left to the integrator: register the analyzer and
  the learner (sharing one `rspamd::Client`), wire `Admin::with_spam_settings`
  to the settings persistence, call `RspamdAnalyzer::publish` before metrics are
  read and on every settings reload — done in crates/rustpost/src/spam.rs
- [x] Admin API: settings, rules, analyze, stats, metrics, export/import, domains, quarantine, disagreements

- [x] Startup composition (crates/rustpost/src/spam.rs), `[antispam] content_filter`
- [x] Webmail spam preferences endpoint `/api/spam/preferences`
- [x] Evaluation tool `rustpost-spam-eval` (rp-spam/src/bin) and `rp_spam::dataset`
- [x] Fresh reviewer over the integration code (2026-12-15): 2 defects (stale
  reload, Bayes/campaign CPU outside the gate) fixed with failing-first tests;
  quarantine release fence, metrics on acceptance, copy budget fixed; 17 of
  18 of its mutations now caught (release fence covered in the store tests)
- [x] Second review round (server cross-lane and web), all findings fixed with
  failing-first tests (2026-12-16): key derivation, MCP moves, panicking
  rows, at-least-once learners, learning switch, domain/account deletion,
  retried messages counted once, keyed corpus with expiry, CLI learners,
  supervised loops, unique node names, web field-level merge and others
- [x] Merged: rustpost-server #37 and #56 (downloaded link lists), rustpost-web #31 and #46

## Phase 2: native content analysis (lane A)
- [x] Heuristics analyzer: structure, HTML visibility, Unicode, language (EN/ES), headers, attachments
- [x] URL analyzer: mismatch, IP, encoding, credentials, depth, IDN, lookalikes, brands, shorteners, redirects, login pages, sender mismatch, local lists
- [x] URL DNS lists with bounded cache and TTL (`url-lists` analyzer, model test, mutation check)
- [x] Fixtures: legitimate, phishing, spam, Unicode impersonation, malformed MIME, attachments (`crates/rp-spam/tests/fixtures`)
- [x] Wire `heuristics()`, `urls()` and `url_lists(resolver, metrics)` into the engine's analyzer list (integration)

## Phase 3: Bayes and feedback (lane B)
- [x] Tokenizer, keyed hashing, Fisher combination
- [x] Migration 0031, token store, scopes, cleanup
- [x] Feedback queue, worker, corrections, limits; IMAP and JMAP hooks
- [x] Administrator training from mailboxes, EML and MBOX; CLI
- [x] Wire into the server: `BayesAnalyzer::new(rp_mail::spam_bayes::analyzer_data(&mail))` in the engine, `rp_mail::spam_bayes::spawn(SpamBayes::new(...))` in `serve`, `rp_http::Config::spam_bayes` (integrator)

## Phase 4: reputation and campaigns (lane C)
- [x] Migration 0032, decayed counters, buffered writer (model test and component tests: detect 60 of 60 seeded bugs; each sender's copy of a message counts once however often it is presented, and a report finds its copy through a MAC-bound `X-Spam-Copy` field)
- [x] Contacts and correspondents
- [x] SimHash, LSH bands, reports per organization
- [x] Admin API: reputation lookup and reset, campaign list
- [x] Wiring in `rustpost` (sources, writers' run and shutdown, listeners, submit observer, daily purge)

## Phase 5: logistic regression (lane E)
- [x] Features, SGD training, validation metrics, model versions, rollback, reload
- [x] Migration 0033, corpus
- [x] Admin API: model versions, training, activation (docs/admin-api.md)
- [x] Wiring (integrator): `Models` per node, corpus listener in the feedback worker, `run_jobs` and `run_scheduler` spawned, `reload_model` on every antispam sync tick, `Admin::with_spam_models`

## Lane F: local models ([classify.md](classify.md), branch `feature/spam-classify`)
- [x] rp-classify: tokenizer (matches the reference library), tract inference behind `onnx`
- [x] `llm` analyzer, `LLM_PHISHING`/`LLM_SPAM`, `classify` settings, model loading
- [x] Migration 0034, category queue, worker with model test, admin endpoints, `rustpost models fetch`
- [x] Wiring in `rustpost serve`: analyzer, worker, delivery hook, `rp_http::Config::classify`
- [x] Console: classify settings and status (lane W)

## Phase 6: console, diagnostics, metrics, benchmarks, docs
- [x] Web console sections (lane W)
- [x] Webmail spam preferences
- [x] Evaluation utility (`rustpost-spam-eval`); measured on the 23 synthetic fixtures only — no public labeled corpus evaluated yet
- [x] Docs: admin API, configuration reference, installation, architecture
- [ ] Intermittent under heavy parallel load, pre-existing on main code paths:
  rp-admin-api admin.rs dkim_keys_rotate_through_pending_active_and_retired,
  rp_mail::dkim first_keys_are_active_and_listed_rsa_first (key order);
  the spam_reputation one was a real defect (decay at an exact threshold), fixed

## Known limitations
- Accuracy on real mail is unmeasured: no public labeled corpus has been run
  through `rustpost-spam-eval` yet; the numbers so far are synthetic.
- QR codes in images are not decoded; archives are listed, never unpacked.
- Local transformer models need about 1.7 GB with both loaded and an
  `--features onnx` build; categories are not applied to mail released
  from quarantine or delivered locally from submission.
- The quarantine release fence is tested in the store, not where `Mail`
  calls it (needs an injected clock).
- Webmail has no filter by category yet; list edits in the console (brands,
  link blocklists) merge as whole values on a conflict.
