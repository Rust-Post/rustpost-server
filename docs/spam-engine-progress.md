# Content filter engine: implementation checklist

Design: [spam-engine.md](spam-engine.md). Branch `feature/spam-engine`
(server, worktree `wt/server-spam-engine`) and `feature/spam-engine` (web,
`wt/web-spam-engine`). Migrations 0030-0033 are reserved for this work
(0023-0025 belong to ACME).

Lanes run as separate branches merged into `feature/spam-engine`:
A heuristics + URLs, B Bayes + feedback, C reputation + campaigns,
D Rspamd, E logistic regression, F local models, W web console.

## Phase 1: architecture, scoring, tracing, Rspamd, shadow mode
- [x] Design document with rules, schema, API (docs/spam-engine.md)
- [x] `rp-spam` crate: catalog, settings, engine runner, scoring, decisions, headers, metrics
- [x] Shared bounded message view: MIME walk, HTML reader, URL extraction, attachments
- [ ] Store scaffolding: `SpamStore` sub-traits, migration 0030 (settings, domain policies, user preferences, quarantine, disagreements, jobs)
- [ ] Settings persistence and hot reload through the antispam revision
- [ ] SMTP integration: per-recipient decisions, headers, quarantine, tempfail
- [ ] Message trace: signals, scores, timings, decision, shadow disagreement
- [ ] Rspamd client, circuit breaker (model test), modes (lane D)
- [ ] Admin API: settings, rules, analyze, stats, metrics, export/import, domains, quarantine, disagreements

## Phase 2: native content analysis (lane A)
- [ ] Heuristics analyzer: structure, HTML visibility, Unicode, language (EN/ES), headers, attachments
- [ ] URL analyzer: mismatch, IP, encoding, credentials, depth, IDN, lookalikes, brands, shorteners, redirects, login pages, sender mismatch, local lists
- [ ] URL DNS lists with bounded cache and TTL
- [ ] Fixtures: legitimate, phishing, spam, Unicode impersonation, malformed MIME, attachments

## Phase 3: Bayes and feedback (lane B)
- [ ] Tokenizer, keyed hashing, Fisher combination
- [ ] Migration 0031, token store, scopes, cleanup
- [ ] Feedback queue, worker, corrections, limits; IMAP and JMAP hooks
- [ ] Administrator training from mailboxes, EML and MBOX; CLI

## Phase 4: reputation and campaigns (lane C)
- [ ] Migration 0032, decayed counters, buffered writer
- [ ] Contacts and correspondents
- [ ] SimHash, LSH bands, reports per organization

## Phase 5: logistic regression (lane E)
- [ ] Features, SGD training, validation metrics, model versions, rollback, reload
- [ ] Migration 0033, corpus

## Lane F: local models ([classify.md](classify.md), branch `feature/spam-classify`)
- [x] rp-classify: tokenizer (matches the reference library), tract inference behind `onnx`
- [x] `llm` analyzer, `LLM_PHISHING`/`LLM_SPAM`, `classify` settings, model loading
- [x] Migration 0034, category queue, worker with model test, admin endpoints, `rustpost models fetch`
- [ ] Wiring in `rustpost serve`: analyzer, worker, delivery hook, `rp_http::Config::classify`
- [ ] Console: classify settings and status (lane W)

## Phase 6: console, diagnostics, metrics, benchmarks, docs
- [ ] Web console sections (lane W)
- [ ] Webmail spam preferences
- [ ] Evaluation utility and benchmarks
- [ ] Docs: admin API, configuration reference, installation, architecture
