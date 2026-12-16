#!/usr/bin/env python3
"""Proves that the ACME model test bites (docs/acme.md 10).

Seeds one bug at a time into rp-acme: each removes or weakens one guard
of the controller or the client. Runs the model test, the direct tests
and the client's unit tests against it and counts the bugs they find.
A guard that no run finds is either redundant (delete it) or untested
(add the rule to the model, or a direct test).

Usage: scripts/acme_seeded_bugs.py [--seeds N] [--only NAME ...]
       scripts/acme_seeded_bugs.py --self-test

A bug counts as detected only when a test failed; any other failure of
the run (Cargo could not lock its build directory, say) is an error.

Edits the sources in place and puts them back after each run, also on
failure or Ctrl-C. Run it on a clean tree.
"""

import argparse
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTROLLER = "crates/rp-acme/src/controller.rs"
PLAN = "crates/rp-acme/src/plan.rs"
LIMITS = "crates/rp-acme/src/limits.rs"
CLIENT = "crates/rp-acme/src/client.rs"
X509 = "crates/rp-acme/src/x509.rs"

# (name, rule, file, text, replacement). The text must occur once.
BUGS = [
    (
        "no-guarded-write-before-request",
        "4",
        CONTROLLER,
        "        self.keep_lease().await?;\n        self.save(run).await?;\n",
        "        self.keep_lease().await?;\n",
    ),
    (
        "expired-lease-renewed-as-continuous",
        "3",
        CONTROLLER,
        "        if now >= self.lease_until {\n            return Err(Abort::LostLease);\n        }\n        if self.lease_until - now < LEASE_RENEW {",
        "        if self.lease_until - now < LEASE_RENEW {",
    ),
    (
        "install-guard-fresh-epoch",
        "4",
        CONTROLLER,
        "        let Some(epoch) = run.state.order_epoch else {\n            return Err(Abort::Stale);\n        };",
        "        let epoch = match self.p.store.tls_settings().await {\n            Ok(Some(s)) => s.epoch,\n            _ => return Err(Abort::Store),\n        };",
    ),
    (
        "stale-order-resumed",
        "4",
        PLAN,
        "    if state.order_epoch != Some(epoch) {\n        clear_order(state);\n    }",
        "",
    ),
    (
        "resume-other-names",
        "8",
        CONTROLLER,
        "        if let Some(url) = run.state.order_url.clone()\n            && plan::same_names(&run.state.order_names, &names)\n",
        "        if let Some(url) = run.state.order_url.clone()\n",
    ),
    (
        "memory-before-store",
        "6",
        CONTROLLER,
        "        match self\n            .p\n            .store\n            .put_challenge(&self.guard(run.epoch), challenge)",
        "        self.p\n            .responder\n            .publish(kind, name, token, &key_authorization);\n        match self\n            .p\n            .store\n            .put_challenge(&self.guard(run.epoch), challenge)",
    ),
    (
        "ready-before-publish",
        "6",
        CONTROLLER,
        "                    if matches!(\n                        challenge.status,\n                        ChallengeStatus::Pending | ChallengeStatus::Processing\n                    ) {\n                        self.publish(run, &authz.name, &challenge.token).await?;\n                    }\n                    if challenge.status == ChallengeStatus::Pending {\n                        match self.ask(run, Req::Ready(&challenge.url)).await? {\n                            Asked::Answer(_) => {}\n                            Asked::Problem(problem) => {\n                                return Ok(Some(failed(\"acme.challenge\", Some(problem), false)));\n                            }\n                            Asked::End(end) => return Ok(Some(end)),\n                        }\n                    }",
        "                    if challenge.status == ChallengeStatus::Pending {\n                        match self.ask(run, Req::Ready(&challenge.url)).await? {\n                            Asked::Answer(_) => {}\n                            Asked::Problem(problem) => {\n                                return Ok(Some(failed(\"acme.challenge\", Some(problem), false)));\n                            }\n                            Asked::End(end) => return Ok(Some(end)),\n                        }\n                    }\n                    if matches!(\n                        challenge.status,\n                        ChallengeStatus::Pending | ChallengeStatus::Processing\n                    ) {\n                        self.publish(run, &authz.name, &challenge.token).await?;\n                    }",
    ),
    (
        "no-withdraw-when-authz-valid",
        "6",
        CONTROLLER,
        "                AuthzStatus::Valid => {\n                    self.withdraw_authz(run, &authz).await;\n                    waiting.remove(0);",
        "                AuthzStatus::Valid => {\n                    waiting.remove(0);",
    ),
    (
        "no-withdraw-at-step-end",
        "6",
        CONTROLLER,
        "        let result = self.work(&mut run).await;\n        self.withdraw_all(&mut run).await;",
        "        let result = self.work(&mut run).await;",
    ),
    (
        "any-challenge-kind",
        "5",
        CONTROLLER,
        "                        .find(|c| c.kind == Some(kind))\n                        .cloned()",
        "                        .next()\n                        .cloned()",
    ),
    (
        "fresh-key-per-csr",
        "10",
        CONTROLLER,
        "        let csr = match x509::csr(&key.pkcs8, &names) {",
        "        let fresh = x509::generate_key(rp_store::tls::KeyType::EcdsaP256).unwrap();\n        let csr = match x509::csr(&fresh, &names) {",
    ),
    (
        "staged-key-used",
        "10",
        CONTROLLER,
        "    let current = |keys: Vec<TlsKey>| keys.into_iter().find(|k| k.state == KeyState::Current);",
        "    let current =\n        |keys: Vec<TlsKey>| keys.into_iter().rev().find(|k| k.state != KeyState::Retired);",
    ),
    (
        "no-ari-floor-in-check",
        "11",
        CONTROLLER,
        "run.state.renew_at = Some(pick.min(floor));",
        "run.state.renew_at = Some(pick.max(floor));",
    ),
    (
        "floor-at-a-quarter",
        "11",
        PLAN,
        "    not_after - lifetime / 3 - jitter(seed, not_after, lifetime / 100)",
        "    not_after - lifetime / 4 - jitter(seed, not_after, lifetime / 100)",
    ),
    (
        "floor-jitter-later",
        "11",
        PLAN,
        "    not_after - lifetime / 3 - jitter(seed, not_after, lifetime / 100)",
        "    not_after - lifetime / 3 + jitter(seed, not_after, lifetime / 100)",
    ),
    (
        "no-wake-at-renewal",
        "11",
        PLAN,
        "            renew = Some(at);\n            wake = wake.min(at);",
        "            renew = Some(at);",
    ),
    (
        "ari-failure-renews-now",
        "8",
        CONTROLLER,
        "            _ => run.state.ari_check_at = Some(now + plan::ARI_RETRY),",
        "            _ => {\n                run.state.renew_at = Some(now);\n                run.state.renew_for_generation = Some(cert.generation);\n                run.state.ari_check_at = Some(now + plan::ARI_RETRY);\n            }",
    ),
    (
        "no-hourly-limit",
        "7",
        LIMITS,
        "    allowed = allowed.max(window_allows(attempts, now, HOUR, ORDERS_PER_HOUR));\n",
        "",
    ),
    (
        "no-daily-limit",
        "7",
        LIMITS,
        "    allowed = allowed.max(window_allows(attempts, now, DAY, ORDERS_PER_DAY));\n",
        "",
    ),
    (
        "no-weekly-names-limit",
        "7",
        LIMITS,
        "    now.max(window_allows(&times, now, WEEK, CERTS_PER_NAMES_PER_WEEK))",
        "    let _ = times;\n    now",
    ),
    (
        "attempt-counted-after-send",
        "7",
        CONTROLLER,
        "            run.state.attempts.push(now + WRITE_LIMIT);\n            run.state.phase = Phase::Ordering;",
        "            run.state.phase = Phase::Ordering;\n            let sent = now + WRITE_LIMIT;\n            let _ = sent;",
    ),
    (
        "issuance-not-counted",
        "7",
        CONTROLLER,
        "            None => run.state.issued.push((now, set)),",
        "            None => {}",
    ),
    (
        "backoff-not-persisted",
        "7",
        PLAN,
        "    limits::prune(&mut state.attempts, &mut state.issued, now);",
        "    state.failures = 0;\n    state.next_attempt = None;\n    limits::prune(&mut state.attempts, &mut state.issued, now);",
    ),
    (
        "no-backoff-in-gate",
        "7",
        CONTROLLER,
        "        if let Some(t) = state.next_attempt {\n            at = at.max(t);\n        }",
        "",
    ),
    (
        "no-memory-hold",
        "7",
        CONTROLLER,
        "        if let Some((epoch, generation, until)) = self.hold\n",
        "        if let Some((epoch, generation, until)) = self.hold.filter(|_| false)\n",
    ),
    (
        "rate-limit-ignored",
        "7",
        CONTROLLER,
        "                state.rate_limited_until = Some(until);",
        "",
    ),
    (
        "no-poll-spacing",
        "7",
        CONTROLLER,
        "                let spaced = self.asked.get(url).map(|last| last + POLL_INTERVAL);",
        "                let spaced: Option<i64> = None;",
    ),
    (
        "transport-error-is-a-verdict",
        "8",
        CONTROLLER,
        "                Err(error) => {\n                    retries += 1;",
        "                Err(error) => {\n                    if retries < u32::MAX {\n                        return Ok(Asked::Problem(Problem {\n                            kind: error.to_string(),\n                            detail: None,\n                            subproblems: Vec::new(),\n                        }));\n                    }\n                    retries += 1;",
    ),
    (
        "deadline-drops-the-order",
        "8",
        CONTROLLER,
        "                self.failure(run, now, \"acme.deadline\", None, Vec::new(), false);",
        "                self.failure(run, now, \"acme.deadline\", None, Vec::new(), true);",
    ),
    (
        "expired-order-names-marked-failed",
        "8",
        CONTROLLER,
        "                OrderStatus::Invalid => {\n                    return Ok(End::Failed {",
        "                OrderStatus::Invalid => {\n                    for name in snap.names.iter().filter(|n| **n != self.hostname()) {\n                        run.state.left_out.insert(name.clone(), crate::LeftOut { reason: plan::VALIDATION_FAILED.into(), detail: None, since: self.now(), until: None });\n                    }\n                    return Ok(End::Failed {",
    ),
    (
        "hostname-left-out",
        "4",
        CONTROLLER,
        "        if name != self.hostname() {\n            let now = self.now();",
        "        {\n            let now = self.now();",
    ),
    (
        "no-request-timeout",
        "9",
        CONTROLLER,
        "        let answer = timed(&*self.p.clock, REQUEST_TIMEOUT, send(&*authority, req))\n            .await\n            .unwrap_or(Err(AcmeError::Timeout));",
        "        let answer = send(&*authority, req).await;",
    ),
    (
        "no-order-deadline",
        "9",
        CONTROLLER,
        "            if self.now() + WRITE_LIMIT >= run.deadline {\n                return Ok(Asked::End(End::Deadline));\n            }\n",
        "",
    ),
    (
        "issuance-not-restamped",
        "7",
        CONTROLLER,
        "            .filter(|_| run.state.order_finalized);\n        match earlier {\n            Some(entry) => entry.0 = now,\n            None => run.state.issued.push((now, set)),\n        }",
        "            .filter(|_| run.state.order_finalized);\n        match earlier {\n            Some(_) => {}\n            None => run.state.issued.push((now, set)),\n        }",
    ),
    (
        "replaces-without-ari",
        "8",
        CONTROLLER,
        "                ari && c.source == CertSource::Acme",
        "                c.source == CertSource::Acme",
    ),
    (
        "hostname-not-checked",
        "1",
        CONTROLLER,
        "        if !info.names.contains(&self.hostname()) {",
        "        if false {",
    ),
    (
        "key-not-checked",
        "1",
        CONTROLLER,
        "        if !x509::key_matches(&info, &key.pkcs8) {",
        "        if false {",
    ),
    (
        "validity-not-checked",
        "1",
        CONTROLLER,
        "        if !(info.not_before <= now && now < info.not_after) {",
        "        if false {",
    ),
    (
        "wrong-generation-announced",
        "2",
        CONTROLLER,
        "                self.p.installed.installed(generation);",
        "                self.p.installed.installed(generation - 1);",
    ),
    (
        "install-not-announced",
        "2",
        CONTROLLER,
        "                self.p.installed.installed(generation);",
        "",
    ),
    (
        "same-second-press-taken-as-answered",
        "11",
        PLAN,
        "c.source != CertSource::Acme || c.installed_at <= at)",
        "c.source != CertSource::Acme || c.installed_at < at)",
    ),
    (
        "renew-now-puts-names-back-every-step",
        "11",
        CONTROLLER,
        "        if plan.reasons.requested && run.state.renew_request_seen != run.settings.renew_requested_at\n",
        "        if plan.reasons.requested\n",
    ),
    (
        "slow-write-trusted",
        "3",
        CONTROLLER,
        "        if now - started > WRITE_LIMIT {\n            return Err(Abort::Store);\n        }\n",
        "",
    ),
    (
        "attempt-stamped-at-call",
        "7",
        CONTROLLER,
        "            run.state.attempts.push(now + WRITE_LIMIT);",
        "            run.state.attempts.push(now);",
    ),
    (
        "issuance-stamped-at-call",
        "7",
        CONTROLLER,
        "        let now = now + WRITE_LIMIT;\n",
        "",
    ),
    (
        "lost-install-not-taken-in",
        "11",
        CONTROLLER,
        "        if let Some(cert) = &cert {\n            plan::adopt(",
        "        if let Some(cert) = cert.as_ref().filter(|_| false) {\n            plan::adopt(",
    ),
    (
        "retry-without-backoff",
        "7",
        CONTROLLER,
        "                self.failure(run, now, code, problem, Vec::new(), false);\n                Step::at(run.state.next_attempt.unwrap_or(now), Why::Retry)",
        "                let _ = (code, problem);\n                Step::at(now + 300, Why::Retry)",
    ),
    (
        "gate-wait-not-written",
        "7",
        CONTROLLER,
        "            run.state.next_attempt = Some(allowed);\n",
        "",
    ),
    (
        "epoch-keeps-left-out",
        "4",
        PLAN,
        "        state.left_out.clear();\n",
        "",
    ),
    (
        "ari-pick-ignored",
        "11",
        CONTROLLER,
        "                run.state.renew_at = Some(pick.min(floor));",
        "                let _ = pick;\n                run.state.renew_at = Some(floor);",
    ),
    (
        "ari-never-rechecked",
        "11",
        CONTROLLER,
        "                run.state.ari_check_at = Some(plan::ari_next_check(&window, now));",
        "                run.state.ari_check_at = None;",
    ),
    (
        "no-urgent-cap",
        "7",
        LIMITS,
        "        Some(left) if left < URGENT_WITHIN => base.min(URGENT_BACKOFF),",
        "        Some(left) if left < URGENT_WITHIN => base,",
    ),
    (
        "account-not-the-stored-one",
        "5",
        CONTROLLER,
        "                    if kept != new {\n                        stored = Some(kept);\n                        continue;\n                    }",
        "                    let _ = kept;",
    ),
    (
        "replaces-other-directory",
        "8",
        CONTROLLER,
        "                    && run.state.cert_directory == directory\n",
        "\n",
    ),
    (
        "deadline-no-backoff",
        "7",
        CONTROLLER,
        "            End::Deadline => {\n                self.failure(run, now, \"acme.deadline\", None, Vec::new(), false);\n                Step::at(run.state.next_attempt.unwrap_or(now), Why::Backoff)",
        "            End::Deadline => {\n                Step::at(now, Why::Backoff)",
    ),
    (
        "blocked-no-next-attempt",
        "7",
        CONTROLLER,
        "                state.next_attempt = Some(state.next_attempt.map_or(until, |t| t.max(until)));\n                Step::at(until, Why::Backoff)\n            }\n        };",
        "                Step::at(until, Why::Backoff)\n            }\n        };",
    ),
    (
        "resume-any-problem-keeps",
        "8",
        CONTROLLER,
        "                Asked::Problem(_) => plan::clear_order(&mut run.state),",
        "                Asked::Problem(_) => return Ok(failed(\"acme.order\", None, false)),",
    ),
    (
        "ratelimit-in-ask-ignored",
        "7",
        CONTROLLER,
        "                }) if problem_is(&problem, \"rateLimited\") => {\n                    return Ok(Asked::End(End::RateLimited {",
        "                }) if problem_is(&problem, \"rateLimitedX\") => {\n                    return Ok(Asked::End(End::RateLimited {",
    ),
    (
        "idle-wake-ignores-left-out",
        "4",
        PLAN,
        "            wake = wake.min(until);\n        }\n    }\n    Plan {",
        "            let _ = until;\n        }\n    }\n    Plan {",
    ),
    (
        "orderNotReady-is-failure",
        "8",
        CONTROLLER,
        "            Asked::Problem(problem) if problem_is(&problem, \"orderNotReady\") => {",
        "            Asked::Problem(problem) if problem_is(&problem, \"orderNotReadyX\") => {",
    ),
    (
        "key-reason-off",
        "10",
        PLAN,
        "            reasons.key = current_key.is_some_and(|id| id != cert.key_id);",
        "            reasons.key = false;",
    ),
    (
        "no-urgent-expiry-passed",
        "7",
        CONTROLLER,
        "        let expires_in = run.cert.as_ref().map(|c| c.not_after - now);",
        "        let expires_in: Option<i64> = None;",
    ),
    (
        "adopt-keeps-order",
        "2",
        PLAN,
        "    state.phase = Phase::Idle;\n    clear_order(state);\n}",
        "    state.phase = Phase::Idle;\n}",
    ),
    (
        "challenge-expiry-far",
        "6",
        CONTROLLER,
        "            expires_at: run.deadline,",
        "            expires_at: run.deadline.saturating_add(86_400),",
    ),
    (
        "dns-failed-left-out-a-day",
        "4",
        CONTROLLER,
        "            let left_for = if omitted.reason == plan::DNS_FAILED {\n                DNS_FAILED_FOR",
        "            let left_for = if omitted.reason == plan::DNS_FAILED {\n                plan::LEFT_OUT_FOR",
    ),
    (
        "ratelimited-next-attempt-not-set",
        "7",
        CONTROLLER,
        "                state.rate_limited_directory = run.settings.directory_url.clone();\n                state.next_attempt = Some(state.next_attempt.map_or(until, |t| t.max(until)));",
        "                state.rate_limited_directory = run.settings.directory_url.clone();",
    ),
    (
        "retry-no-wait",
        "7",
        CONTROLLER,
        "                    self.nap(run, at).await;\n                }\n            }\n        }\n    }",
        "                    let _ = at;\n                }\n            }\n        }\n    }",
    ),
    (
        "retry-ignores-retry-after",
        "7",
        CONTROLLER,
        "                        at = at.max(t);",
        "                        let _ = t;",
    ),
    (
        "replaces-sent-every-time",
        "8",
        CONTROLLER,
        "                    && run.state.replaces_sent_for != Some(c.generation)\n",
        "",
    ),
    (
        "already-replaced-not-resent",
        "8",
        CONTROLLER,
        "if problem_is(&problem, \"alreadyReplaced\") && replaces.is_some() =>",
        "if false && replaces.is_some() =>",
    ),
    (
        "rate-hold-not-merged",
        "7",
        CONTROLLER,
        "        self.hold_rate.retain(|_, until| *until > now);",
        "        self.hold_rate.clear();",
    ),
    (
        "rate-wait-uncapped",
        "7",
        CONTROLLER,
        "                    .min(now + limits::RATE_LIMITED_MAX);\n                state.rate_limited_until = Some(until);",
        ";\n                state.rate_limited_until = Some(until);",
    ),
    (
        "rate-wait-not-scoped",
        "7",
        PLAN,
        "    if state.rate_limited_directory.as_deref() != directory {",
        "    if false {",
    ),
    (
        "account-not-kept-in-memory",
        "7",
        CONTROLLER,
        "                    self.account = Some(Account {\n                        directory: directory.clone(),\n                        credentials: new.clone(),\n                        authority: opened.authority.clone(),\n                    });\n",
        "",
    ),
    (
        "store-error-no-backoff",
        "7",
        CONTROLLER,
        "                self.failure(&mut run, now, \"store.failed\", None, Vec::new(), false);\n",
        "",
    ),
    (
        "account-rate-limit-ignored",
        "7",
        CONTROLLER,
        "                })) if problem_is(&problem, \"rateLimited\") => {\n                    return Ok(Err(End::RateLimited {",
        "                })) if false && problem_is(&problem, \"rateLimited\") => {\n                    return Ok(Err(End::RateLimited {",
    ),
    (
        "ari-open-during-rate-wait",
        "7",
        CONTROLLER,
        "        if let Some(until) = run.state.rate_limited_until.filter(|t| *t > now)\n",
        "        if let Some(until) = run.state.rate_limited_until.filter(|_| false)\n",
    ),
    (
        "ari-account-end-dropped",
        "7",
        CONTROLLER,
        "            if let Some(end) = self.check_ari(run).await? {\n                return self.finish(run, end).await;\n            }",
        "            let _ = self.check_ari(run).await?;",
    ),
    (
        "deadline-without-write-room",
        "9",
        CONTROLLER,
        "if self.now() + WRITE_LIMIT >= run.deadline {",
        "if self.now() >= run.deadline {",
    ),
    (
        "strict-state-parse",
        "7",
        CONTROLLER,
        "            .map(|json| plan::parse_state(&json))",
        "            .map(|json| serde_json::from_str(&json).unwrap_or_default())",
    ),
    (
        "limit-wait-without-reason",
        "7",
        CONTROLLER,
        "            if counters > waits {",
        "            if false && counters > waits {",
    ),
    (
        "memory-hold-outlives-install",
        "7",
        CONTROLLER,
        "            && generation == cert.as_ref().map(|c| c.generation)\n",
        "",
    ),
    (
        "failure-shortens-written-wait",
        "7",
        CONTROLLER,
        "        state.next_attempt = Some(state.next_attempt.map_or(now + wait, |t| t.max(now + wait)));",
        "        state.next_attempt = Some(now + wait);",
    ),
    (
        "refused-name-not-left-out",
        "4",
        CONTROLLER,
        "self.refuse_names(\n                        run,\n                        \"acme.order\",\n                        problem,\n                        names,\n                        false,\n                    )",
        "failed(\"acme.order\", Some(problem), false)",
    ),
    (
        "refused-hostname-left-out",
        "4",
        CONTROLLER,
        "for name in names.iter().filter(|n| **n != hostname) {",
        "for name in names.iter() {",
    ),
    (
        "finalized-order-waits-for-week",
        "7",
        CONTROLLER,
        "        if !finalized {\n            at = at.max",
        "        if true || !finalized {\n            at = at.max",
    ),
    (
        "idle-phase-not-saved",
        "7",
        CONTROLLER,
        "if !plan.work() && run.state.phase == plan::idle_phase(&run.state, now) {",
        "if !plan.work() {",
    ),
    (
        "rate-wait-one-directory",
        "7",
        PLAN,
        "&& let Some(until) = state.rate_limited_elsewhere.remove(directory)",
        "&& let Some(until) = None::<i64>",
    ),
    (
        "untyped-problem-is-answer",
        "8",
        CONTROLLER,
        "        || problem.kind.is_empty()\n        || problem.kind == \"about:blank\"",
        "",
    ),
    (
        "renew-now-keeps-dns-left-out",
        "4",
        CONTROLLER,
        "            run.state.left_out.clear();",
        "            run.state.left_out.retain(|_, l| l.reason != plan::VALIDATION_FAILED);",
    ),
    (
        "install-keeps-last-error",
        "7",
        CONTROLLER,
        "                state.next_attempt = None;\n                state.last_error = None;\n                state.phase = Phase::Idle;",
        "                state.next_attempt = None;\n                state.phase = Phase::Idle;",
    ),
    (
        "adopt-keeps-backoff",
        "7",
        PLAN,
        "    state.failures = 0;\n    state.next_attempt = None;\n    state.last_error = None;\n    state.phase = Phase::Idle;\n    clear_order(state);",
        "    state.phase = Phase::Idle;\n    clear_order(state);",
    ),
    (
        "no-install-directory",
        "11",
        CONTROLLER,
        "        run.state.install_directory = run.settings.directory_url.clone();",
        "",
    ),
    (
        "ari-min-recheck-off",
        "7",
        PLAN,
        "        .max(now + ARI_MIN_RECHECK)",
        "",
    ),
    (
        "ari-check-not-stamped",
        "7",
        CONTROLLER,
        "        run.state.ari_check_at = Some(now + plan::ARI_RETRY);\n        let answer = self.call(run, Req::RenewalInfo(&der)).await?;",
        "        let answer = self.call(run, Req::RenewalInfo(&der)).await?;",
    ),
    (
        "retry-after-ignored",
        "7",
        CONTROLLER,
        "                let told = self.retry_after.get(url).copied();",
        "                let told: Option<i64> = None;",
    ),
    (
        "failure-after-own-install",
        "7",
        CONTROLLER,
        "            Err(Abort::Store) if run.installed => {",
        "            Err(Abort::Store) if false && run.installed => {",
    ),
    (
        "ari-asked-of-another-directory",
        "11",
        PLAN,
        "            if let Some(check) = state.ari_check_at\n                && state\n                    .cert_directory\n                    .as_ref()\n                    .is_none_or(|d| Some(d) == settings.directory_url.as_ref())\n",
        "            if let Some(check) = state.ari_check_at\n",
    ),
    (
        "withdrawal-unguarded",
        "6",
        CONTROLLER,
        "            let delete = self.p.store.withdraw_challenge(&guard, name, *kind, token);\n",
        "            let delete = self.p.store.remove_challenge(name, *kind, token);\n",
    ),
    (
        "resume-only-pending-or-ready",
        "8",
        CONTROLLER,
        "                Asked::Answer(Ans::Order(snap)) => resumed = Some(snap),",
        "                Asked::Answer(Ans::Order(snap)) => resumed = Some(snap).filter(|s| matches!(s.status, OrderStatus::Pending | OrderStatus::Ready)),",
    ),
    (
        "placeholder-unconditional",
        "2",
        CONTROLLER,
        "        .install_placeholder(\n            NewCertificate {\n                source: CertSource::SelfSigned,\n                key_id: key.id,\n                chain_pem,\n                names,\n                not_before: now,\n                not_after: now + PLACEHOLDER_DAYS * 86_400,\n            },\n            now,\n        )\n        .await?)",
        "        .install_certificate(\n            NewCertificate {\n                source: CertSource::SelfSigned,\n                key_id: key.id,\n                chain_pem,\n                names,\n                not_before: now,\n                not_after: now + PLACEHOLDER_DAYS * 86_400,\n            },\n            now,\n        )\n        .await\n        .map(Some)?)",
    ),
    (
        "earlier-backoff-not-cut",
        "7",
        CONTROLLER,
        "        if run.state.next_attempt.is_some_and(|t| t > now + cap) {\n            run.state.next_attempt = Some(now + cap);\n        }\n",
        "",
    ),
    (
        "failure-keeps-a-long-wait-near-expiry",
        "7",
        CONTROLLER,
        "        self.cut_near_expiry(run, now);\n        let state = &mut run.state;\n",
        "        let state = &mut run.state;\n",
    ),
    (
        "hold-not-cut-near-expiry",
        "7",
        CONTROLLER,
        "        if let Some((_, _, until)) = self.hold.as_mut()\n            && *until > now + cap\n        {\n            *until = now + cap;\n        }\n",
        "",
    ),
    (
        "final-order-handle-kept",
        "9",
        CLIENT,
        "        if matches!(snapshot.status, OrderStatus::Valid | OrderStatus::Invalid)",
        "        if false && matches!(snapshot.status, OrderStatus::Valid | OrderStatus::Invalid)",
    ),
    (
        "order-handles-unbounded",
        "9",
        CLIENT,
        "            if orders.len() >= MAX_ORDERS {",
        "            if false && orders.len() >= MAX_ORDERS {",
    ),
    (
        "order-handles-never-expire",
        "9",
        CLIENT,
        "            orders.retain(|_, (_, at)| at.elapsed() < ORDER_KEPT);",
        "            let _ = ORDER_KEPT;",
    ),
    (
        "no-cut-before-the-gate",
        "7",
        CONTROLLER,
        "        let now = self.now();\n        self.cut_near_expiry(run, now);\n",
        "        let now = self.now();\n",
    ),
    (
        "no-look-at-the-urgent-window",
        "7",
        CONTROLLER,
        "        Some(first) if first > started && step.until > first => Step::at(first, step.why),",
        "        Some(first) if false && first > started && step.until > first => Step::at(first, step.why),",
    ),
    (
        "withdrawal-guard-reused",
        "3",
        CONTROLLER,
        "        for (kind, name, token) in answers {\n            // One reading of the clock: the guard's time, and the check.\n            let guard = self.guard(run.epoch);\n",
        "        let guard = self.guard(run.epoch);\n        for (kind, name, token) in answers {\n",
    ),
    (
        "withdrawal-unbounded",
        "9",
        CONTROLLER,
        "            let _ = timed_until(&*self.p.clock, end, delete).await;",
        "            let _ = delete.await;",
    ),
    (
        "cancelled-order-handle-lost",
        "9",
        CLIENT,
        "        if let Some(order) = self.order.take() {\n            self.remote.keep_order(&self.url, order);\n        }\n",
        "        let _ = (&self.remote, &self.url);\n",
    ),
    (
        "rsa-size-in-bytes",
        "2",
        X509,
        "                (bytes.len() * 8).saturating_sub(first.leading_zeros() as usize),",
        "                (bytes.len() * 8).saturating_sub(0 * first.leading_zeros() as usize),",
    ),
    (
        "urgent-look-after-the-write",
        "7",
        CONTROLLER,
        "        urgent_look(&run, now, step)",
        "        urgent_look(&run, self.now(), step)",
    ),
    (
        "withdrawal-past-the-budget",
        "9",
        CONTROLLER,
        "            if guard.now >= end {\n                return;\n            }\n",
        "",
    ),
    (
        "withdrawal-bound-by-the-lease-only",
        "9",
        CONTROLLER,
        "        let end = self.lease_until.min(run.deadline);",
        "        let end = self.lease_until;",
    ),
    (
        "withdrawal-bound-by-the-deadline-only",
        "9",
        CONTROLLER,
        "        let end = self.lease_until.min(run.deadline);",
        "        let end = run.deadline;",
    ),
]


def run_model(seeds, steps):
    env = dict(os.environ, ACME_MODEL_SEEDS=str(seeds), ACME_MODEL_STEPS=str(steps))
    env.pop("ACME_MODEL_SEED", None)
    try:
        result = subprocess.run(
            # The model and the direct tests, and the client's unit tests.
            ["cargo", "test", "--release", "-q", "-p", "rp-acme", "--features", "client"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=1800,
        )
    except subprocess.TimeoutExpired:
        return "timed out", ""
    return classify(result.returncode, result.stdout + result.stderr)


def classify(returncode, output):
    """The verdict on one run of the tests, and a line that says why."""
    if returncode == 0:
        return "missed", ""
    if "error[" in output or "could not compile" in output:
        return "does not build", output[-2000:]
    # Detected only when a test failed: any other failure (Cargo could not
    # lock its build directory, the runner was killed) proves nothing.
    lines = [line.strip() for line in output.splitlines()]
    failed = [line for line in lines if line.endswith("--- FAILED")]
    if not failed or not any(line.startswith("test result: FAILED") for line in lines):
        return "error", (lines[-1] if lines else f"exit {result.returncode}")
    rules = [line for line in lines if line.startswith("rule ")]
    return "detected", (rules[0] if rules else failed[0])


def self_test():
    """Checks `classify` on the outputs it must tell apart."""
    failed_rule = (
        "test model ... FAILED\nmodel --- FAILED\n  rule 6: node0 left an answer\n"
        "test result: FAILED. 54 passed; 1 failed\n"
    )
    failed_direct = (
        "x509::tests::rsa_sizes --- FAILED\nthread 'x' panicked at src/x509.rs:1:1:\n"
        "test result: FAILED. 7 passed; 1 failed\n"
    )
    lock = "Blocking waiting for file lock on build directory\nerror: failed to acquire lock\n"
    killed = "test result: ok. 32 passed; 0 failed\n"
    cases = [
        (0, "test result: ok. 55 passed\n", "missed"),
        (101, failed_rule, "detected"),
        (101, failed_direct, "detected"),
        (101, "error[E0308]: mismatched types\nerror: could not compile `rp-acme`\n", "does not build"),
        (101, lock, "error"),
        (-9, killed, "error"),
    ]
    for returncode, output, wanted in cases:
        verdict, detail = classify(returncode, output)
        assert verdict == wanted, (returncode, output, verdict, detail)
    assert classify(101, failed_rule)[1].startswith("rule 6")
    print(f"self-test: {len(cases)} cases pass")


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seeds", type=int, default=1000)
    parser.add_argument("--steps", type=int, default=1500)
    parser.add_argument("--only", nargs="*")
    args = parser.parse_args()

    bugs = [b for b in BUGS if not args.only or b[0] in args.only]
    clean, detail = run_model(args.seeds, args.steps)
    if clean != "missed":
        print(f"the model fails without a seeded bug: {detail}", file=sys.stderr)
        sys.exit(2)

    results = []
    for name, rule, path, text, replacement in bugs:
        file = ROOT / path
        original = file.read_text()
        if original.count(text) != 1:
            results.append((name, rule, "stale", "the guard's text was not found once"))
            print(f"{name}: stale", flush=True)
            continue
        try:
            file.write_text(original.replace(text, replacement))
            verdict, detail = run_model(args.seeds, args.steps)
        finally:
            file.write_text(original)
        results.append((name, rule, verdict, detail))
        print(f"{name} (rule {rule}): {verdict}  {detail[:160]}", flush=True)

    detected = sum(1 for r in results if r[2] == "detected")
    print(f"\ndetects {detected} of {len(results)} seeded bugs")
    for name, rule, verdict, detail in results:
        if verdict != "detected":
            print(f"  {verdict}: {name} (rule {rule})")
    sys.exit(0 if detected == len(results) else 1)


if __name__ == "__main__":
    main()
