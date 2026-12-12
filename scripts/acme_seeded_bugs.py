#!/usr/bin/env python3
"""Proves that the ACME model test bites (docs/acme.md 10).

Seeds one bug at a time into rp-acme: each removes or weakens one guard
of the controller. Runs the model test against it and counts the bugs it
finds. A guard that no run finds is either redundant (delete it) or
untested (add the rule to the model).

Usage: scripts/acme_seeded_bugs.py [--seeds N] [--only NAME ...]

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
        "        run.state.attempts.push(self.now() + WRITE_LIMIT);\n        run.state.phase = Phase::Ordering;\n        match self\n            .call(run, Req::NewOrder(names, replaces.as_deref()))\n            .await?\n        {\n            Ok(Ans::Order(snap)) => {",
        "        run.state.phase = Phase::Ordering;\n        let sent = self.now() + WRITE_LIMIT;\n        match self\n            .call(run, Req::NewOrder(names, replaces.as_deref()))\n            .await?\n        {\n            Ok(Ans::Order(snap)) => {\n                run.state.attempts.push(sent);",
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
        "        if let Some((epoch, until)) = self.hold\n            && epoch == run.epoch\n        {\n            at = at.max(until);\n        }",
        "",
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
        "                let at = last + POLL_MIN;\n                if self.now() < at {\n                    self.nap(run, at).await;\n                }",
        "                let _ = last;",
    ),
    (
        "transport-error-is-a-verdict",
        "8",
        CONTROLLER,
        "                Err(_) => {\n                    retries += 1;",
        "                Err(e) => {\n                    if retries < u32::MAX {\n                        return Ok(Asked::Problem(Problem {\n                            kind: e.to_string(),\n                            detail: None,\n                            subproblems: Vec::new(),\n                        }));\n                    }\n                    retries += 1;",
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
        "        let answer = timed(&*self.p.clock, REQUEST_TIMEOUT, send(&*authority, req)).await;",
        "        let answer = Some(send(&*authority, req).await);",
    ),
    (
        "no-order-deadline",
        "9",
        CONTROLLER,
        "            if self.now() >= run.deadline {\n                return Ok(Asked::End(End::Deadline));\n            }\n            match self.call(run, req).await? {",
        "            match self.call(run, req).await? {",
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
        "                || (c.installed_at == at\n",
        "                || (c.installed_at == at && false\n",
    ),
    (
        "install-forgets-the-press-it-answered",
        "11",
        CONTROLLER,
        "                    state.cert_request = state.renew_request_seen;\n",
        "",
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
        "stale-node-withdraws-from-store",
        "6",
        CONTROLLER,
        "        if !self.holds_lease() {\n            return;\n        }\n        for p in &published {",
        "        for p in &published {",
    ),
    (
        "attempt-stamped-at-call",
        "7",
        CONTROLLER,
        "        run.state.attempts.push(self.now() + WRITE_LIMIT);",
        "        run.state.attempts.push(self.now());",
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
]


def run_model(seeds, steps):
    env = dict(os.environ, ACME_MODEL_SEEDS=str(seeds), ACME_MODEL_STEPS=str(steps))
    env.pop("ACME_MODEL_SEED", None)
    try:
        result = subprocess.run(
            ["cargo", "test", "--release", "-q", "-p", "rp-acme", "--test", "model"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=1800,
        )
    except subprocess.TimeoutExpired:
        return "timed out", ""
    output = result.stdout + result.stderr
    if result.returncode == 0:
        return "missed", ""
    if "error[" in output or "could not compile" in output:
        return "does not build", output[-2000:]
    found = [line.strip() for line in output.splitlines() if line.strip().startswith("rule ")]
    return "detected", (found[0] if found else output.strip().splitlines()[-1])


def main():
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
