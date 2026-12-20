//! Measures the content filter on labeled messages (docs/spam-engine.md
//! 14): precision, recall, F1, false positive and false negative rates,
//! throughput, latency percentiles and memory.
//!
//! ```text
//! rustpost-spam-eval --spam DIR_OR_FILE... --ham DIR_OR_FILE...
//!     [--threshold 5.0] [--settings settings.json] [--repeat N] [--json]
//! ```
//!
//! The messages are analyzed offline: no DNS, no database, no Rspamd. The
//! sender counts as unverified, so only the content score is measured,
//! against `--threshold`. Analyzers that need stored data (Bayes, the
//! model, reputation, campaigns) are not part of this run; they are
//! evaluated with their own training splits once available. Nothing here
//! invents a number: every figure printed was measured in this run.

use rp_spam::dataset::{Confusion, Loaded, load, quantile};
use rp_spam::settings::Settings;
use rp_spam::{Engine, Envelope, Metrics, Purpose, Request, Side};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

struct Args {
    spam: Vec<PathBuf>,
    ham: Vec<PathBuf>,
    threshold: f64,
    settings: Option<PathBuf>,
    repeat: usize,
    json: bool,
}

fn usage() -> ! {
    eprintln!(
        "usage: rustpost-spam-eval --spam PATH... --ham PATH... [--threshold 5.0] \
         [--settings FILE] [--repeat N] [--json]"
    );
    std::process::exit(2)
}

fn args() -> Args {
    let mut args = Args {
        spam: Vec::new(),
        ham: Vec::new(),
        threshold: 5.0,
        settings: None,
        repeat: 1,
        json: false,
    };
    let mut list: Option<bool> = None;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--spam" => list = Some(true),
            "--ham" => list = Some(false),
            "--threshold" => {
                args.threshold = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| usage())
            }
            "--settings" => args.settings = Some(it.next().unwrap_or_else(|| usage()).into()),
            "--repeat" => {
                args.repeat = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|n| *n > 0)
                    .unwrap_or_else(|| usage())
            }
            "--json" => args.json = true,
            "-h" | "--help" => usage(),
            path if !path.starts_with("--") => match list {
                Some(true) => args.spam.push(path.into()),
                Some(false) => args.ham.push(path.into()),
                None => usage(),
            },
            _ => usage(),
        }
    }
    if args.spam.is_empty() && args.ham.is_empty() {
        usage();
    }
    args
}

/// Resident memory of this process in KiB, from `ps`; `None` if unknown.
fn rss_kib() -> Option<u64> {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

fn analyzers() -> Vec<Arc<dyn rp_spam::SpamAnalyzer>> {
    rp_spam::offline_analyzers()
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let args = args();
    let settings = match &args.settings {
        Some(path) => {
            let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
                eprintln!("{}: {e}", path.display());
                std::process::exit(1)
            });
            let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| {
                eprintln!("{}: {e}", path.display());
                std::process::exit(1)
            });
            Settings::from_json(value, None).unwrap_or_else(|errors| {
                eprintln!("{}: invalid settings: {errors:?}", path.display());
                std::process::exit(1)
            })
        }
        None => Settings::default(),
    };
    let rss_before = rss_kib();
    let mut sets = Vec::new();
    for (spam, paths) in [(true, &args.spam), (false, &args.ham)] {
        let mut loaded = Loaded::default();
        for path in paths {
            load(path, &mut loaded);
        }
        for (path, why) in &loaded.skipped {
            eprintln!("skipped {}: {why}", path.display());
        }
        sets.push((spam, loaded.messages));
    }
    let engine = Engine::new(settings, 1, analyzers(), Arc::new(Metrics::default()));
    let analyzer_names: Vec<&str> = engine.analyzers().iter().map(|a| a.name()).collect();
    let mut confusion = Confusion::default();
    let mut latencies = Vec::new();
    let mut bytes = 0usize;
    let mut rules: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut misses: Vec<(bool, f64, String)> = Vec::new();
    let started = Instant::now();
    for round in 0..args.repeat {
        for (spam, messages) in &sets {
            for raw in messages {
                let request = Request {
                    raw: Arc::new(raw.clone()),
                    envelope: Envelope {
                        recipients: vec![rp_spam::Recipient::default()],
                        hostname: "eval.invalid".into(),
                        ..Envelope::default()
                    },
                    auth: rp_antispam::AuthResults::temp_error(),
                    authenticated_domain: None,
                    local_domains: Arc::new(Vec::new()),
                    purpose: Purpose::Test,
                };
                let one = Instant::now();
                let analysis = engine.analyze(request).await;
                let content =
                    rp_spam::score::content(&analysis.settings, &analysis.reports, 0, Side::Native);
                latencies.push(one.elapsed().as_secs_f64() * 1000.0);
                bytes += raw.len();
                if round > 0 {
                    continue;
                }
                let predicted = content.score >= args.threshold;
                confusion.add(*spam, predicted);
                for signal in content.counted() {
                    let entry = rules.entry(signal.rule.clone()).or_default();
                    if *spam {
                        entry.0 += 1;
                    } else {
                        entry.1 += 1;
                    }
                }
                if predicted != *spam && misses.len() < 20 {
                    misses.push((
                        *spam,
                        content.score,
                        analysis.view.subject.chars().take(60).collect(),
                    ));
                }
            }
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    let count = latencies.len();
    let rss_after = rss_kib();
    let (p50, p95, p99) = (
        quantile(&mut latencies, 0.50),
        quantile(&mut latencies, 0.95),
        quantile(&mut latencies, 0.99),
    );
    let spam_total = sets
        .iter()
        .filter(|(s, _)| *s)
        .map(|(_, m)| m.len())
        .sum::<usize>();
    let ham_total = sets
        .iter()
        .filter(|(s, _)| !*s)
        .map(|(_, m)| m.len())
        .sum::<usize>();
    let report = serde_json::json!({
        "analyzers": analyzer_names,
        "threshold": args.threshold,
        "messages": { "spam": spam_total, "ham": ham_total, "repeat": args.repeat },
        "confusion": {
            "truePositive": confusion.true_positive, "falsePositive": confusion.false_positive,
            "trueNegative": confusion.true_negative, "falseNegative": confusion.false_negative,
        },
        "precision": confusion.precision(),
        "recall": confusion.recall(),
        "f1": confusion.f1(),
        "falsePositiveRate": confusion.false_positive_rate(),
        "falseNegativeRate": confusion.false_negative_rate(),
        "accuracy": confusion.accuracy(),
        "throughput": {
            "messagesPerSecond": count as f64 / elapsed.max(1e-9),
            "megabytesPerSecond": bytes as f64 / 1_048_576.0 / elapsed.max(1e-9),
        },
        "latencyMs": { "p50": p50, "p95": p95, "p99": p99 },
        "rssKib": { "beforeLoading": rss_before, "afterRun": rss_after },
        "rules": rules.iter().map(|(rule, (s, h))| (rule.clone(), serde_json::json!({ "spam": s, "ham": h }))).collect::<serde_json::Map<_, _>>(),
        "misclassifiedSample": misses.iter().map(|(spam, score, subject)| serde_json::json!({
            "label": if *spam { "spam" } else { "ham" }, "score": score, "subject": subject,
        })).collect::<Vec<_>>(),
    });
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
        return;
    }
    let pct = |v: Option<f64>| v.map_or("n/a".to_owned(), |v| format!("{:.2}%", v * 100.0));
    let num = |v: Option<f64>| v.map_or("n/a".to_owned(), |v| format!("{v:.3}"));
    println!("analyzers: {}", analyzer_names.join(", "));
    println!(
        "messages: {spam_total} spam, {ham_total} ham (threshold {:.1}, content score only)",
        args.threshold
    );
    println!(
        "confusion: TP {} FP {} TN {} FN {}",
        confusion.true_positive,
        confusion.false_positive,
        confusion.true_negative,
        confusion.false_negative
    );
    println!(
        "precision {}  recall {}  F1 {}  FPR {}  FNR {}  accuracy {}",
        pct(confusion.precision()),
        pct(confusion.recall()),
        pct(confusion.f1()),
        pct(confusion.false_positive_rate()),
        pct(confusion.false_negative_rate()),
        pct(confusion.accuracy())
    );
    println!(
        "throughput: {:.1} messages/s, {:.2} MB/s over {count} analyses",
        count as f64 / elapsed.max(1e-9),
        bytes as f64 / 1_048_576.0 / elapsed.max(1e-9)
    );
    println!(
        "latency ms: p50 {}  p95 {}  p99 {}",
        num(p50),
        num(p95),
        num(p99)
    );
    match (rss_before, rss_after) {
        (Some(before), Some(after)) => {
            println!("memory: {before} KiB before loading, {after} KiB after the run (RSS)")
        }
        _ => println!("memory: not available on this system"),
    }
    println!("rules (spam hits / ham hits):");
    for (rule, (s, h)) in &rules {
        println!("  {rule:<24} {s:>6} / {h:<6}");
    }
}
