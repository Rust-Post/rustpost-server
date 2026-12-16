//! The model on a synthetic corpus: 2,000 messages made from templates
//! with shared vocabulary, random fillers and 2% wrong labels. The numbers
//! say the pipeline learns; they say nothing about real mail.

use super::train::XorShift;
use super::*;
use crate::features::FeatureKey;
use crate::settings::Limits;
use std::time::Instant;

const SHARED: &[&str] = &[
    "account",
    "update",
    "please",
    "today",
    "team",
    "information",
    "click",
    "offer",
    "new",
    "free",
    "order",
    "payment",
    "meeting",
    "service",
    "review",
    "details",
    "link",
    "time",
    "week",
    "price",
    "thanks",
    "access",
    "report",
    "confirm",
    "message",
    "online",
];
const HAM_WORDS: &[&str] = &[
    "agenda",
    "minutes",
    "draft",
    "lunch",
    "project",
    "deadline",
    "slides",
    "budget",
    "attached",
    "notes",
    "schedule",
    "colleague",
    "feedback",
    "conference",
    "invoice",
    "quarter",
    "roadmap",
    "release",
    "family",
    "weekend",
    "dinner",
    "photos",
    "reunión",
    "presupuesto",
    "mañana",
];
const SPAM_WORDS: &[&str] = &[
    "winner",
    "prize",
    "cash",
    "bitcoin",
    "viagra",
    "guaranteed",
    "urgent",
    "suspended",
    "verify",
    "lottery",
    "bonus",
    "casino",
    "credit",
    "loan",
    "inheritance",
    "unclaimed",
    "exclusive",
    "limited",
    "discount",
    "millions",
    "ganador",
    "premio",
    "gratis",
    "urgente",
];
const HAM_HOSTS: &[&str] = &[
    "docs.example.com",
    "calendar.example.org",
    "github.com",
    "intranet.example.net",
    "news.example.org",
];
const SPAM_HOSTS: &[&str] = &[
    "paypa1-secure.top",
    "win-big.xyz",
    "bit.ly",
    "login-verify.click",
    "198.51.100.7",
    "cheap-meds.ru",
];
const HAM_SUBJECTS: &[&str] = &[
    "Notes from today's meeting",
    "Re: project roadmap",
    "Lunch on Friday?",
    "Invoice for the last quarter",
    "Weekly newsletter",
    "Draft slides for review",
    "Fwd: conference schedule",
    "Reunión de mañana",
];
const SPAM_SUBJECTS: &[&str] = &[
    "You are a WINNER!!!",
    "Urgent: your account is suspended",
    "Claim your prize today",
    "Exclusive offer just for you",
    "Verify your payment details",
    "Make millions with bitcoin",
    "¡Ganador! Premio gratis",
    "Limited time discount",
];

fn key() -> FeatureKey {
    FeatureKey::from_secret(&[42; 32])
}

fn pick<'a>(rng: &mut XorShift, list: &[&'a str]) -> &'a str {
    list[rng.below(list.len())]
}

/// One message of the class, as received.
fn message(rng: &mut XorShift, spam: bool, n: usize) -> String {
    let (subjects, words, hosts) = if spam {
        (SPAM_SUBJECTS, SPAM_WORDS, SPAM_HOSTS)
    } else {
        (HAM_SUBJECTS, HAM_WORDS, HAM_HOSTS)
    };
    let mut body = String::new();
    let length = 20 + rng.below(80);
    for i in 0..length {
        // Mostly shared words; the class's own words are a minority, and
        // a few come from the other class.
        let roll = rng.unit();
        let word = if roll < 0.55 {
            pick(rng, SHARED)
        } else if roll < 0.9 {
            pick(rng, words)
        } else if roll < 0.95 {
            pick(rng, if spam { HAM_WORDS } else { SPAM_WORDS })
        } else {
            body.push_str(&format!("{} ", rng.below(100_000)));
            continue;
        };
        body.push_str(word);
        body.push(if i % 12 == 11 { '.' } else { ' ' });
    }
    if rng.unit() < 0.8 {
        let own = rng.unit() < 0.85;
        body.push_str(&format!(
            "\r\nhttps://{}/{}\r\n",
            pick(rng, if own { hosts } else { HAM_HOSTS }),
            rng.below(1000)
        ));
    }
    let html = spam && rng.unit() < 0.5;
    let mut raw = format!(
        "From: Sender {n} <s{n}@{}>\r\nTo: user@example.net\r\nSubject: {} {}\r\n",
        if spam {
            "mailer.example.biz"
        } else {
            "example.org"
        },
        pick(rng, subjects),
        rng.below(100),
    );
    if !spam || rng.unit() < 0.3 {
        raw.push_str(&format!(
            "Message-ID: <{n}@example.org>\r\nDate: Mon, 1 Dec 2025 10:00:00 +0000\r\n"
        ));
    }
    if rng.unit() < 0.3 {
        raw.push_str("List-Unsubscribe: <mailto:u@example.org>\r\n");
    }
    if html {
        raw.push_str("MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n");
        raw.push_str(&format!(
            "<html><body><p>{body}</p><img src=\"https://{}/i.png\" width=600 height=400>\
             <div style=\"display:none\">{}</div></body></html>\r\n",
            pick(rng, hosts),
            pick(rng, HAM_WORDS)
        ));
    } else {
        raw.push_str("\r\n");
        raw.push_str(&body);
        raw.push_str("\r\n");
    }
    raw
}

fn corpus(n: usize) -> Vec<Sample> {
    let mut rng = XorShift::new(2025);
    let limits = Limits::default();
    (0..n)
        .map(|i| {
            let spam = i % 2 == 0;
            let raw = message(&mut rng, spam, i);
            let view = MessageView::parse(raw.as_bytes(), &limits);
            // 2% of labels are wrong, as with real feedback.
            let label = if rng.unit() < 0.02 { !spam } else { spam };
            Sample {
                key: Sample::key_of(&view.digest),
                spam: label,
                features: features::extract(&view, None, &key()),
            }
        })
        .collect()
}

#[test]
fn a_synthetic_corpus_is_learned_with_reasonable_validation_metrics() {
    let samples = corpus(2000);
    let mut config = TrainConfig::from_settings(&Ml::default());
    config.min_samples = 500;
    let started = Instant::now();
    let trained = train(&samples, &config, &key()).unwrap();
    let took = started.elapsed();
    let v = &trained.validation;
    println!(
        "synthetic corpus, 2^{} weights: {} training, {} validation samples, {} epochs \
         (best {}), {took:?}; accuracy {:.3}, precision {:.3}, recall {:.3}, F1 {:.3}, \
         FPR {:.3}, FNR {:.3}, log loss {:.3}, ROC AUC {:.3}",
        config.bits,
        trained.training_samples,
        trained.validation_samples,
        trained.epochs,
        trained.best_epoch,
        v.accuracy,
        v.precision,
        v.recall,
        v.f1,
        v.false_positive_rate,
        v.false_negative_rate,
        v.log_loss,
        v.roc_auc.unwrap_or(f64::NAN),
    );
    assert!(v.samples > 300, "{v:?}");
    assert!(v.accuracy > 0.9, "{v:?}");
    assert!(v.roc_auc.unwrap() > 0.95, "{v:?}");
    assert!(v.false_positive_rate < 0.1, "{v:?}");
    assert!(v.log_loss < 0.4, "{v:?}");

    // Bit-exact round trip of what would be stored.
    let bytes = trained.model.to_bytes();
    let loaded = LogisticModel::from_bytes(&bytes, 1, &key()).unwrap();
    assert_eq!(loaded.to_bytes(), bytes);
    assert_eq!(
        evaluate(&loaded, &samples),
        trained.validation,
        "the loaded model predicts what the trained one did"
    );
}

#[test]
fn inference_is_fast_and_the_model_is_its_weights() {
    let samples = corpus(1200);
    let mut config = TrainConfig::from_settings(&Ml::default());
    config.min_samples = 100;
    config.epochs = 2;
    let trained = train(&samples, &config, &key()).unwrap();
    assert_eq!(trained.model.bits(), 18);
    let dims = 1usize << 18;
    let memory = trained.model.memory_bytes();
    println!(
        "2^18 model: {memory} bytes in memory, {} bytes stored",
        trained.model.to_bytes().len()
    );
    assert!(memory <= dims * 4 + 1024, "{memory}");

    let analyzer = MlAnalyzer::new();
    analyzer.set_model(Some(Arc::new(trained.model.clone())));
    let mut rng = XorShift::new(77);
    let raw = message(&mut rng, true, 5);
    let view = MessageView::parse(raw.as_bytes(), &Limits::default());
    let settings = Ml::default();
    // Warm up, then time feature extraction plus prediction.
    analyzer.score(&view, None, &settings).unwrap();
    let rounds = 200;
    let started = Instant::now();
    for _ in 0..rounds {
        std::hint::black_box(analyzer.score(&view, None, &settings).unwrap());
    }
    let each = started.elapsed() / rounds;
    println!(
        "inference of a 2^18 model on a typical message: {each:?} ({} build)",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    let bound = if cfg!(debug_assertions) {
        std::time::Duration::from_millis(100)
    } else {
        std::time::Duration::from_millis(5)
    };
    assert!(each < bound, "{each:?}");
}
