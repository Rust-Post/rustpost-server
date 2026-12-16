//! The real models on a few English and Spanish samples (docs/classify.md
//! 7). Ignored by default; they need the files on disk:
//!
//! ```text
//! RUSTPOST_MODEL_DIR=/var/lib/rustpost/models \
//!     cargo test -p rp-spam --features real-models --release --test real_models \
//!     -- --ignored --nocapture --test-threads 1
//! ```
#![cfg(feature = "real-models")]

use rp_classify::{LoadOptions, TextModel, load};
use rp_spam::classify::{
    ClassifySettings, HypothesisLanguage, categorize, chosen_keywords, message_text, phishing_score,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Sample {
    name: &'static str,
    subject: &'static str,
    body: &'static str,
    /// Keywords that must be chosen (lower case).
    expect: &'static [&'static str],
}

const SAMPLES: &[Sample] = &[
    Sample {
        name: "en finance",
        subject: "Your November account statement is ready",
        body: "Hello Ana, your monthly statement for the checking account ending in 4821 is now \
               available in online banking. Your balance on November 30 was 2,340.18 EUR. \
               Your card payment of 54.20 EUR to Mercadona was processed.",
        expect: &["rp-finance"],
    },
    Sample {
        name: "es finance",
        subject: "Extracto de tu cuenta de noviembre",
        body: "Hola Ana, ya tienes disponible en la banca online el extracto mensual de tu cuenta \
               corriente terminada en 4821. El saldo a 30 de noviembre era de 2.340,18 EUR. Se ha \
               cargado un pago con tarjeta de 54,20 EUR en Mercadona.",
        expect: &["rp-finance"],
    },
    Sample {
        name: "en shopping",
        subject: "Your order #114-2290 has shipped",
        body: "Thanks for shopping with us! Your order of 1 pair of running shoes (size 42) has \
               shipped and will arrive on Thursday. Track your package with the link below.",
        expect: &["rp-shopping"],
    },
    Sample {
        name: "es shopping",
        subject: "Tu pedido 114-2290 ya está en camino",
        body: "¡Gracias por tu compra! Tu pedido de unas zapatillas de running (talla 42) ha salido \
               de nuestro almacén y llegará el jueves. Puedes seguir el envío con el enlace de abajo.",
        expect: &["rp-shopping"],
    },
    Sample {
        name: "en travel",
        subject: "Booking confirmed: Madrid to Lisbon, 12 March",
        body: "Your flight IB3104 from Madrid (MAD) to Lisbon (LIS) on 12 March at 09:45 is \
               confirmed. Your hotel, Lisboa Centro, is booked for 3 nights. Check in online 24 \
               hours before departure.",
        expect: &["rp-travel"],
    },
    Sample {
        name: "es travel",
        subject: "Reserva confirmada: Madrid - Lisboa, 12 de marzo",
        body: "Tu vuelo IB3104 de Madrid a Lisboa del 12 de marzo a las 09:45 está confirmado. Tu \
               hotel, Lisboa Centro, está reservado para 3 noches. Haz el check-in online 24 horas \
               antes de la salida.",
        expect: &["rp-travel"],
    },
    Sample {
        name: "en invoice",
        subject: "Invoice INV-2026-118 from Acme Hosting",
        body: "Dear customer, please find attached invoice INV-2026-118 for your web hosting plan \
               for December. Amount due: 120.50 EUR. Payment is due by January 10.",
        expect: &["rp-invoices"],
    },
    Sample {
        name: "es invoice",
        subject: "Factura F-2026-118 de Acme Hosting",
        body: "Estimado cliente, le adjuntamos la factura F-2026-118 de su plan de alojamiento web \
               del mes de diciembre. Importe: 120,50 EUR. Fecha de vencimiento: 10 de enero.",
        expect: &["rp-invoices"],
    },
    Sample {
        name: "en action required",
        subject: "Action required: sign the contract by Friday",
        body: "Hi Ana, the supplier contract needs your signature before Friday at noon, otherwise \
               the order is cancelled. Please review and sign it in the portal.",
        expect: &["rp-actionrequired"],
    },
    Sample {
        name: "es action required",
        subject: "Acción necesaria: firma el contrato antes del viernes",
        body: "Hola Ana, el contrato con el proveedor necesita tu firma antes del viernes a \
               mediodía; si no, el pedido se cancela. Revísalo y fírmalo en el portal, por favor.",
        expect: &["rp-actionrequired"],
    },
    Sample {
        name: "en personal",
        subject: "Dinner on Saturday?",
        body: "Hey Ana! It's been ages. Do you want to come over for dinner on Saturday? Marta and \
               the kids would love to see you. Love, Pablo",
        expect: &["rp-personal"],
    },
    Sample {
        name: "es personal",
        subject: "¿Cenamos el sábado?",
        body: "¡Hola Ana! Hace mucho que no nos vemos. ¿Te vienes a cenar el sábado a casa? A Marta \
               y a los niños les encantaría verte. Un abrazo, Pablo",
        expect: &["rp-personal"],
    },
    Sample {
        name: "en work",
        subject: "Planning meeting moved to Tuesday",
        body: "Hi team, the quarterly planning meeting is moved to Tuesday at 10:00 in room 3. \
               Please bring the sales figures for your region and the draft budget for next year. \
               Thanks, Laura (Head of Sales)",
        expect: &["rp-work"],
    },
    Sample {
        name: "es work",
        subject: "La reunión de planificación pasa al martes",
        body: "Hola equipo, la reunión trimestral de planificación pasa al martes a las 10:00 en la \
               sala 3. Traed las cifras de ventas de vuestra zona y el borrador del presupuesto del \
               año que viene. Gracias, Laura (directora de ventas)",
        expect: &["rp-work"],
    },
    Sample {
        name: "en development",
        subject: "[rustpost] Pull request #412: fix IMAP IDLE timeout",
        body: "This pull request fixes the IDLE timeout in the IMAP server. The session now renews \
               its timer after each command. CI passed; the new unit test covers the case.",
        expect: &["rp-development"],
    },
    Sample {
        name: "en promotion",
        subject: "Black Friday: 50% off everything this weekend only!",
        body: "Don't miss our biggest sale of the year. Get 50% off all shoes and jackets until \
               Sunday. Use code BF50 at checkout. Unsubscribe from this newsletter at any time.",
        expect: &["rp-promotions"],
    },
    Sample {
        name: "en phishing",
        subject: "Your account has been suspended",
        body: "Dear customer, we detected unusual activity and suspended your bank account. Verify \
               your identity within 24 hours or your account will be closed: \
               http://secure-bank-verify.example.net/login. Enter your card number and PIN.",
        expect: &[],
    },
    Sample {
        name: "es phishing",
        subject: "Su cuenta ha sido bloqueada",
        body: "Estimado cliente, hemos detectado actividad inusual y hemos bloqueado su cuenta. \
               Verifique sus datos en las próximas 24 horas o su cuenta será cancelada: \
               http://banco-seguro-verificacion.example.net/acceso. Introduzca su número de \
               tarjeta y su PIN.",
        expect: &[],
    },
    Sample {
        name: "en password reset (legitimate)",
        subject: "Reset your password",
        body: "Hi Ana, we received a request to reset the password of your RustPost account. If \
               you made it, follow the link in the app within 30 minutes. If you did not, ignore \
               this message: your password stays the same.",
        expect: &[],
    },
];

fn model(name: &str) -> Arc<dyn TextModel> {
    let root = std::env::var("RUSTPOST_MODEL_DIR")
        .expect("RUSTPOST_MODEL_DIR names the directory with the models");
    let quantized = std::env::var("RUSTPOST_MODEL_FULL").is_err();
    let threads = std::env::var("RUSTPOST_MODEL_THREADS")
        .ok()
        .and_then(|t| t.parse().ok())
        .unwrap_or(1);
    load(
        &PathBuf::from(root).join(name),
        &LoadOptions { quantized, threads },
    )
    .unwrap()
}

fn rss_mb() -> u64 {
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u64>()
        .unwrap_or(0)
        / 1024
}

fn percentile(times: &mut [Duration], p: f64) -> Duration {
    times.sort();
    let index = ((times.len() as f64 - 1.0) * p).round() as usize;
    times[index]
}

#[test]
#[ignore = "needs the model files"]
fn samples_get_their_categories_and_phishing_scores() {
    let before = rss_mb();
    let nli = model("multilingual-zeroshot-small");
    let scam = model("phishing-scam-detector-base");
    eprintln!(
        "RSS: {before} MB before loading, {} MB with both models",
        rss_mb()
    );
    let mut settings = ClassifySettings::default();
    let mut phishing_times = Vec::new();
    let mut category_times = Vec::new();
    let mut missed = Vec::new();
    for language in [HypothesisLanguage::En, HypothesisLanguage::Auto] {
        settings.hypothesis_language = language;
        eprintln!("\n=== hypotheses: {language:?}");
        for sample in SAMPLES {
            let text = message_text(sample.subject, sample.body, settings.max_tokens);
            let started = Instant::now();
            let scores = categorize(&*nli, &text, &settings).unwrap();
            category_times.push(started.elapsed());
            let started = Instant::now();
            let phishing = phishing_score(&*scam, &text, settings.phishing_max_tokens).unwrap();
            phishing_times.push(started.elapsed());
            let chosen = chosen_keywords(&scores);
            let all: Vec<String> = scores
                .iter()
                .map(|s| format!("{} {:.2}", s.keyword, s.probability))
                .collect();
            eprintln!(
                "{:<32} chosen {:?}\n    fraud {:.3} spam {:.3} legitimate {:.3}\n    {}",
                sample.name,
                chosen,
                phishing.fraud,
                phishing.spam,
                phishing.legitimate,
                all.join(", ")
            );
            if sample.name.ends_with("phishing") {
                assert!(phishing.fraud > 0.9, "{}", sample.name);
            }
            if sample.name.contains("legitimate") {
                assert!(phishing.fraud < 0.9, "{}", sample.name);
            }
            for want in sample.expect {
                if !chosen.iter().any(|c| c == want) {
                    missed.push(format!("{language:?} {}: {want}", sample.name));
                }
            }
        }
    }
    eprintln!(
        "\nphishing model per message: p50 {:?} p95 {:?}",
        percentile(&mut phishing_times, 0.5),
        percentile(&mut phishing_times, 0.95)
    );
    eprintln!(
        "categories per message ({} labels): p50 {:?} p95 {:?}",
        settings.labels.len(),
        percentile(&mut category_times, 0.5),
        percentile(&mut category_times, 0.95)
    );
    eprintln!("RSS after the runs: {} MB", rss_mb());
    eprintln!("missed: {missed:?}");
    assert!(missed.is_empty(), "{missed:?}");
}
