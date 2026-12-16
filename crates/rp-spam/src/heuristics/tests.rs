use super::*;
use crate::settings::Settings;
use crate::test_support::{input, input_with, rules};
use base64::Engine as _;
use std::time::{Duration, Instant};

fn run(raw: &str) -> Output {
    analyze(&input(raw))
}

fn run_authenticated(raw: &str, domain: &str) -> Output {
    analyze(&input_with(raw, Some(domain), Settings::default()))
}

fn fired(output: &Output, rule: &str) -> bool {
    output.hits.iter().any(|h| h.rule == rule)
}

fn hit<'a>(output: &'a Output, rule: &str) -> &'a Hit {
    output
        .hits
        .iter()
        .find(|h| h.rule == rule)
        .unwrap_or_else(|| panic!("{rule} did not fire: {:?}", rules(output)))
}

fn html(body: &str) -> String {
    format!(
        "From: Shop <news@shop.example>\nTo: ana@rustpost.test\nSubject: News\nMIME-Version: 1.0\n\
         Content-Type: text/html; charset=utf-8\n\n<html><body>{body}</body></html>\n"
    )
}

fn text(subject: &str, body: &str) -> String {
    format!(
        "From: Ana <ana@friends.example>\nTo: eva@rustpost.test\nSubject: {subject}\n\
         Content-Type: text/plain; charset=utf-8\n\n{body}\n"
    )
}

const PROSE: &str = "Thanks for the notes from yesterday. I went through the budget and \
    the schedule again and I think we can move the review to Thursday afternoon. Let me \
    know if that works for the rest of the team, and bring the printed copies if you can.";

#[test]
fn plain_personal_mail_fires_nothing() {
    let out = run(&text("Thursday review", PROSE));
    assert!(out.hits.is_empty(), "{:?}", rules(&out));
}

#[test]
fn html_only_and_missing_text() {
    let out = run(&html(&format!("<p>{PROSE}</p>")));
    assert_eq!(rules(&out), ["HTML_ONLY"]);
    let raw = format!(
        "From: a@shop.example\nSubject: s\nMIME-Version: 1.0\nContent-Type: multipart/alternative; boundary=b\n\n\
         --b\nContent-Type: text/plain\n\n \n--b\nContent-Type: text/html\n\n<p>{PROSE}</p>\n--b--\n"
    );
    let out = run(&raw);
    assert_eq!(rules(&out), ["MIME_MISSING_TEXT"]);
    let raw = format!(
        "From: a@shop.example\nSubject: s\nMIME-Version: 1.0\nContent-Type: multipart/alternative; boundary=b\n\n\
         --b\nContent-Type: text/plain\n\n{PROSE}\n--b\nContent-Type: text/html\n\n<p>{PROSE}</p>\n--b--\n"
    );
    assert!(run(&raw).hits.is_empty());
}

#[test]
fn image_only_and_image_ratio() {
    let out = run(&html(
        "<a href=\"https://shop.example/x\"><img src=\"https://cdn.example/offer.png\" width=600 height=800></a>",
    ));
    assert!(fired(&out, "IMAGE_ONLY"), "{:?}", rules(&out));
    let out = run(&html(
        "<p>Our spring catalogue is here with forty new pieces for the garden, the kitchen and \
         the living room, all made by small workshops near the coast, and every one of them ships free this week.</p>\
         <img src=\"https://cdn.example/1.png\" width=600 height=400>\
         <img src=\"https://cdn.example/2.png\" width=600 height=400>",
    ));
    assert!(fired(&out, "HTML_IMAGE_RATIO"), "{:?}", rules(&out));
    assert!(!fired(&out, "IMAGE_ONLY"));
    // A tracking pixel and a logo in a long text: neither.
    let out = run(&html(&format!(
        "<img src=\"https://cdn.example/logo.png\" width=120 height=40><p>{PROSE} {PROSE}</p>\
         <img src=\"https://t.example/p.gif\" width=1 height=1>"
    )));
    assert!(!fired(&out, "IMAGE_ONLY") && !fired(&out, "HTML_IMAGE_RATIO"));
}

#[test]
fn hidden_text_counts_only_when_it_is_a_salad() {
    let salad = "cheap pills discount pharmacy online order now best price tablets \
        generic brand delivery worldwide fast secure anonymous refill prescription \
        without doctor approval cheapest offer today only special bonus extra";
    let out = run(&html(&format!(
        "<div style=\"display:none\">{salad} {salad}</div><p>{PROSE}</p>"
    )));
    let hidden = hit(&out, "HTML_HIDDEN_TEXT");
    assert!(hidden.factor >= 0.5 && hidden.factor <= 1.0);
    // A preheader, and a mobile copy of what is shown anyway: ordinary.
    let out = run(&html(&format!(
        "<span style=\"display:none;max-height:0;overflow:hidden\">The spring sale starts today, \
         twenty percent off everything in the store.</span>\
         <div style=\"display:none\">{PROSE}</div><p>{PROSE}</p>"
    )));
    assert!(!fired(&out, "HTML_HIDDEN_TEXT"), "{:?}", rules(&out));
}

#[test]
fn tiny_and_same_color_text() {
    let words = "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor \
        incididunt ut labore et dolore magna aliqua";
    let out = run(&html(&format!(
        "<p>{PROSE}</p><span style=\"font-size:1px\">{words}</span>\
         <p style=\"color:#ffffff\">{words} {words}</p>"
    )));
    assert!(fired(&out, "HTML_TINY_FONT"), "{:?}", rules(&out));
    assert!(fired(&out, "HTML_COLOR_MATCH"), "{:?}", rules(&out));
    // White text on a background a style sheet sets: unknown, not counted.
    let out = run(&html(&format!(
        "<style>.dark{{background:#000}}</style><td class=\"dark\"><p style=\"color:#ffffff\">{words} {words}</p></td><p>{PROSE}</p>"
    )));
    assert!(!fired(&out, "HTML_COLOR_MATCH"), "{:?}", rules(&out));
    // Dark text on an explicit dark background still counts.
    let out = run(&html(&format!(
        "<table bgcolor=\"#000000\"><tr><td><font color=\"#010101\">{words} {words}</font></td></tr></table><p>{PROSE}</p>"
    )));
    assert!(fired(&out, "HTML_COLOR_MATCH"), "{:?}", rules(&out));
}

#[test]
fn obfuscated_html() {
    let encoded = "&#118;&#105;&#97;&#103;&#114;&#97; ".repeat(5);
    let out = run(&html(&format!("<p>Buy {encoded} now</p>")));
    assert!(fired(&out, "HTML_OBFUSCATED"), "{:?}", rules(&out));
    let split = "<p>fr<b></b>ee ca<!-- x -->sh lo<i></i>an mo<b></b>ney cr<b></b>edit we<b></b>alth \
        pr<b></b>ize wi<b></b>n bo<b></b>nus</p>";
    assert!(fired(&run(&html(split)), "HTML_OBFUSCATED"));
    // Word-processor HTML splits a few runs inside long text: ordinary.
    let out = run(&html(&format!(
        "<p>{PROSE} <span>Th</span><span>ursday</span> {PROSE} {PROSE}</p>"
    )));
    assert!(!fired(&out, "HTML_OBFUSCATED"));
}

#[test]
fn forms_and_password_fields() {
    let out = run(&html(
        "<form action=\"https://collect.example/p\"><input type=email name=e>\
         <input type=password name=p><button>Sign in</button></form>",
    ));
    assert!(fired(&out, "HTML_FORM") && fired(&out, "HTML_PASSWORD_FIELD"));
    // A form with only a button (an unsubscribe confirmation) is not one.
    let out = run(&html(&format!(
        "<p>{PROSE}</p><form action=\"https://shop.example/unsub\"><button>Confirm</button></form>"
    )));
    assert!(!fired(&out, "HTML_FORM"));
}

#[test]
fn mime_problems() {
    let out = run(
        "From: a@b.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed\n\nno boundary\n",
    );
    assert!(fired(&out, "MIME_MALFORMED"), "{:?}", rules(&out));
    let mut deep = String::from(
        "From: a@b.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n",
    );
    for i in 1..40 {
        deep.push_str(&format!(
            "--b{}\nContent-Type: multipart/mixed; boundary=b{i}\n\n",
            i - 1
        ));
    }
    let out = run(&deep);
    assert!(fired(&out, "MIME_TOO_DEEP"), "{:?}", rules(&out));
}

#[test]
fn truncation_is_noted() {
    let mut settings = Settings::default();
    settings.limits.max_message_bytes = 16 * 1024;
    let raw = text("big", &PROSE.repeat(200));
    let out = analyze(&input_with(&raw, None, settings));
    assert!(fired(&out, catalog::TRUNCATED));
    assert_eq!(catalog::rule_def(catalog::TRUNCATED).unwrap().weight, 0.0);
}

#[test]
fn unicode_tricks() {
    let out = run(&text("Your Pay\u{200B}Pal account", PROSE));
    assert!(fired(&out, "UNICODE_ZERO_WIDTH"), "{:?}", rules(&out));
    let out = run(&text("Your P\u{0430}yPal account", PROSE));
    assert!(fired(&out, "UNICODE_MIXED_SCRIPT"), "{:?}", rules(&out));
    let out = run(&text(
        "Invoice",
        &format!("{PROSE} file: report\u{202E}fdp.exe"),
    ));
    assert!(fired(&out, "UNICODE_BIDI"), "{:?}", rules(&out));
    // Russian, Greek and Hebrew mail is ordinary.
    for body in [
        "Привет! Встреча в среду в десять, не забудь отчёт по проекту.",
        "Καλημέρα, η συνάντηση είναι την Τετάρτη στις δέκα.",
        "שלום, \u{202B}PDF\u{202C} מצורף לפגישה ביום רביעי.",
    ] {
        let out = run(&text("Встреча", body));
        assert!(out.hits.is_empty(), "{body}: {:?}", rules(&out));
    }
}

#[test]
fn shouting_subjects_and_bodies() {
    let out = run(&text("URGENT RESPONSE NEEDED TODAY", PROSE));
    assert!(fired(&out, "SUBJECT_CAPS"));
    let out = run(&text("Act now!!! Limited offer", PROSE));
    assert!(fired(&out, "SUBJECT_PUNCT"));
    assert!(!fired(
        &run(&text("[PATCH v2 3/7] ARM: dts: imx8: add PCIE node", PROSE)),
        "SUBJECT_CAPS"
    ));
    assert!(!fired(
        &run(&text("Happy birthday!!", PROSE)),
        "SUBJECT_PUNCT"
    ));
    assert!(!fired(
        &run(&text("¿Vienes mañana? ¡Genial!", PROSE)),
        "SUBJECT_PUNCT"
    ));
    let shouting = PROSE.to_uppercase();
    assert!(fired(&run(&text("x", &shouting)), "BODY_CAPS"));
    let punct = "Amazing!!! Really?? Yes!! Wow!!! Unbelievable?!? Call now!!";
    assert!(fired(
        &run(&text("x", &format!("{PROSE} {punct}"))),
        "BODY_PUNCT"
    ));
    assert!(!fired(
        &run(&text("x", &format!("{PROSE} Great!! See you."))),
        "BODY_PUNCT"
    ));
}

#[test]
fn quoted_lines_and_patches_are_not_prose() {
    let body =
        "Looks good to me.\n\n> URGENT!!! VERIFY YOUR ACCOUNT WITHIN 24 HOURS!!!\n> CLICK NOW!!!\n";
    let p = prose(body);
    assert!(!p.contains("URGENT"));
    let patch = "Fix the clock rate.\n\nSigned-off-by: A <a@b.example>\n---\n drivers/clk/x.c | 2 +-\n\n\
        diff --git a/drivers/clk/x.c b/drivers/clk/x.c\n+#define REG_CTRL_ENABLE BIT(3) /* FREE!!! */\n";
    let p = prose(patch);
    assert!(p.contains("Fix the clock rate"));
    assert!(!p.contains("REG_CTRL") && !p.contains("drivers/clk"), "{p}");
    // A "---" without a diff after it is ordinary text.
    assert!(prose("one\n---\ntwo\n").contains("two"));
}

#[test]
fn disguised_spam_words() {
    let out = run(&text("Hello", "Get fr33 v 1 a g r a and c@sh today"));
    let words = &hit(&out, "OBFUSCATED_WORDS").evidence;
    assert!(words.iter().any(|w| w == "viagra") && words.iter().any(|w| w == "cash"));
    // Spelled plainly: not a disguise.
    assert!(!fired(
        &run(&text("Hello", "Free shipping and cash back")),
        "OBFUSCATED_WORDS"
    ));
}

#[test]
fn financial_offers_in_english_and_spanish() {
    let out = run(&text(
        "Hi",
        "Congratulations, you have won a cash prize of one million dollars.",
    ));
    assert_eq!(hit(&out, "FINANCIAL_OFFER").factor, 1.0);
    let out = run(&text(
        "Hola",
        "¡Préstamo rápido sin aval y aprobación inmediata!",
    ));
    assert_eq!(hit(&out, "FINANCIAL_OFFER").factor, 1.0);
    let out = run(&text("Hola", "Te ofrecemos un préstamo personal."));
    assert_eq!(hit(&out, "FINANCIAL_OFFER").factor, 0.5);
    assert!(!fired(&run(&text("Hi", PROSE)), "FINANCIAL_OFFER"));
}

#[test]
fn credential_requests_need_two_phrases_or_a_foreign_link() {
    // One phrase, no link: nothing.
    let out = run(&text("Account", "Please verify your account."));
    assert!(!fired(&out, "CREDENTIAL_REQUEST"));
    // One phrase and a link elsewhere.
    let out = run(&text(
        "Account",
        "Please verify your account: https://secure-check.example/a",
    ));
    assert!(fired(&out, "CREDENTIAL_REQUEST"));
    // Two phrases.
    let out = run(&text(
        "Cuenta",
        "Verifique su cuenta y actualice sus datos hoy.",
    ));
    assert!(fired(&out, "CREDENTIAL_REQUEST"), "{:?}", rules(&out));
    // One phrase and a link to the authenticated sender's own domain.
    let raw = "From: Billing <billing@video.example>\nSubject: Payment failed\n\n\
               Please update your payment method at https://www.video.example/account/billing\n";
    let out = run_authenticated(raw, "video.example");
    assert!(!fired(&out, "CREDENTIAL_REQUEST"), "{:?}", rules(&out));
    let out = run(raw);
    assert!(fired(&out, "CREDENTIAL_REQUEST"));
}

#[test]
fn urgency_and_threats() {
    let out = run(&text(
        "Final notice",
        "Your account will be suspended. Act now: https://x.example/",
    ));
    assert!(
        fired(&out, "URGENCY") && fired(&out, "ACCOUNT_THREAT"),
        "{:?}",
        rules(&out)
    );
    let out = run(&text(
        "Aviso",
        "Hemos detectado actividad sospechosa. Su cuenta será bloqueada en las próximas 24 horas. \
         Acceda aquí: http://banco-seguro.example/",
    ));
    assert!(
        fired(&out, "URGENCY") && fired(&out, "ACCOUNT_THREAT"),
        "{:?}",
        rules(&out)
    );
    // A genuine password reset says none of this.
    let out = run_authenticated(
        "From: Service <no-reply@service.example>\nSubject: Reset your password\n\n\
         Someone asked to reset the password of your account. Choose a new one here:\n\
         https://service.example/reset?token=abc\nThe link works for one hour. If it was not you, ignore this message.\n",
        "service.example",
    );
    assert!(out.hits.is_empty(), "{:?}", rules(&out));
}

#[test]
fn reply_to_at_a_free_provider() {
    let raw = "From: CEO <ceo@company.example>\nReply-To: ceo.private@gmail.com\nSubject: Task\n\nAre you at your desk?\n";
    let out = run(raw);
    assert_eq!(hit(&out, "REPLYTO_MISMATCH").evidence, ["gmail.com"]);
    // A list, a colleague, or the same free address: nothing.
    for raw in [
        "From: a@company.example\nReply-To: list@lists.example\nSubject: x\n\nhi\n",
        "From: a@company.example\nReply-To: b@company.example\nSubject: x\n\nhi\n",
        "From: a@gmail.com\nReply-To: a@gmail.com\nSubject: x\n\nhi\n",
    ] {
        assert!(!fired(&run(raw), "REPLYTO_MISMATCH"), "{raw}");
    }
}

#[test]
fn display_names_that_lie() {
    let out = run("From: \"service@paypal.com\" <x@mailer.example>\nSubject: x\n\nhi\n");
    assert!(fired(&out, "DISPLAY_NAME_SPOOF"));
    let out = run("From: \"PayPal Service\" <x@mailer.example>\nSubject: x\n\nhi\n");
    assert!(fired(&out, "DISPLAY_NAME_BRAND"));
    // A capital i for the l, and a Cyrillic a.
    let out = run("From: \"PayPaI\" <x@mailer.example>\nSubject: x\n\nhi\n");
    assert!(fired(&out, "DISPLAY_NAME_BRAND"));
    let out = run("From: =?utf-8?b?UNCweVBhbA==?= <x@mailer.example>\nSubject: x\n\nhi\n");
    assert!(fired(&out, "DISPLAY_NAME_BRAND"), "{:?}", rules(&out));
    let out = run("From: \"DHL Express\" <x@mailer.example>\nSubject: x\n\nhi\n");
    assert!(fired(&out, "DISPLAY_NAME_BRAND"));
    // The brand itself, a name that only contains the letters, a list
    // rewriting From, and the sender's own address.
    for raw in [
        "From: \"PayPal\" <service@paypal.com>\nSubject: x\n\nhi\n",
        "From: \"PayPal Service\" <service@mail.paypal.com>\nSubject: x\n\nhi\n",
        "From: \"Ups and downs club\" <x@club.example>\nSubject: x\n\nhi\n",
        "From: \"Applebee Smith\" <x@club.example>\nSubject: x\n\nhi\n",
        "From: \"'ana@company.example' via Group\" <group@groups.example>\nList-Id: <group.groups.example>\nSubject: x\n\nhi\n",
        "From: \"ana@company.example\" <ana@company.example>\nSubject: x\n\nhi\n",
        "From: \"Ana (ana@mail.company.example)\" <ana@company.example>\nSubject: x\n\nhi\n",
    ] {
        let out = run(raw);
        assert!(
            !fired(&out, "DISPLAY_NAME_BRAND") && !fired(&out, "DISPLAY_NAME_SPOOF"),
            "{raw}: {:?}",
            rules(&out)
        );
    }
}

fn attachment(name: &str, content_type: &str, bytes: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    format!(
        "From: a@b.example\nSubject: files\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n\
         --b\nContent-Type: text/plain\n\n{PROSE}\n\
         --b\nContent-Type: {content_type}; name=\"{name}\"\nContent-Disposition: attachment; filename=\"{name}\"\n\
         Content-Transfer-Encoding: base64\n\n{encoded}\n--b--\n"
    )
}

/// A ZIP archive with the given entry names (stored, empty files).
pub(crate) fn zip(names: &[&str]) -> Vec<u8> {
    let mut z = Vec::new();
    let mut central = Vec::new();
    for name in names {
        let offset = z.len() as u32;
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&[0; 22]);
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&[0; 2]);
        z.extend_from_slice(name.as_bytes());
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&[0; 24]);
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd = z.len() as u32;
    z.extend_from_slice(&central);
    z.extend_from_slice(b"PK\x05\x06");
    z.extend_from_slice(&[0; 4]);
    z.extend_from_slice(&(names.len() as u16).to_le_bytes());
    z.extend_from_slice(&(names.len() as u16).to_le_bytes());
    z.extend_from_slice(&(central.len() as u32).to_le_bytes());
    z.extend_from_slice(&cd.to_le_bytes());
    z.extend_from_slice(&[0; 2]);
    z
}

#[test]
fn dangerous_attachments() {
    let exe = b"MZ\x90\x00\x03\x00\x00\x00";
    let out = run(&attachment("setup.exe", "application/octet-stream", exe));
    assert!(fired(&out, "ATTACH_EXECUTABLE"));
    let out = run(&attachment(
        "invoice.pdf.exe",
        "application/octet-stream",
        exe,
    ));
    assert!(fired(&out, "ATTACH_DOUBLE_EXT") && fired(&out, "ATTACH_EXECUTABLE"));
    let out = run(&attachment(
        "invoice\u{202E}fdp.exe",
        "application/pdf",
        exe,
    ));
    assert!(fired(&out, "ATTACH_DOUBLE_EXT") && fired(&out, "ATTACH_TYPE_MISMATCH"));
    assert!(
        !hit(&out, "ATTACH_DOUBLE_EXT").evidence[0].contains('\u{202E}'),
        "evidence is sanitized"
    );
    let archive = zip(&["docs/readme.txt", "invoice.pdf.js"]);
    let out = run(&attachment("invoice.pdf", "application/pdf", &archive));
    assert!(fired(&out, "ATTACH_ARCHIVE_EXEC") && fired(&out, "ATTACH_TYPE_MISMATCH"));
    let out = run(&attachment("statement.html", "text/html", b"<html><form>"));
    assert!(fired(&out, "ATTACH_HTML"));
    let docm = zip(&[
        "[Content_Types].xml",
        "word/document.xml",
        "word/vbaProject.bin",
    ]);
    let out = run(&attachment(
        "order.docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        &docm,
    ));
    assert!(fired(&out, "ATTACH_MACRO"), "{:?}", rules(&out));
    let long = format!("{}.exe", "a".repeat(500));
    let out = run(&attachment(&long, "application/octet-stream", exe));
    assert!(hit(&out, "ATTACH_EXECUTABLE").evidence[0].len() <= 100);
}

#[test]
fn ordinary_attachments_fire_nothing() {
    let docx = zip(&["[Content_Types].xml", "word/document.xml"]);
    for (name, content_type, bytes) in [
        ("report.pdf", "application/pdf", b"%PDF-1.7 ...".to_vec()),
        (
            "photo.jpg",
            "image/jpeg",
            vec![0xff, 0xd8, 0xff, 0xe0, 0, 0],
        ),
        ("photo.jpg", "image/jpeg", b"\x89PNG\r\n\x1a\n".to_vec()),
        (
            "minutes.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            docx.clone(),
        ),
        (
            "project.zip",
            "application/zip",
            zip(&["src/main.rs", "README.md"]),
        ),
        ("notes.txt", "text/plain", b"hello".to_vec()),
        (
            "0001-fix.patch",
            "text/x-patch",
            b"diff --git a/x b/x".to_vec(),
        ),
    ] {
        let out = run(&attachment(name, content_type, &bytes));
        assert!(out.hits.is_empty(), "{name}: {:?}", rules(&out));
    }
}

#[test]
fn hostile_messages_stay_fast() {
    let started = Instant::now();
    // Megabytes of disguised text, deep markup, many links.
    let body = "fr33 v 1 a g r a !!! ВИАГРА P\u{0430}yPal \u{200B}x ".repeat(40_000);
    let out = run(&text("x", &body));
    assert!(fired(&out, "OBFUSCATED_WORDS"));
    let deep = format!(
        "{}deep{}",
        "<div><span style=\"color:#fff\">".repeat(20_000),
        "</span></div>".repeat(20_000)
    );
    let _ = run(&html(&deep));
    let links = "<a href=\"https://a.example/x\">www.paypal.com</a> ".repeat(5_000);
    let _ = run(&html(&links));
    let words = "<p>a</p>".repeat(200_000);
    let _ = run(&html(&words));
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn the_analyzer_reports_its_name_and_runs_at_once() {
    let analyzer = heuristics();
    assert_eq!(analyzer.name(), catalog::HEURISTICS);
    assert_eq!(analyzer.kind(), Kind::Cpu);
    let input = input(&text("x", PROSE));
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    let mut future = analyzer.analyze(&input);
    assert!(matches!(
        future.as_mut().poll(&mut context),
        std::task::Poll::Ready(Ok(_))
    ));
}

#[test]
fn every_rule_it_reports_is_its_own() {
    for rule in crate::catalog::RULES
        .iter()
        .filter(|r| r.analyzer == catalog::HEURISTICS)
    {
        assert!(!rule.id.starts_with("URL_"), "{}", rule.id);
    }
}
