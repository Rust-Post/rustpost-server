use super::*;
use crate::settings::Settings;
use crate::test_support::{input, input_with, rules};
use std::time::{Duration, Instant};

fn run_with(raw: &str, authenticated: Option<&str>, settings: Settings) -> Output {
    let input = input_with(raw, authenticated, settings);
    Urls::new().prepared(&input);
    let prepared = Prepared::new(&input.settings, &input.local_domains);
    analyze(&input, &prepared)
}

fn run(raw: &str) -> Output {
    run_with(raw, None, Settings::default())
}

fn html(body: &str) -> String {
    format!(
        "From: Someone <someone@sender.example>\nSubject: s\nMIME-Version: 1.0\n\
         Content-Type: text/html\n\n<html><body>{body}</body></html>\n"
    )
}

fn text(body: &str) -> String {
    format!("From: Someone <someone@sender.example>\nSubject: s\n\n{body}\n")
}

fn fired(output: &Output, rule: &str) -> bool {
    output.hits.iter().any(|h| h.rule == rule)
}

fn evidence<'a>(output: &'a Output, rule: &str) -> &'a [String] {
    &output
        .hits
        .iter()
        .find(|h| h.rule == rule)
        .unwrap_or_else(|| panic!("{rule} did not fire: {:?}", rules(output)))
        .evidence
}

#[test]
fn ordinary_links_fire_nothing() {
    let out = run(&html(
        "<a href=\"https://www.sender.example/news\">Read more</a> \
         <a href=\"https://docs.example.org/guide\">docs.example.org/guide</a> \
         <a href=\"https://www.paypal.com/signin\">www.paypal.com</a> \
         <a href=\"https://www.paypal.com/x\">paypal.me</a> \
         <img src=\"https://cdn.sender.example/logo.png\">",
    ));
    assert!(out.hits.is_empty(), "{:?}", rules(&out));
}

#[test]
fn href_mismatch() {
    let out = run(&html(
        "<a href=\"https://evil.example/login\">https://www.paypal.com/signin</a>",
    ));
    assert_eq!(
        evidence(&out, "URL_HREF_MISMATCH"),
        ["www.paypal.com → evil.example"]
    );
    // Two domains of one brand are no mismatch.
    let out = run(&html(
        "<a href=\"https://www.paypal.com/\">paypal.me/ana</a>",
    ));
    assert!(!fired(&out, "URL_HREF_MISMATCH"));
    // Click tracking in a newsletter: only a protected name counts.
    let bulk = |body: &str| {
        format!(
            "From: news@shop.example\nList-Unsubscribe: <https://shop.example/u>\nSubject: s\n\
             Content-Type: text/html\n\n{body}\n"
        )
    };
    let out = run(&bulk(
        "<a href=\"https://click.esp.example/c/1\">www.shop.example</a>",
    ));
    assert!(!fired(&out, "URL_HREF_MISMATCH"));
    let out = run(&bulk(
        "<a href=\"https://click.esp.example/c/1\">www.paypal.com</a>",
    ));
    assert!(fired(&out, "URL_HREF_MISMATCH"));
}

#[test]
fn ip_encoded_and_credential_hosts() {
    let out = run(&text(
        "http://203.0.113.7/login http://3221225985/ https://www.paypal.com@evil.example/",
    ));
    assert!(fired(&out, "URL_IP"));
    assert!(fired(&out, "URL_ENCODED_HOST"));
    assert!(fired(&out, "URL_CREDENTIALS"));
    assert!(fired(&out, "URL_LOGIN_PAGE"), "{:?}", rules(&out));
    // Local addresses in instructions are not suspicious.
    let out = run(&text(
        "Open http://127.0.0.1:8080/ or http://192.168.1.1/ to configure.",
    ));
    assert!(out.hits.is_empty(), "{:?}", rules(&out));
}

#[test]
fn deep_subdomains_and_punycode() {
    let out = run(&text("https://a.b.c.d.evil.example/x"));
    assert!(fired(&out, "URL_DEEP_SUBDOMAIN"));
    let out = run(&text(
        "https://bucket.s3.eu-west-1.amazonaws.com/x https://a.b.c.sender.example/",
    ));
    assert!(!fired(&out, "URL_DEEP_SUBDOMAIN"), "{:?}", rules(&out));
    let out = run(&text("https://xn--mnchen-3ya.de/stadtplan"));
    assert_eq!(
        evidence(&out, "URL_PUNYCODE"),
        ["xn--mnchen-3ya.de (münchen.de)"]
    );
}

#[test]
fn lookalikes() {
    for (url, imitated) in [
        ("https://paypa1.com/", "paypal.com"),
        ("https://xn--pypal-4ve.com/", "paypal.com"),
        ("https://rnicrosoft.com/", "microsoft.com"),
        ("https://paypai.com/", "paypal.com"),
        ("https://amazom.es/", "amazon.es"),
        ("https://paypal.net/", "paypal.com"),
        ("https://bancosantandr.es/", "bancosantander.es"),
        ("https://agenciatributarla.es/", "agenciatributaria.es"),
        ("https://www.rustposte.test/", "rustpost.test"),
    ] {
        let out = run(&text(url));
        assert!(fired(&out, "URL_LOOKALIKE"), "{url}: {:?}", rules(&out));
        let found = evidence(&out, "URL_LOOKALIKE");
        assert!(found[0].ends_with(imitated), "{url}: {found:?}");
    }
    for url in [
        "https://www.paypal.com/",
        "https://amazon.de/",
        "https://google.de/",
        "https://ample.org/",
        "https://line.com/",
        "https://example.com/",
        "https://github.com/",
        "https://paypal-community.example/",
    ] {
        let out = run(&text(url));
        assert!(!fired(&out, "URL_LOOKALIKE"), "{url}: {:?}", rules(&out));
    }
}

#[test]
fn brand_spoofs() {
    for (url, token) in [
        ("https://paypal.com.secure-login.example/", "paypal"),
        ("https://paypal-verify.example/", "paypal"),
        ("https://www.bbva-clientes.example/", "bbva"),
        (
            "https://login.microsoft.account-check.example/",
            "microsoft",
        ),
    ] {
        let out = run(&text(url));
        let found = evidence(&out, "URL_BRAND_SPOOF");
        assert!(
            found[0].ends_with(&format!("({token})")),
            "{url}: {found:?}"
        );
    }
    for url in [
        "https://www.paypal.com/",
        "https://contoso.sharepoint.com/sites/x",
        "https://apple-pie-recipes.example/",
        "https://office-supplies.example/",
        "https://mypaypalshop.example/",
    ] {
        let out = run(&text(url));
        assert!(!fired(&out, "URL_BRAND_SPOOF"), "{url}: {:?}", rules(&out));
    }
    // Images are not followed.
    let out = run(&html(
        "<img src=\"https://paypal-verify.example/logo.png\">",
    ));
    assert!(!fired(&out, "URL_BRAND_SPOOF"));
}

#[test]
fn shorteners_and_redirects() {
    let out = run(&text("https://bit.ly/3abc"));
    assert!(fired(&out, "URL_SHORTENER"));
    let out = run(&text(
        "https://track.example/r?id=1&url=https%3A%2F%2Fevil.example%2Fpay",
    ));
    assert_eq!(
        evidence(&out, "URL_REDIRECT_PARAM"),
        ["track.example → evil.example"]
    );
    // A redirect within the same site is ordinary.
    let out = run(&text(
        "https://shop.example/login?next=https://www.shop.example/cart",
    ));
    assert!(!fired(&out, "URL_REDIRECT_PARAM"));
}

#[test]
fn login_pages_outside_the_sender() {
    let raw =
        text("Sign in at https://portal.other.example/sign-in and https://x.example/wp-login.php");
    let out = run(&raw);
    assert_eq!(evidence(&out, "URL_LOGIN_PAGE").len(), 2);
    let raw = text("Iniciar sesión: https://banca.example/iniciar-sesion");
    assert!(fired(&run(&raw), "URL_LOGIN_PAGE"));
    // The sender's own site, or a protected one.
    let raw = "From: a@shop.example\nSubject: s\n\nhttps://www.shop.example/account/orders https://www.paypal.com/signin\n";
    let out = run_with(raw, Some("shop.example"), Settings::default());
    assert!(!fired(&out, "URL_LOGIN_PAGE"), "{:?}", rules(&out));
    // Words that only contain a sign-in word do not count.
    let out = run(&text(
        "https://blog.example/accountability-report https://blog.example/securely",
    ));
    assert!(!fired(&out, "URL_LOGIN_PAGE"));
}

#[test]
fn sender_mismatch() {
    let raw = "From: a@shop.example\nSubject: s\n\nhttps://one.example/ https://two.example/ https://three.example/\n";
    let out = run_with(raw, Some("shop.example"), Settings::default());
    assert_eq!(evidence(&out, "URL_SENDER_MISMATCH"), ["shop.example"]);
    // Not authenticated, too few links, a link home, or a list.
    assert!(!fired(&run(raw), "URL_SENDER_MISMATCH"));
    let raw = "From: a@shop.example\nSubject: s\n\nhttps://one.example/ https://www.shop.example/ https://three.example/\n";
    assert!(!fired(
        &run_with(raw, Some("shop.example"), Settings::default()),
        "URL_SENDER_MISMATCH"
    ));
    let raw = "From: a@shop.example\nList-Id: <l.shop.example>\nSubject: s\n\nhttps://one.example/ https://two.example/ https://three.example/\n";
    assert!(!fired(
        &run_with(raw, Some("shop.example"), Settings::default()),
        "URL_SENDER_MISMATCH"
    ));
}

#[test]
fn local_lists() {
    let mut settings = Settings::default();
    settings.urls.blocklist = vec!["evil.example".into()];
    // Spelled as the settings allow: any case, a trailing dot.
    settings.urls.allowlist = vec!["Partner.Example.".into()];
    let out = run_with(&text("https://cdn.evil.example/x"), None, settings.clone());
    assert!(fired(&out, "URL_BLOCKLISTED"));
    let out = run_with(
        &text("https://partner.example/a https://www.partner.example/b"),
        None,
        settings.clone(),
    );
    assert_eq!(rules(&out), ["URL_ALLOWLISTED"]);
    let out = run_with(
        &text("https://partner.example/a https://other.example/b"),
        None,
        settings,
    );
    assert!(!fired(&out, "URL_ALLOWLISTED"));
}

#[test]
fn protected_domains_follow_the_settings_and_local_domains() {
    let mut settings = Settings::default();
    settings.phishing.protected_domains = vec!["acmebank.example".into()];
    let out = run_with(&text("https://acmebamk.example/"), None, settings.clone());
    assert!(fired(&out, "URL_LOOKALIKE"));
    settings.phishing.include_local_domains = false;
    let out = run_with(&text("https://www.rustposte.test/"), None, settings);
    assert!(!fired(&out, "URL_LOOKALIKE"));
}

#[test]
fn the_prepared_set_is_reused_per_revision_and_local_domains() {
    let urls = Urls::new();
    let mut a = input(&text("x"));
    let first = urls.prepared(&a);
    assert!(Arc::ptr_eq(&first, &urls.prepared(&a)));
    a.revision = 2;
    let second = urls.prepared(&a);
    assert!(!Arc::ptr_eq(&first, &second));
    a.local_domains = Arc::new(vec!["other.test".into()]);
    let third = urls.prepared(&a);
    assert!(!Arc::ptr_eq(&second, &third));
    assert!(third.is_protected("other.test") && !third.is_protected("rustpost.test"));
}

#[test]
fn skeletons_and_distances() {
    assert_eq!(skeleton("PAYPA1.COM"), skeleton("paypal.com"));
    assert_eq!(skeleton("rnicrosoft.com"), skeleton("microsoft.com"));
    assert_eq!(skeleton("vvikipedia.org"), skeleton("wikipedia.org"));
    assert_eq!(skeleton("p\u{0430}ypal.com"), skeleton("paypal.com"));
    let chars = |s: &str| s.chars().collect::<Vec<_>>();
    assert_eq!(
        bounded_distance(&chars("paypal"), &chars("paypal"), 1),
        Some(0)
    );
    assert_eq!(
        bounded_distance(&chars("paypai"), &chars("paypal"), 1),
        Some(1)
    );
    assert_eq!(
        bounded_distance(&chars("pyapal"), &chars("paypal"), 1),
        None
    );
    assert_eq!(
        bounded_distance(&chars("pyapal"), &chars("paypal"), 2),
        Some(2)
    );
    assert_eq!(
        bounded_distance(&chars("paypall"), &chars("paypal"), 1),
        Some(1)
    );
    assert_eq!(
        bounded_distance(&chars("aypal"), &chars("paypal"), 1),
        Some(1)
    );
    assert_eq!(bounded_distance(&chars("abc"), &chars("abcdef"), 2), None);
    assert_eq!(bounded_distance(&chars(""), &chars("a"), 1), Some(1));
}

#[test]
fn many_links_and_a_huge_protected_list_stay_fast() {
    let mut settings = Settings::default();
    settings.phishing.protected_domains =
        (0..5_000).map(|i| format!("protected{i:05}.com")).collect();
    let body: String = (0..400)
        .map(|i| {
            format!("https://sub{i}.a.b.c.d.domain{i:04}.com/login?url=https://x{i}.example/ ")
        })
        .collect();
    let started = Instant::now();
    let out = run_with(&text(&body), None, settings);
    assert!(fired(&out, "URL_DEEP_SUBDOMAIN"));
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    for hit in &out.hits {
        assert!(hit.evidence.len() <= 10);
        for e in &hit.evidence {
            assert!(!e.contains("?url") && !e.contains("/login"), "{e}");
        }
    }
}

#[test]
fn the_analyzer_reports_its_name_and_runs_at_once() {
    let analyzer = urls();
    assert_eq!(analyzer.name(), catalog::URLS);
    assert_eq!(analyzer.kind(), Kind::Cpu);
    let input = input(&text("https://paypa1.com/"));
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    let mut future = analyzer.analyze(&input);
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(Ok(out)) => assert!(fired(&out, "URL_LOOKALIKE")),
        _ => panic!("not ready"),
    }
}
