use super::*;
use crate::testutil::{self, Answer};
use std::collections::HashMap;

#[test]
fn every_refused_range() {
    let refused = [
        "0.0.0.0",
        "0.1.2.3",
        "10.1.2.3",
        "100.64.0.1",
        "100.127.255.254",
        "127.0.0.1",
        "127.255.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.8",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.7",
        "203.0.113.9",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::127.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b:1::1",
        "2002:7f00:1::",
        "2002:c0a8:101::1",
        "100::1",
        "2001::1",
        "2001:db8::1",
        "3fff::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
    ];
    for ip in refused {
        assert!(is_refused(ip.parse().unwrap()), "{ip} must be refused");
    }
    let allowed = [
        "1.1.1.1",
        "8.8.8.8",
        "100.63.255.255",
        "100.128.0.1",
        "172.32.0.1",
        "192.0.3.1",
        "198.20.0.1",
        "223.255.255.255",
        "93.184.216.34",
        "::ffff:93.184.216.34",
        "64:ff9b::5db8:d822",
        "2002:5db8:d822::1",
        "2606:4700::1111",
        "2a00:1450::1",
    ];
    for ip in allowed {
        assert!(!is_refused(ip.parse().unwrap()), "{ip} must be allowed");
    }
}

#[test]
fn urls_the_fetcher_accepts() {
    let url = Url::parse("https://OpenPGPKey.Example.org./.well-known/x?l=a#frag").unwrap();
    assert_eq!(
        url,
        Url {
            https: true,
            host: "openpgpkey.example.org".into(),
            port: 443,
            target: "/.well-known/x?l=a".into(),
        }
    );
    assert_eq!(Url::parse("http://ocsp.ca.test").unwrap().target, "/");
    assert_eq!(
        Url::parse("https://[2606:4700::1]/").unwrap().host,
        "2606:4700::1"
    );
    for bad in [
        "ftp://x.test/",
        "https://user:pw@x.test/",
        "https://x.test:8443/",
        "http://x.test:443/",
        "https://x_y.test/",
        "x.test/path",
        "https:///path",
        "https://x.test/a b",
    ] {
        assert!(
            matches!(Url::parse(bad), Err(FetchError::Forbidden(_))),
            "{bad}"
        );
    }
    let base = Url::parse("https://a.test/dir/file?q").unwrap();
    assert_eq!(base.join("/abs"), "https://a.test/abs");
    assert_eq!(base.join("rel"), "https://a.test/dir/rel");
    assert_eq!(base.join("//b.test/x"), "https://b.test/x");
    assert_eq!(base.join("http://c.test/"), "http://c.test/");
}

fn resolver(entries: &[(&str, &[&str])]) -> Arc<dyn Resolve> {
    let map: HashMap<String, Vec<IpAddr>> = entries
        .iter()
        .map(|(name, ips)| {
            (
                name.to_string(),
                ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            )
        })
        .collect();
    Arc::new(StaticResolve(map))
}

#[tokio::test]
async fn dns_answers_are_checked_one_by_one() {
    let fetcher = Fetcher::new(
        resolver(&[
            ("mixed.test", &["10.0.0.1", "93.184.216.34", "127.0.0.1"]),
            ("private.test", &["10.0.0.1", "::1"]),
        ]),
        &[],
        false,
    )
    .unwrap()
    .with_own_addresses(vec!["93.184.216.35".parse().unwrap()]);
    assert_eq!(
        fetcher.resolve("mixed.test").await.unwrap(),
        ["93.184.216.34".parse::<IpAddr>().unwrap()]
    );
    assert!(matches!(
        fetcher.resolve("private.test").await,
        Err(FetchError::Forbidden(_))
    ));
    assert_eq!(
        fetcher.resolve("missing.test").await,
        Err(FetchError::NoSuchHost)
    );
    assert!(matches!(
        fetcher.resolve("127.0.0.1").await,
        Err(FetchError::Forbidden(_))
    ));
    assert!(matches!(
        fetcher.resolve("93.184.216.35").await,
        Err(FetchError::Forbidden(_))
    ));
    // Nothing is refused when private fetches are allowed (tests only).
    let open = Fetcher::new(resolver(&[("private.test", &["10.0.0.1"])]), &[], true).unwrap();
    assert_eq!(open.resolve("private.test").await.unwrap().len(), 1);
}

async fn fixture_server() -> (testutil::Server, Fetcher) {
    let server = testutil::serve(
        &["keys.test", "internal.test"],
        Arc::new(|_host: &str, target: &str| match target {
            "/ok" => Answer::ok(b"key bytes"),
            "/big" => Answer::ok(&vec![b'x'; 300 * 1024]),
            "/slow" => Answer {
                delay: Duration::from_secs(10),
                ..Answer::ok(b"late")
            },
            "/to-private" => Answer::redirect("https://internal.test/ok"),
            "/to-http" => Answer::redirect("http://keys.test/ok"),
            "/to-ok" => Answer::redirect("/ok"),
            "/loop" => Answer::redirect("/loop"),
            _ => Answer::status(404),
        }),
    )
    .await;
    let fetcher = Fetcher::new(
        resolver(&[
            ("keys.test", &["127.0.0.1"]),
            ("internal.test", &["10.0.0.9"]),
        ]),
        std::slice::from_ref(&server.root),
        false,
    )
    .unwrap()
    .with_exempt_addresses(vec!["127.0.0.1".parse().unwrap()])
    .with_port_override(Some(server.port));
    (server, fetcher)
}

fn get(url: &str) -> Request {
    Request {
        url: url.into(),
        post: None,
        accept: "application/octet-stream",
        max_size: 256 * 1024,
        https_only: true,
        follow_redirects: true,
    }
}

#[tokio::test]
async fn fetches_follows_redirects_and_enforces_limits() {
    let (server, fetcher) = fixture_server().await;
    let ok = fetcher.fetch(&get("https://keys.test/ok")).await.unwrap();
    assert_eq!(
        (ok.status, ok.body.as_slice()),
        (200, b"key bytes".as_slice())
    );
    assert_eq!(ok.content_type.as_deref(), Some("application/octet-stream"));
    let missing = fetcher.fetch(&get("https://keys.test/none")).await.unwrap();
    assert_eq!(missing.status, 404);
    let followed = fetcher
        .fetch(&get("https://keys.test/to-ok"))
        .await
        .unwrap();
    assert_eq!(followed.body, b"key bytes");

    // A request that follows no redirect gets the redirect as its answer.
    let stay = Request {
        follow_redirects: false,
        ..get("https://keys.test/to-ok")
    };
    let redirect = fetcher.fetch(&stay).await.unwrap();
    assert_eq!((redirect.status, redirect.body.len()), (302, 0));

    // A redirect to a private address is checked like the first request.
    assert!(matches!(
        fetcher.fetch(&get("https://keys.test/to-private")).await,
        Err(FetchError::Forbidden(_))
    ));
    // WKD and VKS follow https targets only.
    assert!(matches!(
        fetcher.fetch(&get("https://keys.test/to-http")).await,
        Err(FetchError::Forbidden(_))
    ));
    assert!(matches!(
        fetcher.fetch(&get("https://keys.test/loop")).await,
        Err(FetchError::Failed(_))
    ));
    assert_eq!(
        fetcher.fetch(&get("https://keys.test/big")).await,
        Err(FetchError::TooLarge)
    );
    let started = std::time::Instant::now();
    assert_eq!(
        fetcher.fetch(&get("https://keys.test/slow")).await,
        Err(FetchError::Timeout)
    );
    assert!(started.elapsed() < Duration::from_secs(9));
    let hosts: Vec<String> = server
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|(host, _)| host.clone())
        .collect();
    assert!(hosts.iter().all(|h| h == "keys.test"), "{hosts:?}");
}

#[tokio::test]
async fn the_destination_host_is_rate_limited() {
    let (_server, fetcher) = fixture_server().await;
    for _ in 0..PER_HOST_PER_MINUTE {
        fetcher.fetch(&get("https://keys.test/none")).await.unwrap();
    }
    assert_eq!(
        fetcher.fetch(&get("https://keys.test/none")).await,
        Err(FetchError::RateLimited)
    );
}
