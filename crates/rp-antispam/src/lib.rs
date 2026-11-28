//! Inbound protection for mail arriving on port 25.
//!
//! A [`Filter`] does two things for the SMTP server. Before a recipient is
//! accepted, [`Filter::listed`] looks the client address up in the
//! configured DNS blocklists. Once the message is in,
//! [`Filter::check`] verifies SPF, DKIM, DMARC and ARC, turns the results
//! and a few facts about the session into a [`Verdict`], and returns the
//! header fields that record it.
//!
//! The rules are fixed and few:
//!
//! - DMARC fails and the domain asks for `p=reject`: refuse.
//! - DMARC fails and the domain asks for `p=quarantine`: Junk.
//! - SPF hard fail and the domain has no DMARC record: Junk.
//! - The client is on a blocklist: refuse or Junk, as configured.
//! - Otherwise the score decides; see [`Signal`] for what counts.
//!
//! Every lookup that fails for lack of an answer is a temporary error, and
//! temporary errors never count against a message: without DNS, mail is
//! delivered unfiltered rather than refused.

pub mod dnsbl;
mod headers;
mod score;

pub use headers::{Origin, authentication_results, spam_status, strip_forged_results};
pub use rp_mailauth::verify::{
    AuthResults, Dkim, Dmarc, DmarcPolicy, Outcome, Resolver, Spf, StaticDns,
};
pub use score::{
    Action, DEFAULT_JUNK_THRESHOLD, DEFAULT_REJECT_THRESHOLD, Facts, Helo, Reason, Scoring, Signal,
    Verdict, Weights, decide,
};

use rp_mailauth::verify::Session;
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::timeout;

/// What to do with a client that is on a blocklist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsblAction {
    /// Refuse its recipients with a 554.
    Reject,
    /// Take the mail and deliver it to Junk.
    Junk,
}

#[derive(Clone, Debug)]
pub struct Config {
    /// Our name: the authserv-id of the header we add, and the one we do
    /// not accept from anyone else.
    pub hostname: String,
    pub scoring: Scoring,
    /// Blocklist zones, such as `zen.spamhaus.org`. Empty: no lookups.
    pub dnsbl: Vec<String>,
    pub dnsbl_action: DnsblAction,
    /// Longest time all checks of one message may take before it is let
    /// through unverified.
    pub message_timeout: Duration,
    /// Longest time the blocklist lookups of one client may take.
    pub dnsbl_timeout: Duration,
}

impl Config {
    pub fn new(hostname: impl Into<String>) -> Self {
        Self {
            hostname: hostname.into(),
            scoring: Scoring::default(),
            dnsbl: Vec::new(),
            dnsbl_action: DnsblAction::Reject,
            message_timeout: Duration::from_secs(30),
            dnsbl_timeout: Duration::from_secs(10),
        }
    }
}

/// The SMTP session a message arrived in.
#[derive(Clone, Copy, Debug)]
pub struct Client<'a> {
    pub ip: IpAddr,
    pub helo: &'a str,
    /// The envelope sender, empty for bounces.
    pub mail_from: &'a str,
    /// The blocklist zone [`Filter::listed`] found the client in.
    pub listed: Option<&'a str>,
}

/// A message after filtering.
#[derive(Clone, Debug)]
pub struct Checked {
    pub verdict: Verdict,
    /// `Authentication-Results` and `X-Spam-Status`, to put in front of
    /// `message`.
    pub headers: String,
    /// The message without forged `Authentication-Results` fields.
    pub message: Vec<u8>,
}

pub struct Filter {
    config: Config,
    resolver: Resolver,
}

/// An IP address given as HELO name: bare, or as the address literal of
/// RFC 5321 (`[192.0.2.1]`, `[IPv6:2001:db8::1]`).
fn helo_is_ip(helo: &str) -> bool {
    let inner = helo
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(helo);
    let inner = match inner.get(..5) {
        Some(tag) if tag.eq_ignore_ascii_case("ipv6:") => &inner[5..],
        _ => inner,
    };
    inner.parse::<IpAddr>().is_ok()
}

impl Filter {
    pub fn new(config: Config, resolver: Resolver) -> Self {
        Self { config, resolver }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The first configured blocklist zone that lists `ip`. A list that
    /// does not answer lists nobody.
    pub async fn listed(&self, ip: IpAddr) -> Option<String> {
        if self.config.dnsbl.is_empty() {
            return None;
        }
        let lookups = async {
            for zone in &self.config.dnsbl {
                match self.resolver.ipv4(&dnsbl::query_name(ip, zone)).await {
                    Ok(answers) if dnsbl::is_listed(&answers) => return Some(zone.clone()),
                    Ok(_) => {}
                    Err(_) => tracing::warn!(%zone, "blocklist did not answer"),
                }
            }
            None
        };
        match timeout(self.config.dnsbl_timeout, lookups).await {
            Ok(listed) => listed,
            Err(_) => {
                tracing::warn!(%ip, "blocklist lookups timed out");
                None
            }
        }
    }

    async fn helo(&self, helo: &str) -> Helo {
        if helo_is_ip(helo) {
            return Helo::Ip;
        }
        match self.resolver.has_address(helo).await {
            Ok(true) => Helo::Resolves,
            Ok(false) => Helo::Unresolved,
            Err(_) => Helo::Unknown,
        }
    }

    /// Verifies and scores `raw`, the message as the client sent it.
    pub async fn check(&self, client: &Client<'_>, raw: &[u8]) -> Checked {
        let hostname = &self.config.hostname;
        let session = Session {
            ip: client.ip,
            helo: client.helo,
            mail_from: client.mail_from,
            hostname,
        };
        let lookups =
            async { tokio::join!(self.resolver.verify(&session, raw), self.helo(client.helo)) };
        let (auth, helo) = match timeout(self.config.message_timeout, lookups).await {
            Ok(found) => found,
            Err(_) => {
                tracing::warn!(ip = %client.ip, "sender verification timed out");
                (AuthResults::temp_error(), Helo::Unknown)
            }
        };

        let (block, _) = headers::split(raw);
        let facts = Facts {
            auth,
            dnsbl: client.listed.map(str::to_owned),
            helo,
            has_date: headers::has_field(block, "Date"),
            has_message_id: headers::has_field(block, "Message-ID"),
            has_from: headers::has_field(block, "From"),
        };
        let verdict = decide(&self.config.scoring, facts);

        let origin = Origin {
            ip: client.ip,
            helo: client.helo,
            mail_from: client.mail_from,
        };
        let mut headers = authentication_results(hostname, &origin, &verdict.auth);
        headers.push_str(&spam_status(&verdict, self.config.scoring.junk_threshold));
        let (message, forged) = strip_forged_results(raw, hostname);
        if forged > 0 {
            tracing::info!(ip = %client.ip, forged, "removed forged Authentication-Results");
        }
        Checked {
            verdict,
            headers,
            message,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "mx.example.org";
    const MESSAGE: &[u8] = b"From: Eva <eva@sender.test>\r\nTo: ana@example.org\r\n\
        Subject: Hi\r\nDate: Fri, 27 Nov 2026 10:00:00 +0000\r\n\
        Message-ID: <1@sender.test>\r\n\r\nBody\r\n";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// A sender whose mail is in order when it comes from 192.0.2.10.
    fn zone() -> StaticDns {
        StaticDns::new()
            .txt("sender.test", "v=spf1 ip4:192.0.2.10 -all")
            .address("mta.sender.test", ip("192.0.2.10"))
            .ptr(ip("192.0.2.10"), "mta.sender.test")
    }

    fn filter(dns: StaticDns) -> Filter {
        Filter::new(Config::new(HOST), Resolver::fixed(dns).unwrap())
    }

    fn client<'a>(address: &str, helo: &'a str) -> Client<'a> {
        Client {
            ip: ip(address),
            helo,
            mail_from: "eva@sender.test",
            listed: None,
        }
    }

    #[tokio::test]
    async fn good_mail_is_accepted_and_annotated() {
        let filter = filter(zone());
        let checked = filter
            .check(&client("192.0.2.10", "mta.sender.test"), MESSAGE)
            .await;
        assert_eq!(checked.verdict.action, Action::Accept);
        assert_eq!(checked.verdict.tests, vec![Signal::NoDkim]);
        assert_eq!(
            checked.headers,
            "Authentication-Results: mx.example.org;\r\n\
             \tspf=pass smtp.mailfrom=eva@sender.test;\r\n\
             \tdkim=none;\r\n\
             \tdmarc=none header.from=sender.test;\r\n\
             \tiprev=pass policy.iprev=192.0.2.10\r\n\
             X-Spam-Status: No, score=1.0 required=5.0 tests=NO_DKIM\r\n"
        );
        assert_eq!(checked.message, MESSAGE);
    }

    #[tokio::test]
    async fn dmarc_policies_are_enforced() {
        let reject = filter(zone().txt("_dmarc.sender.test", "v=DMARC1; p=reject"));
        let spoofed = client("198.51.100.7", "mta.sender.test");
        let checked = reject.check(&spoofed, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Reject);
        assert_eq!(checked.verdict.reason, Some(Reason::DmarcReject));
        // The real sender is not affected.
        let genuine = client("192.0.2.10", "mta.sender.test");
        let checked = reject.check(&genuine, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Accept);
        assert_eq!(checked.verdict.auth.dmarc.result, Outcome::Pass);

        let quarantine = filter(zone().txt("_dmarc.sender.test", "v=DMARC1; p=quarantine"));
        let checked = quarantine.check(&spoofed, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Junk);
        assert_eq!(checked.verdict.reason, Some(Reason::DmarcQuarantine));
        assert!(checked.headers.contains("dmarc=fail (p=quarantine)"));
        assert!(checked.headers.contains("X-Spam-Status: Yes, "));

        // Without a DMARC record the SPF hard fail alone means Junk.
        let checked = filter(zone()).check(&spoofed, MESSAGE).await;
        assert_eq!(checked.verdict.action, Action::Junk);
        assert_eq!(checked.verdict.reason, Some(Reason::SpfFail));
    }

    #[tokio::test]
    async fn dns_outage_lets_mail_through() {
        // The domain publishes p=reject and this client is not allowed,
        // but none of that can be looked up.
        let dns = StaticDns::new()
            .failing("sender.test")
            .failing("_dmarc.sender.test")
            .failing("mta.sender.test");
        let checked = filter(dns)
            .check(&client("198.51.100.7", "mta.sender.test"), MESSAGE)
            .await;
        assert_eq!(checked.verdict.action, Action::Accept);
        assert_eq!(checked.verdict.auth.spf.result, Outcome::TempError);
        assert_eq!(checked.verdict.auth.dmarc.result, Outcome::TempError);
        assert!(checked.headers.contains("spf=temperror"));
        assert!(checked.headers.contains("dmarc=temperror"));
    }

    #[tokio::test]
    async fn session_and_header_signals_are_scored() {
        let filter = filter(StaticDns::new());
        let bare = b"Subject: no sender, no date\r\n\r\nBody\r\n";
        let mut bot = client("198.51.100.7", "[198.51.100.7]");
        bot.mail_from = "";
        let checked = filter.check(&bot, bare).await;
        assert_eq!(
            checked.verdict.test_names(),
            "NO_DKIM,MISSING_DATE,MISSING_MESSAGE_ID,MISSING_FROM,NO_RDNS,HELO_IP"
        );
        assert_eq!(checked.verdict.score, 9.5);
        assert_eq!(checked.verdict.action, Action::Junk);
        assert_eq!(checked.verdict.reason, Some(Reason::Score));
        assert!(
            checked
                .headers
                .contains("spf=none smtp.helo=?198.51.100.7?;")
        );

        let checked = filter
            .check(&client("198.51.100.7", "nowhere.test"), MESSAGE)
            .await;
        assert_eq!(
            checked.verdict.test_names(),
            "NO_DKIM,NO_RDNS,HELO_UNRESOLVED"
        );
        assert_eq!(checked.verdict.action, Action::Accept);
    }

    #[test]
    fn recognizes_ip_addresses_as_helo() {
        for helo in [
            "192.0.2.1",
            "[192.0.2.1]",
            "[IPv6:2001:db8::1]",
            "2001:db8::1",
        ] {
            assert!(helo_is_ip(helo), "{helo}");
        }
        for helo in ["mta.sender.test", "localhost", "", "[", "1.2.3.example"] {
            assert!(!helo_is_ip(helo), "{helo}");
        }
    }

    #[tokio::test]
    async fn blocklists_are_queried_for_ipv4_and_ipv6_clients() {
        let dns = StaticDns::new()
            .address("7.100.51.198.second.example", ip("127.0.0.4"))
            .address(
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.first.example",
                ip("127.0.0.2"),
            )
            // Not a listing: the list refusing to answer this resolver.
            .address("8.100.51.198.first.example", ip("127.255.255.254"))
            .failing("9.100.51.198.first.example");
        let mut config = Config::new(HOST);
        config.dnsbl = vec!["first.example".into(), "second.example".into()];
        let filter = Filter::new(config, Resolver::fixed(dns).unwrap());

        assert_eq!(
            filter.listed(ip("198.51.100.7")).await.as_deref(),
            Some("second.example")
        );
        assert_eq!(
            filter.listed(ip("2001:db8::1")).await.as_deref(),
            Some("first.example")
        );
        assert_eq!(
            filter.listed(ip("::ffff:198.51.100.7")).await.as_deref(),
            Some("second.example")
        );
        assert_eq!(filter.listed(ip("198.51.100.8")).await, None);
        assert_eq!(filter.listed(ip("198.51.100.9")).await, None);
        assert_eq!(filter.listed(ip("192.0.2.10")).await, None);
    }

    #[tokio::test]
    async fn a_listed_client_is_junked_and_forged_results_are_removed() {
        let filter = filter(zone());
        let mut listed = client("192.0.2.10", "mta.sender.test");
        listed.listed = Some("bl.example");
        let mut raw = b"Authentication-Results: MX.example.org; dmarc=pass\r\n".to_vec();
        raw.extend_from_slice(MESSAGE);
        let checked = filter.check(&listed, &raw).await;
        assert_eq!(checked.verdict.action, Action::Junk);
        assert_eq!(checked.verdict.reason, Some(Reason::Dnsbl));
        assert_eq!(checked.verdict.dnsbl.as_deref(), Some("bl.example"));
        assert!(
            checked
                .headers
                .contains("tests=NO_DKIM,DNSBL_LISTED reason=dnsbl")
        );
        assert_eq!(checked.message, MESSAGE);
    }
}
