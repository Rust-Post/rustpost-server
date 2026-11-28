//! DNS blocklists (RFC 5782): is the client address listed in a zone?

use std::net::{IpAddr, Ipv4Addr};

/// The name to query for `ip` in `zone`: the address reversed, octet by
/// octet for IPv4 and nibble by nibble for IPv6, in front of the zone. An
/// IPv4 client seen through an IPv6 socket is looked up as IPv4.
pub fn query_name(ip: IpAddr, zone: &str) -> String {
    let zone = zone.trim_matches('.');
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.{zone}")
        }
        IpAddr::V6(ip) => {
            let mut name = String::with_capacity(64 + zone.len());
            for byte in ip.octets().iter().rev() {
                name.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
            }
            name.push_str(zone);
            name
        }
    }
}

/// Whether the answer to a blocklist query means "listed". Lists answer
/// inside 127.0.0.0/8. Anything else is not theirs (a wildcard or parked
/// zone), and 127.255.255.0/24 is how the large lists say "your resolver
/// may not ask": treating that as a listing would refuse all mail.
pub fn is_listed(answers: &[Ipv4Addr]) -> bool {
    answers.iter().any(|answer| {
        let [a, b, c, _] = answer.octets();
        a == 127 && !(b == 255 && c == 255)
    })
}

/// Whether `zone` can be used as a blocklist zone: a plain host name.
pub fn valid_zone(zone: &str) -> bool {
    !zone.is_empty()
        && zone.len() <= 190
        && zone.contains('.')
        && zone.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(ip: &str, zone: &str) -> String {
        query_name(ip.parse().unwrap(), zone)
    }

    #[test]
    fn ipv4_octets_are_reversed() {
        assert_eq!(name("192.0.2.99", "bl.example"), "99.2.0.192.bl.example");
        assert_eq!(
            name("127.0.0.2", "zen.example.org."),
            "2.0.0.127.zen.example.org"
        );
    }

    #[test]
    fn ipv6_nibbles_are_reversed() {
        // The example of RFC 5782, section 2.4.
        assert_eq!(
            name("2001:db8:1:2:3:4:567:89ab", "ugly.example.com"),
            "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ugly.example.com"
        );
        assert_eq!(
            name("::1", "bl.example"),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.bl.example"
        );
    }

    #[test]
    fn mapped_ipv4_is_looked_up_as_ipv4() {
        assert_eq!(
            name("::ffff:192.0.2.99", "bl.example"),
            "99.2.0.192.bl.example"
        );
    }

    #[test]
    fn only_answers_in_127_8_are_listings() {
        let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        assert!(is_listed(&[ip("127.0.0.2")]));
        assert!(is_listed(&[ip("203.0.113.5"), ip("127.0.1.4")]));
        assert!(!is_listed(&[]));
        assert!(!is_listed(&[ip("203.0.113.5")]));
        // "Query refused" answers of the large public lists.
        assert!(!is_listed(&[ip("127.255.255.254")]));
        assert!(!is_listed(&[ip("127.255.255.252"), ip("127.255.255.255")]));
    }

    #[test]
    fn zones_are_host_names() {
        assert!(valid_zone("zen.spamhaus.org"));
        assert!(valid_zone("bl.example"));
        for bad in [
            "",
            "localhost",
            "bl..example",
            ".bl.example",
            "bl example.org",
            "bl.example/x",
        ] {
            assert!(!valid_zone(bad), "{bad:?}");
        }
    }
}
