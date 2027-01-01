//! The addresses of Microsoft's mail service (Exchange Online), as
//! Microsoft publishes them for outlook.office365.com (endpoint sets 1 and
//! 2 of https://endpoints.office.com/endpoints/worldwide), read on
//! 2026-12-31. The new Outlook for Windows and Outlook for phones sync IMAP
//! accounts through Microsoft's cloud, so many users arrive from few
//! addresses. Microsoft does not document which addresses that sync uses;
//! an administrator can add others as trusted networks.

use rp_core::Cidr;
use std::net::IpAddr;
use std::sync::LazyLock;

const NETWORKS: &[&str] = &[
    "13.107.6.152/31",
    "13.107.18.10/31",
    "13.107.128.0/22",
    "40.96.0.0/13",
    "40.104.0.0/15",
    "52.96.0.0/14",
    "131.253.33.215",
    "132.245.0.0/16",
    "150.171.32.0/22",
    "204.79.197.215",
    "2603:1006::/36",
    "2603:1016::/36",
    "2603:1026::/36",
    "2603:1036::/36",
    "2603:1046::/36",
    "2603:1056::/36",
    "2620:1ec:4::152",
    "2620:1ec:4::153",
    "2620:1ec:c::10",
    "2620:1ec:c::11",
    "2620:1ec:d::10",
    "2620:1ec:d::11",
    "2620:1ec:8f0::/46",
    "2620:1ec:900::/46",
    "2620:1ec:a92::152",
    "2620:1ec:a92::153",
];

pub(crate) fn contains(ip: IpAddr) -> bool {
    static PARSED: LazyLock<Vec<Cidr>> =
        LazyLock::new(|| NETWORKS.iter().filter_map(|n| Cidr::parse(n)).collect());
    PARSED.iter().any(|network| network.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_network_parses_and_others_are_not_microsofts() {
        for network in NETWORKS {
            assert_eq!(
                Cidr::parse(network).map(|n| n.to_string()).as_deref(),
                Some(*network)
            );
        }
        assert!(contains("52.97.1.2".parse().unwrap()));
        assert!(contains("::ffff:40.97.1.2".parse().unwrap()));
        assert!(contains("2603:1036:1::1".parse().unwrap()));
        assert!(!contains("52.100.0.1".parse().unwrap()));
        assert!(!contains("2603:1037::1".parse().unwrap()));
    }
}
