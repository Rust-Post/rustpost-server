//! Antispam configuration rows (docs/admin-api.md, "Antispam") and their
//! conformance checks.
//!
//! The store keeps what the administrator saved and nothing else: what a
//! zone or an action means is `rp-antispam`'s business, and validation is
//! `rp-mail`'s. Every change bumps one revision counter, so a node can ask
//! "did anything change?" with a single-row read.

/// The single settings row.
#[derive(Clone, Debug, PartialEq)]
pub struct AntispamSettingsRecord {
    /// False until an administrator saves something. Until then the other
    /// fields are placeholders and the configuration file applies.
    pub saved: bool,
    /// Grows with every change to any antispam table.
    pub revision: i64,
    pub enabled: bool,
    pub junk_threshold: f64,
    pub reject_threshold: f64,
    /// Weights that were saved, by signal name, sorted by name.
    pub weights: Vec<(String, f64)>,
    pub updated_at: i64,
}

/// New values for the settings row. `weights` replaces all saved weights.
#[derive(Clone, Debug, PartialEq)]
pub struct AntispamSettingsUpdate {
    pub enabled: bool,
    pub junk_threshold: f64,
    pub reject_threshold: f64,
    pub weights: Vec<(String, f64)>,
    pub now: i64,
}

/// One return-code rule of a blocklist: answers from `first` to `last`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntispamCodeRecord {
    pub first: String,
    pub last: String,
    pub meaning: String,
}

/// How a blocklist stood when it was last tested or seen refusing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntispamHealthRecord {
    pub status: String,
    /// The 127.255.255.x answer of a refusal.
    pub answer: Option<String>,
    /// `test` or `traffic`.
    pub source: String,
    pub at: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AntispamBlocklistRecord {
    pub id: String,
    pub name: String,
    /// `ip` or `domain`.
    pub kind: String,
    pub preset: Option<String>,
    /// Unique among blocklists.
    pub zone: String,
    pub dqs_key: Option<String>,
    pub enabled: bool,
    pub ipv6: bool,
    /// `reject`, `junk` or `score`.
    pub action: String,
    pub weight: f64,
    pub codes: Vec<AntispamCodeRecord>,
    pub created_at: i64,
    pub health: Option<AntispamHealthRecord>,
}

/// One allowed or blocked sender. `(kind, value)` is unique across both
/// lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntispamSenderRecord {
    pub id: String,
    /// `allow` or `block`.
    pub list: String,
    /// `address`, `domain` or `ip`.
    pub kind: String,
    pub value: String,
    /// `reject` or `junk` for a blocked sender.
    pub action: Option<String>,
    pub note: String,
    pub created_at: i64,
}

/// What the configuration file says, to start the database from.
#[derive(Clone, Debug, PartialEq)]
pub struct AntispamSeed {
    pub settings: AntispamSettingsUpdate,
    pub blocklists: Vec<AntispamBlocklistRecord>,
}

pub const CONFLICT_ANTISPAM_ZONE: &str = "antispam blocklist zone taken";
pub const CONFLICT_ANTISPAM_SENDER: &str = "antispam sender duplicate";

/// Conformance checks for the antispam tables, run by
/// [`crate::conformance::run_all`]. Nothing here assumes the settings start
/// unsaved or that the lists start empty, so the checks hold on any
/// database, not only a fresh one.
pub(crate) mod conformance {
    use super::*;
    use crate::{Store, StoreError};
    use std::sync::Arc;

    fn unique(prefix: &str) -> String {
        format!("{prefix}{}", uuid::Uuid::now_v7().simple())
    }

    fn blocklist(zone: &str) -> AntispamBlocklistRecord {
        AntispamBlocklistRecord {
            id: unique("bl-"),
            name: "Example list".into(),
            kind: "ip".into(),
            preset: Some("spamhaus-zen".into()),
            zone: zone.into(),
            dqs_key: None,
            enabled: false,
            ipv6: true,
            action: "reject".into(),
            weight: 5.0,
            codes: vec![
                AntispamCodeRecord {
                    first: "127.0.0.4".into(),
                    last: "127.0.0.7".into(),
                    meaning: "XBL".into(),
                },
                AntispamCodeRecord {
                    first: "127.0.0.2".into(),
                    last: "127.0.0.2".into(),
                    meaning: "SBL".into(),
                },
            ],
            created_at: 100,
            health: None,
        }
    }

    pub async fn settings_are_seeded_once_and_updated(store: Arc<dyn Store>) {
        let before = store.antispam_settings().await.unwrap();
        assert_eq!(store.antispam_revision().await.unwrap(), before.revision);
        let zone = format!("{}.seed.test", unique("z"));
        let seed = AntispamSeed {
            settings: AntispamSettingsUpdate {
                enabled: false,
                junk_threshold: 4.5,
                reject_threshold: 9.0,
                weights: vec![("NO_DKIM".into(), 0.0), ("HELO_IP".into(), 3.5)],
                now: 50,
            },
            blocklists: vec![blocklist(&zone)],
        };
        let seeded = store.seed_antispam(seed.clone()).await.unwrap();
        // Whoever seeds first wins; a database nobody saved to takes it.
        assert_eq!(seeded, !before.saved);
        let after = store.antispam_settings().await.unwrap();
        assert!(after.saved);
        let lists = store.antispam_blocklists().await.unwrap();
        assert_eq!(lists.iter().any(|l| l.zone == zone), seeded);
        if seeded {
            assert_eq!(after.revision, before.revision + 1);
            assert!(!after.enabled);
            assert_eq!((after.junk_threshold, after.reject_threshold), (4.5, 9.0));
            assert_eq!(
                after.weights,
                [("HELO_IP".to_owned(), 3.5), ("NO_DKIM".to_owned(), 0.0)]
            );
            assert_eq!(after.updated_at, 50);
        } else {
            assert_eq!(after, before);
        }
        // A second seed never applies.
        assert!(!store.seed_antispam(seed).await.unwrap());

        let update = AntispamSettingsUpdate {
            enabled: true,
            junk_threshold: 6.25,
            reject_threshold: 15.0,
            weights: vec![("SPF_FAIL".into(), 4.0)],
            now: 60,
        };
        store.update_antispam_settings(update).await.unwrap();
        let updated = store.antispam_settings().await.unwrap();
        assert!(updated.saved && updated.enabled);
        assert!(updated.revision > after.revision);
        assert_eq!(
            (updated.junk_threshold, updated.reject_threshold),
            (6.25, 15.0)
        );
        // The weights are replaced, not merged.
        assert_eq!(updated.weights, [("SPF_FAIL".to_owned(), 4.0)]);
        assert_eq!(updated.updated_at, 60);
    }

    pub async fn blocklists_round_trip(store: Arc<dyn Store>) {
        let zone = format!("{}.bl.test", unique("z"));
        let mut list = blocklist(&zone);
        let id = list.id.clone();
        let find =
            |lists: Vec<AntispamBlocklistRecord>, id: &str| lists.into_iter().find(|l| l.id == id);
        let start = store.antispam_revision().await.unwrap();
        store.add_antispam_blocklist(list.clone()).await.unwrap();
        assert!(store.antispam_revision().await.unwrap() > start);
        let stored = find(store.antispam_blocklists().await.unwrap(), &id).unwrap();
        // Rules keep their order.
        assert_eq!(stored, list);

        // The zone is unique, whatever the id.
        let mut twin = blocklist(&zone);
        twin.name = "Twin".into();
        assert!(matches!(
            store.add_antispam_blocklist(twin.clone()).await,
            Err(StoreError::Conflict(CONFLICT_ANTISPAM_ZONE))
        ));
        twin.zone = format!("{}.bl.test", unique("z"));
        twin.created_at = 200;
        store.add_antispam_blocklist(twin.clone()).await.unwrap();
        // Oldest first.
        let lists = store.antispam_blocklists().await.unwrap();
        let position = |id: &str| lists.iter().position(|l| l.id == id).unwrap();
        assert!(position(&id) < position(&twin.id));

        // Health is not a configuration change.
        let revision = store.antispam_revision().await.unwrap();
        let health = AntispamHealthRecord {
            status: "refused".into(),
            answer: Some("127.255.255.254".into()),
            source: "traffic".into(),
            at: 300,
        };
        assert!(
            store
                .set_antispam_blocklist_health(&id, health.clone())
                .await
                .unwrap()
        );
        assert!(
            !store
                .set_antispam_blocklist_health("no-such-list", health.clone())
                .await
                .unwrap()
        );
        assert_eq!(store.antispam_revision().await.unwrap(), revision);
        let stored = find(store.antispam_blocklists().await.unwrap(), &id).unwrap();
        assert_eq!(stored.health, Some(health));

        // An update rewrites the settings and the rules, not the identity.
        list.name = "Renamed".into();
        list.dqs_key = Some("abcdefghij0123456789".into());
        list.enabled = true;
        list.ipv6 = false;
        list.action = "score".into();
        list.weight = 2.5;
        list.codes.truncate(1);
        list.kind = "domain".into();
        list.preset = None;
        list.created_at = 999;
        list.health = None;
        store.update_antispam_blocklist(list.clone()).await.unwrap();
        assert!(store.antispam_revision().await.unwrap() > revision);
        let stored = find(store.antispam_blocklists().await.unwrap(), &id).unwrap();
        assert_eq!(stored.name, "Renamed");
        assert_eq!(stored.dqs_key.as_deref(), Some("abcdefghij0123456789"));
        assert!(stored.enabled && !stored.ipv6);
        assert_eq!((stored.action.as_str(), stored.weight), ("score", 2.5));
        assert_eq!(stored.codes, list.codes);
        assert_eq!(stored.health, None);
        assert_eq!(stored.kind, "ip");
        assert_eq!(stored.preset.as_deref(), Some("spamhaus-zen"));
        assert_eq!(stored.created_at, 100);

        // Moving onto another list's zone is refused and changes nothing.
        list.zone = twin.zone.clone();
        assert!(matches!(
            store.update_antispam_blocklist(list.clone()).await,
            Err(StoreError::Conflict(CONFLICT_ANTISPAM_ZONE))
        ));
        let stored = find(store.antispam_blocklists().await.unwrap(), &id).unwrap();
        assert_eq!(stored.zone, zone);
        let mut ghost = blocklist(&format!("{}.bl.test", unique("z")));
        ghost.id = "no-such-list".into();
        assert!(matches!(
            store.update_antispam_blocklist(ghost).await,
            Err(StoreError::NotFound(_))
        ));

        store.delete_antispam_blocklist(&id).await.unwrap();
        assert!(matches!(
            store.delete_antispam_blocklist(&id).await,
            Err(StoreError::NotFound(_))
        ));
        assert!(find(store.antispam_blocklists().await.unwrap(), &id).is_none());
        // Its zone is free again, and its rules went with it.
        let mut again = blocklist(&zone);
        again.codes.clear();
        store.add_antispam_blocklist(again.clone()).await.unwrap();
        let stored = find(store.antispam_blocklists().await.unwrap(), &again.id).unwrap();
        assert!(stored.codes.is_empty());
        store.delete_antispam_blocklist(&again.id).await.unwrap();
        store.delete_antispam_blocklist(&twin.id).await.unwrap();
    }

    pub async fn senders_are_unique_by_kind_and_value(store: Arc<dyn Store>) {
        let domain = format!("{}.test", unique("d"));
        let sender = |list: &str, kind: &str, value: &str, created_at| AntispamSenderRecord {
            id: unique("s-"),
            list: list.into(),
            kind: kind.into(),
            value: value.into(),
            action: (list == "block").then(|| "junk".to_owned()),
            note: "why".into(),
            created_at,
        };
        let allowed = sender("allow", "domain", &domain, 10);
        let start = store.antispam_revision().await.unwrap();
        store.add_antispam_sender(allowed.clone()).await.unwrap();
        assert!(store.antispam_revision().await.unwrap() > start);
        // Not twice, and not in the other list either.
        for list in ["allow", "block"] {
            assert!(matches!(
                store
                    .add_antispam_sender(sender(list, "domain", &domain, 11))
                    .await,
                Err(StoreError::Conflict(CONFLICT_ANTISPAM_SENDER))
            ));
        }
        // The same text as another kind is another entry.
        let blocked = sender("block", "address", &domain, 20);
        store.add_antispam_sender(blocked.clone()).await.unwrap();

        let all = store.antispam_senders().await.unwrap();
        let mine: Vec<&AntispamSenderRecord> = all.iter().filter(|s| s.value == domain).collect();
        // Newest first.
        assert_eq!(mine, [&blocked, &allowed]);

        let revision = store.antispam_revision().await.unwrap();
        store.delete_antispam_sender(&allowed.id).await.unwrap();
        assert!(store.antispam_revision().await.unwrap() > revision);
        assert!(matches!(
            store.delete_antispam_sender(&allowed.id).await,
            Err(StoreError::NotFound(_))
        ));
        store
            .add_antispam_sender(sender("block", "domain", &domain, 30))
            .await
            .unwrap();
        for entry in store.antispam_senders().await.unwrap() {
            if entry.value == domain {
                store.delete_antispam_sender(&entry.id).await.unwrap();
            }
        }
    }
}
