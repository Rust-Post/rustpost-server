//! The server settings on this node (docs/server-settings.md): loads them,
//! applies them to the running listeners, and describes the configuration
//! file for the console.

use crate::config::Config;
use rp_admin_api::{BlobsInfo, DatabaseInfo, FeatureInfo, ListenerInfo, ServerInfo};
use rp_mail::Mail;
use rp_mail::server_settings::{SETTINGS_POLL, ServerSettings};
use rp_net::access::{Access, AccessPolicy, Shares};
use std::time::Duration;
use tokio::task::JoinSet;

/// Applies the settings in effect and keeps them in step with the
/// database. The mail listeners and the web server share the result.
pub async fn start(mail: &Mail, tasks: &mut JoinSet<anyhow::Result<()>>) -> Access {
    let access = Access::default();
    let (settings, loaded) = match mail.server_settings().await {
        Ok(current) => (current.settings, Some(current.revision)),
        Err(error) => {
            tracing::error!(
                %error,
                "could not read the server settings: the configuration file's and the \
                 defaults apply until they can be read"
            );
            (mail.server_settings_defaults().clone(), None)
        }
    };
    let apply = {
        let (mail, access) = (mail.clone(), access.clone());
        move |settings: &ServerSettings| {
            access.set_policy(access_policy(settings));
            mail.apply_send_limit(settings);
        }
    };
    apply(&settings);
    let sync = mail
        .clone()
        .sync_server_settings(loaded, SETTINGS_POLL, apply);
    tasks.spawn(async move {
        sync.await;
        Ok(())
    });
    access
}

fn access_policy(settings: &ServerSettings) -> AccessPolicy {
    let connections = &settings.connections_per_client;
    AccessPolicy {
        failed_per_user: settings.failed_logins.per_user,
        failed_per_client: settings.failed_logins.per_client,
        window: Duration::from_secs(u64::from(settings.failed_logins.window_minutes) * 60),
        connections: Shares {
            imap: connections.imap as usize,
            smtp: connections.smtp as usize,
            submission: connections.submission as usize,
            managesieve: connections.managesieve as usize,
        },
        trusted: settings.networks(),
        trust_microsoft: settings.trust_microsoft,
    }
}

/// What the console shows of the configuration file. Never a credential.
pub fn server_info(config: &Config) -> anyhow::Result<ServerInfo> {
    let http = config.http.as_ref();
    let listeners = [
        ("smtp", Some(&config.smtp.listen)),
        ("submission", config.submission.listen.as_ref()),
        ("submissions", config.submission.tls_listen.as_ref()),
        ("imap", config.imap.listen.as_ref()),
        ("imaps", config.imap.tls_listen.as_ref()),
        ("managesieve", config.managesieve.listen.as_ref()),
        ("http", http.map(|http| &http.listen)),
        ("acme", http.and_then(|http| http.acme_listen.as_ref())),
    ]
    .into_iter()
    .filter_map(|(service, address)| {
        Some(ListenerInfo {
            service: service.into(),
            address: address?.clone(),
        })
    })
    .collect();
    let (host, name) = rp_store_postgres::location(&config.store.url)?;
    let blobs = config.blobs.selected()?;
    Ok(ServerInfo {
        hostname: config.hostname.clone(),
        version: env!("CARGO_PKG_VERSION").into(),
        listeners,
        database: DatabaseInfo { host, name },
        blobs: BlobsInfo {
            backend: blobs.name().into(),
            location: blobs.location(),
        },
        tls: if config.tls_managed {
            "managed"
        } else if config.tls.is_some() {
            "files"
        } else {
            "none"
        }
        .into(),
        queue_worker: config.outbound.queue_worker,
        features: [
            ("tracking", config.tracking.enabled),
            ("calendar", config.calendar.enabled),
            ("contacts", config.contacts.enabled),
            ("crypto", config.crypto.enabled),
            ("autoconfig", config.autoconfig.enabled),
            ("mcp", config.mcp.enabled),
        ]
        .into_iter()
        .map(|(name, enabled)| FeatureInfo {
            name: name.into(),
            enabled,
        })
        .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_mail::OutboundPolicy;
    use std::sync::Arc;

    #[test]
    fn the_defaults_are_the_same_in_the_settings_and_in_the_listeners() {
        assert_eq!(
            access_policy(&ServerSettings::default()),
            AccessPolicy::default()
        );
    }

    /// Every limit different, so that none can stand in for another.
    fn distinct() -> ServerSettings {
        serde_json::from_value(serde_json::json!({
            "failedLogins": {"perUser": 3, "perClient": 7, "windowMinutes": 2},
            "connectionsPerClient": {"imap": 11, "smtp": 12, "submission": 13, "managesieve": 14},
            "trustedNetworks": [{"network": "192.0.2.0/24", "note": ""}],
            "trustMicrosoft": false,
            "maxRecipientsPerHour": 42,
        }))
        .unwrap()
    }

    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<u32>>);

    impl rp_mail::RateLimiter for Recorder {
        fn try_acquire(&self, _: &str, _: u32) -> bool {
            true
        }

        fn refund(&self, _: &str, _: u32) {}

        fn set_limit(&self, limit: u32) {
            self.0.lock().unwrap().push(limit);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn saved_settings_reach_every_listener_and_the_sending_limit() {
        let dir = tempfile::tempdir().unwrap();
        let store = rp_store_postgres::testing::store().await;
        let blobs = rp_blob::FsBlobStore::new(dir.path().join("blobs"));
        let sending = Arc::new(Recorder::default());
        let mail =
            Mail::new(Arc::new(store), Arc::new(blobs)).with_outbound_policy(OutboundPolicy {
                limiter: sending.clone(),
                ..OutboundPolicy::default()
            });
        let mut tasks = JoinSet::new();
        let access = start(&mail, &mut tasks).await;
        assert_eq!(*access.policy(), AccessPolicy::default());
        assert_eq!(*sending.0.lock().unwrap(), vec![1000]);

        let expected = AccessPolicy {
            failed_per_user: 3,
            failed_per_client: 7,
            window: Duration::from_secs(120),
            connections: Shares {
                imap: 11,
                smtp: 12,
                submission: 13,
                managesieve: 14,
            },
            trusted: vec![rp_core::Cidr::parse("192.0.2.0/24").unwrap()],
            trust_microsoft: false,
        };
        // The task may not listen yet: a notice before that is lost, so a
        // second save follows if need be.
        for revision in 0..100 {
            mail.update_server_settings(distinct(), revision)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            if *access.policy() == expected {
                break;
            }
        }
        assert_eq!(*access.policy(), expected);
        assert_eq!(sending.0.lock().unwrap().last(), Some(&42));
    }

    #[test]
    fn the_description_of_the_file_holds_no_password() {
        let config = Config::parse(
            "hostname = \"mail.example.org\"\n\
             [store]\nurl = \"postgres://rustpost:hunter2@db.example.org:5433/mail\"\n\
             [blobs]\nbackend = \"fs\"\n[blobs.fs]\npath = \"/srv/blobs\"\n\
             [smtp]\nlisten = \"[::]:25\"\n",
        )
        .unwrap();
        let info = server_info(&config).unwrap();
        assert_eq!(info.database.host, "db.example.org:5433");
        assert_eq!(info.database.name, "mail");
        assert_eq!(info.blobs.location, "/srv/blobs");
        assert_eq!(info.listeners[0].address, "[::]:25");
        assert!(!format!("{info:?}").contains("hunter2"));
    }
}
