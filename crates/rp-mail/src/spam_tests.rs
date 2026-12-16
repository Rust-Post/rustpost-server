//! The content filter runtime against PostgreSQL: cases a review found.
use crate::Mail;
use crate::spam::SpamRuntime;
use rp_blob::FsBlobStore;
use serde_json::json;
use sqlx::Connection;
use std::sync::Arc;
use std::time::Duration;

/// Rule 5: every node reloads within a poll. A reload that read the
/// database before a change must not replace one that read it after.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_reload_never_replaces_a_newer_one() {
    let dir = tempfile::tempdir().unwrap();
    let (store, url) = rp_store_postgres::testing::store_and_url().await;
    let mail = Mail::new(
        Arc::new(store),
        Arc::new(FsBlobStore::new(dir.path().join("b"))),
    );
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let runtime = Arc::new(SpamRuntime::new(vec![]));
    mail.load_spam(&runtime).await.unwrap();
    for i in 0..30u32 {
        let current = mail.spam_settings().await.unwrap();
        // Hold the domain table so a reload stops after reading the
        // settings, before it applies them.
        let mut lock = sqlx::PgConnection::connect(&url).await.unwrap();
        sqlx::raw_sql("BEGIN; LOCK TABLE domain IN ACCESS EXCLUSIVE MODE")
            .execute(&mut lock)
            .await
            .unwrap();
        // 1. The admin handler's reload (or any load) reads revision r and
        //    the old settings, then waits.
        let h = tokio::spawn({
            let (mail, runtime) = (mail.clone(), runtime.clone());
            async move { mail.load_spam(&runtime).await.unwrap() }
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        // 2. Another console saves new settings: revision r+1.
        let wanted = 2 + i as u64;
        let mut document = current.settings.to_json(false);
        document["quarantineDays"] = json!(wanted);
        mail.save_spam_settings(document, current.version)
            .await
            .unwrap();
        // 3. The sync loop reloads: reads r+1 and the new settings.
        let s = tokio::spawn({
            let (mail, runtime) = (mail.clone(), runtime.clone());
            async move { mail.load_spam(&runtime).await.unwrap() }
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        sqlx::raw_sql("COMMIT").execute(&mut lock).await.unwrap();
        let (old, new) = (h.await.unwrap(), s.await.unwrap());
        // 4. The sync loop now holds loaded = r+1 = the database's
        //    revision, so it never reloads again: what the engine has now
        //    stays until the next change.
        let (settings, revision) = runtime.engine.settings();
        assert_eq!(
            (settings.quarantine_days, revision),
            (wanted, new),
            "iteration {i}: reload of revision {old} applied after the reload of {new}; \
             the node keeps stale settings while the sync loop's loaded = {new}"
        );
    }
}
