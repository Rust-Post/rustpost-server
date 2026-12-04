//! Credential handling. For now this is local passwords; OIDC, TOTP and
//! passkeys join here at the identity milestone.

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use std::sync::LazyLock;
use tokio::sync::Semaphore;

pub mod sasl;

/// Verified when the login is unknown, so response time does not reveal
/// which accounts exist.
static DUMMY_HASH: LazyLock<Option<String>> =
    LazyLock::new(|| hash_sync(&std::process::id().to_string()).ok());

fn hash_sync(password: &str) -> Result<String, String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|e| e.to_string())
}

fn verify_sync(password: &str, stored: &str) -> bool {
    PasswordHash::new(stored)
        .map(|hash| {
            Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .is_ok()
        })
        .unwrap_or(false)
}

/// How many passwords are hashed at once: one per core. Argon2 takes
/// about 19 MiB and a whole core for each, so more at a time finish no
/// sooner, and a burst of logins would take memory in proportion to its
/// size: fifty at once is a gigabyte.
static HASHING: LazyLock<Semaphore> = LazyLock::new(|| {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    Semaphore::new(cores)
});

/// Runs `work` off the async executor (Argon2 is deliberately slow), once
/// one of the [`HASHING`] slots is free. `None` if the task died.
async fn hashing<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    // Never closed, so this cannot fail; the permit is held until the
    // work ends even if the caller stops waiting.
    let permit = HASHING.acquire().await.ok()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .ok()
}

pub async fn hash_password(password: String) -> Result<String, String> {
    hashing(move || hash_sync(&password))
        .await
        .ok_or_else(|| "password hashing task failed".to_owned())?
}

pub async fn verify_password(password: String, stored: String) -> bool {
    hashing(move || verify_sync(&password, &stored))
        .await
        .unwrap_or(false)
}

/// Burns the same time as a real verification, always failing.
pub async fn verify_dummy(password: String) {
    hashing(move || {
        if let Some(hash) = DUMMY_HASH.as_deref() {
            verify_sync(&password, hash);
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn verifies_only_the_right_password() {
        let password = std::process::id().to_string();
        let wrong_password = format!("{password}-wrong");
        let hash = hash_password(password.clone()).await.unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password(password, hash.clone()).await);
        assert!(!verify_password(wrong_password, hash).await);
    }

    #[tokio::test]
    async fn malformed_stored_hash_fails_closed() {
        let password = std::process::id().to_string();
        let malformed_hash = format!("{}-not-a-hash", std::process::id());
        assert!(!verify_password(password, malformed_hash).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_burst_hashes_one_password_per_core() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let burst: Vec<_> = (0..cores * 4)
            .map(|_| {
                let (running, most) = (running.clone(), most.clone());
                tokio::spawn(hashing(move || {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    running.fetch_sub(1, Ordering::SeqCst);
                }))
            })
            .collect();
        for task in burst {
            assert!(task.await.unwrap().is_some());
        }
        let most = most.load(Ordering::SeqCst);
        assert!(
            (1..=cores).contains(&most),
            "{most} at once on {cores} cores"
        );
    }
}
