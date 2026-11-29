//! Credential handling. For now this is local passwords; OIDC, TOTP and
//! passkeys join here at the identity milestone.

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use std::sync::LazyLock;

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

/// Argon2 is deliberately slow, so these run off the async executor.
pub async fn hash_password(password: String) -> Result<String, String> {
    tokio::task::spawn_blocking(move || hash_sync(&password))
        .await
        .map_err(|e| e.to_string())?
}

pub async fn verify_password(password: String, stored: String) -> bool {
    tokio::task::spawn_blocking(move || verify_sync(&password, &stored))
        .await
        .unwrap_or(false)
}

/// Burns the same time as a real verification, always failing.
pub async fn verify_dummy(password: String) {
    let _ = tokio::task::spawn_blocking(move || {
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
}
