//! OAuth authorization server storage (docs/mcp.md 4.7). A trait of its
//! own so the authorization code never touches the mail trait. Only
//! `rp-mail` may call it: validation and policy live there, and the store
//! enforces what must hold under concurrency, inside one transaction each:
//! a code is redeemed once, a refresh token is rotated once, and a grant
//! is only made for a signed-in, enabled account.
//!
//! The rules about a code or a token that comes back, which every store
//! keeps and the conformance checks below hold it to:
//!
//! 1. A code is redeemed at most once. Presented again, it ends its grant
//!    with every token, for as long as the grant exists.
//! 2. A refresh token rotates at most once. Presented again less than the
//!    grace period after its rotation, nothing changes; later, it ends its
//!    grant with every token, for as long as the grant exists and whether
//!    or not its own expiry has passed.
//! 3. Whether a code or a refresh token was used before is the first thing
//!    decided about it, under the lock on its grant. Its expiry, and for a
//!    code whether the request matches it, are looked at only once it is
//!    known to be unused: no other reason to refuse comes before the
//!    replay check and hides it.
//! 4. The cleanup deletes whole grants, and clients without grants. It
//!    never deletes a code or a token of a grant that stays, so nothing
//!    that rules 1 and 2 read is ever removed by a timer. A code or token
//!    row goes with its grant, and an access token when a rotation
//!    replaces it.
//! 5. A grant ends when the last thing it could still be used with has
//!    expired: its code until that is redeemed, then its newest tokens.
//!    Rows that were used (the code, rotated refresh tokens) never keep a
//!    grant.
//! 6. A grant's refresh tokens are rotated at most as often as the caller
//!    allows; the rotation after that ends the grant. So a grant holds one
//!    code, one access token, one unused refresh token and a bounded
//!    number of used ones.
//!
//! Codes, tokens and client secrets arrive here as hashes. Times are Unix
//! seconds, given by the caller: as values where they are only recorded,
//! and as an [`OauthClock`] where a time limit is checked or begins, so
//! that the time is the one once the locks it depends on are held, not one
//! read before the transaction waited for them. For the same reason what
//! a transaction creates (a code, a token) arrives with how long it lives,
//! not with when it ends: its life begins when it is written.

use crate::{Account, Result};
use async_trait::async_trait;
use rp_core::AccountId;
use std::sync::Arc;

/// `oauth_client.kind`.
pub const OAUTH_CLIENT_REGISTERED: &str = "registered";
pub const OAUTH_CLIENT_METADATA: &str = "metadata";

/// `oauth_token.kind`.
pub const OAUTH_TOKEN_ACCESS: &str = "access";
pub const OAUTH_TOKEN_REFRESH: &str = "refresh";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OauthClient {
    /// Random for a registered client; the document's URL for a metadata
    /// client.
    pub id: String,
    pub kind: String,
    pub name: String,
    pub uri: Option<String>,
    pub redirect_uris: Vec<String>,
    pub auth_method: String,
    pub secret_hash: Option<String>,
    pub created_at: i64,
    /// Metadata clients: the last successful fetch of the document.
    pub fetched_at: Option<i64>,
    pub last_used_at: Option<i64>,
    /// The stored copy's version: the store gives every save a number no
    /// save of any client had before, and ignores what a caller puts here.
    pub version: i64,
}

/// Reads the time, in Unix seconds. The store reads it once a transaction
/// holds the locks a time limit is checked under: a transaction can wait
/// behind another for as long as that one runs, and a session, code or
/// token that expires meanwhile counts as expired.
#[derive(Clone)]
pub struct OauthClock(Arc<dyn Fn() -> i64 + Send + Sync>);

impl OauthClock {
    pub fn new(read: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        Self(Arc::new(read))
    }

    pub fn from_arc(read: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        Self(read)
    }

    /// A clock that always says `at`.
    pub fn at(at: i64) -> Self {
        Self::new(move || at)
    }

    pub fn now(&self) -> i64 {
        (self.0)()
    }
}

impl std::fmt::Debug for OauthClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OauthClock")
    }
}

/// A grant with what the interface and the logs say about its client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OauthGrant {
    pub id: String,
    pub account_id: AccountId,
    pub client_id: String,
    pub client_name: String,
    pub client_uri: Option<String>,
    pub client_kind: String,
    /// Space-separated, as granted.
    pub scope: String,
    pub resource: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// A grant and the authorization code that leads to it.
#[derive(Clone, Debug)]
pub struct NewOauthGrant {
    pub id: String,
    pub account_id: AccountId,
    pub client_id: String,
    /// The `version` of the stored client the request was validated
    /// against. The grant is made only while that copy is still the
    /// stored one, so a code never goes to a redirect URI that a newer
    /// copy of the client's document withdrew.
    pub client_version: i64,
    pub scope: String,
    pub resource: String,
    /// The authorization server's time, read once the account, the session
    /// and the client are locked: when the grant is recorded as made and
    /// its client as used, and when the code's life begins.
    pub clock: OauthClock,
    /// The hash of the web session that approved. The grant is only made
    /// while that session is live, as `Store::web_session` decides: before
    /// its absolute expiry, and last used less than `session_idle` seconds
    /// before, both at the time `session_clock` gives once the account,
    /// the session and the client are locked.
    pub session_hash: String,
    pub session_clock: OauthClock,
    pub session_idle: i64,
    pub code_hash: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    /// How long the code can be redeemed, in seconds, from the moment the
    /// grant is made: `clock`'s time after the waits for the locks, so that
    /// an approval that waited does not hand out a code already expired.
    pub code_ttl: i64,
}

/// A token to store. It lives `ttl` seconds from the moment it is written,
/// which is the time its redemption or rotation reads once it holds the
/// grant: the lifetime the client is told is the one the token has.
#[derive(Clone, Debug)]
pub struct NewOauthToken {
    pub token_hash: String,
    pub ttl: i64,
}

/// A token of either kind, with its grant and the grant's account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OauthToken {
    pub kind: String,
    pub scope: String,
    pub expires_at: i64,
    pub used_at: Option<i64>,
    pub grant: OauthGrant,
    pub account: Account,
}

/// What the token request says about the code it presents.
#[derive(Clone, Debug)]
pub struct RedeemOauthCode {
    pub code_hash: String,
    pub client_id: String,
    pub redirect_uri: String,
    /// The challenge computed from the request's verifier. `None` (a
    /// malformed verifier) matches nothing.
    pub code_challenge: Option<String>,
    /// The resource the grant must be for: the server's own, so that a
    /// grant made before the public URL changed is not redeemed, whatever
    /// the request names.
    pub resource: String,
    /// The `resource` the request named, if any: it must be the grant's
    /// too.
    pub requested_resource: Option<String>,
    /// Read once the grant is locked: the code's expiry is checked, and its
    /// use and the new tokens recorded, at that time.
    pub clock: OauthClock,
    pub access: NewOauthToken,
    pub refresh: NewOauthToken,
}

/// What became of an approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OauthGranted {
    /// The grant and its code were stored.
    Created,
    /// The account is disabled or gone, or the approving session is not
    /// live or not the account's. Nothing was stored.
    SignedOut,
    /// The client is no longer stored as the version the request was
    /// validated against: a newer copy of its document was saved, or the
    /// row was deleted. Nothing was stored; the caller validates again.
    ClientChanged,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OauthRedeemed {
    /// The tokens were stored, with the grant's scope.
    Issued(OauthGrant),
    /// Unknown, expired, or not what the request said. If the code existed
    /// it is used up all the same, and its grant, which can no longer get
    /// tokens, is deleted.
    Invalid,
    /// The code had been presented before: its grant was deleted.
    Replayed(OauthGrant),
}

#[derive(Clone, Debug)]
pub struct RotateOauthToken {
    pub token_hash: String,
    /// Read once the grant is locked: the token's expiry and the grace
    /// period are checked, and the rotation recorded, at that time.
    pub clock: OauthClock,
    /// A token rotated less than this many seconds ago is a retry.
    pub grace: i64,
    /// How many rotations a grant gets. Each leaves the used token's row
    /// behind until the grant goes, so this bounds what a grant stores. A
    /// rotation asked of a grant that had them all ends the grant.
    pub max_rotations: i64,
    /// The new access token's scope; the new refresh token keeps the
    /// grant's.
    pub access_scope: String,
    pub access: NewOauthToken,
    pub refresh: NewOauthToken,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OauthRotated {
    /// The presented token is used up, the grant's earlier access tokens
    /// are gone and the new pair is stored.
    Rotated(OauthGrant),
    /// Not a refresh token, unknown, or one nobody used that has expired.
    /// Nothing changed.
    Invalid,
    /// Rotated within the grace period: nothing changed.
    Retried,
    /// Rotated longer ago, however long and whether or not it has expired
    /// since: the grant was deleted.
    Replayed(OauthGrant),
    /// A live token of a grant that was rotated as often as the request
    /// allows: the grant was deleted.
    Exhausted(OauthGrant),
}

#[async_trait]
pub trait OauthStore: Send + Sync + 'static {
    /// Stores a registered client. `Conflict` if the id is taken.
    async fn create_oauth_client(&self, client: OauthClient) -> Result<()>;
    /// Stores a metadata-document client, or replaces the name, URI,
    /// redirect URIs and fetch time of the one with this id, and returns
    /// the client as stored. Only if the stored copy is still the one the
    /// fetch began with: `seen` is that copy's `version`, `None` if there
    /// was none. Otherwise another fetch saved first, and its client
    /// is returned unchanged: a fetch that was overtaken never puts back
    /// redirect URIs a later one removed. `None` if the copy `seen` names
    /// was deleted since and no other took its place: the document is not
    /// stored, since it may be older than one saved over that copy before
    /// the deletion, and the caller fetches again. A registered client is
    /// never replaced: `Conflict`.
    async fn save_oauth_metadata_client(
        &self,
        client: OauthClient,
        seen: Option<i64>,
    ) -> Result<Option<OauthClient>>;
    async fn oauth_client(&self, id: &str) -> Result<Option<OauthClient>>;

    /// Creates the grant and its code, and records the client's use, if
    /// the account is enabled, the approving session is live and belongs
    /// to it, and the client is stored as `client_version`; otherwise
    /// creates nothing and says why. Serialised with the account changes
    /// that end grants, with the end of the session and with saves of the
    /// client, so a grant never survives one of them, a logout that
    /// finished before it, or a client document saved before it that
    /// withdrew its redirect URI.
    async fn create_oauth_grant(&self, grant: NewOauthGrant) -> Result<OauthGranted>;
    /// Uses the code up and, if everything matches, stores the tokens: one
    /// transaction, so of several requests with one code at most one gets
    /// tokens, and the others find it used. A code that does not match
    /// takes its grant with it. A used code presented again ends its grant
    /// (`Replayed`) for as long as the grant exists, also after the
    /// cleanup ran past the code's expiry.
    async fn redeem_oauth_code(&self, redeem: RedeemOauthCode) -> Result<OauthRedeemed>;
    /// Rotates a refresh token under a lock on its grant. Whether the
    /// token was rotated before is decided first: one that was is a retry
    /// or ends its grant (`Replayed`), also after its own expiry and after
    /// any cleanup. Only a token nobody used is then refused for having
    /// expired, which changes nothing.
    async fn rotate_oauth_token(&self, rotate: RotateOauthToken) -> Result<OauthRotated>;
    /// The token with this hash, of either kind and whatever its expiry,
    /// unless its account is disabled. Every token a grant ever had is
    /// found for as long as the grant exists, except the access tokens
    /// that a rotation replaced.
    async fn oauth_token(&self, token_hash: &str) -> Result<Option<OauthToken>>;
    /// Records a use of the grant and its client. Never moves the time
    /// backwards.
    async fn touch_oauth_grant(&self, grant: &str, now: i64) -> Result<()>;

    /// The account's grants, newest first.
    async fn oauth_grants(&self, account: AccountId) -> Result<Vec<OauthGrant>>;
    /// Deletes a grant with its codes and tokens and returns what it was.
    /// With `account`, only if the grant is that account's.
    async fn delete_oauth_grant(
        &self,
        grant: &str,
        account: Option<AccountId>,
    ) -> Result<Option<OauthGrant>>;
    /// Deletes the grants that ended by `now`, each with its codes and
    /// tokens, and clients without grants. A grant has ended when its code
    /// was never redeemed and has expired, or when the tokens issued last
    /// for it have. Nothing of a grant that stays is deleted: its used
    /// code and its rotated refresh tokens are there, whatever their
    /// expiry, until the grant goes, so that presenting one again still
    /// ends the grant however the cleanup was timed. A grant that a
    /// redemption or rotation renews while the cleanup runs stays.
    /// Of clients without grants: those never used and created by
    /// `unused_cutoff`, and those last used by `idle_cutoff`. A client
    /// whose document was fetched after `unused_cutoff` stays either way:
    /// someone is approving it right now. Returns how many grants and
    /// clients went.
    async fn purge_oauth(&self, now: i64, unused_cutoff: i64, idle_cutoff: i64) -> Result<u64>;
}

/// Conformance checks for the OAuth tables, run by
/// [`crate::conformance::run_all`].
pub(crate) mod conformance {
    use super::*;
    use crate::{AccountUpdate, Store, StoreError};
    use std::sync::Arc;

    const RESOURCE: &str = "https://mail.example.org/mcp";
    const CREATED: OauthGranted = OauthGranted::Created;
    const SIGNED_OUT: OauthGranted = OauthGranted::SignedOut;
    const REDIRECT: &str = "https://app.example/callback";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn unique(prefix: &str) -> String {
        format!("{prefix}{}", uuid::Uuid::now_v7().simple())
    }

    /// What a concurrent operation returned, failing instead of hanging if
    /// it takes more than ten seconds: these tests race transactions for
    /// one row, and a lock they deadlock on should fail the run.
    async fn joined<T>(task: tokio::task::JoinHandle<T>, what: &str) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(10), task)
            .await
            .unwrap_or_else(|_| panic!("waited ten seconds for {what} to end"))
            .unwrap()
    }

    async fn account(store: &dyn Store) -> Account {
        let org = store.create_org("Org").await.unwrap();
        let domain = format!("{}.test", uuid::Uuid::now_v7().simple());
        store.add_domain(org, &domain).await.unwrap();
        store
            .create_account(org, &format!("ana@{domain}"), "Ana")
            .await
            .unwrap()
    }

    async fn session(store: &dyn Store, account: &Account) -> String {
        let hash = unique("session-");
        store
            .create_web_session(&hash, account.id, 1_000, i64::MAX)
            .await
            .unwrap();
        hash
    }

    fn registered(id: &str) -> OauthClient {
        OauthClient {
            id: id.into(),
            kind: OAUTH_CLIENT_REGISTERED.into(),
            name: "App".into(),
            uri: Some("https://app.example".into()),
            redirect_uris: vec![REDIRECT.into(), "http://127.0.0.1/cb".into()],
            auth_method: "client_secret_post".into(),
            secret_hash: Some("secret-hash".into()),
            created_at: 1_000,
            fetched_at: None,
            last_used_at: None,
            version: 0,
        }
    }

    /// A registered client, as stored (with its version).
    async fn client(store: &dyn Store) -> OauthClient {
        let client = registered(&unique("client-"));
        store
            .oauth()
            .create_oauth_client(client.clone())
            .await
            .unwrap();
        store
            .oauth()
            .oauth_client(&client.id)
            .await
            .unwrap()
            .unwrap()
    }

    fn new_grant(
        account: &Account,
        client: &OauthClient,
        session: &str,
        now: i64,
    ) -> NewOauthGrant {
        NewOauthGrant {
            id: unique("grant-"),
            account_id: account.id,
            client_id: client.id.clone(),
            client_version: client.version,
            scope: "mail:read mail:write".into(),
            resource: RESOURCE.into(),
            clock: OauthClock::at(now),
            session_hash: session.into(),
            session_clock: OauthClock::at(now),
            // The sessions here were last used at 1000: far less long ago.
            session_idle: 1_000_000,
            code_hash: unique("code-"),
            redirect_uri: REDIRECT.into(),
            code_challenge: CHALLENGE.into(),
            code_ttl: 60,
        }
    }

    const ACCESS_TTL: i64 = 3_600;
    const REFRESH_TTL: i64 = 30 * 86_400;

    fn token(ttl: i64) -> NewOauthToken {
        NewOauthToken {
            token_hash: unique("token-"),
            ttl,
        }
    }

    fn redeem(grant: &NewOauthGrant, now: i64) -> RedeemOauthCode {
        RedeemOauthCode {
            code_hash: grant.code_hash.clone(),
            client_id: grant.client_id.clone(),
            redirect_uri: grant.redirect_uri.clone(),
            code_challenge: Some(grant.code_challenge.clone()),
            resource: RESOURCE.into(),
            requested_resource: None,
            clock: OauthClock::at(now),
            access: token(ACCESS_TTL),
            refresh: token(REFRESH_TTL),
        }
    }

    /// More rotations than any check here makes, but for the one about
    /// the limit.
    const ROTATIONS: i64 = 1_000;

    fn rotate(refresh: &str, now: i64) -> RotateOauthToken {
        RotateOauthToken {
            token_hash: refresh.into(),
            clock: OauthClock::at(now),
            grace: 60,
            max_rotations: ROTATIONS,
            access_scope: "mail:read".into(),
            access: token(ACCESS_TTL),
            refresh: token(REFRESH_TTL),
        }
    }

    /// An account with a session, a client, and a grant made at 2000.
    async fn granted(store: &dyn Store) -> (Account, OauthClient, NewOauthGrant) {
        let account = account(store).await;
        let client = client(store).await;
        let session = session(store, &account).await;
        let grant = new_grant(&account, &client, &session, 2_000);
        assert_eq!(
            store
                .oauth()
                .create_oauth_grant(grant.clone())
                .await
                .unwrap(),
            CREATED
        );
        (account, client, grant)
    }

    /// A grant whose code was redeemed at 2010.
    async fn issued(store: &dyn Store) -> (Account, NewOauthGrant, RedeemOauthCode) {
        let (account, _, grant) = granted(store).await;
        let request = redeem(&grant, 2_010);
        let done = store.oauth().redeem_oauth_code(request.clone()).await;
        assert!(matches!(done.unwrap(), OauthRedeemed::Issued(_)));
        (account, grant, request)
    }

    async fn alive(store: &dyn Store, token_hash: &str) -> bool {
        store
            .oauth()
            .oauth_token(token_hash)
            .await
            .unwrap()
            .is_some()
    }

    /// Rotates `refresh` at `now` and returns the request that did, with
    /// the hashes of the new pair.
    async fn rotated(store: &dyn Store, refresh: &NewOauthToken, now: i64) -> RotateOauthToken {
        let request = rotate(&refresh.token_hash, now);
        let done = store.oauth().rotate_oauth_token(request.clone()).await;
        assert!(
            matches!(done, Ok(OauthRotated::Rotated(_))),
            "a live refresh token did not rotate"
        );
        request
    }

    /// How many grants the account has.
    async fn connected(store: &dyn Store, account: &Account) -> usize {
        store.oauth().oauth_grants(account.id).await.unwrap().len()
    }

    pub(crate) async fn clients_are_stored_and_metadata_clients_refreshed(store: Arc<dyn Store>) {
        let oauth = store.oauth();
        // What the store sets itself: compared apart.
        let unversioned = |client: OauthClient| OauthClient {
            version: 0,
            ..client
        };
        let stored = |id: String| {
            let oauth = store.oauth();
            async move { oauth.oauth_client(&id).await.unwrap().unwrap() }
        };
        let client = client(&*store).await;
        let registered_copy = stored(client.id.clone()).await;
        assert_eq!(registered_copy, client);
        assert_eq!(unversioned(client.clone()), registered(&client.id));
        assert_eq!(oauth.oauth_client(&unique("none-")).await.unwrap(), None);
        let again = oauth.create_oauth_client(client.clone()).await;
        assert!(matches!(again, Err(StoreError::Conflict(_))));

        let url = format!("https://{}.example/client.json", unique("c"));
        let mut document = OauthClient {
            id: url.clone(),
            kind: OAUTH_CLIENT_METADATA.into(),
            name: "First".into(),
            uri: None,
            redirect_uris: vec![REDIRECT.into()],
            auth_method: "none".into(),
            secret_hash: None,
            created_at: 5_000,
            fetched_at: Some(5_000),
            last_used_at: None,
            version: 0,
        };
        let first = oauth
            .save_oauth_metadata_client(document.clone(), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unversioned(first.clone()), document);
        assert_eq!(stored(url.clone()).await, first);
        assert_ne!(first.version, registered_copy.version);

        // A refresh replaces what the document says and keeps the rest.
        document.name = "Second".into();
        document.uri = Some("https://second.example".into());
        document.redirect_uris = vec!["https://second.example/cb".into()];
        document.fetched_at = Some(9_000);
        let mut refreshed = document.clone();
        refreshed.created_at = 9_000;
        let second = oauth
            .save_oauth_metadata_client(refreshed, Some(first.version))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unversioned(second.clone()), document);
        assert_eq!(stored(url.clone()).await, second);
        assert_ne!(second.version, first.version);

        // A fetch that began before that refresh, or before the first
        // save, ends last: it changes nothing and gets the stored client.
        for seen in [Some(first.version), None] {
            let mut overtaken = unversioned(first.clone());
            overtaken.name = "Overtaken".into();
            overtaken.fetched_at = Some(8_000);
            let saved = oauth
                .save_oauth_metadata_client(overtaken, seen)
                .await
                .unwrap();
            assert_eq!(saved.as_ref(), Some(&second), "{seen:?}");
            assert_eq!(stored(url.clone()).await, second);
        }

        // Also when the save in between wrote the fetch time the overtaken
        // fetch saw, as a node whose clock is behind can: the copy still
        // changed.
        let mut same_second = document.clone();
        same_second.redirect_uris = vec!["https://third.example/cb".into()];
        let third = oauth
            .save_oauth_metadata_client(same_second.clone(), Some(second.version))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(third.fetched_at, second.fetched_at);
        assert_eq!(unversioned(third.clone()), same_second);
        let mut overtaken = document.clone();
        overtaken.name = "Overtaken".into();
        let saved = oauth
            .save_oauth_metadata_client(overtaken, Some(second.version))
            .await
            .unwrap();
        assert_eq!(saved.as_ref(), Some(&third));
        assert_eq!(stored(url.clone()).await, third);

        // A document can never take over a registered client.
        let mut hijack = registered(&client.id);
        hijack.kind = OAUTH_CLIENT_METADATA.into();
        hijack.redirect_uris = vec!["https://evil.example/cb".into()];
        for seen in [None, Some(registered_copy.version)] {
            let refused = oauth.save_oauth_metadata_client(hijack.clone(), seen).await;
            assert!(matches!(refused, Err(StoreError::Conflict(_))));
        }
        assert_eq!(stored(client.id.clone()).await, registered_copy);

        // The cleanup deleted the copy a refresh began from. Another
        // refresh may have withdrawn a redirect URI over that copy before
        // the deletion, so this one saves nothing and the caller fetches
        // again; a fetch that began from no copy inserts. (Last: the
        // cleanup also takes the registered client above.)
        let url = format!("https://{}.example/client.json", unique("g"));
        let early = OauthClient {
            id: url.clone(),
            created_at: 1_000,
            fetched_at: Some(1_000),
            ..document.clone()
        };
        let began = oauth
            .save_oauth_metadata_client(early.clone(), None)
            .await
            .unwrap()
            .unwrap();
        let withdrawing = OauthClient {
            redirect_uris: vec!["https://fourth.example/cb".into()],
            ..early.clone()
        };
        oauth
            .save_oauth_metadata_client(withdrawing, Some(began.version))
            .await
            .unwrap()
            .unwrap();
        oauth.purge_oauth(1_000, 1_000, 0).await.unwrap();
        assert_eq!(oauth.oauth_client(&url).await.unwrap(), None);
        let stale = oauth
            .save_oauth_metadata_client(early.clone(), Some(began.version))
            .await
            .unwrap();
        assert_eq!(stale, None);
        assert_eq!(oauth.oauth_client(&url).await.unwrap(), None);
        let fresh = oauth
            .save_oauth_metadata_client(early.clone(), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unversioned(fresh), early);
    }

    pub(crate) async fn a_grant_needs_a_session_an_enabled_account_and_a_client(
        store: Arc<dyn Store>,
    ) {
        let oauth = store.oauth();
        let ana = account(&*store).await;
        let eva = account(&*store).await;
        let client = client(&*store).await;
        let session = session(&*store, &ana).await;

        let no_session = new_grant(&ana, &client, &unique("session-"), 2_000);
        assert_eq!(
            oauth.create_oauth_grant(no_session).await.unwrap(),
            SIGNED_OUT
        );
        let other_account = new_grant(&eva, &client, &session, 2_000);
        assert_eq!(
            oauth.create_oauth_grant(other_account).await.unwrap(),
            SIGNED_OUT
        );
        let mut no_client = new_grant(&ana, &client, &session, 2_000);
        no_client.client_id = unique("none-");
        assert_eq!(
            oauth.create_oauth_grant(no_client).await.unwrap(),
            OauthGranted::ClientChanged
        );
        // A session that expired, or sat idle too long, while the request
        // was under way, though its row is still there.
        let ends = unique("session-");
        store
            .create_web_session(&ends, ana.id, 1_000, 2_000)
            .await
            .unwrap();
        let expired = new_grant(&ana, &client, &ends, 2_000);
        assert_eq!(oauth.create_oauth_grant(expired).await.unwrap(), SIGNED_OUT);
        let mut idle = new_grant(&ana, &client, &session, 2_000);
        idle.session_idle = 1_000;
        assert_eq!(oauth.create_oauth_grant(idle).await.unwrap(), SIGNED_OUT);
        assert!(oauth.oauth_grants(ana.id).await.unwrap().is_empty());
        assert!(oauth.oauth_grants(eva.id).await.unwrap().is_empty());

        let mut grant = new_grant(&ana, &client, &session, 2_000);
        grant.session_idle = 1_001;
        assert_eq!(
            oauth.create_oauth_grant(grant.clone()).await.unwrap(),
            CREATED
        );
        let listed = oauth.oauth_grants(ana.id).await.unwrap();
        assert_eq!(
            listed,
            [OauthGrant {
                id: grant.id.clone(),
                account_id: ana.id,
                client_id: client.id.clone(),
                client_name: client.name.clone(),
                client_uri: client.uri.clone(),
                client_kind: client.kind.clone(),
                scope: grant.scope.clone(),
                resource: RESOURCE.into(),
                created_at: 2_000,
                last_used_at: None,
            }]
        );
        let used = oauth.oauth_client(&client.id).await.unwrap().unwrap();
        assert_eq!(used.last_used_at, Some(2_000));

        // The session is gone once the account is disabled, and so is the
        // way to a new grant.
        let disable = AccountUpdate {
            disabled: Some(true),
            ..AccountUpdate::default()
        };
        store.update_account(ana.id, disable).await.unwrap();
        let late = new_grant(&ana, &client, &session, 2_001);
        assert_eq!(oauth.create_oauth_grant(late).await.unwrap(), SIGNED_OUT);
        // Even with a session that slipped in after the disabling.
        let slipped = self::session(&*store, &ana).await;
        let late = new_grant(&ana, &client, &slipped, 2_001);
        assert_eq!(oauth.create_oauth_grant(late).await.unwrap(), SIGNED_OUT);
    }

    pub(crate) async fn a_grant_is_made_only_for_the_client_copy_it_was_checked_against(
        store: Arc<dyn Store>,
    ) {
        let oauth = store.oauth();
        let ana = account(&*store).await;
        let session = session(&*store, &ana).await;
        let withdrawn = "https://app.example/withdrawn";
        let document = OauthClient {
            id: format!("https://{}.example/client.json", unique("c")),
            kind: OAUTH_CLIENT_METADATA.into(),
            name: "App".into(),
            uri: None,
            redirect_uris: vec![REDIRECT.into(), withdrawn.into()],
            auth_method: "none".into(),
            secret_hash: None,
            created_at: 1_000,
            fetched_at: Some(1_000),
            last_used_at: None,
            version: 0,
        };
        let checked = oauth
            .save_oauth_metadata_client(document.clone(), None)
            .await
            .unwrap()
            .unwrap();
        // A refresh saved after the request was checked against `checked`:
        // the approval, for a redirect URI it withdrew, records nothing.
        let refreshed = OauthClient {
            redirect_uris: vec![REDIRECT.into()],
            fetched_at: Some(1_500),
            ..document
        };
        let current = oauth
            .save_oauth_metadata_client(refreshed, Some(checked.version))
            .await
            .unwrap()
            .unwrap();
        let mut stale = new_grant(&ana, &checked, &session, 2_000);
        stale.redirect_uri = withdrawn.into();
        assert_eq!(
            oauth.create_oauth_grant(stale.clone()).await.unwrap(),
            OauthGranted::ClientChanged
        );
        assert!(oauth.oauth_grants(ana.id).await.unwrap().is_empty());
        let code = oauth
            .redeem_oauth_code(redeem(&stale, 2_010))
            .await
            .unwrap();
        assert_eq!(code, OauthRedeemed::Invalid, "no code was stored");
        let unused = oauth.oauth_client(&current.id).await.unwrap().unwrap();
        assert_eq!(unused, current, "no use was recorded either");

        // Checked against the copy stored now, it is made.
        let grant = new_grant(&ana, &current, &session, 2_000);
        assert_eq!(oauth.create_oauth_grant(grant).await.unwrap(), CREATED);
    }

    pub(crate) async fn a_code_is_redeemed_once(store: Arc<dyn Store>) {
        let oauth = store.oauth();
        let (account, client, grant) = granted(&*store).await;
        let unknown = RedeemOauthCode {
            code_hash: unique("code-"),
            ..redeem(&grant, 2_010)
        };
        assert_eq!(
            oauth.redeem_oauth_code(unknown).await.unwrap(),
            OauthRedeemed::Invalid
        );

        let request = redeem(&grant, 2_010);
        let OauthRedeemed::Issued(issued) = oauth.redeem_oauth_code(request.clone()).await.unwrap()
        else {
            panic!("the code was refused");
        };
        assert_eq!(
            (issued.id.as_str(), issued.account_id),
            (grant.id.as_str(), account.id)
        );
        assert_eq!(issued.last_used_at, Some(2_010));
        let access = oauth
            .oauth_token(&request.access.token_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(access.kind, OAUTH_TOKEN_ACCESS);
        assert_eq!(access.scope, grant.scope);
        // Tokens live from the time of the redemption.
        assert_eq!(access.expires_at, 2_010 + ACCESS_TTL);
        assert_eq!(access.account, account);
        assert_eq!(access.grant.client_id, client.id);
        let refresh = oauth
            .oauth_token(&request.refresh.token_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (refresh.kind.as_str(), refresh.used_at),
            (OAUTH_TOKEN_REFRESH, None)
        );

        // Presented again: the grant goes, with the tokens of the first use.
        let second = redeem(&grant, 2_011);
        let replayed = oauth.redeem_oauth_code(second.clone()).await.unwrap();
        assert!(matches!(replayed, OauthRedeemed::Replayed(g) if g.id == grant.id));
        for hash in [
            &request.access,
            &request.refresh,
            &second.access,
            &second.refresh,
        ] {
            assert!(!alive(&*store, &hash.token_hash).await);
        }
        assert!(oauth.oauth_grants(account.id).await.unwrap().is_empty());
        let third = oauth
            .redeem_oauth_code(redeem(&grant, 2_012))
            .await
            .unwrap();
        assert_eq!(third, OauthRedeemed::Invalid);
    }

    pub(crate) async fn a_code_that_does_not_match_is_used_up(store: Arc<dyn Store>) {
        let oauth = store.oauth();
        type Spoil = fn(&mut RedeemOauthCode);
        let spoils: [Spoil; 9] = [
            |r| r.client_id = "another-client".into(),
            |r| r.redirect_uri = "https://app.example/callback2".into(),
            |r| r.code_challenge = Some("x".repeat(43)),
            |r| r.code_challenge = None,
            |r| r.requested_resource = Some("https://mail.example.org/other".into()),
            // The server moved: its grants from before are not redeemed,
            // not even by a request that names their old resource.
            |r| r.resource = "https://mail.example.net/mcp".into(),
            |r| {
                r.resource = "https://mail.example.net/mcp".into();
                r.requested_resource = Some(RESOURCE.into());
            },
            |r| r.clock = OauthClock::at(2_060),
            |r| r.clock = OauthClock::at(9_999),
        ];
        for spoil in spoils {
            let (account, _, grant) = granted(&*store).await;
            let mut wrong = redeem(&grant, 2_010);
            spoil(&mut wrong);
            let refused = oauth.redeem_oauth_code(wrong.clone()).await.unwrap();
            assert_eq!(refused, OauthRedeemed::Invalid);
            assert!(!alive(&*store, &wrong.access.token_hash).await);
            assert!(!alive(&*store, &wrong.refresh.token_hash).await);
            // The grant went with its only code, so the right request
            // comes too late.
            assert!(oauth.oauth_grants(account.id).await.unwrap().is_empty());
            let right = oauth
                .redeem_oauth_code(redeem(&grant, 2_011))
                .await
                .unwrap();
            assert_eq!(right, OauthRedeemed::Invalid);
        }

        // The grant's own resource is accepted.
        let (_, _, grant) = granted(&*store).await;
        let mut request = redeem(&grant, 2_059);
        request.requested_resource = Some(RESOURCE.into());
        let done = oauth.redeem_oauth_code(request).await.unwrap();
        assert!(matches!(done, OauthRedeemed::Issued(_)));
    }

    pub(crate) async fn concurrent_redemptions_have_one_winner(store: Arc<dyn Store>) {
        let (account, _, grant) = granted(&*store).await;
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let (store, request) = (store.clone(), redeem(&grant, 2_010));
            tasks.push(tokio::spawn(async move {
                store.oauth().redeem_oauth_code(request).await.unwrap()
            }));
        }
        let mut issued = 0;
        for task in tasks {
            match joined(task, "a concurrent redemption").await {
                OauthRedeemed::Issued(_) => issued += 1,
                OauthRedeemed::Replayed(_) | OauthRedeemed::Invalid => {}
            }
        }
        assert_eq!(issued, 1);
        // Every loser found the code used, and the first of them revoked.
        assert!(
            store
                .oauth()
                .oauth_grants(account.id)
                .await
                .unwrap()
                .is_empty()
        );
    }

    pub(crate) async fn a_refresh_token_rotates_once(store: Arc<dyn Store>) {
        let oauth = store.oauth();
        let (account, grant, first) = issued(&*store).await;

        // Not a refresh token, unknown, expired.
        let with_access = rotate(&first.access.token_hash, 2_020);
        assert_eq!(
            oauth.rotate_oauth_token(with_access).await.unwrap(),
            OauthRotated::Invalid
        );
        let unknown = rotate(&unique("token-"), 2_020);
        assert_eq!(
            oauth.rotate_oauth_token(unknown).await.unwrap(),
            OauthRotated::Invalid
        );
        let expired = rotate(&first.refresh.token_hash, 2_010 + REFRESH_TTL);
        assert_eq!(
            oauth.rotate_oauth_token(expired).await.unwrap(),
            OauthRotated::Invalid
        );
        // None of them changed anything: the token is as it was.
        assert!(alive(&*store, &first.access.token_hash).await);
        let untouched = oauth
            .oauth_token(&first.refresh.token_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(untouched.used_at, None);
        assert_eq!(connected(&*store, &account).await, 1);

        let second = rotate(&first.refresh.token_hash, 3_000);
        let rotated = oauth.rotate_oauth_token(second.clone()).await.unwrap();
        assert!(matches!(&rotated, OauthRotated::Rotated(g) if g.id == grant.id));
        assert!(
            !alive(&*store, &first.access.token_hash).await,
            "the old access token is gone"
        );
        let used = oauth
            .oauth_token(&first.refresh.token_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(used.used_at, Some(3_000));
        let access = oauth
            .oauth_token(&second.access.token_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (access.kind.as_str(), access.scope.as_str()),
            (OAUTH_TOKEN_ACCESS, "mail:read")
        );
        let refresh = oauth
            .oauth_token(&second.refresh.token_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(refresh.kind, OAUTH_TOKEN_REFRESH);
        assert_eq!(
            refresh.scope, grant.scope,
            "narrowing is for the access token only"
        );
        assert_eq!(refresh.grant.last_used_at, Some(3_000));

        // Inside the grace period a second use changes nothing.
        let retry = rotate(&first.refresh.token_hash, 3_059);
        assert_eq!(
            oauth.rotate_oauth_token(retry.clone()).await.unwrap(),
            OauthRotated::Retried
        );
        assert!(alive(&*store, &second.access.token_hash).await);
        assert!(!alive(&*store, &retry.access.token_hash).await);

        // After it, the grant is revoked with every token.
        let replay = rotate(&first.refresh.token_hash, 3_060);
        let replayed = oauth.rotate_oauth_token(replay).await.unwrap();
        assert!(matches!(replayed, OauthRotated::Replayed(g) if g.id == grant.id));
        for hash in [&second.access, &second.refresh, &first.refresh] {
            assert!(!alive(&*store, &hash.token_hash).await);
        }
        assert!(oauth.oauth_grants(account.id).await.unwrap().is_empty());
        let gone = rotate(&second.refresh.token_hash, 3_061);
        assert_eq!(
            oauth.rotate_oauth_token(gone).await.unwrap(),
            OauthRotated::Invalid
        );
    }

    /// Rule 2 and rule 3: a rotated refresh token that comes back after
    /// the grace period ends its grant, also once its own expiry has
    /// passed and whenever the cleanup ran; inside the grace period it is
    /// a retry, also once it has expired; and one nobody used that has
    /// expired changes nothing.
    pub(crate) async fn a_rotated_refresh_token_ends_its_grant_whenever_it_comes_back(
        store: Arc<dyn Store>,
    ) {
        let oauth = store.oauth();
        const DAY: i64 = 86_400;
        // The first refresh token of each grant here expires at this time.
        let expires = 2_010 + REFRESH_TTL;

        // Rotated a day before it expires, so that the grant outlives it.
        let (account, grant, first) = issued(&*store).await;
        let second = rotated(&*store, &first.refresh, expires - DAY).await;
        // Cleanups before its expiry, at it, and long after.
        for at in [expires - DAY + 1, expires, expires + 1, expires + DAY] {
            oauth.purge_oauth(at, 0, 0).await.unwrap();
        }
        let used = oauth
            .oauth_token(&first.refresh.token_hash)
            .await
            .unwrap()
            .expect("the cleanup forgot a rotated refresh token of a live grant");
        assert_eq!(
            (used.used_at, used.expires_at),
            (Some(expires - DAY), expires)
        );
        assert!(alive(&*store, &second.refresh.token_hash).await);
        // It comes back two days after it expired.
        let replay = rotate(&first.refresh.token_hash, expires + 2 * DAY);
        let replayed = oauth.rotate_oauth_token(replay.clone()).await.unwrap();
        assert!(
            matches!(replayed, OauthRotated::Replayed(ref g) if g.id == grant.id),
            "a rotated refresh token that came back expired did not end its grant"
        );
        for hash in [
            &second.access,
            &second.refresh,
            &replay.access,
            &replay.refresh,
        ] {
            assert!(!alive(&*store, &hash.token_hash).await);
        }
        assert_eq!(connected(&*store, &account).await, 0);
        // Its grant is gone, and the token with it: unknown from now on.
        let again = rotate(&first.refresh.token_hash, expires + 3 * DAY);
        assert_eq!(
            oauth.rotate_oauth_token(again).await.unwrap(),
            OauthRotated::Invalid
        );

        // Rotated ten seconds before it expires. Twenty seconds later it
        // has expired, and is still a retry: nothing changes. A minute
        // after the rotation it ends the grant.
        let (account, grant, first) = issued(&*store).await;
        let second = rotated(&*store, &first.refresh, expires - 10).await;
        let retry = rotate(&first.refresh.token_hash, expires + 10);
        assert_eq!(
            oauth.rotate_oauth_token(retry).await.unwrap(),
            OauthRotated::Retried
        );
        assert!(alive(&*store, &second.access.token_hash).await);
        assert!(alive(&*store, &second.refresh.token_hash).await);
        assert_eq!(connected(&*store, &account).await, 1);
        let replay = rotate(&first.refresh.token_hash, expires + 50);
        let replayed = oauth.rotate_oauth_token(replay).await.unwrap();
        assert!(matches!(replayed, OauthRotated::Replayed(ref g) if g.id == grant.id));
        assert!(!alive(&*store, &second.refresh.token_hash).await);
        assert_eq!(connected(&*store, &account).await, 0);

        // Nobody used this one. Expired, it is refused and nothing
        // changes, however often; the cleanup then ends the idle grant,
        // and the answer stays the same.
        let (account, _, first) = issued(&*store).await;
        for at in [expires, expires + DAY] {
            let late = rotate(&first.refresh.token_hash, at);
            assert_eq!(
                oauth.rotate_oauth_token(late.clone()).await.unwrap(),
                OauthRotated::Invalid
            );
            assert!(!alive(&*store, &late.refresh.token_hash).await);
            let unused = oauth
                .oauth_token(&first.refresh.token_hash)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(unused.used_at, None);
            assert_eq!(connected(&*store, &account).await, 1);
        }
        oauth.purge_oauth(expires, 0, 0).await.unwrap();
        assert_eq!(connected(&*store, &account).await, 0);
        let gone = rotate(&first.refresh.token_hash, expires + DAY);
        assert_eq!(
            oauth.rotate_oauth_token(gone).await.unwrap(),
            OauthRotated::Invalid
        );
    }

    /// Rule 6: a grant's refresh tokens rotate as often as the request
    /// allows, and the rotation after that ends the grant. A token that
    /// was used is judged as that first, whatever the count.
    pub(crate) async fn a_grant_rotates_only_so_often(store: Arc<dyn Store>) {
        let oauth = store.oauth();
        let (account, grant, first) = issued(&*store).await;
        let limited = |refresh: &NewOauthToken, now: i64| RotateOauthToken {
            max_rotations: 3,
            ..rotate(&refresh.token_hash, now)
        };
        // Oldest first; the last is the one nobody used yet.
        let mut chain = vec![first.refresh.clone()];
        for round in 0..3 {
            let request = limited(&chain[round], 3_000 + 100 * round as i64);
            let done = oauth.rotate_oauth_token(request.clone()).await.unwrap();
            assert!(
                matches!(done, OauthRotated::Rotated(_)),
                "rotation {round} of the three allowed was refused"
            );
            chain.push(request.refresh);
        }
        assert_eq!(connected(&*store, &account).await, 1);
        // The token of the third rotation, again within the grace period:
        // a retry, as ever. It was used, and that is decided first.
        let retry = limited(&chain[2], 3_210);
        assert_eq!(
            oauth.rotate_oauth_token(retry).await.unwrap(),
            OauthRotated::Retried
        );
        assert_eq!(connected(&*store, &account).await, 1);
        // The fourth, of a live token nobody used: the grant ends.
        let over = limited(&chain[3], 3_300);
        let ended = oauth.rotate_oauth_token(over.clone()).await.unwrap();
        assert!(
            matches!(ended, OauthRotated::Exhausted(ref g) if g.id == grant.id),
            "a grant that had its three rotations did not end at the fourth"
        );
        for hash in [&chain[3], &over.access, &over.refresh] {
            assert!(!alive(&*store, &hash.token_hash).await);
        }
        assert_eq!(connected(&*store, &account).await, 0);

        // The limit is the request's: reaching one request's limit uses
        // nothing up for a request that allows more.
        let (account, grant, first) = issued(&*store).await;
        let one = |refresh: &NewOauthToken, now: i64| RotateOauthToken {
            max_rotations: 1,
            ..rotate(&refresh.token_hash, now)
        };
        let second = one(&first.refresh, 3_000);
        let done = oauth.rotate_oauth_token(second.clone()).await.unwrap();
        assert!(matches!(done, OauthRotated::Rotated(_)));
        let third = rotated(&*store, &second.refresh, 3_100).await;
        assert_eq!(connected(&*store, &account).await, 1);
        let over = one(&third.refresh, 3_200);
        let ended = oauth.rotate_oauth_token(over).await.unwrap();
        assert!(matches!(ended, OauthRotated::Exhausted(ref g) if g.id == grant.id));
        assert_eq!(connected(&*store, &account).await, 0);

        // An unused token that expired is refused for that, before the
        // count is looked at: a grant that had all its rotations does not
        // end because its last token came back too late.
        let (account, _, first) = issued(&*store).await;
        let second = one(&first.refresh, 3_000);
        let done = oauth.rotate_oauth_token(second.clone()).await.unwrap();
        assert!(matches!(done, OauthRotated::Rotated(_)));
        let late = one(&second.refresh, 3_000 + REFRESH_TTL);
        assert_eq!(
            oauth.rotate_oauth_token(late).await.unwrap(),
            OauthRotated::Invalid
        );
        assert_eq!(connected(&*store, &account).await, 1);
        let unused = oauth
            .oauth_token(&second.refresh.token_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unused.used_at, None);
    }

    pub(crate) async fn concurrent_rotations_have_one_winner(store: Arc<dyn Store>) {
        let (account, _, first) = issued(&*store).await;
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let (store, request) = (store.clone(), rotate(&first.refresh.token_hash, 3_000));
            tasks.push(tokio::spawn(async move {
                let hashes = (
                    request.access.token_hash.clone(),
                    request.refresh.token_hash.clone(),
                );
                (
                    store.oauth().rotate_oauth_token(request).await.unwrap(),
                    hashes,
                )
            }));
        }
        let mut winners = Vec::new();
        for task in tasks {
            match joined(task, "a concurrent rotation").await {
                (OauthRotated::Rotated(_), hashes) => winners.push(hashes),
                (OauthRotated::Retried, (access, refresh)) => {
                    assert!(!alive(&*store, &access).await);
                    assert!(!alive(&*store, &refresh).await);
                }
                (other, _) => panic!("unexpected outcome {other:?}"),
            }
        }
        assert_eq!(winners.len(), 1);
        assert!(alive(&*store, &winners[0].0).await);
        assert!(alive(&*store, &winners[0].1).await);
        assert_eq!(
            store.oauth().oauth_grants(account.id).await.unwrap().len(),
            1
        );
    }

    pub(crate) async fn grants_are_listed_touched_and_deleted_per_account(store: Arc<dyn Store>) {
        let oauth = store.oauth();
        let (ana, client, first) = granted(&*store).await;
        let session = session(&*store, &ana).await;
        let second = new_grant(&ana, &client, &session, 2_500);
        assert_eq!(
            oauth.create_oauth_grant(second.clone()).await.unwrap(),
            CREATED
        );
        let (eva, _, hers) = granted(&*store).await;

        let ids = |grants: Vec<OauthGrant>| grants.into_iter().map(|g| g.id).collect::<Vec<_>>();
        let listed = ids(oauth.oauth_grants(ana.id).await.unwrap());
        assert_eq!(
            listed,
            [second.id.clone(), first.id.clone()],
            "newest first"
        );
        assert_eq!(
            ids(oauth.oauth_grants(eva.id).await.unwrap()),
            std::slice::from_ref(&hers.id)
        );

        // The use of a grant never moves backwards.
        oauth.touch_oauth_grant(&first.id, 4_000).await.unwrap();
        oauth.touch_oauth_grant(&first.id, 3_000).await.unwrap();
        oauth
            .touch_oauth_grant(&unique("grant-"), 3_000)
            .await
            .unwrap();
        let grants = oauth.oauth_grants(ana.id).await.unwrap();
        assert_eq!(grants[1].last_used_at, Some(4_000));
        assert_eq!(grants[0].last_used_at, None);
        let used = oauth.oauth_client(&client.id).await.unwrap().unwrap();
        assert_eq!(used.last_used_at, Some(4_000));

        // Another account's grant looks missing and stays.
        let theirs = oauth
            .delete_oauth_grant(&hers.id, Some(ana.id))
            .await
            .unwrap();
        assert_eq!(theirs, None);
        assert_eq!(oauth.oauth_grants(eva.id).await.unwrap().len(), 1);

        let request = redeem(&first, 2_010);
        oauth.redeem_oauth_code(request.clone()).await.unwrap();
        let deleted = oauth
            .delete_oauth_grant(&first.id, Some(ana.id))
            .await
            .unwrap();
        assert_eq!(deleted.map(|g| g.id), Some(first.id.clone()));
        assert!(!alive(&*store, &request.access.token_hash).await);
        assert!(!alive(&*store, &request.refresh.token_hash).await);
        assert_eq!(
            oauth
                .delete_oauth_grant(&first.id, Some(ana.id))
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            ids(oauth.oauth_grants(ana.id).await.unwrap()),
            std::slice::from_ref(&second.id)
        );
        // Without an account, by id alone (revocation by token).
        let revoked = oauth.delete_oauth_grant(&second.id, None).await.unwrap();
        assert_eq!(revoked.map(|g| g.id), Some(second.id));
    }

    pub(crate) async fn account_changes_end_grants(store: Arc<dyn Store>) {
        let oauth = store.oauth();
        // A new password, even from the session that is kept.
        let (ana, client, _, tokens) = {
            let (account, grant, tokens) = issued(&*store).await;
            let client = oauth.oauth_client(&grant.client_id).await.unwrap().unwrap();
            (account, client, grant, tokens)
        };
        let kept = session(&*store, &ana).await;
        let update = AccountUpdate {
            password_hash: Some("new".into()),
            keep_session: Some(kept.clone()),
            ..AccountUpdate::default()
        };
        store.update_account(ana.id, update).await.unwrap();
        assert!(!alive(&*store, &tokens.access.token_hash).await);
        assert!(!alive(&*store, &tokens.refresh.token_hash).await);
        assert!(oauth.oauth_grants(ana.id).await.unwrap().is_empty());
        // The kept session can approve again.
        let again = new_grant(&ana, &client, &kept, 3_000);
        assert_eq!(
            oauth.create_oauth_grant(again.clone()).await.unwrap(),
            CREATED
        );
        let tokens = redeem(&again, 3_001);
        oauth.redeem_oauth_code(tokens.clone()).await.unwrap();

        // Other changes leave grants alone.
        let rename = AccountUpdate {
            display_name: Some("Ana B".into()),
            ..AccountUpdate::default()
        };
        store.update_account(ana.id, rename).await.unwrap();
        assert!(alive(&*store, &tokens.access.token_hash).await);

        // Disabling. A token that slipped in afterwards is not found
        // either, and stays dead when the account is enabled again.
        let disabled = |disabled| AccountUpdate {
            disabled: Some(disabled),
            ..AccountUpdate::default()
        };
        store.update_account(ana.id, disabled(true)).await.unwrap();
        assert!(!alive(&*store, &tokens.access.token_hash).await);
        assert!(oauth.oauth_grants(ana.id).await.unwrap().is_empty());
        store.update_account(ana.id, disabled(false)).await.unwrap();
        assert!(!alive(&*store, &tokens.access.token_hash).await);
        assert!(!alive(&*store, &tokens.refresh.token_hash).await);

        // Deleting the account; the client, which two accounts approved,
        // stays for the other, with its grant and tokens.
        let shared = self::client(&*store).await;
        let mut both = Vec::new();
        for _ in 0..2 {
            let account = self::account(&*store).await;
            let session = self::session(&*store, &account).await;
            let grant = new_grant(&account, &shared, &session, 4_000);
            assert_eq!(
                oauth.create_oauth_grant(grant.clone()).await.unwrap(),
                CREATED
            );
            let tokens = redeem(&grant, 4_001);
            let done = oauth.redeem_oauth_code(tokens.clone()).await.unwrap();
            assert!(matches!(done, OauthRedeemed::Issued(_)));
            both.push((account, grant, tokens));
        }
        let (other, grant, others) = both.remove(1);
        let (eva, _, tokens) = both.remove(0);
        store.delete_account(eva.id).await.unwrap();
        assert!(!alive(&*store, &tokens.access.token_hash).await);
        assert!(!alive(&*store, &tokens.refresh.token_hash).await);
        assert!(oauth.oauth_client(&shared.id).await.unwrap().is_some());
        assert!(alive(&*store, &others.access.token_hash).await);
        assert!(alive(&*store, &others.refresh.token_hash).await);
        assert_eq!(oauth.oauth_grants(other.id).await.unwrap()[0].id, grant.id);
    }

    pub(crate) async fn purge_removes_what_expired_and_was_abandoned(store: Arc<dyn Store>) {
        let oauth = store.oauth();
        const DAY: i64 = 86_400;
        // Far enough ahead that the rows of other checks do not matter.
        let (account, client, grant) = granted(&*store).await;
        let tokens = redeem(&grant, 2_010);
        oauth.redeem_oauth_code(tokens.clone()).await.unwrap();
        let never_used = self::client(&*store).await;

        // Nothing of this grant has expired at 2050.
        oauth.purge_oauth(2_050, 0, 0).await.unwrap();
        assert!(alive(&*store, &tokens.access.token_hash).await);
        assert!(oauth.oauth_client(&never_used.id).await.unwrap().is_some());
        // Its code, used at 2010, expired at 2060. Cleanups after that,
        // even long after, leave the used code where it is: presented
        // again, it still ends the grant and the tokens it gave.
        for at in [2_060, 2_061, 2_010 + ACCESS_TTL, 20 * DAY] {
            oauth.purge_oauth(at, 0, 0).await.unwrap();
        }
        assert!(alive(&*store, &tokens.refresh.token_hash).await);
        let replay = oauth
            .redeem_oauth_code(redeem(&grant, 20 * DAY))
            .await
            .unwrap();
        assert!(
            matches!(replay, OauthRedeemed::Replayed(ref g) if g.id == grant.id),
            "a used code was forgotten by the cleanup"
        );
        assert!(!alive(&*store, &tokens.refresh.token_hash).await);
        assert!(oauth.oauth_grants(account.id).await.unwrap().is_empty());

        // A code nobody used goes once it expired, and its grant with it:
        // presented then, it is unknown, not replayed.
        let approving = session(&*store, &account).await;
        let unused = new_grant(&account, &client, &approving, 3_000);
        assert_eq!(
            oauth.create_oauth_grant(unused.clone()).await.unwrap(),
            CREATED
        );
        oauth.purge_oauth(3_059, 0, 0).await.unwrap();
        assert_eq!(oauth.oauth_grants(account.id).await.unwrap().len(), 1);
        oauth.purge_oauth(3_060, 0, 0).await.unwrap();
        assert!(oauth.oauth_grants(account.id).await.unwrap().is_empty());
        let late = oauth.redeem_oauth_code(redeem(&unused, 3_061)).await;
        assert_eq!(late.unwrap(), OauthRedeemed::Invalid);

        // A grant whose refresh token expires is gone with it; its client
        // stays until it has been idle long enough.
        let session = session(&*store, &account).await;
        let grant = new_grant(&account, &client, &session, 5_000);
        assert_eq!(
            oauth.create_oauth_grant(grant.clone()).await.unwrap(),
            CREATED
        );
        let tokens = redeem(&grant, 5_010);
        oauth.redeem_oauth_code(tokens.clone()).await.unwrap();
        // Its access token expires first. The cleanup takes nothing of a
        // grant that stays: the token is still found (it no longer gives
        // access, which is its reader's to say, but it still names its
        // grant to a revocation).
        oauth.purge_oauth(5_010 + ACCESS_TTL, 0, 0).await.unwrap();
        assert!(alive(&*store, &tokens.access.token_hash).await);
        assert!(alive(&*store, &tokens.refresh.token_hash).await);
        assert_eq!(oauth.oauth_grants(account.id).await.unwrap().len(), 1);
        let end = 5_010 + REFRESH_TTL;
        oauth.purge_oauth(end - 1, 0, 0).await.unwrap();
        assert_eq!(oauth.oauth_grants(account.id).await.unwrap().len(), 1);
        // The used code does not keep the grant: it goes with it.
        let removed = oauth.purge_oauth(end, 0, 0).await.unwrap();
        assert!(removed >= 1, "the grant");
        assert!(!alive(&*store, &tokens.access.token_hash).await);
        assert!(!alive(&*store, &tokens.refresh.token_hash).await);
        assert!(oauth.oauth_grants(account.id).await.unwrap().is_empty());
        assert!(oauth.oauth_client(&client.id).await.unwrap().is_some());

        // Clients: never used and a day old; used, without grants, and idle.
        oauth.purge_oauth(end, 999, 5_009).await.unwrap();
        assert!(oauth.oauth_client(&never_used.id).await.unwrap().is_some());
        assert!(oauth.oauth_client(&client.id).await.unwrap().is_some());
        oauth.purge_oauth(end, 1_000, 5_009).await.unwrap();
        assert!(oauth.oauth_client(&never_used.id).await.unwrap().is_none());
        assert!(oauth.oauth_client(&client.id).await.unwrap().is_some());
        oauth.purge_oauth(end, 1_000, 5_010).await.unwrap();
        assert!(oauth.oauth_client(&client.id).await.unwrap().is_none());

        // A client whose document was fetched again lately stays, however
        // old the row and its last use: someone is approving it, and the
        // decision would otherwise find it gone.
        let url = format!("https://{}.example/client.json", unique("m"));
        let document = OauthClient {
            id: url.clone(),
            kind: OAUTH_CLIENT_METADATA.into(),
            name: "Document".into(),
            uri: None,
            redirect_uris: vec![REDIRECT.into()],
            auth_method: "none".into(),
            secret_hash: None,
            created_at: 1_000,
            fetched_at: Some(1_000),
            last_used_at: None,
            version: 0,
        };
        let first = oauth
            .save_oauth_metadata_client(document.clone(), None)
            .await
            .unwrap()
            .unwrap();
        let refetched = OauthClient {
            fetched_at: Some(6_000),
            ..document
        };
        oauth
            .save_oauth_metadata_client(refetched, Some(first.version))
            .await
            .unwrap()
            .unwrap();
        oauth.purge_oauth(end, 5_999, 5_999).await.unwrap();
        assert!(oauth.oauth_client(&url).await.unwrap().is_some());
        oauth.purge_oauth(end, 6_000, 0).await.unwrap();
        assert!(oauth.oauth_client(&url).await.unwrap().is_none());

        // A client with a grant stays however old it is.
        let (_, client, _) = granted(&*store).await;
        oauth
            .purge_oauth(2_001, 100 * DAY, 100 * DAY)
            .await
            .unwrap();
        assert!(oauth.oauth_client(&client.id).await.unwrap().is_some());

        // Rotated refresh tokens do not keep a grant either: it ends when
        // the tokens issued last do, with every row it has. A rotation
        // moves that time, also backwards when a node's clock is behind.
        let (account, _, first) = issued(&*store).await;
        let second = rotated(&*store, &first.refresh, 7_000).await;
        let third = rotated(&*store, &second.refresh, 6_500).await;
        let end = 6_500 + REFRESH_TTL;
        oauth.purge_oauth(end - 1, 0, 0).await.unwrap();
        assert_eq!(connected(&*store, &account).await, 1);
        for hash in [&first.refresh, &second.refresh, &third.refresh] {
            assert!(alive(&*store, &hash.token_hash).await);
        }
        oauth.purge_oauth(end, 0, 0).await.unwrap();
        assert_eq!(connected(&*store, &account).await, 0);
        for hash in [&first.refresh, &second.refresh, &third.refresh] {
            assert!(!alive(&*store, &hash.token_hash).await);
        }
        // Presented now, the rotated token has no grant left to end.
        let late = rotate(&first.refresh.token_hash, end + 1);
        assert_eq!(
            oauth.rotate_oauth_token(late).await.unwrap(),
            OauthRotated::Invalid
        );
    }
}
