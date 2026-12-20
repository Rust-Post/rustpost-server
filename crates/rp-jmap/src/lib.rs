//! JMAP (RFC 8620/8621) for the webmail: the subset in docs/web-api.md.
//!
//! The HTTP layer owns transport, authentication and CSRF. This crate gets
//! an already authenticated account and answers JMAP requests for it.
//!
//! Every read and change goes through [`Mail`]; ids are described in
//! `ids.rs`. `state` strings are the account's change sequence, so they
//! move whenever mail changes.

mod address_book;
mod body;
mod calendar;
mod calendar_event;
mod changes;
mod compose;
mod contact_card;
mod contact_group;
mod contact_import;
mod contact_index;
mod contact_key;
mod crypto_api;
mod crypto_key;
mod crypto_settings;
mod crypto_trust;
mod directory;
mod email;
mod freebusy;
mod identity;
mod ids;
mod import;
mod invite;
mod jscalendar;
mod jscontact;
mod key_lookup;
mod mailbox;
mod note;
mod participant_identity;
mod peer_key;
mod pki;
mod principal;
mod quota;
mod recipient;
mod request;
mod sieve;
mod sieve_run;
mod submission;
mod vacation;

use request::{Args, Ctx, MethodError, MethodResult, Request, Using, resolve_references};
use rp_calendar::Calendars;
use rp_core::BlobHash;
use rp_mail::attachments::AccountAttachments;
use rp_mail::{Account, Mail, MailError};
use serde_json::{Map, Value, json};

pub use crypto_api::CryptoApi;
pub use email::MAX_QUERY_LIMIT;
/// The store ids behind JMAP email and mailbox ids, for a caller that
/// goes on to `rp-mail` with ids it got from JMAP (the MCP tools).
pub use ids::{parse_email as email_id, parse_mailbox as mailbox_id};

/// The JMAP id of an email (`E<n>`), for callers that hold a store id.
pub fn email_jmap_id(id: rp_core::EmailId) -> String {
    ids::email(id)
}

/// The JMAP id of a mailbox (`M<n>`).
pub fn mailbox_jmap_id(id: rp_core::MailboxId) -> String {
    ids::mailbox(id)
}

/// Package B's name for [`Domains`].
pub type Services<'a> = Domains<'a>;

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";
pub const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
/// JMAP for Calendars (draft-ietf-jmap-calendars) and RFC 9670
/// principals, plus RustPost's own calendar methods
/// (docs/calendar.md section 5).
pub const CALENDARS: &str = "urn:ietf:params:jmap:calendars";
pub const PRINCIPALS: &str = "urn:ietf:params:jmap:principals";
pub const RUSTPOST_CALENDARS: &str = "https://rustpost.org/ns/jmap/calendars";
/// JMAP for Contacts (RFC 9610) with JSContact cards, plus RustPost's own
/// contacts methods (docs/contacts.md section 5).
pub const CONTACTS: &str = "urn:ietf:params:jmap:contacts";
pub const RUSTPOST_CONTACTS: &str = "https://rustpost.org/ns/jmap/contacts";
/// RFC 9670: the principal a shared account belongs to.
pub const PRINCIPALS_OWNER: &str = "urn:ietf:params:jmap:principals:owner";

/// The optional domains next to mail: what is enabled decides which
/// capabilities, accounts and methods exist.
#[derive(Clone, Copy, Default)]
pub struct Domains<'a> {
    pub calendars: Option<&'a Calendars>,
    pub contacts: Option<&'a rp_contacts::Contacts>,
    /// OpenPGP and S/MIME (docs/crypto.md section 5); `None` when
    /// `[crypto] enabled = false`.
    pub crypto: Option<&'a dyn CryptoApi>,
    /// Who sends the request.
    pub origin: Origin,
}

/// Who sends a JMAP request. Only a signed-in user's own client (the
/// webmail, a JMAP client) teaches the spam classifiers when it moves
/// mail into or out of Junk; the server acting for someone (MCP, an
/// assistant, any other internal caller) never does (docs/spam-engine.md
/// rule 5). Internal is the default, so a new caller cannot train by
/// accident.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Origin {
    #[default]
    Internal,
    /// The user's own client, over the JMAP endpoint.
    Client,
}
/// RustPost's OpenPGP and S/MIME methods (docs/crypto.md section 5).
pub const RUSTPOST_CRYPTO: &str = "https://rustpost.org/ns/jmap/crypto";
/// JMAP for Sieve Scripts (RFC 9661), `VacationResponse` (RFC 8621 §8) and
/// RustPost's filter additions (docs/sieve.md section 5).
pub const SIEVE: &str = "urn:ietf:params:jmap:sieve";
pub const VACATION_RESPONSE: &str = "urn:ietf:params:jmap:vacationresponse";
pub const RUSTPOST_SIEVE: &str = "https://rustpost.org/ns/jmap/sieve";
/// JMAP for Quotas (RFC 9425): the account's mail quota (docs/quota.md 4).
pub const QUOTA: &str = "urn:ietf:params:jmap:quota";
/// The notes an assistant writes over MCP (docs/virtual-folders.md 7).
pub const RUSTPOST_NOTES: &str = "https://rustpost.org/ns/jmap/notes";
/// The blocked attachment types of the account's domains, a hint for the
/// composer (docs/attachments.md 7). It has no methods.
pub const RUSTPOST_ATTACHMENTS: &str = "https://rustpost.org/ns/jmap/attachments";

/// Limits announced in the session. The HTTP layer enforces the request
/// size and concurrency ones; this crate enforces the others.
pub const MAX_SIZE_UPLOAD: u64 = 50_000_000;
pub const MAX_CONCURRENT_UPLOAD: u64 = 4;
pub const MAX_SIZE_REQUEST: u64 = 10_000_000;
pub const MAX_CONCURRENT_REQUESTS: u64 = 4;
pub const MAX_CALLS_IN_REQUEST: usize = 32;
pub const MAX_OBJECTS_IN_GET: usize = 500;
pub const MAX_OBJECTS_IN_SET: usize = 500;

/// Request-level error types (RFC 8620 §3.6.1).
pub const NOT_JSON: &str = "urn:ietf:params:jmap:error:notJSON";
pub const NOT_REQUEST: &str = "urn:ietf:params:jmap:error:notRequest";
pub const UNKNOWN_CAPABILITY: &str = "urn:ietf:params:jmap:error:unknownCapability";
pub const LIMIT: &str = "urn:ietf:params:jmap:error:limit";
/// Not an RFC type: an internal failure outside any method call.
pub const SERVER_FAIL: &str = "urn:ietf:params:jmap:error:serverFail";

/// The session never changes shape for a given server version.
const SESSION_STATE: &str = "1";

/// A downloadable blob.
pub struct Download {
    pub bytes: Vec<u8>,
    pub content_type: String,
}

/// A request-level failure (RFC 8620 §3.6.1), sent as a problem document.
#[derive(Debug)]
pub struct RequestError {
    pub status: u16,
    pub kind: &'static str,
    pub detail: String,
}

impl RequestError {
    /// For the HTTP layer, when the body is not JSON at all.
    pub fn not_json(detail: impl Into<String>) -> Self {
        Self {
            status: 400,
            kind: NOT_JSON,
            detail: detail.into(),
        }
    }

    /// For the HTTP layer, when the body is over [`MAX_SIZE_REQUEST`].
    pub fn request_too_large() -> Self {
        Self {
            status: 400,
            kind: LIMIT,
            detail: format!("maxSizeRequest: at most {MAX_SIZE_REQUEST} bytes"),
        }
    }

    /// The RFC 7807 problem document. A `limit` error names the limit, which
    /// is the first word of its detail.
    pub fn to_problem(&self) -> Value {
        let mut problem = json!({
            "type": self.kind,
            "status": self.status,
            "detail": self.detail,
        });
        if self.kind == LIMIT {
            let limit = self.detail.split(':').next().unwrap_or_default();
            problem["limit"] = json!(limit);
        }
        problem
    }
}

fn server_fail(error: MailError) -> RequestError {
    tracing::error!(%error, "jmap blob request failed");
    RequestError {
        status: 500,
        kind: SERVER_FAIL,
        detail: "internal server error".into(),
    }
}

pub(crate) fn check_get_limit(ids: Option<&[String]>) -> Result<(), MethodError> {
    match ids {
        Some(ids) if ids.len() > MAX_OBJECTS_IN_GET => Err(MethodError::new(
            "requestTooLarge",
            format!("at most {MAX_OBJECTS_IN_GET} ids per get"),
        )),
        _ => Ok(()),
    }
}

/// The JMAP Session resource for `account`.
pub async fn session(mail: &Mail, account: &Account) -> Value {
    session_with(mail, None, account).await
}

/// The calendar capability of one account (section 5.1).
fn calendar_capability(may_create: bool) -> Value {
    json!({
        "maxCalendarsPerEvent": 1,
        "minDateTime": "1900-01-01T00:00:00Z",
        "maxDateTime": "2100-01-01T00:00:00Z",
        "maxExpandedQueryDuration": "P366D",
        "maxParticipantsPerEvent": rp_calendar::MAX_ATTENDEES,
        "mayCreateCalendar": may_create,
    })
}

/// The session's `state`: `1-<c>` with calendars, where `c` moves when a
/// calendar is shared with the user or a share ends; with contacts
/// `1-<c>-<a>`, where `a` does the same for address books. Always followed
/// by `-<p>`, where `p` is the fingerprint of the attachment policies the
/// session gives (docs/attachments.md 7), or `x` when they could not be
/// read, so that a session given without them is fetched again once they
/// can be.
async fn session_state(
    mail: &Mail,
    domains: Domains<'_>,
    account: &Account,
    attachments: Option<&AccountAttachments>,
) -> String {
    let policies = attachments.map_or("x", |a| a.state.as_str());
    format!("{}-{policies}", shares_state(mail, domains, account).await)
}

/// The attachment policies of the account's domains, read once for both
/// the capability and the state: one query (docs/attachments.md 7).
async fn account_attachments(mail: &Mail, account: &Account) -> Option<AccountAttachments> {
    mail.account_attachments(account)
        .await
        .inspect_err(|error| {
            tracing::error!(%error, "reading the attachment policies for the session failed");
        })
        .ok()
}

async fn shares_state(mail: &Mail, domains: Domains<'_>, account: &Account) -> String {
    let calendar_shares = || async {
        mail.state(account.id, calendar::KIND_SHARE)
            .await
            .unwrap_or_default()
    };
    match (domains.calendars, domains.contacts) {
        (_, Some(contacts)) => {
            let books =
                address_book::state_of(mail, contacts, account.id, address_book::KIND_SHARE)
                    .await
                    .unwrap_or_default();
            format!("{SESSION_STATE}-{}-{books}", calendar_shares().await)
        }
        (Some(_), None) => format!("{SESSION_STATE}-{}", calendar_shares().await),
        (None, None) => SESSION_STATE.to_owned(),
    }
}

/// The JMAP Session resource, with the calendar capabilities and shared
/// accounts when `calendars` is given.
pub async fn session_with(mail: &Mail, calendars: Option<&Calendars>, account: &Account) -> Value {
    let domains = Domains {
        calendars,
        ..Domains::default()
    };
    session_in(mail, domains, account).await
}

/// The crypto capability of the user's own account (docs/crypto.md 5.1).
async fn crypto_capability(crypto: &dyn CryptoApi, account: &Account) -> Value {
    let policy = match crypto.policy().await {
        Ok(policy) => Some(policy),
        Err(error) => {
            tracing::error!(%error, "reading the crypto policy for the session failed");
            None
        }
    };
    let may = |f: fn(&crypto_api::Policy) -> bool| policy.as_ref().is_some_and(f);
    let wkd_domains = crypto.wkd_domains(account).await.unwrap_or_else(|error| {
        tracing::error!(%error, "reading the WKD domains for the session failed");
        Vec::new()
    });
    json!({
        "openpgp": true,
        "smime": true,
        "mayEscrow": may(|p| p.allow_escrow),
        "mayLookupExternal": may(|p| p.allow_external_lookup),
        "mayUseKeyserver": may(|p| p.allow_external_lookup && p.allow_keyserver),
        "wkdDomains": wkd_domains,
        "maxKeys": crypto_key::MAX_KEYS,
        "maxKeySize": crypto_key::MAX_KEY_SIZE,
        "maxPeerKeys": crypto_key::MAX_PEER_KEYS,
        "maxLookupAddresses": crypto_key::MAX_LOOKUP_ADDRESSES,
    })
}

/// The attachment policies of the account's domains that are enabled,
/// with the list in force (docs/attachments.md 7). A failure to read them
/// gives none, and the state says so: the server enforces them anyway.
fn attachments_capability(attachments: Option<&AccountAttachments>) -> Value {
    let policies: Map<String, Value> = attachments
        .map(|a| &a.policies)
        .into_iter()
        .flatten()
        .map(|(domain, policy)| {
            let value = json!({
                "blockedExtensions": policy.extensions,
                "blockEncrypted": policy.block_encrypted,
            });
            (domain.clone(), value)
        })
        .collect();
    json!({ "policies": policies })
}

/// The contacts capability of one account (section 5.1).
fn contacts_capability(may_create: bool) -> Value {
    json!({ "maxAddressBooksPerCard": 1, "mayCreateAddressBook": may_create })
}

/// The JMAP Session resource with every enabled domain's capabilities
/// (the name package B's callers use).
pub async fn session_for(mail: &Mail, services: Services<'_>, account: &Account) -> Value {
    session_in(mail, services, account).await
}

/// The JMAP Session resource with whatever `domains` are enabled.
pub async fn session_in(mail: &Mail, domains: Domains<'_>, account: &Account) -> Value {
    let id = account.id.to_string();
    let attachments = account_attachments(mail, account).await;
    let mut session = json!({
        "capabilities": {
            CORE: {
                "maxSizeUpload": MAX_SIZE_UPLOAD,
                "maxConcurrentUpload": MAX_CONCURRENT_UPLOAD,
                "maxSizeRequest": MAX_SIZE_REQUEST,
                "maxConcurrentRequests": MAX_CONCURRENT_REQUESTS,
                "maxCallsInRequest": MAX_CALLS_IN_REQUEST,
                "maxObjectsInGet": MAX_OBJECTS_IN_GET,
                "maxObjectsInSet": MAX_OBJECTS_IN_SET,
                // Nothing sorts by a string, so no collation is offered.
                "collationAlgorithms": [],
            },
            MAIL: {},
            SUBMISSION: {},
        },
        "accounts": {
            &id: {
                "name": account.login,
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": {
                    MAIL: {
                        "maxMailboxesPerEmail": null,
                        "maxMailboxDepth": null,
                        "maxSizeMailboxName": rp_mail::MAX_MAILBOX_NAME,
                        "maxSizeAttachmentsPerEmail": MAX_SIZE_UPLOAD,
                        "emailQuerySortOptions": ["receivedAt"],
                        "mayCreateTopLevelMailbox": true,
                    },
                    // Sending is immediate: nothing waits to be undone.
                    SUBMISSION: {
                        "maxDelayedSend": 0,
                        "submissionExtensions": {},
                    },
                },
            },
        },
        "primaryAccounts": { CORE: &id, MAIL: &id, SUBMISSION: &id },
        "username": account.login,
        "apiUrl": "/jmap/api",
        "downloadUrl": "/jmap/download/{accountId}/{blobId}/{name}?type={type}",
        "uploadUrl": "/jmap/upload/{accountId}/",
        "eventSourceUrl": "/jmap/eventsource?types={types}&closeafter={closeafter}&ping={ping}",
        "state": session_state(mail, domains, account, attachments.as_ref()).await,
    });
    if let Some(crypto) = domains.crypto {
        session["capabilities"][RUSTPOST_CRYPTO] = json!({});
        session["accounts"][&id]["accountCapabilities"][RUSTPOST_CRYPTO] =
            crypto_capability(crypto, account).await;
        session["primaryAccounts"][RUSTPOST_CRYPTO] = json!(&id);
    }
    add_sieve_capabilities(mail, account, &mut session).await;
    session["capabilities"][RUSTPOST_NOTES] = json!({});
    session["accounts"][&id]["accountCapabilities"][RUSTPOST_NOTES] = json!({
        "kinds": rp_mail::note::NOTE_KINDS.iter().map(|(kind, _)| *kind).collect::<Vec<_>>(),
    });
    session["primaryAccounts"][RUSTPOST_NOTES] = json!(&id);
    session["capabilities"][RUSTPOST_ATTACHMENTS] = json!({});
    session["accounts"][&id]["accountCapabilities"][RUSTPOST_ATTACHMENTS] =
        attachments_capability(attachments.as_ref());
    session["primaryAccounts"][RUSTPOST_ATTACHMENTS] = json!(&id);
    // RFC 9425 2: an empty object in both places.
    session["capabilities"][QUOTA] = json!({});
    session["accounts"][&id]["accountCapabilities"][QUOTA] = json!({});
    session["primaryAccounts"][QUOTA] = json!(&id);
    if domains.calendars.is_none() && domains.contacts.is_none() {
        return session;
    }
    session["capabilities"][PRINCIPALS] = json!({});
    session["primaryAccounts"][PRINCIPALS] = json!(&id);
    session["accounts"][&id]["accountCapabilities"][PRINCIPALS] =
        json!({ "currentUserPrincipalId": ids::principal(account.id) });
    // Every user who shares a calendar or an address book with this one.
    struct Sharer {
        account: Account,
        calendars: bool,
        books: bool,
        read_only: bool,
    }
    let mut sharers: Vec<Sharer> = Vec::new();
    if let Some(calendars) = domains.calendars {
        session["capabilities"][CALENDARS] = json!({});
        session["capabilities"][RUSTPOST_CALENDARS] = json!({});
        let own = &mut session["accounts"][&id]["accountCapabilities"];
        own[CALENDARS] = calendar_capability(true);
        own[RUSTPOST_CALENDARS] = json!({
            "maxFreeBusyDuration": "P62D",
            "maxFreeBusyAddresses": 50,
            "davUrl": "/dav/",
        });
        for capability in [CALENDARS, RUSTPOST_CALENDARS] {
            session["primaryAccounts"][capability] = json!(&id);
        }
        let actor = rp_calendar::Actor { account };
        for sharer in calendars.sharers(&actor).await.unwrap_or_default() {
            let views = calendars
                .calendars_of(&actor, sharer.id)
                .await
                .unwrap_or_default();
            let read_only = views.iter().all(|v| v.access == rp_calendar::Access::Read);
            sharers.push(Sharer {
                account: sharer,
                calendars: true,
                books: false,
                read_only,
            });
        }
    }
    if let Some(contacts) = domains.contacts {
        session["capabilities"][CONTACTS] = json!({});
        session["capabilities"][RUSTPOST_CONTACTS] = json!({});
        let directory = ids::directory_account(account.org_id);
        let own = &mut session["accounts"][&id]["accountCapabilities"];
        own[CONTACTS] = contacts_capability(true);
        own[RUSTPOST_CONTACTS] = json!({
            "directoryAccountId": &directory,
            "maxPhotoSize": jscontact::MAX_PHOTO,
            "maxImportSize": rp_contacts::MAX_IMPORT_SIZE,
            "maxImportCards": rp_contacts::MAX_IMPORT_CARDS,
            "maxSuggestions": recipient::MAX_SUGGESTIONS,
            "maxKeyAddresses": rp_contacts::MAX_KEY_ADDRESSES,
            "davUrl": "/dav/",
        });
        for capability in [CONTACTS, RUSTPOST_CONTACTS] {
            session["primaryAccounts"][capability] = json!(&id);
        }
        let actor = rp_contacts::Actor { account };
        for sharer in contacts.sharers(&actor).await.unwrap_or_default() {
            let books = contacts
                .books_of(&actor, sharer.id)
                .await
                .unwrap_or_default();
            let read_only = books.iter().all(|b| b.access == rp_contacts::Access::Read);
            match sharers.iter_mut().find(|s| s.account.id == sharer.id) {
                Some(known) => {
                    known.books = true;
                    known.read_only &= read_only;
                }
                None => sharers.push(Sharer {
                    account: sharer,
                    calendars: false,
                    books: true,
                    read_only,
                }),
            }
        }
        session["accounts"][&directory] = json!({
            "name": "Directory",
            "isPersonal": false,
            "isReadOnly": true,
            "accountCapabilities": { CONTACTS: contacts_capability(false) },
        });
    }
    for sharer in sharers {
        let mut capabilities = serde_json::Map::new();
        if sharer.calendars {
            capabilities.insert(CALENDARS.into(), calendar_capability(false));
        }
        if sharer.books {
            capabilities.insert(CONTACTS.into(), contacts_capability(false));
        }
        capabilities.insert(
            PRINCIPALS_OWNER.into(),
            json!({
                "accountIdForPrincipal": sharer.account.id.to_string(),
                "principalId": ids::principal(sharer.account.id),
            }),
        );
        session["accounts"][sharer.account.id.to_string()] = json!({
            "name": sharer.account.login,
            "isPersonal": false,
            "isReadOnly": sharer.read_only,
            "accountCapabilities": capabilities,
        });
    }
    session
}

/// The filter capabilities (docs/sieve.md section 5.1): always on the
/// server, on the account only as far as its policy allows.
async fn add_sieve_capabilities(mail: &Mail, account: &Account, session: &mut Value) {
    session["capabilities"][VACATION_RESPONSE] = json!({});
    session["capabilities"][SIEVE] = json!({ "implementation": "RustPost" });
    session["capabilities"][RUSTPOST_SIEVE] = json!({});
    let policy = match mail.filter_policy(account).await {
        Ok(policy) => policy,
        Err(error) => {
            tracing::error!(%error, "reading the filter policy for the session failed");
            return;
        }
    };
    let id = account.id.to_string();
    let mut granted = Vec::new();
    let own = &mut session["accounts"][&id]["accountCapabilities"];
    if policy.enabled {
        own[SIEVE] = json!({
            "maxSizeScriptName": sieve::MAX_NAME_OCTETS,
            "maxSizeScript": policy.max_script_bytes,
            "maxNumberScripts": policy.max_scripts,
            "maxNumberRedirects": policy.redirects_per_message(),
            "sieveExtensions": policy.extensions.names(),
            "notificationMethods": null,
            "externalLists": null,
        });
        granted.push(SIEVE);
    }
    if policy.vacation {
        own[VACATION_RESPONSE] = json!({});
        granted.push(VACATION_RESPONSE);
    }
    if !granted.is_empty() {
        let suspension = policy.suspended.as_ref();
        own[RUSTPOST_SIEVE] = json!({
            "redirect": policy.redirect.as_str(),
            "maxRedirectsPerDay": policy.max_redirects_per_day,
            "suspended": suspension.is_some(),
            "suspendReason": suspension.and_then(|s| s.reason.clone()),
            "minReplyIntervalDays": rp_mail::sieve::MIN_REPLY_INTERVAL_DAYS,
            "maxReplyIntervalDays": rp_mail::sieve::MAX_REPLY_INTERVAL_DAYS,
            "maxRunMessages": rp_mail::sieve::MAX_RUN_MESSAGES,
        });
        granted.push(RUSTPOST_SIEVE);
    }
    for capability in granted {
        session["primaryAccounts"][capability] = json!(&id);
    }
}

/// Handles one JMAP API request body.
pub async fn api(mail: &Mail, account: &Account, request: Value) -> Result<Value, RequestError> {
    api_with(mail, None, account, request).await
}

/// Handles one JMAP API request body, with the calendar methods when
/// `calendars` is given.
pub async fn api_with(
    mail: &Mail,
    calendars: Option<&Calendars>,
    account: &Account,
    request: Value,
) -> Result<Value, RequestError> {
    let domains = Domains {
        calendars,
        ..Domains::default()
    };
    api_in(mail, domains, account, request).await
}

/// Handles one JMAP API request body (the name package B's callers use).
pub async fn api_for(
    mail: &Mail,
    services: Services<'_>,
    account: &Account,
    request: Value,
) -> Result<Value, RequestError> {
    api_in(mail, services, account, request).await
}

/// Handles one JMAP API request body with whatever `domains` are enabled.
pub async fn api_in(
    mail: &Mail,
    domains: Domains<'_>,
    account: &Account,
    request: Value,
) -> Result<Value, RequestError> {
    let calendars = domains.calendars;
    let request = Request::parse(request)?;
    let book_sharers = match domains.contacts {
        Some(contacts) => contacts
            .sharers(&rp_contacts::Actor { account })
            .await
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let shared = match calendars {
        Some(calendars) => calendars
            .sharers(&rp_calendar::Actor { account })
            .await
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let echo_created = request.created_ids.is_some();
    let created = match request.created_ids {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    };
    let ctx = Ctx {
        mail,
        origin: domains.origin,
        using: request.using,
        account,
        calendars,
        crypto: domains.crypto,
        shared,
        contacts: domains.contacts,
        book_sharers,
        created: std::sync::Mutex::new(created),
    };
    let using = request.using;
    let mut responses: Vec<Value> = Vec::with_capacity(request.calls.len());
    for call in request.calls {
        let answers = match resolve_references(call.args, &responses) {
            Ok(args) => dispatch(&ctx, using, &call.name, args).await,
            Err(error) => vec![(call.name.clone(), Err(error))],
        };
        for (name, result) in answers {
            responses.push(match result {
                Ok(arguments) => json!([name, arguments, call.id]),
                Err(error) => json!(["error", error.to_value(), call.id]),
            });
        }
    }
    let mut response = json!({
        "methodResponses": responses,
        "sessionState": session_state(
            mail,
            domains,
            account,
            account_attachments(mail, account).await.as_ref(),
        )
        .await,
    });
    // RFC 8620 §3.4: only when the request sent the map, which then also
    // holds whatever this request created.
    if echo_created {
        let created = ctx.created.into_inner().unwrap_or_default();
        response["createdIds"] = Value::Object(created);
    }
    Ok(response)
}

fn unknown_method(name: &str) -> MethodError {
    MethodError::new("unknownMethod", format!("{name} is not supported"))
}

/// Answers one method call. Most answer once; `EmailSubmission/set` may
/// add the implicit `Email/set` of RFC 8621 §7.5, under the same call id.
async fn dispatch(
    ctx: &Ctx<'_>,
    using: Using,
    name: &str,
    mut args: Args,
) -> Vec<(String, MethodResult)> {
    let one = |result: MethodResult| vec![(name.to_owned(), result)];
    if name == "Core/echo" {
        return one(if using.core {
            Ok(Value::Object(args))
        } else {
            Err(unknown_method(name))
        });
    }
    // Without its capability in `using`, a method does not exist for this
    // request (RFC 8620 §3.6.2).
    if name.starts_with("Identity/") || name.starts_with("EmailSubmission/") {
        if !using.submission {
            return one(Err(unknown_method(name)));
        }
        return match name {
            "Identity/get" => one(identity::get(ctx, &args).await),
            "Identity/set" => one(identity::set(ctx, &args).await),
            "EmailSubmission/get" => one(submission::get(ctx, &args).await),
            "EmailSubmission/set" => match submission::set(ctx, &args).await {
                Ok((response, Some(email_set))) => vec![
                    (name.to_owned(), Ok(response)),
                    ("Email/set".to_owned(), email::set(ctx, &email_set).await),
                ],
                Ok((response, None)) => one(Ok(response)),
                Err(error) => one(Err(error)),
            },
            "Identity/changes" | "EmailSubmission/changes" => one(cannot_calculate(ctx, &args)),
            _ => one(Err(unknown_method(name))),
        };
    }
    if let Some(answer) = dispatch_calendar(ctx, using, name, &args).await {
        return one(answer);
    }
    if let Some(answer) = dispatch_crypto(ctx, using, name, &args).await {
        return one(answer);
    }
    if let Some(answer) = dispatch_contacts(ctx, using, name, &args).await {
        return one(answer);
    }
    if let Some(answer) = dispatch_sieve(ctx, using, name, &args).await {
        return one(answer);
    }
    // Before the mail check: without mail in `using` the methods exist and
    // answer no Quota object (RFC 9425 4, docs/quota.md 4).
    if name.starts_with("Quota/") {
        if !using.quota {
            return one(Err(unknown_method(name)));
        }
        return one(match name {
            "Quota/get" => quota::get(ctx, &args).await,
            "Quota/changes" => quota::changes(ctx, &args).await,
            "Quota/query" => quota::query(ctx, &args).await,
            "Quota/queryChanges" => cannot_calculate(ctx, &args),
            _ => Err(unknown_method(name)),
        });
    }
    if !using.mail {
        return one(Err(unknown_method(name)));
    }
    if name.starts_with("Note/") {
        if !using.notes {
            return one(Err(unknown_method(name)));
        }
        return one(match name {
            "Note/get" => note::get(ctx, &args).await,
            "Note/query" => note::query(ctx, &args).await,
            _ => Err(unknown_method(name)),
        });
    }
    let args = &mut args;
    one(match name {
        "Mailbox/get" => mailbox::get(ctx, args).await,
        "Mailbox/set" => mailbox::set(ctx, args).await,
        "Thread/get" => mailbox::thread_get(ctx, args).await,
        "Email/get" => email::get(ctx, args).await,
        "Email/query" => email::query(ctx, args).await,
        "Email/import" => import::import(ctx, args).await,
        "Email/set" => {
            compose::resolve_set_references(ctx, args);
            email::set(ctx, args).await
        }
        "Mailbox/changes" => changes::mailbox_changes(ctx, args).await,
        "Email/changes" => changes::email_changes(ctx, args).await,
        "Email/queryChanges" => cannot_calculate(ctx, args),
        _ => Err(unknown_method(name)),
    })
}

/// The calendar methods (docs/calendar.md section 5), or `None` for any
/// other method.
async fn dispatch_calendar(
    ctx: &Ctx<'_>,
    using: Using,
    name: &str,
    args: &Args,
) -> Option<MethodResult> {
    let (needed, family) = match name.split('/').next().unwrap_or("") {
        "Calendar" | "CalendarEvent" | "ParticipantIdentity" | "CalendarEventNotification" => {
            (using.calendars, true)
        }
        "Principal" => {
            let enabled = ctx.calendars.is_some() || ctx.contacts.is_some();
            if !using.principals || !enabled {
                return Some(Err(unknown_method(name)));
            }
            return Some(match name {
                "Principal/get" => principal::get(ctx, args).await,
                "Principal/query" => principal::query(ctx, args).await,
                _ => Err(unknown_method(name)),
            });
        }
        "FreeBusy" | "CalendarInvite" => (using.rustpost_calendars, true),
        _ => (false, false),
    };
    if !family {
        return None;
    }
    if !needed || ctx.calendars.is_none() {
        return Some(Err(unknown_method(name)));
    }
    Some(match name {
        "Calendar/get" => calendar::get(ctx, args).await,
        "Calendar/set" => calendar::set(ctx, args).await,
        "CalendarEvent/get" => calendar_event::get(ctx, args).await,
        "CalendarEvent/query" => calendar_event::query(ctx, args).await,
        "CalendarEvent/set" => calendar_event::set(ctx, args).await,
        "Calendar/changes" | "CalendarEvent/changes" | "CalendarEvent/queryChanges" => {
            ctx.calendar_account(args).and_then(|_| {
                Err(MethodError::new(
                    "cannotCalculateChanges",
                    "changes are not tracked in v1: refetch and compare states",
                ))
            })
        }
        "ParticipantIdentity/get" => participant_identity::get(ctx, args).await,
        "ParticipantIdentity/set" => participant_identity::set(ctx, args).await,
        "FreeBusy/get" => freebusy::get(ctx, args).await,
        "CalendarInvite/get" => invite::get(ctx, args).await,
        "CalendarInvite/act" => invite::act(ctx, args).await,
        _ => Err(unknown_method(name)),
    })
}

/// The crypto methods (docs/crypto.md section 5), or `None` for any other
/// method.
async fn dispatch_crypto(
    ctx: &Ctx<'_>,
    using: Using,
    name: &str,
    args: &Args,
) -> Option<MethodResult> {
    let family = matches!(
        name.split('/').next().unwrap_or(""),
        "CryptoKey" | "PeerKey" | "KeyLookup" | "CryptoSettings" | "CryptoPki" | "CryptoTrust"
    );
    if !family {
        return None;
    }
    if !using.crypto || ctx.crypto.is_none() {
        return Some(Err(unknown_method(name)));
    }
    Some(match name {
        "CryptoKey/get" => crypto_key::get(ctx, args).await,
        "CryptoKey/set" => crypto_key::set(ctx, args).await,
        "PeerKey/get" => peer_key::get(ctx, args).await,
        "PeerKey/query" => peer_key::query(ctx, args).await,
        "PeerKey/set" => peer_key::set(ctx, args).await,
        "KeyLookup/get" => key_lookup::get(ctx, args).await,
        "CryptoSettings/get" => crypto_settings::get(ctx, args).await,
        "CryptoSettings/set" => crypto_settings::set(ctx, args).await,
        "CryptoPki/fetch" => pki::fetch(ctx, args).await,
        "CryptoTrust/get" => crypto_trust::get(ctx, args).await,
        "CryptoKey/changes"
        | "PeerKey/changes"
        | "PeerKey/queryChanges"
        | "CryptoSettings/changes" => cannot_calculate(ctx, args),
        _ => Err(unknown_method(name)),
    })
}

/// The contacts methods (docs/contacts.md section 5), or `None` for any
/// other method.
async fn dispatch_contacts(
    ctx: &Ctx<'_>,
    using: Using,
    name: &str,
    args: &Args,
) -> Option<MethodResult> {
    let rustpost = matches!(
        name,
        "Recipient/suggest"
            | "Recipient/forget"
            | "ContactGroup/expand"
            | "ContactCard/import"
            | "ContactIndex/get"
            | "ContactKey/get"
    );
    let family = matches!(
        name.split('/').next().unwrap_or(""),
        "AddressBook"
            | "ContactCard"
            | "Recipient"
            | "ContactGroup"
            | "ContactIndex"
            | "ContactKey"
    );
    if !family {
        return None;
    }
    let needed = if rustpost {
        using.rustpost_contacts
    } else {
        using.contacts
    };
    if !needed || ctx.contacts.is_none() {
        return Some(Err(unknown_method(name)));
    }
    Some(match name {
        "AddressBook/get" => address_book::get(ctx, args).await,
        "AddressBook/set" => address_book::set(ctx, args).await,
        "ContactCard/get" => contact_card::get(ctx, args).await,
        "ContactCard/query" => contact_card::query(ctx, args).await,
        "ContactCard/set" => contact_card::set(ctx, args).await,
        "AddressBook/changes" | "ContactCard/changes" | "ContactCard/queryChanges" => {
            ctx.contacts_account(args, true).and_then(|_| {
                Err(MethodError::new(
                    "cannotCalculateChanges",
                    "changes are not tracked in v1: refetch and compare states",
                ))
            })
        }
        "Recipient/suggest" => recipient::suggest(ctx, args).await,
        "Recipient/forget" => recipient::forget(ctx, args).await,
        "ContactGroup/expand" => contact_group::expand(ctx, args).await,
        "ContactCard/import" => contact_import::import(ctx, args).await,
        "ContactIndex/get" => contact_index::get(ctx, args).await,
        "ContactKey/get" => contact_key::get(ctx, args).await,
        _ => Err(unknown_method(name)),
    })
}

/// The filter methods (docs/sieve.md section 5), or `None` for any other
/// method.
async fn dispatch_sieve(
    ctx: &Ctx<'_>,
    using: Using,
    name: &str,
    args: &Args,
) -> Option<MethodResult> {
    let needed = match name.split('/').next().unwrap_or("") {
        "SieveScript" => using.sieve,
        "VacationResponse" => using.vacation,
        "SieveRun" => using.rustpost_sieve,
        _ => return None,
    };
    if !needed {
        return Some(Err(unknown_method(name)));
    }
    Some(match name {
        "SieveScript/get" => sieve::get(ctx, args).await,
        "SieveScript/query" => sieve::query(ctx, args).await,
        "SieveScript/set" => sieve::set(ctx, args).await,
        "SieveScript/validate" => sieve::validate(ctx, args).await,
        "VacationResponse/get" => vacation::get(ctx, args).await,
        "VacationResponse/set" => vacation::set(ctx, args).await,
        "SieveRun/get" => sieve_run::get(ctx, args).await,
        "SieveRun/set" => sieve_run::set(ctx, args).await,
        "SieveScript/changes"
        | "SieveScript/queryChanges"
        | "VacationResponse/changes"
        | "SieveRun/changes" => cannot_calculate(ctx, args),
        _ => Err(unknown_method(name)),
    })
}

fn cannot_calculate(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    Err(MethodError::new(
        "cannotCalculateChanges",
        "query changes are not tracked: run the query again",
    ))
}

/// Returns a blob of `account`, or `None` if it does not exist there.
pub async fn download(
    mail: &Mail,
    account: &Account,
    blob_id: &str,
) -> Result<Option<Download>, RequestError> {
    blob(mail, account, blob_id).await.map_err(server_fail)
}

/// Returns a blob named by the download URL's `account_id` and `blob_id`
/// for the signed-in `account`: its own blobs, and the contacts blobs of
/// shared and directory accounts (docs/contacts.md section 5.8). `None` is
/// not found, which is also the answer for accounts the user cannot see.
pub async fn download_in(
    mail: &Mail,
    domains: Domains<'_>,
    account: &Account,
    account_id: &str,
    blob_id: &str,
) -> Result<Option<Download>, RequestError> {
    if let Some(contacts) = domains.contacts
        && let Some(contact_blob) = ids::parse_contact_blob(blob_id)
    {
        return contact_card::download(mail, contacts, account, account_id, contact_blob)
            .await
            .map_err(|error| {
                tracing::error!(%error, "jmap contacts download failed");
                RequestError {
                    status: 500,
                    kind: SERVER_FAIL,
                    detail: "internal server error".into(),
                }
            });
    }
    if account_id != account.id.to_string() {
        return Ok(None);
    }
    download(mail, account, blob_id).await
}

/// Whether `account` may upload into `account_id`: its own, or a shared
/// account with an address book it may write (section 5.8). Uploads are
/// always recorded for the user who sent them.
pub async fn may_upload(domains: Domains<'_>, account: &Account, account_id: &str) -> bool {
    if account_id == account.id.to_string() {
        return true;
    }
    let Some(contacts) = domains.contacts else {
        return false;
    };
    let Ok(owner) = account_id.parse::<rp_core::AccountId>() else {
        return false;
    };
    contacts
        .books_of(&rp_contacts::Actor { account }, owner)
        .await
        .map(|books| books.iter().any(|b| b.access.can_write()))
        .unwrap_or(false)
}

/// [`upload`], answering with the account the client uploaded into.
pub async fn upload_in(
    mail: &Mail,
    account: &Account,
    account_id: &str,
    hash: BlobHash,
    content_type: &str,
    size: u64,
) -> Result<Value, RequestError> {
    let mut answer = upload(mail, account, hash, content_type, size).await?;
    answer["accountId"] = json!(account_id);
    Ok(answer)
}

/// Records bytes the HTTP layer streamed into
/// [`Mail::upload_writer`] as an upload, and answers RFC 8620 §6.1.
pub async fn upload(
    mail: &Mail,
    account: &Account,
    hash: BlobHash,
    content_type: &str,
    size: u64,
) -> Result<Value, RequestError> {
    let upload = mail
        .record_upload(account, hash, content_type, size)
        .await
        .map_err(server_fail)?;
    Ok(json!({
        "accountId": account.id.to_string(),
        "blobId": ids::upload_blob(&upload.blob_hash),
        "type": upload.media_type,
        "size": upload.size,
    }))
}

/// Any blob id this crate hands out: an upload, a whole message or one of
/// its body parts.
pub(crate) async fn blob(
    mail: &Mail,
    account: &Account,
    blob_id: &str,
) -> Result<Option<Download>, MailError> {
    if let Some((script, modseq)) = ids::parse_script_blob(blob_id) {
        // Only the content a script has now: a changed script has a new id.
        let script = match mail.script(account, script).await {
            Ok(script) => script,
            Err(error) if error.is_not_found() => return Ok(None),
            Err(error) => return Err(error),
        };
        return Ok((script.meta.modseq == modseq).then(|| Download {
            bytes: script.content.into_bytes(),
            content_type: "application/sieve".into(),
        }));
    }
    if let Some(hash) = ids::parse_upload_blob(blob_id) {
        let Some(upload) = mail.upload(account.id, &hash).await? else {
            return Ok(None);
        };
        return Ok(Some(Download {
            bytes: mail.upload_bytes(account, &upload).await?,
            content_type: upload.media_type,
        }));
    }
    let Some((email, path)) = ids::parse_blob(blob_id) else {
        return Ok(None);
    };
    let Some(record) = mail.email(account.id, email).await? else {
        return Ok(None);
    };
    let raw = mail.email_raw(account.org_id, &record).await?;
    if path.is_empty() {
        return Ok(Some(Download {
            bytes: raw,
            content_type: "message/rfc822".into(),
        }));
    }
    let meta = mail.email_meta(account.id, email).await?;
    let Some(node) = meta.part(&path).filter(|node| !node.is_multipart()) else {
        return Ok(None);
    };
    let media = format!("{}/{}", node.media_type, node.media_subtype);
    // Both come from the message and end up in a header, so anything that
    // is not a plain token is dropped.
    let mut content_type = if is_token(&node.media_type) && is_token(&node.media_subtype) {
        media
    } else {
        "application/octet-stream".to_owned()
    };
    if node.is_text() {
        // The bytes keep their charset; say which, or browsers guess.
        let charset = rp_mime::charset(node)
            .filter(|c| is_token(c))
            .unwrap_or("us-ascii");
        content_type.push_str("; charset=");
        content_type.push_str(charset);
    }
    Ok(Some(Download {
        bytes: rp_mime::part_bytes(&raw, node),
        content_type,
    }))
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
}

#[cfg(test)]
mod calendar_tests;
#[cfg(test)]
mod compose_tests;
#[cfg(test)]
mod contacts_tests;
#[cfg(test)]
mod crypto_double;
#[cfg(test)]
mod crypto_real_tests;
#[cfg(test)]
mod crypto_tests;
#[cfg(test)]
mod import_tests;
#[cfg(test)]
mod quota_tests;
#[cfg(test)]
mod sieve_tests;
#[cfg(test)]
mod tests;
