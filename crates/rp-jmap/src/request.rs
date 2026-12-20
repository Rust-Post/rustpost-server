//! Request envelope, method errors, argument helpers and result references
//! (RFC 8620 §3).

use crate::{
    CALENDARS, CONTACTS, CORE, MAIL, MAX_CALLS_IN_REQUEST, PRINCIPALS, QUOTA, RUSTPOST_CALENDARS,
    RUSTPOST_CONTACTS, RUSTPOST_CRYPTO, RUSTPOST_NOTES, RUSTPOST_SIEVE, RequestError, SIEVE,
    SUBMISSION, VACATION_RESPONSE,
};
use rp_mail::{Account, Mail, MailError};
use serde_json::{Map, Value, json};

pub(crate) type Args = Map<String, Value>;

pub(crate) struct Call {
    pub name: String,
    pub args: Args,
    pub id: String,
}

/// The capabilities the request declared in `using`.
#[derive(Clone, Copy)]
pub(crate) struct Using {
    pub core: bool,
    pub mail: bool,
    pub submission: bool,
    pub calendars: bool,
    pub principals: bool,
    pub rustpost_calendars: bool,
    pub contacts: bool,
    pub rustpost_contacts: bool,
    /// docs/crypto.md section 5.
    pub crypto: bool,
    /// docs/sieve.md section 5.1.
    pub sieve: bool,
    pub vacation: bool,
    pub rustpost_sieve: bool,
    /// docs/virtual-folders.md 7; with `mail`.
    pub notes: bool,
    /// RFC 9425 (docs/quota.md 4).
    pub quota: bool,
}

pub(crate) struct Request {
    pub using: Using,
    pub calls: Vec<Call>,
    pub created_ids: Option<Value>,
}

fn not_request(detail: &str) -> RequestError {
    RequestError {
        status: 400,
        kind: crate::NOT_REQUEST,
        detail: detail.into(),
    }
}

impl Request {
    pub fn parse(value: Value) -> Result<Self, RequestError> {
        let Value::Object(mut request) = value else {
            return Err(not_request("the request must be a JSON object"));
        };
        let Some(Value::Array(using)) = request.remove("using") else {
            return Err(not_request("using must be an array of capabilities"));
        };
        let (mut using_core, mut using_mail, mut using_submission) = (false, false, false);
        let (mut calendars, mut principals, mut rustpost) = (false, false, false);
        let (mut contacts, mut rustpost_contacts) = (false, false);
        let mut crypto = false;
        let (mut sieve, mut vacation, mut rustpost_sieve) = (false, false, false);
        let (mut notes, mut quota) = (false, false);
        for capability in using {
            match capability.as_str() {
                Some(CORE) => using_core = true,
                Some(MAIL) => using_mail = true,
                Some(SUBMISSION) => using_submission = true,
                Some(CALENDARS) => calendars = true,
                Some(PRINCIPALS) => principals = true,
                Some(RUSTPOST_CALENDARS) => rustpost = true,
                Some(CONTACTS) => contacts = true,
                Some(RUSTPOST_CONTACTS) => rustpost_contacts = true,
                Some(RUSTPOST_CRYPTO) => crypto = true,
                Some(SIEVE) => sieve = true,
                Some(VACATION_RESPONSE) => vacation = true,
                Some(RUSTPOST_SIEVE) => rustpost_sieve = true,
                Some(RUSTPOST_NOTES) => notes = true,
                // A hint in the session; no method uses it.
                Some(crate::RUSTPOST_ATTACHMENTS) => {}
                Some(QUOTA) => quota = true,
                Some(other) => {
                    return Err(RequestError {
                        status: 400,
                        kind: crate::UNKNOWN_CAPABILITY,
                        detail: format!("unknown capability {other}"),
                    });
                }
                None => return Err(not_request("using must be an array of strings")),
            }
        }

        let Some(Value::Array(raw_calls)) = request.remove("methodCalls") else {
            return Err(not_request("methodCalls must be an array"));
        };
        if raw_calls.len() > MAX_CALLS_IN_REQUEST {
            return Err(RequestError {
                status: 400,
                kind: crate::LIMIT,
                detail: format!(
                    "maxCallsInRequest: at most {MAX_CALLS_IN_REQUEST} method calls per request"
                ),
            });
        }
        let mut calls = Vec::with_capacity(raw_calls.len());
        for call in raw_calls {
            let Value::Array(parts) = call else {
                return Err(not_request("each method call must be an array"));
            };
            let Ok::<[Value; 3], _>([Value::String(name), Value::Object(args), Value::String(id)]) =
                parts.try_into()
            else {
                return Err(not_request(
                    "each method call must be [name, arguments, call id]",
                ));
            };
            calls.push(Call { name, args, id });
        }

        let created_ids = match request.remove("createdIds") {
            None | Some(Value::Null) => None,
            Some(Value::Object(ids)) if ids.values().all(Value::is_string) => {
                Some(Value::Object(ids))
            }
            Some(_) => return Err(not_request("createdIds must map ids to ids")),
        };
        Ok(Self {
            using: Using {
                core: using_core,
                mail: using_mail,
                submission: using_submission,
                calendars,
                principals,
                rustpost_calendars: rustpost,
                contacts,
                rustpost_contacts,
                crypto,
                sieve,
                vacation,
                rustpost_sieve,
                notes: notes && using_mail,
                quota,
            },
            calls,
            created_ids,
        })
    }
}

/// A method-level error, answered as `["error", {...}, callId]`.
#[derive(Debug)]
pub(crate) struct MethodError {
    pub kind: &'static str,
    pub description: String,
}

impl MethodError {
    pub fn new(kind: &'static str, description: impl Into<String>) -> Self {
        Self {
            kind,
            description: description.into(),
        }
    }

    pub fn invalid(description: impl Into<String>) -> Self {
        Self::new("invalidArguments", description)
    }

    pub fn to_value(&self) -> Value {
        json!({ "type": self.kind, "description": self.description })
    }
}

impl From<MailError> for MethodError {
    /// The details stay in the log: they can name files and tables.
    fn from(error: MailError) -> Self {
        tracing::error!(%error, "jmap method failed");
        Self::new("serverFail", "internal server error")
    }
}

pub(crate) type MethodResult = Result<Value, MethodError>;

/// What every method needs: the store and the authenticated account.
pub(crate) struct Ctx<'a> {
    pub mail: &'a Mail,
    /// Who sent the request (only a user's client teaches the spam
    /// classifiers).
    pub origin: crate::Origin,
    /// What the request declared, for properties that depend on it.
    pub using: Using,
    pub account: &'a Account,
    /// The calendar domain, when calendars are enabled.
    pub calendars: Option<&'a rp_calendar::Calendars>,
    /// The crypto domain, when encryption is enabled.
    pub crypto: Option<&'a dyn crate::CryptoApi>,
    /// Accounts that share calendars with this user: they answer only the
    /// calendar methods (docs/calendar.md section 5.1).
    pub shared: Vec<Account>,
    /// The contacts domain, when contacts are enabled.
    pub contacts: Option<&'a rp_contacts::Contacts>,
    /// Accounts that share address books with this user: they answer only
    /// the contacts methods (docs/contacts.md section 5.1).
    pub book_sharers: Vec<Account>,
    /// Creation id to the id of what it created, for `#creationId`
    /// references (RFC 8620 §5.3). Never locked across an await.
    pub created: std::sync::Mutex<Map<String, Value>>,
}

impl Ctx<'_> {
    pub fn record_created(&self, creation_id: &str, id: &str) {
        if let Ok(mut created) = self.created.lock() {
            created.insert(creation_id.to_owned(), json!(id));
        }
    }

    /// An id argument: `#x` is whatever creation id `x` created in this
    /// request, `None` if it created nothing; other ids pass as they are.
    pub fn resolve_id(&self, id: &str) -> Option<String> {
        let Some(creation_id) = id.strip_prefix('#') else {
            return Some(id.to_owned());
        };
        let created = self.created.lock().ok()?;
        created.get(creation_id)?.as_str().map(str::to_owned)
    }

    /// One personal account per user: any other id is not found, whether or
    /// not it exists, so ids of other users reveal nothing.
    pub fn check_account(&self, args: &Args) -> Result<(), MethodError> {
        match args.get("accountId") {
            Some(Value::String(id)) if *id == self.account.id.to_string() => Ok(()),
            Some(Value::String(id)) if self.is_shared_account(id) => Err(MethodError::new(
                "accountNotSupportedByMethod",
                "this account only answers calendar and contacts methods",
            )),
            Some(Value::String(_)) => Err(MethodError::new(
                "accountNotFound",
                "no such account for this user",
            )),
            _ => Err(MethodError::invalid("accountId is required")),
        }
    }
}

impl Ctx<'_> {
    /// A shared or directory account this user may name.
    fn is_shared_account(&self, id: &str) -> bool {
        self.shared.iter().any(|a| a.id.to_string() == id)
            || self.book_sharers.iter().any(|a| a.id.to_string() == id)
            || (self.contacts.is_some()
                && crate::ids::parse_directory_account(id) == Some(self.account.org_id))
    }

    /// The account a calendar method works on: the user's own or one that
    /// shares calendars with them.
    pub fn calendar_account(&self, args: &Args) -> Result<&Account, MethodError> {
        match args.get("accountId") {
            Some(Value::String(id)) if *id == self.account.id.to_string() => Ok(self.account),
            Some(Value::String(id)) => match self.shared.iter().find(|a| a.id.to_string() == *id) {
                Some(account) => Ok(account),
                None if self.is_shared_account(id) => Err(MethodError::new(
                    "accountNotSupportedByMethod",
                    "this account does not share calendars",
                )),
                None => Err(MethodError::new(
                    "accountNotFound",
                    "no such account for this user",
                )),
            },
            _ => Err(MethodError::invalid("accountId is required")),
        }
    }

    /// The account a contacts method works on: the user's own, one that
    /// shares address books with them, or (when `directory`) the
    /// organization's directory account.
    pub fn contacts_account(
        &self,
        args: &Args,
        directory: bool,
    ) -> Result<ContactsAccount<'_>, MethodError> {
        let Some(Value::String(id)) = args.get("accountId") else {
            return Err(MethodError::invalid("accountId is required"));
        };
        if *id == self.account.id.to_string() {
            return Ok(ContactsAccount::Own(self.account));
        }
        if let Some(account) = self.book_sharers.iter().find(|a| a.id.to_string() == *id) {
            return Ok(ContactsAccount::Shared(account));
        }
        let unsupported = || {
            MethodError::new(
                "accountNotSupportedByMethod",
                "this account does not answer this method",
            )
        };
        if let Some(org) = crate::ids::parse_directory_account(id)
            && org == self.account.org_id
        {
            return if directory {
                Ok(ContactsAccount::Directory(org))
            } else {
                Err(unsupported())
            };
        }
        if self.shared.iter().any(|a| a.id.to_string() == *id) {
            return Err(unsupported());
        }
        Err(MethodError::new(
            "accountNotFound",
            "no such account for this user",
        ))
    }

    pub fn contacts(&self) -> &rp_contacts::Contacts {
        // Contacts methods are only dispatched when contacts exist.
        self.contacts
            .expect("contacts methods need the contacts domain")
    }

    pub fn contacts_actor(&self) -> rp_contacts::Actor<'_> {
        rp_contacts::Actor {
            account: self.account,
        }
    }

    pub fn actor(&self) -> rp_calendar::Actor<'_> {
        rp_calendar::Actor {
            account: self.account,
        }
    }

    pub fn crypto(&self) -> &dyn crate::CryptoApi {
        // Crypto methods are only dispatched when the domain exists.
        self.crypto.expect("crypto methods need the crypto domain")
    }

    /// Whether the crypto capability applies to this request: declared in
    /// `using` and enabled on the server.
    pub fn crypto_on(&self) -> bool {
        self.using.crypto && self.crypto.is_some()
    }

    pub fn calendars(&self) -> &rp_calendar::Calendars {
        // Calendar methods are only dispatched when calendars exist.
        self.calendars
            .expect("calendar methods need the calendar domain")
    }
}

/// What a contacts method works on (docs/contacts.md section 5.1).
#[derive(Clone, Copy)]
pub(crate) enum ContactsAccount<'a> {
    Own(&'a Account),
    Shared(&'a Account),
    Directory(rp_core::OrgId),
}

impl ContactsAccount<'_> {
    /// The `accountId` to answer with.
    pub fn id(&self) -> String {
        match self {
            Self::Own(a) | Self::Shared(a) => a.id.to_string(),
            Self::Directory(org) => crate::ids::directory_account(*org),
        }
    }
}

pub(crate) fn opt_ids(args: &Args, key: &str) -> Result<Option<Vec<String>>, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| MethodError::invalid(format!("{key} must contain strings")))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(|ids| Some(dedup(ids))),
        Some(_) => Err(MethodError::invalid(format!("{key} must be an array"))),
    }
}

/// A get request answers each id once, however often it was asked for.
fn dedup(ids: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    ids.into_iter()
        .filter(|id| seen.insert(id.clone()))
        .collect()
}

pub(crate) fn opt_bool(args: &Args, key: &str) -> Result<bool, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(MethodError::invalid(format!("{key} must be a boolean"))),
    }
}

pub(crate) fn opt_int(args: &Args, key: &str) -> Result<Option<i64>, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| MethodError::invalid(format!("{key} must be an integer"))),
    }
}

pub(crate) fn opt_uint(args: &Args, key: &str) -> Result<Option<u64>, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| MethodError::invalid(format!("{key} must be an unsigned integer"))),
    }
}

/// The `properties`-style argument, checked against what the type has.
pub(crate) fn properties(
    args: &Args,
    key: &str,
    known: &[&str],
) -> Result<Option<Vec<String>>, MethodError> {
    let Some(list) = opt_ids(args, key)? else {
        return Ok(None);
    };
    if let Some(unknown) = list.iter().find(|p| !known.contains(&p.as_str())) {
        return Err(MethodError::invalid(format!(
            "unknown or unsupported property {unknown}"
        )));
    }
    Ok(Some(list))
}

pub(crate) fn into_map(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

/// Keeps the requested properties of an object; `id` is always returned.
pub(crate) fn select(mut object: Map<String, Value>, wanted: Option<&[String]>) -> Value {
    if let Some(wanted) = wanted {
        object.retain(|key, _| key == "id" || wanted.iter().any(|w| w == key));
    }
    Value::Object(object)
}

/// A `SetError` (RFC 8620 §5.3), naming the properties at fault if any.
pub(crate) fn set_error(kind: &str, description: impl Into<String>, properties: &[&str]) -> Value {
    let mut error = json!({ "type": kind, "description": description.into() });
    if !properties.is_empty() {
        error["properties"] = json!(properties);
    }
    error
}

/// The `ifInState` check of every `/set` method.
pub(crate) fn check_if_in_state(args: &Args, state: &str) -> Result<(), MethodError> {
    match args.get("ifInState") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(given)) if given == state => Ok(()),
        Some(Value::String(_)) => Err(MethodError::new(
            "stateMismatch",
            "ifInState does not match",
        )),
        Some(_) => Err(MethodError::invalid("ifInState must be a string")),
    }
}

/// An optional object argument such as `create` or `update`.
pub(crate) fn opt_object(args: &Args, key: &str) -> Result<Map<String, Value>, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        Some(_) => Err(MethodError::invalid(format!("{key} must be an object"))),
    }
}

pub(crate) fn null_if_empty(map: Map<String, Value>) -> Value {
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn invalid_reference(description: impl Into<String>) -> MethodError {
    MethodError::new("invalidResultReference", description)
}

/// Replaces every `#name` argument with the value it points at in an earlier
/// response (RFC 8620 §3.7).
pub(crate) fn resolve_references(args: Args, responses: &[Value]) -> Result<Args, MethodError> {
    if !args.keys().any(|key| key.starts_with('#')) {
        return Ok(args);
    }
    for key in args.keys() {
        if let Some(plain) = key.strip_prefix('#')
            && args.contains_key(plain)
        {
            return Err(MethodError::invalid(format!(
                "{plain} is given both directly and as a result reference"
            )));
        }
    }
    let mut out = Map::with_capacity(args.len());
    for (key, value) in args {
        let Some(plain) = key.strip_prefix('#') else {
            out.insert(key, value);
            continue;
        };
        let (Some(result_of), Some(name), Some(path)) = (
            value.get("resultOf").and_then(Value::as_str),
            value.get("name").and_then(Value::as_str),
            value.get("path").and_then(Value::as_str),
        ) else {
            return Err(invalid_reference(
                "a result reference needs resultOf, name and path",
            ));
        };
        // One call can answer twice, as EmailSubmission/set does with its
        // implicit Email/set, so the name picks the response.
        let mut answers = responses
            .iter()
            .filter(|r| r.get(2).and_then(Value::as_str) == Some(result_of))
            .peekable();
        if answers.peek().is_none() {
            return Err(invalid_reference(format!(
                "no response for call {result_of}"
            )));
        }
        let Some(response) = answers.find(|r| r.get(0).and_then(Value::as_str) == Some(name))
        else {
            return Err(invalid_reference(format!(
                "call {result_of} did not answer {name}"
            )));
        };
        let resolved = response
            .get(1)
            .and_then(|arguments| evaluate(arguments, path))
            .ok_or_else(|| invalid_reference(format!("path {path} does not resolve")))?;
        out.insert(plain.to_owned(), resolved);
    }
    Ok(out)
}

/// A JSON pointer where `*` maps over an array and flattens array results.
pub(crate) fn evaluate(value: &Value, path: &str) -> Option<Value> {
    if path.is_empty() {
        return Some(value.clone());
    }
    let tokens: Vec<String> = path
        .strip_prefix('/')?
        .split('/')
        .map(|token| token.replace("~1", "/").replace("~0", "~"))
        .collect();
    walk(value, &tokens)
}

fn walk(value: &Value, tokens: &[String]) -> Option<Value> {
    let Some((first, rest)) = tokens.split_first() else {
        return Some(value.clone());
    };
    match value {
        Value::Array(items) if first == "*" => {
            let mut out = Vec::new();
            for item in items {
                match walk(item, rest)? {
                    Value::Array(inner) => out.extend(inner),
                    other => out.push(other),
                }
            }
            Some(Value::Array(out))
        }
        Value::Array(items) => {
            let index: usize = first.parse().ok()?;
            walk(items.get(index)?, rest)
        }
        Value::Object(map) => walk(map.get(first)?, rest),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_maps_and_flattens_star() {
        let value = json!({ "list": [ { "ids": ["a", "b"] }, { "ids": ["c"] } ], "n": 1 });
        assert_eq!(
            evaluate(&value, "/list/*/ids"),
            Some(json!(["a", "b", "c"]))
        );
        assert_eq!(evaluate(&value, "/list/1/ids/0"), Some(json!("c")));
        assert_eq!(evaluate(&value, "/n"), Some(json!(1)));
        assert_eq!(evaluate(&value, "/missing"), None);
        assert_eq!(evaluate(&value, "n"), None);
        assert_eq!(evaluate(&value, ""), Some(value.clone()));
    }

    #[test]
    fn pointer_unescapes_tokens() {
        let value = json!({ "a/b": { "~c": 2 } });
        assert_eq!(evaluate(&value, "/a~1b/~0c"), Some(json!(2)));
    }
}
