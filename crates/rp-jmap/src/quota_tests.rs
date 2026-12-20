//! JMAP for Quotas (RFC 9425) and the `overQuota` SetError, end to end on
//! a disposable PostgreSQL store (docs/quota.md 4).

use super::*;
use crate::import_tests::Env;
use rp_mail::admin::UserUpdate;
use std::sync::Arc;

const WITH_QUOTA: &[&str] = &[CORE, MAIL, QUOTA];

const MESSAGE: &[u8] = b"From: Eva <eva@example.org>\r\n\
    To: Ana <ana@example.org>\r\n\
    Subject: Hola\r\n\
    Message-ID: <q1@example.org>\r\n\
    \r\n\
    Cuerpo\r\n";

async fn set_limit(env: &Env, limit: Option<u64>) {
    let update = UserUpdate {
        quota_bytes: Some(limit),
        ..UserUpdate::default()
    };
    env.mail
        .update_user(None, env.ana.id, update)
        .await
        .unwrap();
}

/// One call with `using`.
async fn call_with(env: &Env, using: &[&str], name: &str, args: Value) -> Value {
    let r = env
        .request(
            &env.ana,
            json!({ "using": using, "methodCalls": [[name, args, "q"]] }),
        )
        .await;
    r["methodResponses"][0].clone()
}

async fn quota_get(env: &Env, args: Value) -> Value {
    let mut all = json!({ "accountId": env.id() });
    if let (Value::Object(all), Value::Object(args)) = (&mut all, args) {
        all.extend(args);
    }
    let r = call_with(env, WITH_QUOTA, "Quota/get", all).await;
    assert_eq!(r[0], "Quota/get", "{r}");
    r[1].clone()
}

async fn state(env: &Env) -> String {
    quota_get(env, json!({})).await["state"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn changes(env: &Env, since: &str) -> Value {
    call_with(
        env,
        WITH_QUOTA,
        "Quota/changes",
        json!({ "accountId": env.id(), "sinceState": since }),
    )
    .await
}

async fn used(env: &Env) -> u64 {
    env.mail.quota(env.ana.id).await.unwrap().used
}

async fn deliver(env: &Env) {
    env.mail
        .deliver(&env.ana, Arc::new(MESSAGE.to_vec()))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn session_announces_quota() {
    let env = Env::new().await;
    let session = session(&env.mail, &env.ana).await;
    assert_eq!(session["capabilities"][QUOTA], json!({}));
    let id = env.id();
    assert_eq!(
        session["accounts"][&id]["accountCapabilities"][QUOTA],
        json!({})
    );
    assert_eq!(session["primaryAccounts"][QUOTA], json!(id));
}

#[tokio::test(flavor = "multi_thread")]
async fn get_answers_the_mail_quota() {
    let env = Env::new().await;
    deliver(&env).await;
    set_limit(&env, Some(1_000_000)).await;
    let r = quota_get(&env, json!({})).await;
    assert_eq!(
        r["list"],
        json!([{
            "id": "mail",
            "resourceType": "octets",
            "used": MESSAGE.len(),
            "hardLimit": 1_000_000,
            "scope": "account",
            "name": "ana@example.org",
            "types": ["Email"],
        }]),
        "{r}"
    );
    assert_eq!(r["notFound"], json!([]));
    assert_eq!(r["accountId"], json!(env.id()));

    // ids, unknown ones, and the properties filter.
    let r = quota_get(
        &env,
        json!({ "ids": ["nope", "mail"], "properties": ["used", "warnLimit"] }),
    )
    .await;
    assert_eq!(r["list"], json!([{ "id": "mail", "used": MESSAGE.len() }]));
    assert_eq!(r["notFound"], json!(["nope"]));
    let r = call_with(
        &env,
        WITH_QUOTA,
        "Quota/get",
        json!({ "accountId": env.id(), "properties": ["size"] }),
    )
    .await;
    assert_eq!(r[1]["type"], "invalidArguments", "{r}");

    // Another account's id, and the method without its capability.
    let r = call_with(
        &env,
        WITH_QUOTA,
        "Quota/get",
        json!({ "accountId": env.eva.id.to_string() }),
    )
    .await;
    assert_eq!(r[1]["type"], "accountNotFound", "{r}");
    let r = call_with(
        &env,
        &[CORE, MAIL],
        "Quota/get",
        json!({ "accountId": env.id() }),
    )
    .await;
    assert_eq!(r[1]["type"], "unknownMethod", "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unlimited_account_has_no_quota() {
    let env = Env::new().await;
    let r = quota_get(&env, json!({})).await;
    assert_eq!(r["list"], json!([]), "{r}");
    let r = quota_get(&env, json!({ "ids": ["mail"] })).await;
    assert_eq!(r["list"], json!([]));
    assert_eq!(r["notFound"], json!(["mail"]));
    assert!(r["state"].as_str().unwrap().ends_with("-n"), "{r}");
}

/// RFC 9425 4: no object without a type the client asked for.
#[tokio::test(flavor = "multi_thread")]
async fn without_mail_in_using_there_is_no_quota() {
    let env = Env::new().await;
    set_limit(&env, Some(1_000_000)).await;
    for args in [json!({}), json!({ "ids": ["mail"] })] {
        let mut args = args;
        args["accountId"] = json!(env.id());
        let r = call_with(&env, &[CORE, QUOTA], "Quota/get", args).await;
        assert_eq!(r[0], "Quota/get", "{r}");
        assert_eq!(r[1]["list"], json!([]), "{r}");
    }
    let r = call_with(
        &env,
        &[CORE, QUOTA],
        "Quota/query",
        json!({ "accountId": env.id() }),
    )
    .await;
    assert_eq!(r[1]["ids"], json!([]), "{r}");
    // A state taken with mail reads as the object gone.
    let with_mail = state(&env).await;
    let r = call_with(
        &env,
        &[CORE, QUOTA],
        "Quota/changes",
        json!({ "accountId": env.id(), "sinceState": with_mail }),
    )
    .await;
    assert_eq!(r[1]["destroyed"], json!(["mail"]), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_state_moves_with_usage_and_limit() {
    let env = Env::new().await;
    set_limit(&env, Some(1_000_000)).await;
    let s0 = state(&env).await;

    // A delivery: only `used`.
    deliver(&env).await;
    let s1 = state(&env).await;
    assert_ne!(s1, s0);
    let r = changes(&env, &s0).await;
    assert_eq!(r[0], "Quota/changes", "{r}");
    assert_eq!(r[1]["oldState"], json!(s0));
    assert_eq!(r[1]["newState"], json!(s1));
    assert_eq!(r[1]["updated"], json!(["mail"]));
    assert_eq!(r[1]["created"], json!([]));
    assert_eq!(r[1]["destroyed"], json!([]));
    assert_eq!(r[1]["updatedProperties"], json!(["used"]));
    assert_eq!(r[1]["hasMoreChanges"], json!(false));

    // The same state: nothing.
    let r = changes(&env, &s1).await;
    assert_eq!(r[1]["newState"], json!(s1), "{r}");
    assert_eq!(r[1]["updated"], json!([]));
    assert_eq!(r[1]["updatedProperties"], Value::Null);

    // A flag change moves the email state: a spurious update is allowed.
    let id = env
        .call(
            "Email/query",
            json!({ "accountId": env.id(), "filter": {
                "inMailbox": env.mailbox(&env.ana, "inbox").await } }),
        )
        .await[1]["ids"][0]
        .clone();
    let r = env
        .call(
            "Email/set",
            json!({ "accountId": env.id(), "update": { id.as_str().unwrap(): {
                "keywords/$seen": true } } }),
        )
        .await;
    assert_eq!(r[1]["updated"].as_object().unwrap().len(), 1, "{r}");
    let s2 = state(&env).await;
    assert_ne!(s2, s1);
    assert_eq!(
        changes(&env, &s1).await[1]["updatedProperties"],
        json!(["used"])
    );

    // An administrator's change of the limit alone.
    set_limit(&env, Some(2_000_000)).await;
    let s3 = state(&env).await;
    assert_ne!(s3, s2);
    let r = changes(&env, &s2).await;
    assert_eq!(r[1]["updated"], json!(["mail"]), "{r}");
    assert_eq!(r[1]["updatedProperties"], Value::Null);
    assert_eq!(
        quota_get(&env, json!({})).await["list"][0]["hardLimit"],
        2_000_000
    );

    // Limit and usage both: still null.
    deliver(&env).await;
    set_limit(&env, Some(3_000_000)).await;
    let r = changes(&env, &s3).await;
    assert_eq!(r[1]["updated"], json!(["mail"]), "{r}");
    assert_eq!(r[1]["updatedProperties"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limit_set_or_removed_creates_or_destroys_the_quota() {
    let env = Env::new().await;
    let unlimited = state(&env).await;
    set_limit(&env, Some(5000)).await;
    let limited = state(&env).await;
    let r = changes(&env, &unlimited).await;
    assert_eq!(r[1]["created"], json!(["mail"]), "{r}");
    assert_eq!(r[1]["updated"], json!([]));
    assert_eq!(r[1]["updatedProperties"], Value::Null);
    assert_eq!(r[1]["newState"], json!(limited));

    set_limit(&env, None).await;
    let r = changes(&env, &limited).await;
    assert_eq!(r[1]["destroyed"], json!(["mail"]), "{r}");
    assert_eq!(r[1]["updated"], json!([]));
    assert_eq!(r[1]["created"], json!([]));

    // Unlimited all along, whatever the mail did: nothing.
    let before = state(&env).await;
    deliver(&env).await;
    let r = changes(&env, &before).await;
    assert_eq!(r[1]["created"], json!([]), "{r}");
    assert_eq!(r[1]["updated"], json!([]));
    assert_eq!(r[1]["destroyed"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_refuse_states_this_server_did_not_give() {
    let env = Env::new().await;
    for garbage in ["garbage", "1", "1-x", "-n", "999999-n"] {
        let r = changes(&env, garbage).await;
        assert_eq!(r[0], "error", "{garbage}: {r}");
        assert_eq!(r[1]["type"], "cannotCalculateChanges", "{garbage}: {r}");
    }
    let r = call_with(
        &env,
        WITH_QUOTA,
        "Quota/changes",
        json!({ "accountId": env.id() }),
    )
    .await;
    assert_eq!(r[1]["type"], "invalidArguments", "{r}");
    let r = call_with(
        &env,
        WITH_QUOTA,
        "Quota/changes",
        json!({ "accountId": env.id(), "sinceState": state(&env).await, "maxChanges": 0 }),
    )
    .await;
    assert_eq!(r[1]["type"], "invalidArguments", "{r}");
    let r = call_with(
        &env,
        WITH_QUOTA,
        "Quota/changes",
        json!({ "accountId": env.id(), "sinceState": state(&env).await, "maxChanges": 1 }),
    )
    .await;
    assert_eq!(r[0], "Quota/changes", "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn query_filters_sorts_and_pages() {
    let env = Env::new().await;
    set_limit(&env, Some(1_000_000)).await;
    let query = |args: Value| {
        let env = &env;
        async move {
            let mut all = json!({ "accountId": env.id() });
            if let (Value::Object(all), Value::Object(args)) = (&mut all, args) {
                all.extend(args);
            }
            call_with(env, WITH_QUOTA, "Quota/query", all).await
        }
    };
    let ids = |r: &Value| r[1]["ids"].clone();
    let r = query(json!({ "calculateTotal": true })).await;
    assert_eq!(ids(&r), json!(["mail"]), "{r}");
    assert_eq!(r[1]["total"], 1);
    assert_eq!(r[1]["position"], 0);
    assert_eq!(r[1]["canCalculateChanges"], false);
    assert_eq!(r[1]["queryState"], json!(state(&env).await));

    for (filter, hit) in [
        (json!({ "name": "ANA@" }), true),
        (json!({ "name": "eva" }), false),
        (json!({ "scope": "account" }), true),
        (json!({ "scope": "domain" }), false),
        (json!({ "resourceType": "octets" }), true),
        (json!({ "resourceType": "count" }), false),
        (json!({ "type": "Email" }), true),
        (json!({ "type": "CalendarEvent" }), false),
        (json!({ "type": "Email", "scope": "domain" }), false),
        (
            json!({ "operator": "NOT", "conditions": [{ "type": "Email" }] }),
            false,
        ),
        (
            json!({ "operator": "OR", "conditions": [{ "scope": "domain" }, { "name": "ana" }] }),
            true,
        ),
        (
            json!({ "operator": "AND", "conditions": [{ "scope": "account" }, { "name": "zzz" }] }),
            false,
        ),
    ] {
        let r = query(json!({ "filter": filter })).await;
        let want = if hit { json!(["mail"]) } else { json!([]) };
        assert_eq!(ids(&r), want, "{filter}: {r}");
    }
    let r = query(json!({ "filter": { "size": 1 } })).await;
    assert_eq!(r[1]["type"], "invalidArguments", "{r}");
    let r = query(json!({ "filter": { "warnLimit": "1" } })).await;
    assert_eq!(r[1]["type"], "unsupportedFilter", "{r}");

    for sort in [
        json!([{ "property": "name" }]),
        json!([{ "property": "used", "isAscending": false }, { "property": "name" }]),
    ] {
        let r = query(json!({ "sort": sort })).await;
        assert_eq!(ids(&r), json!(["mail"]), "{sort}: {r}");
    }
    let r = query(json!({ "sort": [{ "property": "hardLimit" }] })).await;
    assert_eq!(r[1]["type"], "unsupportedSort", "{r}");
    let r =
        query(json!({ "sort": [{ "property": "name", "collation": "i;unicode-casemap" }] })).await;
    assert_eq!(r[1]["type"], "unsupportedSort", "{r}");

    let r = query(json!({ "position": 1 })).await;
    assert_eq!(ids(&r), json!([]), "{r}");
    let r = query(json!({ "position": -1 })).await;
    assert_eq!(ids(&r), json!(["mail"]), "{r}");
    let r = query(json!({ "limit": 0 })).await;
    assert_eq!(ids(&r), json!([]), "{r}");
    let r = query(json!({ "anchor": "mail" })).await;
    assert_eq!(ids(&r), json!(["mail"]), "{r}");
    let r = query(json!({ "anchor": "mail", "anchorOffset": 1 })).await;
    assert_eq!(ids(&r), json!([]), "{r}");
    assert_eq!(r[1]["position"], 1);
    let r = query(json!({ "anchor": "other" })).await;
    assert_eq!(r[1]["type"], "anchorNotFound", "{r}");

    set_limit(&env, None).await;
    let r = query(json!({ "calculateTotal": true })).await;
    assert_eq!(ids(&r), json!([]), "{r}");
    assert_eq!(r[1]["total"], 0);

    let r = call_with(
        &env,
        WITH_QUOTA,
        "Quota/queryChanges",
        json!({ "accountId": env.id(), "sinceQueryState": "1-n" }),
    )
    .await;
    assert_eq!(r[1]["type"], "cannotCalculateChanges", "{r}");
    let r = call_with(
        &env,
        WITH_QUOTA,
        "Quota/queryChanges",
        json!({ "accountId": "nobody", "sinceQueryState": "1-n" }),
    )
    .await;
    assert_eq!(r[1]["type"], "accountNotFound", "{r}");
}

/// A small and a large text body.
fn draft(mailbox: &str, subject: &str, body_len: usize) -> Value {
    json!({
        "mailboxIds": { mailbox: true },
        "keywords": { "$draft": true },
        "from": [{ "email": "ana@example.org" }],
        "subject": subject,
        "textBody": [{ "partId": "t", "type": "text/plain" }],
        "bodyValues": { "t": { "value": "x".repeat(body_len) } },
    })
}

/// What a refused email might leave: the emails and counts of `mailbox`,
/// and usage.
async fn footprint(env: &Env, mailbox: &str) -> (Value, Value, u64) {
    let r = env
        .call(
            "Email/query",
            json!({ "accountId": env.id(), "filter": { "inMailbox": mailbox },
                "calculateTotal": true }),
        )
        .await;
    let ids = r[1]["ids"].clone();
    let r = env
        .call(
            "Mailbox/get",
            json!({ "accountId": env.id(), "ids": [mailbox],
                "properties": ["totalEmails", "unreadEmails", "totalThreads"] }),
        )
        .await;
    (ids, r[1]["list"][0].clone(), used(env).await)
}

#[tokio::test(flavor = "multi_thread")]
async fn email_set_refuses_only_the_email_that_does_not_fit() {
    let env = Env::new().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    set_limit(&env, Some(5000)).await;
    let r = env
        .call(
            "Email/set",
            json!({ "accountId": env.id(), "create": {
                "a": draft(&drafts, "small one", 10),
                "b": draft(&drafts, "too big", 20_000),
                "c": draft(&drafts, "small two", 10),
            } }),
        )
        .await;
    assert_eq!(r[0], "Email/set", "{r}");
    assert_eq!(r[1]["notCreated"]["b"]["type"], "overQuota", "{r}");
    let created = r[1]["created"].as_object().unwrap();
    assert_eq!(
        created.keys().collect::<Vec<_>>(),
        ["a", "c"],
        "the email after the refused one goes on too: {r}"
    );
    let sizes: u64 = created.values().map(|e| e["size"].as_u64().unwrap()).sum();
    let (ids, counts, usage) = footprint(&env, &drafts).await;
    assert_eq!(usage, sizes);
    assert_eq!(ids.as_array().unwrap().len(), 2, "{ids}");
    assert_eq!(counts["totalEmails"], 2, "{counts}");
    assert_eq!(counts["totalThreads"], 2, "{counts}");

    // An Email/set that only creates what does not fit changes nothing.
    let before = env
        .call("Email/get", json!({ "accountId": env.id(), "ids": [] }))
        .await[1]["state"]
        .clone();
    let r = env
        .call(
            "Email/set",
            json!({ "accountId": env.id(), "create": { "d": draft(&drafts, "big", 20_000) } }),
        )
        .await;
    assert_eq!(r[1]["notCreated"]["d"]["type"], "overQuota", "{r}");
    assert_eq!(r[1]["created"], Value::Null);
    assert_eq!(r[1]["newState"], before);
    assert_eq!(footprint(&env, &drafts).await, (ids, counts, usage));
}

#[tokio::test(flavor = "multi_thread")]
async fn email_import_refuses_only_the_email_that_does_not_fit() {
    let env = Env::new().await;
    let inbox = env.mailbox(&env.ana, "inbox").await;
    let big = [MESSAGE, "y".repeat(20_000).as_bytes()].concat();
    let (small, large) = (env.upload(MESSAGE).await, env.upload(&big).await);
    set_limit(&env, Some(5000)).await;
    let import = |blob: &str| json!({ "blobId": blob, "mailboxIds": { &inbox: true } });
    let r = env
        .call(
            "Email/import",
            json!({ "accountId": env.id(), "emails": {
                "a": import(&small),
                "b": import(&large),
                "c": import(&small),
            } }),
        )
        .await;
    assert_eq!(r[0], "Email/import", "{r}");
    assert_eq!(r[1]["notCreated"]["b"]["type"], "overQuota", "{r}");
    let created = r[1]["created"].as_object().unwrap();
    assert_eq!(created.keys().collect::<Vec<_>>(), ["a", "c"], "{r}");
    let (ids, counts, usage) = footprint(&env, &inbox).await;
    assert_eq!(usage, 2 * MESSAGE.len() as u64);
    assert_eq!(ids.as_array().unwrap().len(), 2, "{ids}");
    assert_eq!(counts["totalEmails"], 2, "{counts}");

    // Over the limit (mail from outside may pass it): every import waits.
    deliver(&env).await;
    set_limit(&env, Some(1)).await;
    let r = env
        .call(
            "Email/import",
            json!({ "accountId": env.id(), "emails": { "d": import(&small) } }),
        )
        .await;
    assert_eq!(r[1]["notCreated"]["d"]["type"], "overQuota", "{r}");
    assert_eq!(used(&env).await, 3 * MESSAGE.len() as u64);
}
