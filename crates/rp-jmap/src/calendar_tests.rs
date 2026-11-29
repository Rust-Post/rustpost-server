//! The JMAP calendar methods of docs/calendar.md section 5, end to end
//! through `api_with` on a disposable PostgreSQL store.

use super::*;
use rp_blob::FsBlobStore;
use std::sync::Arc;

const USING: &[&str] = &[CORE, MAIL, CALENDARS, PRINCIPALS, RUSTPOST_CALENDARS];

struct Env {
    _dir: tempfile::TempDir,
    mail: Mail,
    calendars: Calendars,
    store: Arc<rp_store_postgres::PostgresStore>,
    ana: Account,
    eva: Account,
}

impl Env {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rp_store_postgres::testing::store().await);
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(store.clone(), Arc::new(blobs));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let ana = mail
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        let eva = mail
            .create_user(
                org,
                "eva@example.org",
                "Eva",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        let calendars = Calendars::new(store.clone(), mail.clone(), rp_calendar::Config::default())
            .unwrap()
            .with_planner(Arc::new(rp_calendar::sched::SchedulingPlanner))
            .with_authserv_id("mail.example.org");
        Self {
            _dir: dir,
            mail,
            calendars,
            store,
            ana,
            eva,
        }
    }

    async fn api(&self, account: &Account, calls: Value) -> Vec<Value> {
        let response = api_with(
            &self.mail,
            Some(&self.calendars),
            account,
            json!({ "using": USING, "methodCalls": calls }),
        )
        .await
        .unwrap();
        response["methodResponses"].as_array().unwrap().clone()
    }

    async fn call(&self, account: &Account, name: &str, mut args: Value) -> Value {
        if args.get("accountId").is_none() {
            args["accountId"] = json!(account.id.to_string());
        }
        let r = self.api(account, json!([[name, args, "c"]])).await;
        assert!(r[0][0] == name || r[0][0] == "error", "{}", r[0]);
        r[0][1].clone()
    }

    async fn default_calendar(&self, account: &Account) -> String {
        let r = self.call(account, "Calendar/get", json!({})).await;
        r["list"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["isDefault"] == true)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn create(&self, account: &Account, event: Value, send: bool) -> Value {
        let r = self
            .call(
                account,
                "CalendarEvent/set",
                json!({ "sendSchedulingMessages": send, "create": { "e": event } }),
            )
            .await;
        assert!(r["notCreated"].is_null(), "{r}");
        r["created"]["e"].clone()
    }

    async fn get(&self, account: &Account, id: &str, extra: Value) -> Value {
        let mut args = json!({ "ids": [id] });
        if let (Value::Object(a), Value::Object(e)) = (&mut args, extra) {
            a.extend(e);
        }
        let r = self.call(account, "CalendarEvent/get", args).await;
        r["list"][0].clone()
    }

    async fn work(&self) {
        while self.calendars.run_sched_outbox("t").await.unwrap() > 0 {}
    }
}

fn weekly(calendar: &str) -> Value {
    json!({
        "calendarIds": { calendar: true }, "title": "Planning",
        "start": "2026-12-01T10:00:00", "timeZone": "Europe/Madrid", "duration": "PT1H",
        "recurrenceRule": { "frequency": "weekly", "byDay": [{ "day": "tu" }], "count": 5 },
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn the_session_announces_calendars_and_shared_accounts() {
    let env = Env::new().await;
    let s = session_with(&env.mail, Some(&env.calendars), &env.ana).await;
    let id = env.ana.id.to_string();
    assert!(s["capabilities"][CALENDARS].is_object());
    assert!(s["capabilities"][PRINCIPALS].is_object());
    assert!(s["capabilities"][RUSTPOST_CALENDARS].is_object());
    let caps = &s["accounts"][&id]["accountCapabilities"];
    assert_eq!(caps[CALENDARS]["maxParticipantsPerEvent"], 100);
    assert_eq!(caps[CALENDARS]["mayCreateCalendar"], true);
    assert_eq!(caps[PRINCIPALS]["currentUserPrincipalId"], format!("P{id}"));
    assert_eq!(caps[RUSTPOST_CALENDARS]["davUrl"], "/dav/");
    assert_eq!(s["primaryAccounts"][CALENDARS], id);
    let before = s["state"].as_str().unwrap().to_owned();
    assert!(before.starts_with("1-"));
    // Without calendars, nothing changes for the mail client.
    let plain = session(&env.mail, &env.ana).await;
    assert!(plain["capabilities"].get(CALENDARS).is_none());

    // Eva shares her calendar with Ana: Ana's session gains her account.
    let calendar = env.default_calendar(&env.eva).await;
    let principal = format!("P{id}");
    let r = env
        .call(
            &env.eva,
            "Calendar/set",
            json!({ "update": { &calendar: { format!("shareWith/{principal}"): { "mayReadItems": true } } } }),
        )
        .await;
    assert_eq!(
        r["updated"][&calendar]["shareWith"][&principal]["mayWriteAll"], false,
        "{r}"
    );
    let s = session_with(&env.mail, Some(&env.calendars), &env.ana).await;
    assert_ne!(s["state"], before.as_str(), "the session state moved");
    let shared = &s["accounts"][env.eva.id.to_string()];
    assert_eq!(shared["name"], "eva@example.org");
    assert_eq!(shared["isPersonal"], false);
    assert_eq!(shared["isReadOnly"], true);
    assert_eq!(
        shared["accountCapabilities"][CALENDARS]["mayCreateCalendar"],
        false
    );

    // The shared account answers only calendar methods.
    let r = env
        .api(
            &env.ana,
            json!([["Mailbox/get", { "accountId": env.eva.id.to_string() }, "m"]]),
        )
        .await;
    assert_eq!(r[0][1]["type"], "accountNotSupportedByMethod");
    // And calendar methods need their capability in `using`.
    let r = api_with(
        &env.mail,
        Some(&env.calendars),
        &env.ana,
        json!({ "using": [CORE, MAIL], "methodCalls": [["Calendar/get", { "accountId": id }, "c"]] }),
    )
    .await
    .unwrap();
    assert_eq!(r["methodResponses"][0][1]["type"], "unknownMethod");
}

#[tokio::test(flavor = "multi_thread")]
async fn calendars_are_created_shared_and_seen_by_the_sharee() {
    let env = Env::new().await;
    let eva_principal = format!("P{}", env.eva.id);
    let r = env
        .call(
            &env.ana,
            "Calendar/set",
            json!({ "create": { "c1": { "name": "Team", "color": "#0b6e4f",
                "shareWith": { &eva_principal: { "mayReadFreeBusy": true, "mayReadItems": true, "mayWriteAll": true } } } } }),
        )
        .await;
    let created = &r["created"]["c1"];
    assert_eq!(created["isDefault"], false);
    assert_eq!(created["myRights"]["mayShare"], true);
    let team = created["id"].as_str().unwrap().to_owned();
    assert_ne!(r["oldState"], r["newState"]);

    let r = env
        .call(&env.ana, "Calendar/get", json!({ "ids": [&team] }))
        .await;
    let calendar = &r["list"][0];
    assert_eq!(calendar["color"], "#0B6E4F");
    assert_eq!(calendar["shareWith"][&eva_principal]["mayWriteAll"], true);
    assert_eq!(calendar["includeInAvailability"], "all");

    // Eva sees it in Ana's account, with write rights, and renames her copy.
    let ana_account = env.ana.id.to_string();
    let r = env
        .call(
            &env.eva,
            "Calendar/get",
            json!({ "accountId": &ana_account }),
        )
        .await;
    let seen = &r["list"][0];
    assert_eq!(seen["myRights"]["mayWriteAll"], true);
    assert_eq!(seen["myRights"]["mayShare"], false);
    assert_eq!(seen["shareWith"], Value::Null);
    assert_eq!(seen["includeInAvailability"], "none");
    let r = env
        .call(
            &env.eva,
            "Calendar/set",
            json!({ "accountId": &ana_account, "update": { &team: { "name": "Ana's team" } },
                    "destroy": [&team] }),
        )
        .await;
    assert!(
        r["updated"][&team].is_null() && r["notUpdated"].is_null(),
        "{r}"
    );
    assert_eq!(r["notDestroyed"][&team]["type"], "forbidden");
    let r = env
        .call(
            &env.eva,
            "Calendar/set",
            json!({ "accountId": &ana_account, "update": { &team: { "description": "x" } } }),
        )
        .await;
    assert_eq!(r["notUpdated"][&team]["type"], "forbidden");
    let r = env
        .call(&env.ana, "Calendar/get", json!({ "ids": [&team] }))
        .await;
    assert_eq!(r["list"][0]["name"], "Team", "the owner keeps her name");

    // Eva writes an event there; she cannot invite people in it.
    let r = env
        .call(
            &env.eva,
            "CalendarEvent/set",
            json!({ "accountId": &ana_account, "create": {
                "ok": { "calendarIds": { &team: true }, "title": "Shared", "start": "2026-12-02T09:00:00" },
                "no": { "calendarIds": { &team: true }, "start": "2026-12-02T09:00:00", "participants": {
                    "e": { "calendarAddress": "mailto:eva@example.org", "isOwner": true },
                    "x": { "calendarAddress": "mailto:x@else.test" } } } } }),
        )
        .await;
    assert!(r["created"]["ok"]["id"].is_string(), "{r}");
    assert_eq!(r["notCreated"]["no"]["type"], "forbidden", "{r}");

    // Errors: bad colour, sharing with oneself, the default calendar.
    let default = env.default_calendar(&env.ana).await;
    let own = format!("P{}", env.ana.id);
    let r = env
        .call(
            &env.ana,
            "Calendar/set",
            json!({ "create": { "bad": { "name": "x", "color": "red" },
                                 "self": { "name": "y", "shareWith": { &own: { "mayReadItems": true } } },
                                 "unnamed": { "color": "#000000" } },
                    "destroy": [&default, "C999"] }),
        )
        .await;
    assert_eq!(r["notCreated"]["bad"]["properties"], json!(["color"]));
    assert_eq!(r["notCreated"]["self"]["type"], "invalidProperties");
    assert_eq!(r["notCreated"]["unnamed"]["properties"], json!(["name"]));
    assert_eq!(r["notDestroyed"][&default]["type"], "forbidden");
    assert_eq!(r["notDestroyed"]["C999"]["type"], "notFound");
    // A calendar with events needs onDestroyRemoveEvents.
    let r = env
        .call(&env.ana, "Calendar/set", json!({ "destroy": [&team] }))
        .await;
    assert_eq!(r["notDestroyed"][&team]["type"], "calendarHasEvent");
    let r = env
        .call(
            &env.ana,
            "Calendar/set",
            json!({ "destroy": [&team], "onDestroyRemoveEvents": true }),
        )
        .await;
    assert_eq!(r["destroyed"], json!([&team]));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_view_query_expands_in_the_viewers_zone() {
    let env = Env::new().await;
    let calendar = env.default_calendar(&env.ana).await;
    let series = env.create(&env.ana, weekly(&calendar), false).await;
    let series_id = series["id"].as_str().unwrap().to_owned();
    assert!(series["uid"].is_string());
    let dentist = env
        .create(
            &env.ana,
            json!({ "calendarIds": { &calendar: true }, "title": "Dentist",
                    "start": "2026-11-30T16:30:00", "timeZone": "Europe/Madrid", "duration": "PT45M" }),
            false,
        )
        .await;
    let all_day = env
        .create(
            &env.ana,
            json!({ "calendarIds": { &calendar: true }, "title": "Holiday",
                    "start": "2026-12-03T00:00:00", "showWithoutTime": true, "duration": "P1D" }),
            false,
        )
        .await;
    let floating = env
        .create(
            &env.ana,
            json!({ "calendarIds": { &calendar: true }, "title": "Gym",
                    "start": "2026-12-04T07:00:00", "duration": "PT1H" }),
            false,
        )
        .await;

    let calls = |zone: &str| {
        json!([
            ["CalendarEvent/query", { "accountId": env.ana.id.to_string(),
                "filter": { "after": "2026-11-30T00:00:00", "before": "2026-12-07T00:00:00" },
                "expandRecurrences": true, "timeZone": zone, "limit": 500 }, "q"],
            ["CalendarEvent/get", { "accountId": env.ana.id.to_string(),
                "#ids": { "resultOf": "q", "name": "CalendarEvent/query", "path": "/ids" },
                "timeZone": zone,
                "properties": ["id", "baseEventId", "calendarIds", "uid", "title", "start", "timeZone",
                   "duration", "showWithoutTime", "utcStart", "utcEnd", "status", "freeBusyStatus",
                   "privacy", "locations", "recurrenceId", "participants", "isOrigin"] }, "g"]
        ])
    };
    let r = env.api(&env.ana, calls("Europe/Madrid")).await;
    let ids: Vec<String> = serde_json::from_value(r[0][1]["ids"].clone()).unwrap();
    let instance = format!("{series_id}~20261201T100000");
    assert_eq!(
        ids,
        [
            dentist["id"].as_str().unwrap().to_owned(),
            instance.clone(),
            all_day["id"].as_str().unwrap().to_owned(),
            floating["id"].as_str().unwrap().to_owned(),
        ]
    );
    assert_eq!(r[0][1]["queryState"], r[1][1]["state"]);
    let list = r[1][1]["list"].as_array().unwrap();
    let by_id = |id: &str| list.iter().find(|e| e["id"] == id).unwrap().clone();
    let d = by_id(dentist["id"].as_str().unwrap());
    assert_eq!(d["utcStart"], "2026-11-30T15:30:00Z");
    assert_eq!(d["utcEnd"], "2026-11-30T16:15:00Z");
    assert_eq!(d["baseEventId"], Value::Null);
    let i = by_id(&instance);
    assert_eq!(i["baseEventId"], series_id.as_str());
    assert_eq!(i["recurrenceId"], "2026-12-01T10:00:00");
    assert_eq!(i["start"], "2026-12-01T10:00:00");
    assert_eq!(i["utcStart"], "2026-12-01T09:00:00Z");
    let h = by_id(all_day["id"].as_str().unwrap());
    assert_eq!(
        h["utcStart"], "2026-12-02T23:00:00Z",
        "all-day in the viewer's zone"
    );
    let g = by_id(floating["id"].as_str().unwrap());
    assert_eq!(g["utcStart"], "2026-12-04T06:00:00Z");

    // The same in Tokyo: floating and all-day times move, zoned ones do not.
    let r = env.api(&env.ana, calls("Asia/Tokyo")).await;
    let list = r[1][1]["list"].as_array().unwrap();
    let find = |id: &str| list.iter().find(|e| e["id"] == id).unwrap().clone();
    assert_eq!(
        find(all_day["id"].as_str().unwrap())["utcStart"],
        "2026-12-02T15:00:00Z"
    );
    assert_eq!(
        find(floating["id"].as_str().unwrap())["utcStart"],
        "2026-12-03T22:00:00Z"
    );
    assert_eq!(
        find(dentist["id"].as_str().unwrap())["utcStart"],
        "2026-11-30T15:30:00Z"
    );

    // Without expansion: one id per event, text search over the range.
    let r = env
        .call(
            &env.ana,
            "CalendarEvent/query",
            json!({ "filter": { "after": "2026-11-01T00:00:00", "before": "2027-01-01T00:00:00", "text": "PLAN" },
                    "calculateTotal": true }),
        )
        .await;
    assert_eq!(r["ids"], json!([&series_id]));
    assert_eq!(r["total"], 1);
    let errors = env
        .api(
            &env.ana,
            json!([
                ["CalendarEvent/query", { "accountId": env.ana.id.to_string(), "filter": { "text": "x" } }, "a"],
                ["CalendarEvent/query", { "accountId": env.ana.id.to_string(), "expandRecurrences": true }, "b"],
                ["CalendarEvent/query", { "accountId": env.ana.id.to_string(), "expandRecurrences": true,
                    "filter": { "after": "2026-01-01T00:00:00", "before": "2027-06-01T00:00:00" } }, "c"],
                ["CalendarEvent/query", { "accountId": env.ana.id.to_string(), "sort": [{ "property": "title" }] }, "d"],
                ["CalendarEvent/query", { "accountId": env.ana.id.to_string(), "filter": { "operator": "AND" } }, "e"],
                ["CalendarEvent/get", { "accountId": env.ana.id.to_string(), "ids": [&series_id],
                    "properties": ["utcStart", "recurrenceOverrides"] }, "f"],
                ["CalendarEvent/changes", { "accountId": env.ana.id.to_string(), "sinceState": "1" }, "g"],
            ]),
        )
        .await;
    let types: Vec<&str> = errors
        .iter()
        .map(|r| r[1]["type"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(
        types,
        [
            "unsupportedFilter",
            "invalidArguments",
            "expandDurationTooLarge",
            "unsupportedSort",
            "unsupportedFilter",
            "invalidArguments",
            "cannotCalculateChanges"
        ]
    );

    // An instance id that is not an instance is not found.
    let r = env
        .call(
            &env.ana,
            "CalendarEvent/get",
            json!({ "ids": [format!("{series_id}~20261202T100000"), "K999"] }),
        )
        .await;
    assert_eq!(r["notFound"].as_array().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn this_event_all_events_and_this_and_following() {
    let env = Env::new().await;
    let calendar = env.default_calendar(&env.ana).await;
    let series = env.create(&env.ana, weekly(&calendar), false).await;
    let id = series["id"].as_str().unwrap().to_owned();
    let second = format!("{id}~20261208T100000");

    // This event.
    let r = env
        .call(&env.ana, "CalendarEvent/set", json!({ "update": { &second: { "title": "Planning (moved)", "start": "2026-12-08T12:00:00" } } }))
        .await;
    assert!(r["notUpdated"].is_null(), "{r}");
    let instance = env.get(&env.ana, &second, json!({})).await;
    assert_eq!(instance["title"], "Planning (moved)");
    assert_eq!(instance["start"], "2026-12-08T12:00:00");
    assert_eq!(instance["recurrenceRule"], Value::Null);
    let base = env.get(&env.ana, &id, json!({})).await;
    assert_eq!(base["title"], "Planning");
    assert_eq!(
        base["recurrenceOverrides"]["2026-12-08T10:00:00"],
        json!({ "title": "Planning (moved)", "start": "2026-12-08T12:00:00" })
    );
    // A base and its instance in one request: the second is refused.
    let r = env
        .call(
            &env.ana,
            "CalendarEvent/set",
            json!({ "update": { &id: { "description": "a" }, &second: { "title": "b" } } }),
        )
        .await;
    let refused = r["notUpdated"].as_object().unwrap();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused.values().next().unwrap()["type"], "invalidArguments");
    let r = env
        .call(
            &env.ana,
            "CalendarEvent/set",
            json!({ "update": { &second: { "timeZone": "Asia/Tokyo" } } }),
        )
        .await;
    assert_eq!(r["notUpdated"][&second]["type"], "invalidProperties");

    // All events.
    env.call(
        &env.ana,
        "CalendarEvent/set",
        json!({ "update": { &id: { "title": "Sync" } } }),
    )
    .await;
    let third = env
        .get(&env.ana, &format!("{id}~20261215T100000"), json!({}))
        .await;
    assert_eq!(third["title"], "Sync");
    let moved = env.get(&env.ana, &second, json!({})).await;
    assert_eq!(
        moved["title"], "Planning (moved)",
        "an overridden title stays"
    );

    // This and following, from the fourth instance: shorten the old
    // series, start a new one related to it.
    let uid = series["uid"].as_str().unwrap();
    let r = env
        .call(
            &env.ana,
            "CalendarEvent/set",
            json!({
                "update": { &id: { "recurrenceRule/until": "2026-12-15T10:00:00", "recurrenceRule/count": null } },
                "create": { "next": {
                    "calendarIds": { &calendar: true }, "title": "Sync v2",
                    "start": "2026-12-22T11:00:00", "timeZone": "Europe/Madrid", "duration": "PT1H",
                    "recurrenceRule": { "frequency": "weekly", "byDay": [{ "day": "tu" }], "count": 2 },
                    "relatedTo": { uid: { "relation": { "first": true } } } } }
            }),
        )
        .await;
    assert!(
        r["notUpdated"].is_null() && r["notCreated"].is_null(),
        "{r}"
    );
    let r = env
        .call(
            &env.ana,
            "CalendarEvent/query",
            json!({ "filter": { "after": "2026-11-30T00:00:00", "before": "2027-02-01T00:00:00" },
                    "expandRecurrences": true, "timeZone": "Europe/Madrid" }),
        )
        .await;
    let ids: Vec<String> = serde_json::from_value(r["ids"].clone()).unwrap();
    assert_eq!(ids.len(), 5, "{ids:?}");
    let new_id = r["ids"][3]
        .as_str()
        .unwrap()
        .split('~')
        .next()
        .unwrap()
        .to_owned();
    let next = env.get(&env.ana, &new_id, json!({})).await;
    assert_eq!(next["relatedTo"][uid]["relation"]["first"], true);

    // Delete this event and the whole event.
    let r = env
        .call(
            &env.ana,
            "CalendarEvent/set",
            json!({ "destroy": [format!("{id}~20261215T100000")] }),
        )
        .await;
    assert!(r["notDestroyed"].is_null(), "{r}");
    let base = env.get(&env.ana, &id, json!({})).await;
    assert_eq!(
        base["recurrenceOverrides"]["2026-12-15T10:00:00"],
        json!({ "excluded": true })
    );
    let r = env
        .call(&env.ana, "CalendarEvent/set", json!({ "destroy": [&id] }))
        .await;
    assert_eq!(r["destroyed"], json!([&id]));
}

#[tokio::test(flavor = "multi_thread")]
async fn set_errors() {
    let env = Env::new().await;
    let calendar = env.default_calendar(&env.ana).await;
    let event = env
        .create(&env.ana, json!({ "calendarIds": { &calendar: true }, "uid": "same", "start": "2026-12-01T10:00:00" }), false)
        .await;
    let id = event["id"].as_str().unwrap().to_owned();
    let state = env
        .call(&env.ana, "CalendarEvent/get", json!({ "ids": [] }))
        .await["state"]
        .clone();
    let r = env
        .call(
            &env.ana,
            "CalendarEvent/set",
            json!({ "create": {
                "dup": { "calendarIds": { &calendar: true }, "uid": "same", "start": "2026-12-01T10:00:00" },
                "draft": { "calendarIds": { &calendar: true }, "start": "2026-12-01T10:00:00", "isDraft": true },
                "nostart": { "calendarIds": { &calendar: true }, "title": "x" },
                "two": { "calendarIds": { &calendar: true, "C999": true }, "start": "2026-12-01T10:00:00" },
                "long": { "calendarIds": { &calendar: true }, "start": "2026-12-01T10:00:00", "title": "x".repeat(1025) },
                "nobody": { "calendarIds": { &calendar: true }, "start": "2026-12-01T10:00:00", "participants": {
                    "x": { "calendarAddress": "mailto:x@else.test" } } } },
              "update": {
                "K999": { "title": "x" },
                &id: { "uid": "other" } },
              "destroy": ["K999"] }),
        )
        .await;
    assert_eq!(r["notCreated"]["dup"]["type"], "alreadyExists");
    assert_eq!(r["notCreated"]["dup"]["existingId"], id.as_str());
    assert_eq!(r["notCreated"]["draft"]["type"], "invalidProperties");
    assert_eq!(r["notCreated"]["nostart"]["properties"], json!(["start"]));
    assert_eq!(r["notCreated"]["two"]["properties"], json!(["calendarIds"]));
    assert_eq!(r["notCreated"]["long"]["properties"], json!(["title"]));
    assert_eq!(
        r["notCreated"]["nobody"]["properties"],
        json!(["participants"])
    );
    assert_eq!(r["notUpdated"]["K999"]["type"], "notFound");
    assert_eq!(r["notUpdated"][&id]["properties"], json!(["uid"]));
    assert_eq!(r["notDestroyed"]["K999"]["type"], "notFound");
    let r = env
        .call(
            &env.ana,
            "CalendarEvent/set",
            json!({ "update": { &id: { "participants/x/name": "y" } } }),
        )
        .await;
    assert_eq!(r["notUpdated"][&id]["type"], "invalidPatch");
    let r = env
        .call(
            &env.ana,
            "CalendarEvent/set",
            json!({ "ifInState": "0", "update": { &id: { "title": "y" } } }),
        )
        .await;
    assert_eq!(r["type"], "stateMismatch");
    let r = env
        .call(
            &env.ana,
            "CalendarEvent/set",
            json!({ "ifInState": state, "update": { &id: { "title": "y" } } }),
        )
        .await;
    assert!(r["updated"].as_object().unwrap().contains_key(&id), "{r}");
    // A read-only sharee cannot write.
    let principal = format!("P{}", env.eva.id);
    env.call(&env.ana, "Calendar/set", json!({ "update": { &calendar: { format!("shareWith/{principal}"): { "mayReadItems": true } } } }))
        .await;
    let r = env
        .call(
            &env.eva,
            "CalendarEvent/set",
            json!({ "accountId": env.ana.id.to_string(), "update": { &id: { "title": "z" } },
                    "create": { "n": { "calendarIds": { &calendar: true }, "start": "2026-12-01T10:00:00" } } }),
        )
        .await;
    assert_eq!(r["notUpdated"][&id]["type"], "forbidden", "{r}");
    assert_eq!(r["notCreated"]["n"]["type"], "forbidden", "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_reaches_a_local_attendee_who_answers_from_the_calendar() {
    let env = Env::new().await;
    let calendar = env.default_calendar(&env.ana).await;
    let mut event = weekly(&calendar);
    event["participants"] = json!({
        "a": { "name": "Ana", "calendarAddress": "mailto:ana@example.org", "isOwner": true },
        "b": { "name": "Eva", "calendarAddress": "mailto:eva@example.org", "expectReply": true },
        "c": { "name": "Bo", "calendarAddress": "mailto:bo@partner.test", "expectReply": true }
    });
    event["alerts"] =
        json!({ "1": { "trigger": { "@type": "OffsetTrigger", "offset": "-PT15M" } } });
    let created = env.create(&env.ana, event, true).await;
    assert_eq!(
        created["organizerCalendarAddress"],
        "mailto:ana@example.org"
    );
    assert_eq!(created["isOrigin"], true);
    assert_eq!(created["sequence"], 0);
    let ana_id = rp_calendar_participant("ana@example.org");
    assert_eq!(created["participants"][&ana_id]["isOwner"], true);
    assert_eq!(
        created["participants"][&ana_id]["participationStatus"],
        "accepted"
    );
    assert_eq!(created["alerts"].as_object().unwrap().len(), 1);
    env.work().await;

    // Eva has it, as an invitation she did not organize.
    let r = env
        .call(
            &env.eva,
            "CalendarEvent/query",
            json!({ "filter": { "uid": created["uid"] } }),
        )
        .await;
    let copy_id = r["ids"][0].as_str().unwrap().to_owned();
    let copy = env.get(&env.eva, &copy_id, json!({})).await;
    assert_eq!(copy["isOrigin"], false);
    assert_eq!(
        copy["alerts"],
        Value::Null,
        "alarms stay with the organizer"
    );
    let eva_id = rp_calendar_participant("eva@example.org");
    assert_eq!(
        copy["participants"][&eva_id]["participationStatus"],
        "needs-action"
    );

    // She may not change the title, but may answer.
    let r = env
        .call(
            &env.eva,
            "CalendarEvent/set",
            json!({ "sendSchedulingMessages": true, "update": { &copy_id: { "title": "Mine" } } }),
        )
        .await;
    assert_eq!(r["notUpdated"][&copy_id]["type"], "forbidden");
    assert_eq!(
        r["notUpdated"][&copy_id]["description"],
        "Only the organizer can change this event"
    );
    let r = env
        .call(
            &env.eva,
            "CalendarEvent/set",
            json!({ "sendSchedulingMessages": true,
                    "update": { &copy_id: { format!("participants/{eva_id}/participationStatus"): "accepted" } } }),
        )
        .await;
    assert!(r["notUpdated"].is_null(), "{r}");
    env.work().await;
    let organizer = env
        .get(&env.ana, created["id"].as_str().unwrap(), json!({}))
        .await;
    assert_eq!(
        organizer["participants"][&eva_id]["participationStatus"],
        "accepted"
    );

    // Free/busy: Eva is busy then, Bo is unknown.
    let r = env
        .call(
            &env.ana,
            "FreeBusy/get",
            json!({ "addresses": ["eva@example.org", "bo@partner.test"],
                    "utcStart": "2026-12-01T00:00:00Z", "utcEnd": "2026-12-02T00:00:00Z" }),
        )
        .await;
    assert_eq!(
        r["list"]["eva@example.org"],
        json!([{ "utcStart": "2026-12-01T09:00:00Z", "utcEnd": "2026-12-01T10:00:00Z", "busyStatus": "confirmed" }])
    );
    assert_eq!(r["list"]["bo@partner.test"], Value::Null);
    let r = env
        .call(
            &env.ana,
            "FreeBusy/get",
            json!({ "addresses": ["eva@example.org"], "excludeUid": created["uid"],
                    "utcStart": "2026-12-01T00:00:00Z", "utcEnd": "2026-12-02T00:00:00Z" }),
        )
        .await;
    assert_eq!(r["list"]["eva@example.org"], json!([]));
    let r = env
        .call(
            &env.ana,
            "FreeBusy/get",
            json!({ "addresses": ["eva@example.org"], "utcStart": "2026-12-01T00:00:00Z", "utcEnd": "2027-03-01T00:00:00Z" }),
        )
        .await;
    assert_eq!(r["type"], "tooLarge");
}

fn rp_calendar_participant(address: &str) -> String {
    ids::participant(address)
}

const INVITATION: &str = "From: Bo <bo@partner.test>\r\n\
To: ana@example.org\r\n\
Subject: Invitation: Review\r\n\
Content-Type: multipart/alternative; boundary=\"a\"\r\n\
\r\n\
--a\r\n\
Content-Type: text/plain\r\n\
\r\n\
You are invited.\r\n\
--a\r\n\
Content-Type: text/calendar; charset=utf-8; method=REQUEST\r\n\
\r\n\
BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
PRODID:-//partner//EN\r\n\
METHOD:REQUEST\r\n\
BEGIN:VEVENT\r\n\
UID:review-1@partner.test\r\n\
DTSTAMP:20261120T100000Z\r\n\
SEQUENCE:0\r\n\
DTSTART:20261210T150000Z\r\n\
DTEND:20261210T160000Z\r\n\
SUMMARY:Review\r\n\
ORGANIZER;CN=Bo:mailto:bo@partner.test\r\n\
ATTENDEE;CN=Bo;PARTSTAT=ACCEPTED:mailto:bo@partner.test\r\n\
ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:ana@example.org\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n\
--a--\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn an_outside_invitation_is_answered_from_the_mail_view() {
    let env = Env::new().await;
    let delivered = env
        .mail
        .deliver(&env.ana, Arc::new(INVITATION.as_bytes().to_vec()))
        .await
        .unwrap();
    let email = format!("E{}", delivered.email_id);
    // Not added by itself: an outside invitation waits for the user.
    assert_eq!(env.calendars.run_imip_inbox("t").await.unwrap(), 1);
    let r = env
        .call(
            &env.ana,
            "CalendarInvite/get",
            json!({ "emailIds": [&email, "E999"] }),
        )
        .await;
    let invite = &r["list"][0];
    assert_eq!(r["notFound"], json!(["E999"]));
    assert_eq!(invite["method"], "request");
    assert_eq!(invite["state"], "new");
    assert_eq!(invite["trust"], "unverified");
    assert_eq!(invite["calendarEventId"], Value::Null);
    assert_eq!(invite["myParticipationStatus"], "needs-action");
    assert_eq!(
        invite["allowedActions"],
        json!(["accept", "tentative", "decline"])
    );
    assert_eq!(invite["event"]["title"], "Review");
    assert_eq!(invite["event"]["method"], "request");
    assert_eq!(invite["event"]["id"], Value::Null);

    let r = env
        .call(
            &env.ana,
            "CalendarInvite/act",
            json!({ "emailId": &email, "action": "apply" }),
        )
        .await;
    assert_eq!(r["type"], "forbidden");
    let r = env
        .call(
            &env.ana,
            "CalendarInvite/act",
            json!({ "emailId": &email, "action": "accept" }),
        )
        .await;
    let event_id = r["calendarEventId"].as_str().unwrap().to_owned();
    assert_eq!(r["invite"]["state"], "current");
    assert_eq!(r["invite"]["myParticipationStatus"], "accepted");
    let event = env.get(&env.ana, &event_id, json!({})).await;
    assert_eq!(event["title"], "Review");
    assert_eq!(event["isOrigin"], false);
    // The answer goes to Bo by email.
    let rows = env.calendars_store_claim().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].message.method, "REPLY");
    assert_eq!(rows[0].message.recipient, "bo@partner.test");
    assert!(rows[0].message.itip.contains("PARTSTAT=ACCEPTED"));
}

impl Env {
    async fn calendars_store_claim(&self) -> Vec<rp_store::calendar::SchedOutboxRow> {
        use rp_store::CalendarStore;
        self.store
            .claim_sched_outbox("t", i64::MAX / 4, i64::MAX / 4 + 1, 10)
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn principals_and_participant_identities() {
    let env = Env::new().await;
    let r = env
        .call(
            &env.ana,
            "Principal/query",
            json!({ "filter": { "text": "ev" } }),
        )
        .await;
    assert_eq!(r["ids"], json!([format!("P{}", env.eva.id)]));
    let r = env
        .call(
            &env.ana,
            "Principal/query",
            json!({ "filter": { "text": "e" } }),
        )
        .await;
    assert_eq!(r["ids"], json!([]));
    let r = env
        .call(
            &env.ana,
            "Principal/query",
            json!({ "filter": { "email": "EVA@example.org" } }),
        )
        .await;
    assert_eq!(r["ids"], json!([format!("P{}", env.eva.id)]));
    let r = env
        .call(
            &env.ana,
            "Principal/query",
            json!({ "filter": { "name": "x" } }),
        )
        .await;
    assert_eq!(r["type"], "unsupportedFilter");
    let r = env
        .call(
            &env.ana,
            "Principal/get",
            json!({ "ids": [format!("P{}", env.eva.id), "Pnope"] }),
        )
        .await;
    let eva = &r["list"][0];
    assert_eq!(eva["name"], "Eva");
    assert_eq!(eva["email"], "eva@example.org");
    assert_eq!(
        eva["capabilities"][CALENDARS]["calendarAddress"],
        "mailto:eva@example.org"
    );
    assert_eq!(r["notFound"], json!(["Pnope"]));
    let r = env
        .call(&env.ana, "Principal/get", json!({ "ids": null }))
        .await;
    assert_eq!(r["type"], "invalidArguments");

    let r = env
        .call(&env.ana, "ParticipantIdentity/get", json!({}))
        .await;
    assert_eq!(r["list"][0]["calendarAddress"], "mailto:ana@example.org");
    assert_eq!(r["list"][0]["isDefault"], true);
    assert_eq!(r["list"][0]["name"], "Ana");
    let r = env
        .call(
            &env.ana,
            "ParticipantIdentity/set",
            json!({ "create": { "x": { "name": "y" } } }),
        )
        .await;
    assert_eq!(r["notCreated"]["x"]["type"], "forbidden");
}
