use super::*;
use axum::http::Request as HttpRequest;
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_calendar::ShareAccess;
use rp_mail::Mail;
use rp_store::Store;
use std::sync::Arc;

struct Env {
    _dir: tempfile::TempDir,
    dav: Dav,
    ana: Account,
    bo: Account,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    /// The body with whitespace between tags removed, for comparisons.
    fn xml(&self) -> String {
        self.body.clone()
    }
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let mail = Mail::new(
        store.clone() as Arc<dyn Store>,
        Arc::new(FsBlobStore::new(dir.path().join("blobs"))),
    );
    let org = store.create_org("o").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let ana = store
        .create_account(org, "ana@example.org", "Ana García")
        .await
        .unwrap();
    store
        .add_address(ana.id, "ana.garcia@example.org")
        .await
        .unwrap();
    let bo = store
        .create_account(org, "bo@example.org", "Bo")
        .await
        .unwrap();
    let calendars = Calendars::new(
        store as Arc<dyn rp_store::CalendarStore>,
        mail,
        rp_calendar::Config::default(),
    )
    .unwrap();
    Env {
        _dir: dir,
        dav: Dav::new(Some(calendars), None),
        ana,
        bo,
    }
}

impl Env {
    async fn call(
        &self,
        who: &Account,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Reply {
        let mut request = HttpRequest::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::from(body.to_owned())).unwrap();
        let response = self.dav.handle(who, request).await;
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            headers,
            body: String::from_utf8(bytes.to_vec()).unwrap(),
        }
    }

    async fn propfind(&self, who: &Account, path: &str, depth: &str, props: &str) -> Reply {
        let body = format!(
            "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" \
             xmlns:CS=\"http://calendarserver.org/ns/\" xmlns:A=\"http://apple.com/ns/ical/\">\
             <D:prop>{props}</D:prop></D:propfind>"
        );
        self.call(who, "PROPFIND", path, &[("depth", depth)], &body)
            .await
    }

    async fn report(&self, who: &Account, path: &str, body: &str) -> Reply {
        self.call(who, "REPORT", path, &[("depth", "1")], body)
            .await
    }

    fn home(&self, who: &Account) -> String {
        path::home(who.id)
    }

    fn default(&self, who: &Account) -> String {
        format!("{}default/", self.home(who))
    }

    async fn put(&self, who: &Account, href: &str, body: &str, headers: &[(&str, &str)]) -> Reply {
        let mut all = vec![("content-type", "text/calendar; charset=utf-8")];
        all.extend_from_slice(headers);
        self.call(who, "PUT", href, &all, &body.replace('\n', "\r\n"))
            .await
    }
}

fn event(uid: &str, start: &str, extra: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Test//EN\nBEGIN:VEVENT\nUID:{uid}\nDTSTAMP:20261101T000000Z\n\
         DTSTART;TZID=Europe/Madrid:{start}\nDURATION:PT1H\nSUMMARY:Event {uid}\n{extra}END:VEVENT\nEND:VCALENDAR\n"
    )
}

const ERROR_HEAD: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\" \
    xmlns:C=\"urn:ietf:params:xml:ns:caldav\" xmlns:CS=\"http://calendarserver.org/ns/\" \
    xmlns:A=\"http://apple.com/ns/ical/\" xmlns:R=\"urn:ietf:params:xml:ns:carddav\">";

fn error_body(inner: &str) -> String {
    format!("{ERROR_HEAD}{inner}</D:error>")
}

#[tokio::test(flavor = "multi_thread")]
async fn options_and_well_known() {
    let response = options();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["dav"], DAV_HEADER);
    assert!(
        response.headers()["allow"]
            .to_str()
            .unwrap()
            .contains("MKCALENDAR")
    );
    let redirect = well_known();
    assert_eq!(redirect.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(redirect.headers()["location"], "/dav/");
    let env = env().await;
    let reply = env.call(&env.ana, "OPTIONS", "/dav/", &[], "").await;
    assert_eq!(reply.status, StatusCode::OK);
    for method in ["COPY", "LOCK", "UNLOCK", "ACL"] {
        let reply = env
            .call(&env.ana, method, &env.default(&env.ana), &[], "")
            .await;
        assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        // Contacts are off here, so `addressbook` is not announced.
        assert_eq!(reply.header("dav"), dav_header(true, false));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_chain() {
    let env = env().await;
    let ana = &env.ana;
    let root = env
        .propfind(
            ana,
            "/dav/",
            "0",
            "<D:current-user-principal/><D:resourcetype/>",
        )
        .await;
    assert_eq!(root.status, StatusCode::MULTI_STATUS);
    assert_eq!(
        root.header("content-type"),
        "application/xml; charset=utf-8"
    );
    let principal = path::principal(ana.id);
    assert!(
        root.body.contains(&format!(
            "<D:current-user-principal><D:href>{principal}</D:href></D:current-user-principal>"
        )),
        "{}",
        root.body
    );

    let me = env
        .propfind(
            ana,
            &principal,
            "0",
            "<C:calendar-home-set/><C:calendar-user-address-set/><C:schedule-inbox-URL/>\
             <C:schedule-outbox-URL/><D:displayname/><C:calendar-user-type/><CS:email-address-set/>\
             <D:resourcetype/><X:unknown xmlns:X=\"urn:example\"/>",
        )
        .await;
    let body = me.xml();
    assert!(
        body.contains(&format!(
            "<C:calendar-home-set><D:href>{}</D:href></C:calendar-home-set>",
            env.home(ana)
        )),
        "{body}"
    );
    assert!(body.contains("<C:calendar-user-address-set><D:href preferred=\"1\">mailto:ana@example.org</D:href><D:href>mailto:ana.garcia@example.org</D:href></C:calendar-user-address-set>"), "{body}");
    assert!(body.contains(&format!(
        "<C:schedule-inbox-URL><D:href>{}inbox/</D:href></C:schedule-inbox-URL>",
        env.home(ana)
    )));
    assert!(body.contains("<D:displayname>Ana García</D:displayname>"));
    assert!(body.contains("<C:calendar-user-type>INDIVIDUAL</C:calendar-user-type>"));
    assert!(body.contains("<D:resourcetype><D:principal/></D:resourcetype>"));
    assert!(body.contains("<D:propstat><D:prop><X:unknown xmlns:X=\"urn:example\"/></D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>"), "{body}");

    let home = env
        .propfind(ana, &env.home(ana), "1", "<D:resourcetype/><D:displayname/><C:supported-calendar-component-set/><D:current-user-privilege-set/>")
        .await;
    let body = home.xml();
    assert_eq!(
        body.matches("<D:response>").count(),
        4,
        "home, inbox, outbox, default: {body}"
    );
    assert!(body.contains(&format!("<D:href>{}</D:href>", env.default(ana))));
    assert!(body.contains("<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>"));
    assert!(body.contains("<C:supported-calendar-component-set><C:comp name=\"VEVENT\"/></C:supported-calendar-component-set>"));
    assert!(body.contains("<D:resourcetype><D:collection/><C:schedule-inbox/></D:resourcetype>"));
    assert!(body.contains("<D:privilege><D:write-content/></D:privilege>"));

    // Another user's home is not there; their principal shows little.
    let other = env
        .propfind(ana, &env.home(&env.bo), "0", "<D:displayname/>")
        .await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    let theirs = env
        .propfind(
            ana,
            &path::principal(env.bo.id),
            "0",
            "<D:displayname/><C:calendar-home-set/>",
        )
        .await;
    assert!(theirs.body.contains("<D:displayname>Bo</D:displayname>"));
    assert!(
        theirs
            .body
            .contains("<C:calendar-home-set/></D:prop><D:status>HTTP/1.1 404 Not Found")
    );

    let infinite = env
        .propfind(ana, &env.home(ana), "infinity", "<D:displayname/>")
        .await;
    assert_eq!(infinite.status, StatusCode::FORBIDDEN);
    assert_eq!(infinite.body, error_body("<D:propfind-finite-depth/>"));

    let allprop = env
        .call(ana, "PROPFIND", &env.default(ana), &[("depth", "0")], "")
        .await;
    assert!(allprop.body.contains("<D:resourcetype>"));
    assert!(
        !allprop.body.contains("getctag"),
        "CalDAV properties are not in allprop"
    );
    let names = env
        .call(
            ana,
            "PROPFIND",
            &env.default(ana),
            &[("depth", "0")],
            "<D:propfind xmlns:D=\"DAV:\"><D:propname/></D:propfind>",
        )
        .await;
    assert!(names.body.contains("<CS:getctag/>"), "{}", names.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn calendar_properties_mkcalendar_and_proppatch() {
    let env = env().await;
    let ana = &env.ana;
    let work = format!("{}work/", env.home(ana));
    let body = "<?xml version=\"1.0\"?><C:mkcalendar xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" \
        xmlns:A=\"http://apple.com/ns/ical/\"><D:set><D:prop><D:displayname>Work</D:displayname>\
        <A:calendar-color>#0b6e4fff</A:calendar-color><C:calendar-description>Team things</C:calendar-description>\
        <C:supported-calendar-component-set><C:comp name=\"VEVENT\"/><C:comp name=\"VTODO\"/></C:supported-calendar-component-set>\
        </D:prop></D:set></C:mkcalendar>";
    let made = env.call(ana, "MKCALENDAR", &work, &[], body).await;
    assert_eq!(made.status, StatusCode::CREATED);
    let again = env.call(ana, "MKCALENDAR", &work, &[], body).await;
    assert_eq!(again.status, StatusCode::METHOD_NOT_ALLOWED);
    let todo = "<C:mkcalendar xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop>\
        <C:supported-calendar-component-set><C:comp name=\"VTODO\"/></C:supported-calendar-component-set>\
        </D:prop></D:set></C:mkcalendar>";
    let reminders = env
        .call(
            ana,
            "MKCALENDAR",
            &format!("{}reminders/", env.home(ana)),
            &[],
            todo,
        )
        .await;
    assert_eq!(reminders.status, StatusCode::FORBIDDEN);
    let bad = env
        .call(
            ana,
            "MKCALENDAR",
            &format!("{}inbox2!/", env.home(ana)),
            &[],
            "",
        )
        .await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN);
    let extended = "<D:mkcol xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop>\
        <D:resourcetype><D:collection/><C:calendar/></D:resourcetype><D:displayname>Via MKCOL</D:displayname>\
        </D:prop></D:set></D:mkcol>";
    let mkcol = env
        .call(
            ana,
            "MKCOL",
            &format!("{}extended/", env.home(ana)),
            &[],
            extended,
        )
        .await;
    assert_eq!(mkcol.status, StatusCode::CREATED);
    let plain = env
        .call(ana, "MKCOL", &format!("{}plain/", env.home(ana)), &[], "")
        .await;
    assert_eq!(plain.status, StatusCode::FORBIDDEN);

    let props = env
        .propfind(ana, &work, "0", "<D:displayname/><A:calendar-color/><C:calendar-description/><CS:getctag/><D:sync-token/><C:max-resource-size/><C:schedule-calendar-transp/>")
        .await;
    let body = props.xml();
    assert!(body.contains("<D:displayname>Work</D:displayname>"));
    assert!(body.contains("<A:calendar-color>#0B6E4FFF</A:calendar-color>"));
    assert!(body.contains("<C:calendar-description>Team things</C:calendar-description>"));
    assert!(body.contains("<C:max-resource-size>1048576</C:max-resource-size>"));
    assert!(body.contains("<C:schedule-calendar-transp><C:opaque/></C:schedule-calendar-transp>"));
    let ctag = body
        .split("<CS:getctag>")
        .nth(1)
        .unwrap()
        .split("</CS:getctag>")
        .next()
        .unwrap()
        .to_owned();
    assert!(body.contains("<D:sync-token>urn:rustpost:sync:"));

    let patch = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\" xmlns:A=\"http://apple.com/ns/ical/\" \
        xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><A:calendar-color>#FF0000</A:calendar-color>\
        <A:calendar-order>3</A:calendar-order><C:default-alarm-vevent-datetime>x</C:default-alarm-vevent-datetime>\
        <A:refreshrate>P1D</A:refreshrate></D:prop></D:set></D:propertyupdate>";
    let patched = env.call(ana, "PROPPATCH", &work, &[], patch).await;
    assert_eq!(patched.status, StatusCode::MULTI_STATUS);
    assert!(patched.body.contains("<D:propstat><D:prop><A:calendar-color/><A:calendar-order/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>"), "{}", patched.body);
    assert!(patched.body.contains("<D:propstat><D:prop><C:default-alarm-vevent-datetime/><A:refreshrate/></D:prop><D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat>"), "{}", patched.body);
    let after = env
        .propfind(
            ana,
            &work,
            "0",
            "<A:calendar-color/><A:calendar-order/><CS:getctag/>",
        )
        .await;
    assert!(
        after
            .body
            .contains("<A:calendar-color>#FF0000FF</A:calendar-color>")
    );
    assert!(
        after
            .body
            .contains("<A:calendar-order>3</A:calendar-order>")
    );
    assert!(!after.body.contains(&ctag), "the ctag moved");

    let zone = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop>\
        <C:calendar-timezone>BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VTIMEZONE\r\nTZID:W. Europe Standard Time\r\n\
        END:VTIMEZONE\r\nEND:VCALENDAR\r\n</C:calendar-timezone></D:prop></D:set></D:propertyupdate>";
    let zoned = env.call(ana, "PROPPATCH", &work, &[], zone).await;
    assert!(zoned.body.contains("HTTP/1.1 200 OK"), "{}", zoned.body);
    let tz = env
        .propfind(ana, &work, "0", "<C:calendar-timezone/>")
        .await;
    assert!(tz.body.contains("TZID:Europe/Berlin"), "{}", tz.body);

    let delete_default = env.call(ana, "DELETE", &env.default(ana), &[], "").await;
    assert_eq!(delete_default.status, StatusCode::FORBIDDEN);
    let deleted = env
        .call(
            ana,
            "DELETE",
            &format!("{}extended/", env.home(ana)),
            &[],
            "",
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let home = env.call(ana, "DELETE", &env.home(ana), &[], "").await;
    assert_eq!(home.status, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn put_get_delete_with_etags() {
    let env = env().await;
    let ana = &env.ana;
    let href = format!("{}a.ics", env.default(ana));
    let text = event("a", "20261201T100000", "");
    let created = env.put(ana, &href, &text, &[("if-none-match", "*")]).await;
    assert_eq!(created.status, StatusCode::CREATED);
    let etag = created.header("etag").to_owned();
    assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");
    assert_eq!(created.header("schedule-tag"), "");

    let got = env.call(ana, "GET", &href, &[], "").await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.body, text.replace('\n', "\r\n"));
    assert_eq!(got.header("etag"), etag);
    assert_eq!(
        got.header("content-type"),
        "text/calendar; charset=utf-8; component=VEVENT"
    );
    assert!(got.header("last-modified").ends_with(" GMT"));
    let head = env.call(ana, "HEAD", &href, &[], "").await;
    assert!(head.body.is_empty());
    assert_eq!(
        head.header("content-length"),
        text.replace('\n', "\r\n").len().to_string()
    );
    let not_modified = env
        .call(ana, "GET", &href, &[("if-none-match", &etag)], "")
        .await;
    assert_eq!(not_modified.status, StatusCode::NOT_MODIFIED);

    let again = env.put(ana, &href, &text, &[("if-none-match", "*")]).await;
    assert_eq!(again.status, StatusCode::PRECONDITION_FAILED);
    let stale = env.put(ana, &href, &text, &[("if-match", "\"1-1\"")]).await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    let changed = event("a", "20261201T110000", "");
    let replaced = env.put(ana, &href, &changed, &[("if-match", &etag)]).await;
    assert_eq!(replaced.status, StatusCode::NO_CONTENT);
    let new_etag = replaced.header("etag").to_owned();
    assert!(!new_etag.is_empty() && new_etag != etag);

    // Text we would store differently (LF only) gets no ETag back.
    let lf = env
        .call(
            ana,
            "PUT",
            &format!("{}lf.ics", env.default(ana)),
            &[("content-type", "text/calendar")],
            &event("lf", "20261202T100000", "\n"),
        )
        .await;
    assert_eq!(lf.status, StatusCode::CREATED);
    assert_eq!(lf.header("etag"), "");

    let conflict = env
        .put(
            ana,
            &format!("{}b.ics", env.default(ana)),
            &event("a", "20261201T100000", ""),
            &[],
        )
        .await;
    assert_eq!(conflict.status, StatusCode::FORBIDDEN);
    assert_eq!(
        conflict.body,
        error_body(&format!(
            "<C:no-uid-conflict><D:href>{href}</D:href></C:no-uid-conflict>"
        ))
    );
    let work = format!("{}work/", env.home(ana));
    env.call(ana, "MKCALENDAR", &work, &[], "").await;
    let elsewhere = env
        .put(
            ana,
            &format!("{work}b.ics"),
            &event("a", "20261201T100000", ""),
            &[],
        )
        .await;
    assert_eq!(
        elsewhere.body,
        error_body(&format!(
            "<C:unique-scheduling-object-resource><D:href>{href}</D:href></C:unique-scheduling-object-resource>"
        ))
    );
    let new_uid = env
        .put(ana, &href, &event("other", "20261201T100000", ""), &[])
        .await;
    assert_eq!(
        new_uid.body,
        error_body(&format!(
            "<C:no-uid-conflict><D:href>{href}</D:href></C:no-uid-conflict>"
        ))
    );

    let html = env
        .call(ana, "PUT", &href, &[("content-type", "text/html")], "<p>")
        .await;
    assert_eq!(html.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(html.body, error_body("<C:supported-calendar-data/>"));
    let garbage = env.put(ana, &href, "not a calendar", &[]).await;
    assert_eq!(garbage.body, error_body("<C:valid-calendar-data/>"));
    let todo =
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\nBEGIN:VTODO\nUID:t\nEND:VTODO\nEND:VCALENDAR\n";
    let task = env
        .put(ana, &format!("{}t.ics", env.default(ana)), todo, &[])
        .await;
    assert_eq!(task.body, error_body("<C:supported-calendar-component/>"));
    let two_masters = format!("{}{}", event("m", "20261201T100000", ""), "")
        .replace("END:VCALENDAR\n", "")
        + &event("m", "20261202T100000", "")
            .replace("BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Test//EN\n", "");
    let invalid = env
        .put(
            ana,
            &format!("{}m.ics", env.default(ana)),
            &two_masters,
            &[],
        )
        .await;
    assert_eq!(
        invalid.body,
        error_body("<C:valid-calendar-object-resource/>")
    );
    let early = env
        .put(
            ana,
            &format!("{}e.ics", env.default(ana)),
            &event("e", "18000101T100000", ""),
            &[],
        )
        .await;
    assert_eq!(early.body, error_body("<C:min-date-time/>"));
    let no_collection = env
        .put(ana, &format!("{}missing/x.ics", env.home(ana)), &text, &[])
        .await;
    assert_eq!(no_collection.status, StatusCode::CONFLICT);
    let not_mine = env
        .put(ana, &format!("{}x.ics", env.default(&env.bo)), &text, &[])
        .await;
    assert_eq!(not_mine.status, StatusCode::NOT_FOUND);
    let big = env.put(ana, &href, &"X".repeat(MAX_BODY + 10), &[]).await;
    assert_eq!(big.status, StatusCode::PAYLOAD_TOO_LARGE);

    let wrong = env
        .call(ana, "DELETE", &href, &[("if-match", &etag)], "")
        .await;
    assert_eq!(wrong.status, StatusCode::PRECONDITION_FAILED);
    let deleted = env
        .call(ana, "DELETE", &href, &[("if-match", &new_etag)], "")
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = env.call(ana, "GET", &href, &[], "").await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    let collection = env.call(ana, "GET", &env.default(ana), &[], "").await;
    assert_eq!(collection.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test(flavor = "multi_thread")]
async fn moves_between_calendars() {
    let env = env().await;
    let ana = &env.ana;
    let work = format!("{}work/", env.home(ana));
    env.call(ana, "MKCALENDAR", &work, &[], "").await;
    let href = format!("{}a.ics", env.default(ana));
    env.put(ana, &href, &event("a", "20261201T100000", ""), &[])
        .await;
    let moved = env
        .call(
            ana,
            "MOVE",
            &href,
            &[(
                "destination",
                &format!("https://mail.example.org{work}a.ics"),
            )],
            "",
        )
        .await;
    assert_eq!(moved.status, StatusCode::CREATED);
    assert_eq!(
        env.call(ana, "GET", &href, &[], "").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.call(ana, "GET", &format!("{work}a.ics"), &[], "")
            .await
            .status,
        StatusCode::OK
    );
    env.put(ana, &href, &event("b", "20261201T100000", ""), &[])
        .await;
    let taken = env
        .call(
            ana,
            "MOVE",
            &href,
            &[("destination", &format!("{work}a.ics"))],
            "",
        )
        .await;
    assert_eq!(taken.status, StatusCode::PRECONDITION_FAILED);
    let elsewhere = env
        .call(
            ana,
            "MOVE",
            &href,
            &[("destination", &format!("{}x.ics", env.default(&env.bo)))],
            "",
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::FORBIDDEN);
}

const QUERY: &str = "<?xml version=\"1.0\"?><C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
    <D:prop><D:getetag/>{data}</D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">\
    {range}{inner}</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>";

fn query(data: &str, range: &str, inner: &str) -> String {
    QUERY
        .replace("{data}", data)
        .replace("{range}", range)
        .replace("{inner}", inner)
}

#[tokio::test(flavor = "multi_thread")]
async fn reports_query_multiget_and_free_busy() {
    let env = env().await;
    let ana = &env.ana;
    let cal = env.default(ana);
    // Weekly at 09:00 Madrid from 23 March 2026: across the DST change.
    env.put(
        ana,
        &format!("{cal}weekly.ics"),
        &event("weekly", "20260323T090000", "RRULE:FREQ=WEEKLY;COUNT=4\n"),
        &[],
    )
    .await;
    env.put(
        ana,
        &format!("{cal}single.ics"),
        &event("single", "20260601T100000", "LOCATION:Room 7\n"),
        &[],
    )
    .await;
    env.put(
        ana,
        &format!("{cal}free.ics"),
        &event("free", "20260330T120000", "TRANSP:TRANSPARENT\n"),
        &[],
    )
    .await;

    let range = "<C:time-range start=\"20260329T000000Z\" end=\"20260331T000000Z\"/>";
    let found = env.report(ana, &cal, &query("", range, "")).await;
    assert_eq!(found.status, StatusCode::MULTI_STATUS);
    assert!(
        found.body.contains("weekly.ics") && found.body.contains("free.ics"),
        "{}",
        found.body
    );
    assert!(!found.body.contains("single.ics"));
    let none = env
        .report(
            ana,
            &cal,
            &query(
                "",
                "<C:time-range start=\"20260414T000000Z\" end=\"20260501T000000Z\"/>",
                "",
            ),
        )
        .await;
    assert!(
        !none.body.contains("<D:response>"),
        "COUNT=4 ends on 13 April: {}",
        none.body
    );
    let text = env
        .report(ana, &cal, &query("", "", "<C:prop-filter name=\"LOCATION\"><C:text-match collation=\"i;ascii-casemap\">room 7</C:text-match></C:prop-filter>"))
        .await;
    assert!(
        text.body.contains("single.ics") && !text.body.contains("weekly.ics"),
        "{}",
        text.body
    );
    let undefined = env
        .report(
            ana,
            &cal,
            &query(
                "",
                "",
                "<C:prop-filter name=\"RRULE\"><C:is-not-defined/></C:prop-filter>",
            ),
        )
        .await;
    assert!(!undefined.body.contains("weekly.ics") && undefined.body.contains("single.ics"));
    let todos = env
        .report(ana, &cal, "<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop>\
            <C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VTODO\"/></C:comp-filter></C:filter></C:calendar-query>")
        .await;
    assert!(!todos.body.contains("<D:response>"));

    let expanded = env
        .report(ana, &cal, &query("<C:calendar-data><C:expand start=\"20260320T000000Z\" end=\"20260401T000000Z\"/></C:calendar-data>", range, ""))
        .await;
    let body = &expanded.body;
    assert!(
        body.contains("DTSTART:20260323T080000Z") && body.contains("DTSTART:20260330T070000Z"),
        "{body}"
    );
    assert!(body.contains("RECURRENCE-ID:20260330T070000Z"));
    assert!(!body.contains("RRULE"));
    assert!(body.contains("&#13;\n"), "CR kept through XML");

    let multiget = format!(
        "<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/><C:calendar-data/></D:prop>\
         <D:href>{cal}single.ics</D:href><D:href>{cal}missing.ics</D:href></C:calendar-multiget>"
    );
    let got = env.report(ana, &cal, &multiget).await;
    assert!(got.body.contains("SUMMARY:Event single"));
    assert!(got.body.contains(&format!("<D:response><D:href>{cal}missing.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>")));
    let on_home = env.report(ana, &env.home(ana), &multiget).await;
    assert!(on_home.body.contains("SUMMARY:Event single"));

    let fb = "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20260329T000000Z\" end=\"20260331T000000Z\"/></C:free-busy-query>";
    let busy = env.report(ana, &cal, fb).await;
    assert_eq!(busy.status, StatusCode::OK);
    assert_eq!(busy.header("content-type"), "text/calendar; charset=utf-8");
    assert!(
        busy.body
            .contains("FREEBUSY;FBTYPE=BUSY:20260330T070000Z/20260330T080000Z"),
        "{}",
        busy.body
    );
    assert!(
        !busy.body.contains("T100000Z/"),
        "transparent events are free"
    );
    let wide = fb.replace("20260331T000000Z", "20260701T000000Z");
    let too_wide = env.report(ana, &cal, &wide).await;
    assert_eq!(too_wide.body, error_body("<C:max-date-time/>"));
    let unknown = env
        .report(ana, &cal, "<D:acl-principal-prop-set xmlns:D=\"DAV:\"/>")
        .await;
    assert_eq!(unknown.body, error_body("<D:supported-report/>"));
    let too_many: String = (0..1001)
        .map(|i| format!("<D:href>{cal}{i}.ics</D:href>"))
        .collect();
    let limit = env
        .report(ana, &cal, &format!("<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">{too_many}</C:calendar-multiget>"))
        .await;
    assert_eq!(
        limit.body,
        error_body("<D:number-of-matches-within-limits/>")
    );
}

fn sync(token: &str, limit: Option<usize>) -> String {
    let limit = limit
        .map(|n| format!("<D:limit><D:nresults>{n}</D:nresults></D:limit>"))
        .unwrap_or_default();
    format!(
        "<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token>{token}</D:sync-token><D:sync-level>1</D:sync-level>\
         {limit}<D:prop><D:getetag/></D:prop></D:sync-collection>"
    )
}

fn token_of(body: &str) -> String {
    body.rsplit("<D:sync-token>")
        .next()
        .unwrap()
        .split("</D:sync-token>")
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_collection() {
    let env = env().await;
    let ana = &env.ana;
    let cal = env.default(ana);
    for name in ["a", "b", "c"] {
        env.put(
            ana,
            &format!("{cal}{name}.ics"),
            &event(name, "20261201T100000", ""),
            &[],
        )
        .await;
    }
    let full = env.report(ana, &cal, &sync("", None)).await;
    assert_eq!(full.body.matches("<D:getetag>").count(), 3, "{}", full.body);
    let token = token_of(&full.body);
    assert!(token.starts_with("urn:rustpost:sync:"));
    let nothing = env.report(ana, &cal, &sync(&token, None)).await;
    assert!(!nothing.body.contains("<D:response>"));
    assert_eq!(token_of(&nothing.body), token);

    env.put(
        ana,
        &format!("{cal}d.ics"),
        &event("d", "20261201T100000", ""),
        &[],
    )
    .await;
    env.call(ana, "DELETE", &format!("{cal}a.ics"), &[], "")
        .await;
    let delta = env.report(ana, &cal, &sync(&token, None)).await;
    assert!(
        delta
            .body
            .contains(&format!("<D:href>{cal}d.ics</D:href><D:propstat>"))
    );
    assert!(delta.body.contains(&format!("<D:response><D:href>{cal}a.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>")));
    assert!(!delta.body.contains("b.ics"));

    let first = env.report(ana, &cal, &sync("", Some(2))).await;
    assert_eq!(first.body.matches("<D:getetag>").count(), 2);
    assert!(first.body.contains(&format!("<D:response><D:href>{cal}</D:href><D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>")), "{}", first.body);
    let rest = env
        .report(ana, &cal, &sync(&token_of(&first.body), Some(2)))
        .await;
    assert_eq!(rest.body.matches("<D:getetag>").count(), 1);
    // The status line, not the bare digits: hrefs carry the account's
    // random id, whose hex digits contain "507" in about one run in 140.
    assert!(
        !rest.body.contains("507 Insufficient Storage"),
        "{}",
        rest.body
    );

    for bad in [
        "urn:rustpost:sync:1:1",
        "nonsense",
        &token.replace("sync:", "sync:9"),
    ] {
        let refused = env.report(ana, &cal, &sync(bad, None)).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{bad}");
        assert_eq!(refused.body, error_body("<D:valid-sync-token/>"));
    }
    let ahead = token
        .rsplit_once(':')
        .map(|(head, _)| format!("{head}:999999"))
        .unwrap();
    assert_eq!(
        env.report(ana, &cal, &sync(&ahead, None)).await.body,
        error_body("<D:valid-sync-token/>")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_calendars_in_the_sharees_home() {
    let env = env().await;
    let (ana, bo) = (&env.ana, &env.bo);
    let calendars = env.dav.calendars().unwrap();
    let actor = rp_calendar::Actor::new(ana);
    let home = calendars
        .calendars_of(&actor, ana.id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.is_default)
        .unwrap();
    env.put(
        ana,
        &format!("{}p.ics", env.default(ana)),
        &event(
            "p",
            "20261201T100000",
            "CLASS:PRIVATE\nDESCRIPTION:Secret\n",
        ),
        &[],
    )
    .await;
    calendars
        .share(&actor, home.id, bo.id, ShareAccess::Read)
        .await
        .unwrap();

    let listing = env
        .propfind(
            bo,
            &env.home(bo),
            "1",
            "<D:resourcetype/><D:current-user-privilege-set/><D:owner/>",
        )
        .await;
    let alias = format!("{}shared.{}.{}/", env.home(bo), ana.id, home.id);
    let body = &listing.body;
    assert!(
        body.contains(&format!("<D:href>{alias}</D:href>")),
        "{body}"
    );
    assert!(
        body.contains("<D:resourcetype><D:collection/><C:calendar/><CS:shared/></D:resourcetype>")
    );
    assert!(body.contains(&format!(
        "<D:owner><D:href>{}</D:href></D:owner>",
        path::principal(ana.id)
    )));
    let part = body.split(&alias).nth(1).unwrap();
    assert!(
        !part
            .split("</D:response>")
            .next()
            .unwrap()
            .contains("<D:write"),
        "read-only: {part}"
    );

    let owner_view = env
        .propfind(ana, &env.default(ana), "0", "<D:resourcetype/><D:acl/>")
        .await;
    assert!(owner_view.body.contains("<CS:shared-owner/>"));
    assert!(owner_view.body.contains(&path::principal(bo.id)));

    let read = env.call(bo, "GET", &format!("{alias}p.ics"), &[], "").await;
    assert_eq!(read.status, StatusCode::OK);
    assert!(!read.body.contains("Secret") && !read.body.contains("SUMMARY"));
    let write = env
        .put(
            bo,
            &format!("{alias}new.ics"),
            &event("n", "20261201T100000", ""),
            &[],
        )
        .await;
    assert_eq!(write.status, StatusCode::FORBIDDEN);
    assert_eq!(
        write.body,
        error_body(&format!(
            "<D:need-privileges><D:resource><D:href>{alias}new.ics</D:href><D:privilege><D:write/></D:privilege></D:resource></D:need-privileges>"
        ))
    );

    calendars
        .share(&actor, home.id, bo.id, ShareAccess::Write)
        .await
        .unwrap();
    let listing = env
        .propfind(bo, &alias, "0", "<D:current-user-privilege-set/>")
        .await;
    assert!(
        listing
            .body
            .contains("<D:privilege><D:write-content/></D:privilege>")
    );
    let write = env
        .put(
            bo,
            &format!("{alias}new.ics"),
            &event("n", "20261201T100000", ""),
            &[],
        )
        .await;
    assert_eq!(write.status, StatusCode::CREATED);
    let meeting = event(
        "m",
        "20261201T100000",
        "ORGANIZER:mailto:ana@example.org\nATTENDEE:mailto:x@else.net\n",
    );
    let scheduled = env.put(bo, &format!("{alias}m.ics"), &meeting, &[]).await;
    assert_eq!(
        scheduled.body,
        error_body("<C:allowed-organizer-scheduling-object-change/>")
    );
    let rename = "<D:propertyupdate xmlns:D=\"DAV:\"><D:set><D:prop><D:displayname>Ana's</D:displayname></D:prop></D:set></D:propertyupdate>";
    let renamed = env.call(bo, "PROPPATCH", &alias, &[], rename).await;
    assert!(renamed.body.contains("HTTP/1.1 200 OK"));
    let unsubscribe = env.call(bo, "DELETE", &alias, &[], "").await;
    assert_eq!(unsubscribe.status, StatusCode::NO_CONTENT);
    let after = env
        .propfind(bo, &env.home(bo), "1", "<D:resourcetype/>")
        .await;
    assert!(!after.body.contains("shared."));
    assert_eq!(
        env.call(ana, "GET", &format!("{}new.ics", env.default(ana)), &[], "")
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn principals_search_expand_and_outbox() {
    let env = env().await;
    let (ana, bo) = (&env.ana, &env.bo);
    let search = "<D:principal-property-search xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" test=\"anyof\">\
        <D:property-search><D:prop><D:displayname/></D:prop><D:match>bo</D:match></D:property-search>\
        <D:property-search><D:prop><C:calendar-user-address-set/></D:prop><D:match>mailto:bo@</D:match></D:property-search>\
        <D:prop><D:displayname/><C:calendar-user-address-set/><C:calendar-home-set/></D:prop></D:principal-property-search>";
    let found = env
        .call(ana, "REPORT", "/dav/principals/", &[("depth", "0")], search)
        .await;
    assert_eq!(found.status, StatusCode::MULTI_STATUS);
    assert_eq!(
        found.body.matches("<D:response>").count(),
        1,
        "{}",
        found.body
    );
    assert!(found.body.contains("<D:displayname>Bo</D:displayname>"));
    assert!(found.body.contains("mailto:bo@example.org"));
    assert!(
        found
            .body
            .contains("<C:calendar-home-set/></D:prop><D:status>HTTP/1.1 404")
    );
    let short = search.replace(">bo<", ">b<").replace("mailto:bo@", "b");
    let nothing = env
        .call(ana, "REPORT", "/dav/principals/", &[], &short)
        .await;
    assert!(!nothing.body.contains("<D:response>"));
    let set = env
        .call(
            ana,
            "REPORT",
            "/dav/principals/",
            &[],
            "<D:principal-search-property-set xmlns:D=\"DAV:\"/>",
        )
        .await;
    assert!(
        set.body
            .contains("<D:principal-search-property><D:prop><D:displayname/></D:prop>")
    );

    let expand = "<D:expand-property xmlns:D=\"DAV:\"><D:property name=\"calendar-proxy-write-for\" namespace=\"http://calendarserver.org/ns/\">\
        <D:property name=\"displayname\"/></D:property><D:property name=\"calendar-home-set\" namespace=\"urn:ietf:params:xml:ns:caldav\"/>\
        </D:expand-property>";
    let expanded = env
        .call(ana, "REPORT", &path::principal(ana.id), &[], expand)
        .await;
    assert!(
        expanded.body.contains("<CS:calendar-proxy-write-for/>"),
        "{}",
        expanded.body
    );
    assert!(expanded.body.contains(&format!(
        "<C:calendar-home-set><D:href>{}</D:href></C:calendar-home-set>",
        env.home(ana)
    )));

    env.put(
        bo,
        &format!("{}b.ics", env.default(bo)),
        &event("b", "20261201T100000", ""),
        &[],
    )
    .await;
    let request = "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\nMETHOD:REQUEST\nBEGIN:VFREEBUSY\nUID:fb1\nDTSTAMP:20261101T000000Z\n\
        DTSTART:20261201T000000Z\nDTEND:20261202T000000Z\nORGANIZER:mailto:ana.garcia@example.org\n\
        ATTENDEE:mailto:bo@example.org\nATTENDEE:mailto:someone@else.net\nEND:VFREEBUSY\nEND:VCALENDAR\n";
    let outbox = format!("{}outbox/", env.home(ana));
    let answer = env
        .call(
            ana,
            "POST",
            &outbox,
            &[("content-type", "text/calendar")],
            request,
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let body = &answer.body;
    assert!(body.contains("<C:recipient><D:href>mailto:bo@example.org</D:href></C:recipient><C:request-status>2.0;Success</C:request-status>"), "{body}");
    assert!(
        body.contains("FREEBUSY;FBTYPE=BUSY:20261201T090000Z/20261201T100000Z"),
        "{body}"
    );
    assert!(body.contains("METHOD:REPLY"));
    assert!(body.contains("<C:recipient><D:href>mailto:someone@else.net</D:href></C:recipient><C:request-status>3.7;Invalid calendar user</C:request-status></C:response>"));
    let not_me = request.replace("ana.garcia@example.org", "bo@example.org");
    let refused = env.call(ana, "POST", &outbox, &[], &not_me).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let invite =
        event("x", "20261201T100000", "").replace("VERSION:2.0\n", "VERSION:2.0\nMETHOD:REQUEST\n");
    let old_style = env.call(ana, "POST", &outbox, &[], &invite).await;
    assert_eq!(old_style.body, error_body("<C:valid-scheduling-message/>"));
    let inbox = env
        .propfind(
            ana,
            &format!("{}inbox/", env.home(ana)),
            "0",
            "<C:schedule-default-calendar-URL/>",
        )
        .await;
    assert!(
        inbox
            .body
            .contains(&format!("<D:href>{}</D:href>", env.default(ana)))
    );
}
