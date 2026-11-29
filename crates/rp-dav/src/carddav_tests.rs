//! CardDAV requests and responses (docs/contacts.md section 4).

use super::*;
use axum::http::Request as HttpRequest;
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_store::Store;
use std::sync::Arc;

struct Env {
    _dir: tempfile::TempDir,
    dav: Dav,
    store: Arc<rp_store_postgres::PostgresStore>,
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
}

async fn env_with(calendars: bool, dav_directory: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = Arc::new(FsBlobStore::new(dir.path().join("blobs")));
    let mail = Mail::new(store.clone() as Arc<dyn Store>, blobs.clone());
    let org = store.create_org("example.org").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let ana = store
        .create_account(org, "ana@example.org", "Ana García")
        .await
        .unwrap();
    let bo = store
        .create_account(org, "bo@example.org", "Bo Lind")
        .await
        .unwrap();
    let calendars = calendars.then(|| {
        Calendars::new(
            store.clone() as Arc<dyn rp_store::CalendarStore>,
            mail.clone(),
            rp_calendar::Config::default(),
        )
        .unwrap()
    });
    let contacts = Contacts::new(
        store.clone() as Arc<dyn rp_store::ContactStore>,
        blobs,
        Arc::new(rp_bus::LocalBus::new()),
        rp_contacts::Config { dav_directory },
    );
    contacts.index_directory(100).await.unwrap();
    Env {
        _dir: dir,
        dav: Dav::new(calendars, Some(contacts)),
        store,
        ana,
        bo,
    }
}

async fn env() -> Env {
    env_with(true, true).await
}

const NS: &str = "xmlns:D=\"DAV:\" xmlns:R=\"urn:ietf:params:xml:ns:carddav\" \
    xmlns:CS=\"http://calendarserver.org/ns/\"";

fn error_body(inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error {}>{inner}</D:error>",
        xml::NAMESPACES
    )
}

const APPLE: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nPRODID:-//Apple Inc.//macOS 15.1//EN\r\n\
N:García;Ana;;;\r\nFN:Ana García\r\nitem1.EMAIL;type=INTERNET;type=pref:ana@else.test\r\n\
item1.X-ABLabel:_$!<Other>!$_\r\nUID:A-1\r\nEND:VCARD\r\n";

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
            "<?xml version=\"1.0\"?><D:propfind {NS}><D:prop>{props}</D:prop></D:propfind>"
        );
        self.call(who, "PROPFIND", path, &[("depth", depth)], &body)
            .await
    }

    async fn report(&self, who: &Account, path: &str, body: &str) -> Reply {
        self.call(who, "REPORT", path, &[("depth", "1")], body)
            .await
    }

    fn book(&self, who: &Account) -> String {
        format!("{}default/", path::book_home(who.id))
    }

    async fn put(&self, who: &Account, href: &str, body: &str, headers: &[(&str, &str)]) -> Reply {
        let mut all = vec![("content-type", "text/vcard; charset=utf-8")];
        all.extend_from_slice(headers);
        self.call(who, "PUT", href, &all, body).await
    }
}

fn hrefs(body: &str) -> Vec<String> {
    let root = xml::parse(body).unwrap();
    root.children_named(xml::DAV, "response")
        .map(|r| r.child(xml::DAV, "href").unwrap().text().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_and_the_home() {
    let env = env().await;
    let ana = &env.ana;
    let options = env.call(ana, "OPTIONS", "/dav/", &[], "").await;
    assert_eq!(options.header("dav"), DAV_HEADER);
    let principal = env
        .propfind(
            ana,
            &path::principal(ana.id),
            "0",
            "<R:addressbook-home-set/><R:directory-gateway/><R:principal-address/>",
        )
        .await;
    assert_eq!(principal.status, StatusCode::MULTI_STATUS);
    let home = path::book_home(ana.id);
    assert!(principal.body.contains(&format!(
        "<R:addressbook-home-set><D:href>{home}</D:href></R:addressbook-home-set>"
    )));
    assert!(
        principal.body.contains(
            "<R:directory-gateway><D:href>/dav/directory/</D:href></R:directory-gateway>"
        )
    );
    assert!(principal.body.contains(&format!(
        "<R:principal-address><D:href>/dav/directory/{}.vcf</D:href></R:principal-address>",
        ana.id
    )));
    let listing = env
        .propfind(
            ana,
            &home,
            "1",
            "<D:resourcetype/><CS:getctag/><CS:me-card/>",
        )
        .await;
    assert_eq!(
        hrefs(&listing.body),
        [
            home.clone(),
            format!("{home}default/"),
            format!("{home}directory/")
        ]
    );
    assert!(
        listing.body.contains("<CS:me-card></CS:me-card>")
            || listing.body.contains("<CS:me-card/>")
    );
    let directory = env
        .propfind(
            ana,
            &format!("{home}directory/"),
            "0",
            "<D:current-user-privilege-set/><D:sync-token/>",
        )
        .await;
    assert!(
        directory
            .body
            .contains("<D:privilege><D:read/></D:privilege>")
    );
    assert!(!directory.body.contains("<D:write/>"));
    assert!(
        directory
            .body
            .contains(&format!("urn:rustpost:sync:gal:{}:", ana.org_id))
    );
    // Another user's home is not there.
    let other = env
        .propfind(ana, &path::book_home(env.bo.id), "0", "<D:displayname/>")
        .await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn put_get_and_the_precondition_bodies() {
    let env = env().await;
    let ana = &env.ana;
    let book = env.book(ana);
    let href = format!("{book}A-1.vcf");
    let created = env.put(ana, &href, APPLE, &[("if-none-match", "*")]).await;
    assert_eq!(created.status, StatusCode::CREATED);
    let etag = created.header("etag").to_owned();
    assert!(etag.starts_with('"'));
    let got = env.call(ana, "GET", &href, &[], "").await;
    assert_eq!(got.body, APPLE);
    assert_eq!(got.header("etag"), etag);
    assert_eq!(got.header("content-type"), "text/vcard; charset=utf-8");
    let v4 = env
        .call(
            ana,
            "GET",
            &href,
            &[("accept", "text/vcard; version=4.0")],
            "",
        )
        .await;
    assert!(v4.body.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));
    assert_eq!(v4.header("etag"), etag, "one ETag for every version");
    let refused = env
        .call(ana, "GET", &href, &[("accept", "application/json")], "")
        .await;
    assert_eq!(refused.status, StatusCode::NOT_ACCEPTABLE);
    let again = env.put(ana, &href, APPLE, &[("if-none-match", "*")]).await;
    assert_eq!(again.status, StatusCode::PRECONDITION_FAILED);
    // A UID conflict names the existing card.
    let work = format!("{}work/", path::book_home(ana.id));
    let mkcol = format!(
        "<D:mkcol {NS}><D:set><D:prop><D:resourcetype><D:collection/><R:addressbook/>\
         </D:resourcetype></D:prop></D:set></D:mkcol>"
    );
    assert_eq!(
        env.call(ana, "MKCOL", &work, &[], &mkcol).await.status,
        StatusCode::CREATED
    );
    let conflict = env.put(ana, &format!("{work}copy.vcf"), APPLE, &[]).await;
    assert_eq!(conflict.status, StatusCode::FORBIDDEN);
    assert_eq!(
        conflict.body,
        error_body(&format!(
            "<R:no-uid-conflict><D:href>{href}</D:href></R:no-uid-conflict>"
        ))
    );
    let changed = env
        .put(ana, &href, &APPLE.replace("UID:A-1", "UID:A-2"), &[])
        .await;
    assert_eq!(
        changed.body,
        error_body(&format!(
            "<R:no-uid-conflict><D:href>{href}</D:href></R:no-uid-conflict>"
        ))
    );
    for (text, condition) in [
        (
            "BEGIN:VCARD\r\nVERSION:2.1\r\nFN:x\r\nEND:VCARD\r\n",
            "<R:supported-address-data/>",
        ),
        (
            "BEGIN:VCARD\r\nVERSION:3.0\r\nbad\r\nEND:VCARD\r\n",
            "<R:valid-address-data/>",
        ),
        (
            "BEGIN:VCARD\r\nVERSION:3.0\r\nX-RUSTPOST-BLOB:0\r\nEND:VCARD\r\n",
            "<R:valid-address-data/>",
        ),
    ] {
        let reply = env.put(ana, &format!("{book}x.vcf"), text, &[]).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{condition}");
        assert_eq!(reply.body, error_body(condition));
    }
    let big = format!(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:big\r\nNOTE:{}\r\nEND:VCARD\r\n",
        "x".repeat(1_200_000)
    );
    let reply = env.put(ana, &format!("{book}big.vcf"), &big, &[]).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    let medium = format!(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:big\r\nNOTE:{}\r\nEND:VCARD\r\n",
        "x".repeat(1_048_600)
    );
    let reply = env.put(ana, &format!("{book}big.vcf"), &medium, &[]).await;
    assert_eq!(reply.body, error_body("<R:max-resource-size/>"));
    let media = env
        .call(
            ana,
            "PUT",
            &format!("{book}y.vcf"),
            &[("content-type", "text/plain")],
            APPLE,
        )
        .await;
    assert_eq!(media.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(media.body, error_body("<R:supported-address-data/>"));
    let missing = env
        .put(
            ana,
            &format!("{}nope/x.vcf", path::book_home(ana.id)),
            APPLE,
            &[],
        )
        .await;
    assert_eq!(missing.status, StatusCode::CONFLICT);
    let into_directory = env
        .put(
            ana,
            &format!("{}directory/x.vcf", path::book_home(ana.id)),
            APPLE,
            &[],
        )
        .await;
    assert_eq!(into_directory.status, StatusCode::FORBIDDEN);
    assert!(into_directory.body.contains("<D:need-privileges>"));
    // A PUT the server stores differently gets no ETag.
    let lf = APPLE.replace("UID:A-1", "UID:A-3").replace("\r\n", "\n\n");
    let reply = env.put(ana, &format!("{book}a3.vcf"), &lf, &[]).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    assert_eq!(reply.header("etag"), "", "blank lines dropped: no ETag");
    // DELETE and MOVE.
    let moved = env
        .call(
            ana,
            "MOVE",
            &format!("{book}a3.vcf"),
            &[("destination", &format!("{work}a3.vcf"))],
            "",
        )
        .await;
    assert_eq!(moved.status, StatusCode::CREATED);
    assert_eq!(
        env.call(ana, "GET", &format!("{work}a3.vcf"), &[], "")
            .await
            .status,
        StatusCode::OK
    );
    let stale = env
        .call(ana, "DELETE", &href, &[("if-match", "\"1-1\"")], "")
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(
        env.call(ana, "DELETE", &href, &[("if-match", &etag)], "")
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.call(ana, "DELETE", &book, &[], "").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.call(ana, "DELETE", &work, &[], "").await.status,
        StatusCode::NO_CONTENT
    );
    for method in ["COPY", "LOCK", "POST"] {
        assert_eq!(
            env.call(ana, method, &book, &[], "").await.status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn proppatch_and_the_me_card() {
    let env = env().await;
    let ana = &env.ana;
    let book = env.book(ana);
    env.put(ana, &format!("{book}A-1.vcf"), APPLE, &[]).await;
    let patch = format!(
        "<D:propertyupdate {NS}><D:set><D:prop><D:displayname>Mine</D:displayname>\
         <R:addressbook-description>Friends</R:addressbook-description><CS:unknown>x</CS:unknown>\
         </D:prop></D:set></D:propertyupdate>"
    );
    let reply = env.call(ana, "PROPPATCH", &book, &[], &patch).await;
    assert!(reply.body.contains(
        "<D:propstat><D:prop><D:displayname/><R:addressbook-description/></D:prop>\
         <D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
    ));
    assert!(reply.body.contains(
        "<D:propstat><D:prop><CS:unknown/></D:prop><D:status>HTTP/1.1 403 Forbidden</D:status>"
    ));
    let home = path::book_home(ana.id);
    let me = format!(
        "<D:propertyupdate {NS}><D:set><D:prop><CS:me-card><D:href>{book}A-1.vcf</D:href>\
         </CS:me-card></D:prop></D:set></D:propertyupdate>"
    );
    let reply = env.call(ana, "PROPPATCH", &home, &[], &me).await;
    assert!(reply.body.contains("200 OK"));
    let read = env.propfind(ana, &home, "0", "<CS:me-card/>").await;
    assert!(read.body.contains(&format!(
        "<CS:me-card><D:href>{book}A-1.vcf</D:href></CS:me-card>"
    )));
    let name = env.propfind(ana, &book, "0", "<D:displayname/>").await;
    assert!(name.body.contains("<D:displayname>Mine</D:displayname>"));
}

#[tokio::test(flavor = "multi_thread")]
async fn reports() {
    let env = env().await;
    let ana = &env.ana;
    let book = env.book(ana);
    env.put(ana, &format!("{book}A-1.vcf"), APPLE, &[]).await;
    for i in 0..3 {
        let text = format!(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:s{i}\r\nFN:Sync Person{i}\r\nEMAIL:s{i}@x.test\r\nEND:VCARD\r\n"
        );
        env.put(ana, &format!("{book}s{i}.vcf"), &text, &[]).await;
    }
    // sync-collection: everything, then a page with a 507.
    let sync = |token: &str, limit: &str| {
        format!(
            "<D:sync-collection {NS}><D:sync-token>{token}</D:sync-token><D:sync-level>1</D:sync-level>\
             {limit}<D:prop><D:getetag/></D:prop></D:sync-collection>"
        )
    };
    let full = env.report(ana, &book, &sync("", "")).await;
    assert_eq!(hrefs(&full.body).len(), 4);
    let page = env
        .report(
            ana,
            &book,
            &sync("", "<D:limit><D:nresults>2</D:nresults></D:limit>"),
        )
        .await;
    assert!(page.body.contains(&format!(
        "<D:response><D:href>{book}</D:href><D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
    )));
    let stale = env
        .report(ana, &book, &sync("urn:rustpost:sync:ab:999:1", ""))
        .await;
    assert_eq!(stale.body, error_body("<D:valid-sync-token/>"));
    let infinite = env
        .report(
            ana,
            &book,
            &sync("", "").replace("<D:sync-level>1", "<D:sync-level>infinite"),
        )
        .await;
    assert_eq!(infinite.status, StatusCode::FORBIDDEN);
    // multiget with a version and a missing href.
    let multiget = format!(
        "<R:addressbook-multiget {NS}><D:prop><R:address-data version=\"4.0\"/></D:prop>\
         <D:href>{book}A-1.vcf</D:href><D:href>{book}nope.vcf</D:href></R:addressbook-multiget>"
    );
    let reply = env.report(ana, &book, &multiget).await;
    assert!(reply.body.contains("VERSION:4.0"));
    assert!(reply.body.contains(&format!(
        "<D:response><D:href>{book}nope.vcf</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
    )));
    // addressbook-query.
    let query = |filter: &str| {
        format!(
            "<R:addressbook-query {NS}><D:prop><D:getetag/></D:prop><R:filter>{filter}</R:filter>\
             </R:addressbook-query>"
        )
    };
    let found = env
        .report(
            ana,
            &book,
            &query(
                "<R:prop-filter name=\"FN\"><R:text-match>GARCIA</R:text-match></R:prop-filter>",
            ),
        )
        .await;
    assert_eq!(hrefs(&found.body), [format!("{book}A-1.vcf")]);
    let starts = env
        .report(
            ana,
            &book,
            &query(
                "<R:prop-filter name=\"EMAIL\"><R:text-match match-type=\"starts-with\">s1@</R:text-match></R:prop-filter>",
            ),
        )
        .await;
    assert_eq!(hrefs(&starts.body), [format!("{book}s1.vcf")]);
    let collation = env
        .report(
            ana,
            &book,
            &query("<R:prop-filter name=\"FN\"><R:text-match collation=\"x\">a</R:text-match></R:prop-filter>"),
        )
        .await;
    assert_eq!(collation.body, error_body("<R:supported-collation/>"));
    // The gateway: no listing, no sync, a two-letter minimum, then a match.
    let gateway = env
        .propfind(ana, path::GATEWAY, "1", "<D:resourcetype/>")
        .await;
    assert_eq!(hrefs(&gateway.body), [path::GATEWAY.to_owned()]);
    assert!(gateway.body.contains("<R:directory/>"));
    let refused = env.report(ana, path::GATEWAY, &sync("", "")).await;
    assert_eq!(refused.body, error_body("<D:supported-report/>"));
    let broad = env
        .report(
            ana,
            path::GATEWAY,
            &query("<R:prop-filter name=\"FN\"><R:text-match>b</R:text-match></R:prop-filter>"),
        )
        .await;
    assert_eq!(broad.body, error_body("<R:supported-filter/>"));
    let bo = env
        .report(
            ana,
            path::GATEWAY,
            &query("<R:prop-filter name=\"FN\"><R:text-match>lind</R:text-match></R:prop-filter><R:prop-filter name=\"NICKNAME\"><R:text-match>lind</R:text-match></R:prop-filter>"),
        )
        .await;
    assert_eq!(
        hrefs(&bo.body),
        [path::gateway_card(&format!("{}.vcf", env.bo.id))]
    );
    let card = env
        .call(
            ana,
            "GET",
            &path::gateway_card(&format!("{}.vcf", env.bo.id)),
            &[],
            "",
        )
        .await;
    assert!(card.body.contains("FN:Bo Lind\r\n"));
    // The directory in the home syncs; the store moved its token.
    let home_dir = format!("{}directory/", path::book_home(ana.id));
    let dir = env.report(ana, &home_dir, &sync("", "")).await;
    assert_eq!(hrefs(&dir.body).len(), 2);
    let entries = rp_store::ContactStore::directory_count(&*env.store, ana.org_id)
        .await
        .unwrap();
    assert_eq!(entries, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn sharing_shows_the_alias() {
    let env = env().await;
    let (ana, bo) = (&env.ana, &env.bo);
    let contacts = env.dav.contacts().unwrap();
    let actor = rp_contacts::Actor::new(ana);
    let book = contacts.book_by_slug(&actor, "default").await.unwrap();
    contacts
        .share(&actor, book.id, bo.id, rp_contacts::ShareAccess::Read)
        .await
        .unwrap();
    let home = path::book_home(bo.id);
    let alias = format!("{home}shared.{}.{}/", ana.id, book.id);
    let listing = env
        .propfind(
            bo,
            &home,
            "1",
            "<D:resourcetype/><D:current-user-privilege-set/>",
        )
        .await;
    assert_eq!(
        hrefs(&listing.body),
        [
            home.clone(),
            format!("{home}default/"),
            alias.clone(),
            format!("{home}directory/")
        ]
    );
    let put = env.put(bo, &format!("{alias}x.vcf"), APPLE, &[]).await;
    assert_eq!(put.status, StatusCode::FORBIDDEN);
    assert!(put.body.contains("<D:need-privileges>"));
    // A sharee's DELETE of the alias only removes it from its home.
    assert_eq!(
        env.call(bo, "DELETE", &alias, &[], "").await.status,
        StatusCode::NO_CONTENT
    );
    let listing = env.propfind(bo, &home, "1", "<D:resourcetype/>").await;
    assert!(!hrefs(&listing.body).contains(&alias));
    assert!(contacts.book(&actor, ana.id, book.id).await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn features_turned_off() {
    let env = env_with(false, false).await;
    let ana = &env.ana;
    assert_eq!(
        env.call(ana, "OPTIONS", "/dav/", &[], "")
            .await
            .header("dav"),
        dav_header(false, true)
    );
    let calendars = env
        .propfind(ana, &path::home(ana.id), "0", "<D:displayname/>")
        .await;
    assert_eq!(calendars.status, StatusCode::NOT_FOUND);
    let principal = env
        .propfind(ana, &path::principal(ana.id), "0", "<C:calendar-home-set xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/><R:addressbook-home-set/>")
        .await;
    assert!(principal.body.contains("<R:addressbook-home-set><D:href>"));
    assert!(!principal.body.contains("<C:calendar-home-set><D:href>"));
    let home = path::book_home(ana.id);
    let listing = env.propfind(ana, &home, "1", "<D:resourcetype/>").await;
    assert_eq!(
        hrefs(&listing.body),
        [home.clone(), format!("{home}default/")]
    );
    let dir = env
        .propfind(ana, &format!("{home}directory/"), "0", "<D:resourcetype/>")
        .await;
    assert_eq!(dir.status, StatusCode::NOT_FOUND, "dav_directory = false");
}
