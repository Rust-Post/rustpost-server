#!/usr/bin/env python3
"""Scripted CardDAV client test of the running binary (docs/contacts.md 9.1).

Plays the request sequences the target clients use (Apple Contacts,
Thunderbird, DAVx5, CalDav Synchronizer) against a real server over HTTPS:
discovery from /.well-known/carddav to the book list, default first; MKCOL
of a book; PUT with If-None-Match, a conflicting PUT (412) and a UID
conflict in another book (403 body checked); an Apple 3.0 group and a 4.0
group; GET with Accept versions; address-data version in multiget;
sync-collection from empty, after changes, after deletes, with nresults
and with a stale token; ctag and ETag listing; addressbook-query with
text-match; CS:me-card set and read; the directory, with a user added,
renamed, hidden and deleted through the admin API and seen by sync as
added, changed, removed and removed, the token moving the same for two
users; the gateway refusing Depth 1 listing and sync and answering a
query; a photo over 8 KiB round-tripping byte for byte; a share appearing
read-only and then read-write; Basic authentication failures and a foreign
Origin; and two server processes on one database.

Shares are created through JMAP when the server offers the contacts
capability (work package B), else directly in the database, as caldav.py
did before calendar sharing reached JMAP. Hiding a user goes through the
admin API's `directory` object when the server has it, else through the
database the same way.

Usage: interop/carddav.py path/to/rustpost [--postgres URL]
Standard library only, plus the `openssl` command, like interop/e2e.py.
"""

import argparse
import base64
import http.client
import importlib.util
import json
import os
import re
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("e2e", HERE / "e2e.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

DOMAIN = e2e.DOMAIN
ANA = f"ana@{DOMAIN}"
BO = f"bo@{DOMAIN}"
EVE = f"eve@{DOMAIN}"
ADMIN = e2e.ADMIN
PASSWORD = e2e.PASSWORD
NS = {
    "D": "DAV:",
    "R": "urn:ietf:params:xml:ns:carddav",
    "CS": "http://calendarserver.org/ns/",
}
XMLNS = " ".join(f'xmlns:{p}="{u}"' for p, u in NS.items())
CONTACTS_USING = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:contacts"]
check = e2e.check


class Reply:
    def __init__(self, response, body):
        self.status = response.status
        self.headers = {k.lower(): v for k, v in response.getheaders()}
        self.raw = body
        self.body = body.decode("utf-8", "replace")

    def xml(self):
        return ET.fromstring(self.body)

    def responses(self):
        """{href: element} of a multistatus."""
        return {r.find("D:href", NS).text: r for r in self.xml().findall("D:response", NS)}


def prop(response, path):
    """A property found with status 200 in a D:response."""
    for propstat in response.findall("D:propstat", NS):
        if "200" in propstat.find("D:status", NS).text:
            found = propstat.find(f"D:prop/{path}", NS)
            if found is not None:
                return found
    return None


def status_of(response):
    found = response.find("D:status", NS)
    return found.text if found is not None else ""


class Dav:
    def __init__(self, server, user, password=PASSWORD):
        self.port = server.http_port
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def request(self, method, path, body=None, headers=None, auth=True):
        connection = http.client.HTTPSConnection(
            e2e.HOST, self.port, context=e2e.tls_context(), timeout=20
        )
        all_headers = dict(headers or {})
        if auth:
            all_headers["Authorization"] = self.auth
        if body is not None and "Content-Type" not in all_headers:
            all_headers["Content-Type"] = "application/xml; charset=utf-8"
        payload = body.encode() if isinstance(body, str) else body
        connection.request(method, path, body=payload, headers=all_headers)
        response = connection.getresponse()
        reply = Reply(response, response.read())
        connection.close()
        return reply

    def propfind(self, path, props, depth="0"):
        body = f'<?xml version="1.0"?><D:propfind {XMLNS}><D:prop>{props}</D:prop></D:propfind>'
        return self.request("PROPFIND", path, body, {"Depth": depth})

    def report(self, path, body, depth="1"):
        return self.request("REPORT", path, f'<?xml version="1.0"?>{body}', {"Depth": depth})

    def put(self, path, vcf, headers=None):
        all_headers = {"Content-Type": "text/vcard; charset=utf-8", **(headers or {})}
        return self.request("PUT", path, vcf.replace("\n", "\r\n"), all_headers)


def crlf(text):
    return text.replace("\n", "\r\n")


def apple_card(uid, name, email, extra=""):
    given, family = name.split(" ", 1)
    return (
        "BEGIN:VCARD\nVERSION:3.0\nPRODID:-//Apple Inc.//macOS 15.1//EN\n"
        f"N:{family};{given};;;\nFN:{name}\n"
        f"item1.EMAIL;type=INTERNET;type=pref:{email}\nitem1.X-ABLabel:_$!<Other>!$_\n"
        f"{extra}UID:{uid}\nREV:2026-11-20T10:00:00Z\nEND:VCARD\n"
    )


def thunderbird_card(uid, name, email):
    return (
        "BEGIN:VCARD\nVERSION:4.0\n"
        f"EMAIL;PREF=1:{email}\nFN:{name}\nN:{name.split()[-1]};{name.split()[0]};;;\n"
        f"UID:{uid}\nEND:VCARD\n"
    )


def sync_body(token, limit=None, data=""):
    nresults = f"<D:limit><D:nresults>{limit}</D:nresults></D:limit>" if limit else ""
    return (
        f'<D:sync-collection {XMLNS}><D:sync-token>{token}</D:sync-token>'
        f"<D:sync-level>1</D:sync-level>{nresults}<D:prop><D:getetag/>{data}</D:prop>"
        "</D:sync-collection>"
    )


def sync_token(reply):
    return reply.xml().find("D:sync-token", NS).text


def text_query(text, props="FN", match="contains", test="anyof"):
    filters = "".join(
        f'<R:prop-filter name="{p}"><R:text-match collation="i;unicode-casemap" '
        f'match-type="{match}">{text}</R:text-match></R:prop-filter>'
        for p in props.split(",")
    )
    return (
        f'<R:addressbook-query {XMLNS}><D:prop><D:getetag/><R:address-data/></D:prop>'
        f'<R:filter test="{test}">{filters}</R:filter></R:addressbook-query>'
    )


def discover(dav):
    """Apple's and Thunderbird's chain: well-known, principal, home."""
    redirect = dav.request("PROPFIND", "/.well-known/carddav", auth=False)
    check(redirect.status == 301 and redirect.headers["location"] == "/dav/",
          "/.well-known/carddav redirects to /dav/ without authentication")
    root = dav.propfind("/dav/", "<D:current-user-principal/>")
    check(root.status == 207 and "addressbook" in root.headers.get("dav", ""),
          "PROPFIND /dav/ is 207 and DAV announces addressbook")
    principal = root.xml().find(".//D:current-user-principal/D:href", NS).text
    me = dav.propfind(principal, "<R:addressbook-home-set/><R:directory-gateway/>"
                      "<R:principal-address/><D:displayname/>")
    home = me.xml().find(".//R:addressbook-home-set/D:href", NS).text
    gateway = me.xml().find(".//R:directory-gateway/D:href", NS).text
    listing = dav.propfind(home, "<D:resourcetype/><D:displayname/><CS:getctag/><D:sync-token/>"
                           "<R:supported-address-data/><D:current-user-privilege-set/>", "1")
    books = [
        href for href, r in listing.responses().items()
        if r.find(".//D:resourcetype/R:addressbook", NS) is not None
    ]
    return principal, home, gateway, books, listing, me


def test_discovery_and_mkcol(ana):
    print("discovery and MKCOL")
    principal, home, gateway, books, listing, me = discover(ana)
    check(home.startswith("/dav/addressbooks/") and gateway == "/dav/directory/",
          "home-set and directory-gateway are on the principal")
    check(books[0] == f"{home}default/", "the default book is listed first (macOS shows only it)")
    check(books[-1] == f"{home}directory/", "the directory is the last collection of the home")
    default = listing.responses()[f"{home}default/"]
    versions = sorted(e.get("version") for e in
                      prop(default, "R:supported-address-data").findall("R:address-data-type", NS))
    check(versions == ["3.0", "4.0"], "supported-address-data lists 3.0 and 4.0")
    check(prop(default, "CS:getctag") is not None, "the book has a ctag (Apple needs it)")
    check(prop(default, ".//D:privilege/D:write-content") is not None, "the owner can write")
    directory = listing.responses()[f"{home}directory/"]
    check(prop(directory, ".//D:privilege/D:write") is None
          and prop(directory, ".//D:privilege/D:read") is not None,
          "directory/ is read-only to Thunderbird's privilege check")
    work = f"{home}work/"
    body = (f'<D:mkcol {XMLNS}><D:set><D:prop><D:resourcetype><D:collection/><R:addressbook/>'
            "</D:resourcetype><D:displayname>Work</D:displayname>"
            "<R:addressbook-description>Colleagues</R:addressbook-description></D:prop></D:set></D:mkcol>")
    check(ana.request("MKCOL", work, body).status == 201, "extended MKCOL of an address book is 201")
    check(ana.request("MKCOL", work, body).status == 405, "MKCOL on an existing path is 405")
    plain = (f'<D:mkcol {XMLNS}><D:set><D:prop><D:resourcetype><D:collection/></D:resourcetype>'
             "</D:prop></D:set></D:mkcol>")
    check(ana.request("MKCOL", f"{home}plain/", plain).status == 403, "a plain collection is 403")
    check(ana.request("MKCOL", f"{home}shared.x/", body).status == 403, "a reserved slug is 403")
    named = ana.propfind(work, "<D:displayname/><R:addressbook-description/>").responses()[work]
    check(prop(named, "D:displayname").text == "Work"
          and prop(named, "R:addressbook-description").text == "Colleagues",
          "MKCOL applied displayname and description")
    return principal, home, gateway, work, me


def test_put_get_conflicts(ana, home, work):
    print("PUT, GET, preconditions and UID conflicts")
    book = f"{home}default/"
    uid = "5B2C9A1E-7D4F-4C1B-9E3A-0F6D2B8C1A11"
    href = f"{book}{uid}.vcf"
    text = apple_card(uid, "Ana García", "ana.g@else.test",
                      "item2.ADR;type=HOME:;;Calle Mayor 1;Madrid;;28013;Spain\nitem2.X-ABADR:es\n"
                      "X-ABShowAs:PERSON\nBDAY;X-APPLE-OMIT-YEAR=1604:1604-03-15\n")
    created = ana.put(href, text, {"If-None-Match": "*"})
    check(created.status == 201 and created.headers.get("etag"), "PUT If-None-Match: * is 201 with an ETag")
    etag = created.headers["etag"]
    got = ana.request("GET", href)
    check(got.body == crlf(text), "GET returns the Apple card byte for byte")
    check(got.headers["etag"] == etag and got.headers["content-type"].startswith("text/vcard"),
          "GET has the same ETag and text/vcard")
    check(ana.request("GET", href, headers={"If-None-Match": etag}).status == 304, "If-None-Match: 304")
    check(ana.put(href, text, {"If-None-Match": "*"}).status == 412, "a second If-None-Match PUT is 412")
    check(ana.put(href, text, {"If-Match": '"1-1"'}).status == 412, "a stale If-Match is 412")
    edited = ana.put(href, text.replace("Ana García", "Ana G. García").replace("N:García;Ana", "N:García;Ana G."),
                     {"If-Match": etag})
    check(edited.status == 204 and edited.headers.get("etag") not in (None, etag), "If-Match edit is 204, new ETag")
    conflict = ana.put(f"{work}copy.vcf", text)
    named = re.search(r"<R:no-uid-conflict><D:href>([^<]+)</D:href></R:no-uid-conflict>", conflict.body)
    check(conflict.status == 403 and named and named.group(1) == href,
          "the same UID in another book is 403 R:no-uid-conflict naming the existing card")
    changed = ana.put(href, text.replace(f"UID:{uid}", "UID:other"))
    check(changed.status == 403 and "no-uid-conflict" in changed.body, "changing the UID is refused")
    check(ana.put(f"{home}missing/x.vcf", text).status == 409, "a PUT into a missing book is 409")
    wrong = ana.request("PUT", f"{book}x.vcf", "x", {"Content-Type": "text/plain"})
    check(wrong.status == 415 and "supported-address-data" in wrong.body, "a non-vCard PUT is 415")
    v21 = ana.put(f"{book}old.vcf", "BEGIN:VCARD\nVERSION:2.1\nFN:Old\nEND:VCARD\n")
    check(v21.status == 403 and "supported-address-data" in v21.body, "vCard 2.1 is 403 supported-address-data")
    broken = ana.put(f"{book}broken.vcf", "BEGIN:VCARD\nVERSION:3.0\nno colon\nEND:VCARD\n")
    check(broken.status == 403 and "valid-address-data" in broken.body, "broken text is 403 valid-address-data")
    reserved = ana.put(f"{book}r.vcf", "BEGIN:VCARD\nVERSION:3.0\nUID:r\nX-RUSTPOST-BLOB:0\nEND:VCARD\n")
    check(reserved.status == 403 and "valid-address-data" in reserved.body, "the placeholder name is refused")
    # A card without UID (some 3.0 writers) is accepted as sent.
    no_uid = "BEGIN:VCARD\nVERSION:3.0\nFN:No Uid\nN:;No Uid;;;\nEND:VCARD\n"
    check(ana.put(f"{book}no-uid.vcf", no_uid).status == 201, "a card without UID is accepted")
    check(ana.request("GET", f"{book}no-uid.vcf").body == crlf(no_uid), "and kept without a UID line")
    return href


def test_groups_and_versions(ana, home):
    print("groups in both forms and version negotiation")
    book = f"{home}default/"
    tb = f"{book}b7c4f6e2.vcf"
    tb_text = thunderbird_card("b7c4f6e2-2f0c-4c5a-9a55-6f1d2e3c4b5a", "Bo Lind", "bo@else.test")
    check(ana.put(tb, tb_text).status == 201, "Thunderbird's 4.0 card is stored")
    check(ana.request("GET", tb).body == crlf(tb_text), "and comes back as 4.0, unchanged")
    as3 = ana.request("GET", tb, headers={"Accept": "text/vcard; version=3.0"})
    check(as3.status == 200 and "VERSION:3.0" in as3.body and "EMAIL;TYPE=pref:bo@else.test" in as3.body,
          "Accept version=3.0 converts")
    check(ana.request("GET", tb, headers={"Accept": "application/json"}).status == 406,
          "an Accept without text/vcard is 406")
    apple = f"{book}group-friends.vcf"
    apple_text = (
        "BEGIN:VCARD\nVERSION:3.0\nPRODID:-//Apple Inc.//macOS 15.1//EN\nN:Friends\nFN:Friends\n"
        "X-ADDRESSBOOKSERVER-KIND:group\n"
        "X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:5B2C9A1E-7D4F-4C1B-9E3A-0F6D2B8C1A11\n"
        "X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:b7c4f6e2-2f0c-4c5a-9a55-6f1d2e3c4b5a\n"
        "UID:9A8B7C6D-0000-4000-8000-000000000001\nEND:VCARD\n"
    )
    check(ana.put(apple, apple_text, {"If-None-Match": "*"}).status == 201, "Apple's 3.0 group is stored")
    check(ana.request("GET", apple).body == crlf(apple_text), "and kept verbatim")
    as4 = ana.request("GET", apple, headers={"Accept": "text/vcard;version=4.0"}).body
    check("KIND:group" in as4 and "MEMBER:urn:uuid:5B2C9A1E" in as4, "served as 4.0 it is KIND/MEMBER")
    davx = f"{book}climbing.vcf"
    davx_text = (
        "BEGIN:VCARD\nVERSION:4.0\nUID:2f6e9d1c-5b4a-4c3d-8e2f-1a0b9c8d7e6f\n"
        "PRODID:DAVx5/4.4.3-ose ez-vcard/0.12.1\nKIND:group\nFN:Climbing\n"
        "MEMBER:urn:uuid:b7c4f6e2-2f0c-4c5a-9a55-6f1d2e3c4b5a\nEND:VCARD\n"
    )
    check(ana.put(davx, davx_text).status == 201, "DAVx5's 4.0 group is stored")
    as3 = ana.request("GET", davx, headers={"Accept": "text/vcard;version=3.0"}).body
    check("X-ADDRESSBOOKSERVER-KIND:group" in as3 and "X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:b7c4" in as3,
          "served as 3.0 it is Apple's form")
    outlook = f"{book}team.vcf"
    outlook_text = (
        "BEGIN:VCARD\nVERSION:3.0\nUID:7d1e2f3a\nN:Project team\nFN:Project team\n"
        "X-ADDRESSBOOKSERVER-KIND:group\nX-ADDRESSBOOKSERVER-MEMBER:mailto:bo@else.test\n"
        "X-AIM:team\nEND:VCARD\n"
    )
    check(ana.put(outlook, outlook_text).status == 201, "CalDav Synchronizer's distribution list is stored")
    hrefs = "".join(f"<D:href>{h}</D:href>" for h in [tb, apple, f"{book}nope.vcf"])
    multiget = ana.report(book, f'<R:addressbook-multiget {XMLNS}><D:prop><D:getetag/>'
                                '<R:address-data content-type="text/vcard" version="4.0"/></D:prop>'
                                f"{hrefs}</R:addressbook-multiget>").responses()
    data = prop(multiget[apple], "R:address-data").text
    check("VERSION:4.0" in data and "KIND:group" in data, "multiget honours address-data version=4.0")
    check(prop(multiget[tb], "R:address-data").text == crlf(tb_text), "a 4.0 card asked as 4.0 is unchanged")
    check("404" in status_of(multiget[f"{book}nope.vcf"]), "a missing href is a 404 response")
    partial = ana.report(book, f'<R:addressbook-multiget {XMLNS}><D:prop><R:address-data>'
                               '<R:prop name="EMAIL"/><R:prop name="TEL" novalue="yes"/></R:address-data>'
                               f"</D:prop><D:href>{tb}</D:href></R:addressbook-multiget>").responses()
    data = prop(partial[tb], "R:address-data").text
    check("EMAIL" in data and "UID:" in data and "FN:" in data and "\nN:" not in data,
          "R:prop returns only those properties plus VERSION, UID and FN")
    bad = ana.report(book, f'<R:addressbook-multiget {XMLNS}><D:prop><R:address-data content-type="application/vcard+json"/>'
                           f"</D:prop><D:href>{tb}</D:href></R:addressbook-multiget>")
    check(bad.status == 403 and "supported-address-data" in bad.body, "jCard is 403 supported-address-data")


def test_listing_sync_query(ana, home, href):
    print("ctag and ETag listing, sync-collection, addressbook-query")
    book = f"{home}default/"
    ctag = lambda: prop(ana.propfind(book, "<CS:getctag/>").responses()[book], "CS:getctag").text
    before = ctag()
    full = ana.report(book, sync_body(""))
    check(full.status == 207 and href in full.responses(), "sync from an empty token lists the cards")
    token = sync_token(full)
    check(token.startswith("urn:rustpost:sync:ab:"), "the token is an address book token")
    names = [f"{book}sync-{i}.vcf" for i in range(3)]
    for i, name in enumerate(names):
        ana.put(name, thunderbird_card(f"sync-{i}", f"Sync Person{i}", f"s{i}@else.test"))
    check(ctag() != before, "the ctag moves with a change")
    delta = ana.report(book, sync_body(token))
    check(set(delta.responses()) == set(names), "sync after changes lists exactly the changes")
    token = sync_token(delta)
    check(ana.request("DELETE", names[0]).status == 204, "DELETE of a card is 204")
    removed = ana.report(book, sync_body(token)).responses()
    check(names[0] in removed and "404" in status_of(removed[names[0]]), "sync after a delete reports it as 404")
    page = ana.report(book, sync_body("", limit=2))
    statuses = [status_of(r) for r in page.responses().values()]
    check(any("507" in s for s in statuses), "nresults truncates with a 507 response")
    rest = ana.report(book, sync_body(sync_token(page)))
    check(len(rest.responses()) >= 1, "the next page continues from the 507 token")
    stale = ana.report(book, sync_body("urn:rustpost:sync:ab:1:1"))
    check(stale.status == 403 and "valid-sync-token" in stale.body, "a token of another book is 403")
    with_data = ana.report(book, sync_body("", data="<R:address-data/>")).responses()
    check(prop(with_data[href], "R:address-data") is not None, "sync can return address-data")

    listing = ana.propfind(book, "<D:getetag/>", "1").responses()
    etags = {h: prop(r, "D:getetag").text for h, r in listing.items() if h != book}
    check(href in etags and all(e.startswith('"') for e in etags.values()), "Depth 1 lists every card with its ETag")

    found = ana.report(book, text_query("garcía")).responses()
    check(list(found) == [href], "addressbook-query contains on FN finds the card (accents folded)")
    starts = ana.report(book, text_query("ana g", match="starts-with")).responses()
    check(href in starts, "starts-with on FN")
    by_mail = ana.report(book, text_query("BO@ELSE", props="EMAIL")).responses()
    check(any(h.endswith("b7c4f6e2.vcf") for h in by_mail), "contains on EMAIL, case-insensitive")
    none = ana.report(book, text_query("zzz")).responses()
    check(not none, "a query that matches nothing is empty")
    limited = ana.report(book, (
        f'<R:addressbook-query {XMLNS}><D:prop><D:getetag/></D:prop><R:filter/>'
        "<R:limit><R:nresults>2</R:nresults></R:limit></R:addressbook-query>")).responses()
    check(any("507" in status_of(r) for r in limited.values()), "R:limit truncates with a 507")
    collation = ana.report(book, text_query("x").replace("i;unicode-casemap", "i;klingon"))
    check(collation.status == 403 and "supported-collation" in collation.body, "an unknown collation is 403")


def test_me_card(ana, home, href):
    print("CS:me-card")
    patch = (f'<D:propertyupdate {XMLNS}><D:set><D:prop><CS:me-card><D:href>{href}</D:href>'
             "</CS:me-card></D:prop></D:set></D:propertyupdate>")
    reply = ana.request("PROPPATCH", home, patch)
    check(reply.status == 207 and "200" in reply.body, "PROPPATCH CS:me-card is accepted")
    me = prop(ana.propfind(home, "<CS:me-card/>").responses()[home], "CS:me-card/D:href")
    check(me is not None and me.text == href, "CS:me-card reads back")


def test_photo(ana, home):
    print("a photo over 8 KiB")
    book = f"{home}default/"
    photo = base64.b64encode(b"\xff\xd8\xff\xe0" + os.urandom(12_000)).decode()
    line = f"PHOTO;ENCODING=b;TYPE=JPEG:{photo}"
    folded = "\n ".join(line[i:i + 74] for i in range(0, len(line), 74))
    text = apple_card("photo-1", "Pia Photo", "pia@else.test", folded + "\n")
    created = ana.put(f"{book}photo-1.vcf", text)
    check(created.status == 201 and created.headers.get("etag"), "a card with a 12 KB photo is stored")
    check(ana.request("GET", f"{book}photo-1.vcf").raw == crlf(text).encode(),
          "and comes back byte for byte (through the blob store)")
    size = prop(ana.propfind(f"{book}photo-1.vcf", "<D:getcontentlength/>").responses()[f"{book}photo-1.vcf"],
                "D:getcontentlength").text
    check(int(size) == len(crlf(text).encode()), "getcontentlength is the served size")


def admin_session(server):
    response, _ = e2e.https(server, "POST", "/api/auth/login", {"username": ADMIN, "password": PASSWORD})
    return (response.getheader("Set-Cookie") or "").split(";")[0]


def sql(schema, statement):
    db = e2e.Postgres(schema.url)
    try:
        db.execute(f"SET search_path TO {schema.name}; {statement}")
    finally:
        db.close()


def hide(server, schema, cookie, user_id):
    """Hides a user from the directory: the admin API's `directory` object
    once package B has it, else the same change in the database."""
    response, data = e2e.https(server, "PATCH", f"/api/admin/users/{user_id}",
                               {"directory": {"hidden": True}}, cookie)
    body = json.loads(data) if data else {}
    if response.status == 200 and (body.get("directory") or {}).get("hidden") is True:
        return "admin API"
    sql(schema, f"UPDATE directory SET change_seq = change_seq + 1 WHERE org_id = "
                f"(SELECT org_id FROM account WHERE id = '{user_id}'); "
                "UPDATE directory_entry e SET hidden = TRUE, indexed = FALSE, modseq = d.change_seq "
                f"FROM directory d WHERE d.org_id = e.org_id AND e.account_id = '{user_id}'")
    return "database"


def gal_sync(dav, home, token):
    return dav.report(f"{home}directory/", sync_body(token, data="<R:address-data/>"))


def test_directory(server, schema, ana, bo, ana_home, gateway):
    print("the directory: sync through admin changes, and the gateway")
    _, bo_home, *_ = discover(bo)
    full = gal_sync(ana, ana_home, "")
    check(full.status == 207, "the directory syncs from an empty token")
    entries = full.responses()
    check(len(entries) == 4, "every account of the organization is in it")
    card = next(iter(entries.values()))
    data = prop(card, "R:address-data").text
    check("PRODID:-//RustPost//Directory//EN" in data and "VERSION:3.0" in data, "generated 3.0 cards")
    token, bo_token = sync_token(full), sync_token(gal_sync(bo, bo_home, ""))
    check(token == bo_token, "two users of the organization get the same token")
    write = ana.put(f"{ana_home}directory/x.vcf", apple_card("x", "X Y", "x@else.test"))
    check(write.status == 403 and "need-privileges" in write.body, "a PUT into directory/ is 403 need-privileges")

    cookie = admin_session(server)
    response, data = e2e.https(server, "POST", "/api/admin/users",
                               {"address": f"zoe@{DOMAIN}", "displayName": "Zoe Quinn", "password": "zoe-password-1"},
                               cookie)
    check(response.status == 201, "a user is added through the admin API")
    zoe = json.loads(data)["id"]
    zoe_href = f"{ana_home}directory/{zoe}.vcf"
    added = gal_sync(ana, ana_home, token)
    check(list(added.responses()) == [zoe_href], "sync sees the new user as added")
    check("FN:Zoe Quinn" in prop(added.responses()[zoe_href], "R:address-data").text, "with her name")
    token = sync_token(added)
    response, _ = e2e.https(server, "PATCH", f"/api/admin/users/{zoe}", {"displayName": "Zoe Q. Quinn"}, cookie)
    check(response.status == 200, "she is renamed through the admin API")
    renamed = gal_sync(ana, ana_home, token)
    check("FN:Zoe Q. Quinn" in prop(renamed.responses()[zoe_href], "R:address-data").text,
          "sync sees the rename as a change")
    token = sync_token(renamed)
    how = hide(server, schema, cookie, zoe)
    hidden = gal_sync(ana, ana_home, token).responses()
    check(zoe_href in hidden and "404" in status_of(hidden[zoe_href]),
          f"hidden ({how}): sync reports her removed")
    token = sync_token(gal_sync(ana, ana_home, token))
    response, _ = e2e.https(server, "DELETE", f"/api/admin/users/{zoe}", cookie=cookie)
    check(response.status == 204, "she is deleted through the admin API")
    deleted = gal_sync(ana, ana_home, token)
    check(zoe_href in deleted.responses() and "404" in status_of(deleted.responses()[zoe_href]),
          "sync reports the deletion as removed")
    check(sync_token(deleted) == sync_token(gal_sync(bo, bo_home, token)),
          "the token moved the same for both users")
    stale = gal_sync(ana, ana_home, "urn:rustpost:sync:gal:other:1")
    check(stale.status == 403 and "valid-sync-token" in stale.body, "another organization's token is 403")

    listing = ana.propfind(gateway, "<D:resourcetype/>", "1")
    check(listing.status == 207 and list(listing.responses()) == [gateway],
          "the gateway lists no members at Depth 1")
    check(prop(listing.responses()[gateway], "D:resourcetype/R:directory") is not None,
          "it is marked R:directory")
    sync = ana.report(gateway, sync_body(""))
    check(sync.status == 403 and "supported-report" in sync.body, "the gateway refuses sync-collection")
    broad = ana.report(gateway, text_query("b"))
    check(broad.status == 403 and "supported-filter" in broad.body, "a one-letter query is refused")
    # starts-with goes through the token index, which the job fills
    # within seconds.
    found = e2e.eventually(lambda: ana.report(
        gateway, text_query("bo@", props="FN,EMAIL", match="starts-with")).responses(), 20)
    hrefs = list(found or {})
    check(len(hrefs) == 1 and hrefs[0].startswith(gateway), "a gateway query finds Bo (once indexed)")
    card = ana.request("GET", hrefs[0])
    check(card.status == 200 and f"EMAIL;TYPE=INTERNET,WORK,pref:{BO}" in card.body,
          "and GET of the gateway card works")


def share(server, schema, owner_cookie, owner_id, book_id, grantee_id, access):
    """Shares a book the way the webmail does (JMAP AddressBook/set), or in
    the database until package B serves it."""
    body = {"using": CONTACTS_USING, "methodCalls": [["AddressBook/set", {
        "accountId": owner_id,
        "update": {f"A{book_id}": {f"shareWith/P{grantee_id}": {"mayRead": True, "mayWrite": access == "write"}}},
    }, "0"]]}
    response, data = e2e.https(server, "POST", "/jmap/api", body, cookie=owner_cookie)
    if response.status == 200:
        answer = json.loads(data)["methodResponses"][0]
        if answer[0] == "AddressBook/set" and f"A{book_id}" in (answer[1].get("updated") or {}):
            return "jmap"
    sql(schema, "INSERT INTO address_book_share (account_id, address_book_id, grantee_id, access, created_at) "
                f"VALUES ('{owner_id}', {book_id}, '{grantee_id}', '{access}', 0) "
                f"ON CONFLICT (account_id, address_book_id, grantee_id) DO UPDATE SET access = '{access}'; "
                f"UPDATE account SET change_seq = change_seq + 1 WHERE id = '{owner_id}'; "
                "UPDATE address_book SET modseq = (SELECT change_seq FROM account "
                f"WHERE id = '{owner_id}') WHERE account_id = '{owner_id}' AND id = {book_id}")
    return "database"


def test_sharing(server, schema, ana, bo, ana_home, ana_principal):
    print("sharing: the book in the sharee's home, read-only then read-write")
    book = f"{ana_home}default/"
    token = prop(ana.propfind(book, "<D:sync-token/>").responses()[book], "D:sync-token").text
    book_id = token.split(":")[4]
    ana_id = ana_principal.rstrip("/").rsplit("/", 1)[1]
    bo_principal, bo_home, *_ = discover(bo)
    bo_id = bo_principal.rstrip("/").rsplit("/", 1)[1]
    response, _ = e2e.https(server, "POST", "/api/auth/login", {"username": ANA, "password": PASSWORD})
    cookie = (response.getheader("Set-Cookie") or "").split(";")[0]

    how = share(server, schema, cookie, ana_id, book_id, bo_id, "read")
    _, _, _, books, listing, _ = discover(bo)
    alias = f"{bo_home}shared.{ana_id}.{book_id}/"
    check(alias in books, f"the shared book appears in the sharee's home ({how})")
    check(books.index(alias) < books.index(f"{bo_home}directory/"), "before the directory")
    shared = listing.responses()[alias]
    check(prop(shared, "D:resourcetype/CS:shared") is not None, "it is marked CS:shared")
    check(prop(shared, ".//D:privilege/D:write") is None and prop(shared, ".//D:privilege/D:read") is not None,
          "read share: read privilege only (Thunderbird makes it read-only)")
    refused = bo.put(f"{alias}bo.vcf", thunderbird_card("bo-1", "Bo Card", "bo1@else.test"))
    check(refused.status == 403 and "need-privileges" in refused.body, "read share: PUT is 403 need-privileges")
    synced = bo.report(alias, sync_body(""))
    check(synced.status == 207 and len(synced.responses()) >= 3, "the sharee can sync the alias")

    share(server, schema, cookie, ana_id, book_id, bo_id, "write")
    _, _, _, _, listing, _ = discover(bo)
    check(prop(listing.responses()[alias], ".//D:privilege/D:write-content") is not None,
          "write share: write-content privilege")
    written = bo.put(f"{alias}bo.vcf", thunderbird_card("bo-1", "Bo Card", "bo1@else.test"))
    check(written.status == 201, "write share: the sharee can create a card")
    check(ana.request("GET", f"{book}bo.vcf").status == 200, "the owner sees the sharee's card")
    moved = bo.request("MOVE", f"{alias}bo.vcf", headers={"Destination": f"{bo_home}default/bo.vcf"})
    check(moved.status == 403, "a move across owners is 403")


def test_auth_and_origin(server):
    print("Basic authentication and Origin")
    reply = Dav(server, ANA).request("PROPFIND", "/dav/addressbooks/", auth=False)
    check(reply.status == 401 and "Basic" in reply.headers.get("www-authenticate", ""),
          "no credentials: 401 with a Basic challenge")
    check(Dav(server, ANA, "wrong").request("PROPFIND", "/dav/addressbooks/").status == 401,
          "a wrong password is 401")
    options = Dav(server, ANA).request("OPTIONS", "/dav/addressbooks/", auth=False)
    check(options.status == 200 and "addressbook" in options.headers.get("dav", ""), "OPTIONS needs no login")
    foreign = Dav(server, ANA).request("PROPFIND", "/dav/addressbooks/", headers={"Origin": "https://evil.test"})
    check(foreign.status == 403, "a foreign Origin is refused")
    other = Dav(server, EVE).propfind(f"/dav/addressbooks/{'0' * 8}-0000-0000-0000-{'0' * 12}/", "<D:displayname/>")
    check(other.status == 404, "another user's home is 404")


def test_two_processes(first, second, home):
    print("two server processes on one database")
    one, two = Dav(first, ANA), Dav(second, ANA)
    book = f"{home}default/"
    token = sync_token(two.report(book, sync_body("")))
    href = f"{book}two-nodes.vcf"
    check(one.put(href, thunderbird_card("two-nodes", "Two Nodes", "two@else.test")).status == 201,
          "written through the first")
    delta = two.report(book, sync_body(token))
    check(href in delta.responses(), "seen by sync through the second")
    check(two.request("DELETE", href).status == 204, "deleted through the second")
    gone = one.report(book, sync_body(sync_token(delta))).responses()
    check(href in gone and "404" in status_of(gone[href]), "the first syncs the delete")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--postgres", default=os.environ.get("RUSTPOST_E2E_POSTGRES_URL"))
    args = parser.parse_args()
    if not args.postgres:
        parser.error("needs PostgreSQL: pass --postgres URL or set RUSTPOST_E2E_POSTGRES_URL")
    schema = e2e.Schema(args.postgres)
    print(f"PostgreSQL schema {schema.name}")
    binary = os.path.abspath(args.binary)
    try:
        with tempfile.TemporaryDirectory() as first_dir, tempfile.TemporaryDirectory() as second_dir:
            first = e2e.Server(binary, first_dir, schema.server_url)
            second = None
            try:
                first.admin("domain", "add", DOMAIN)
                for user in (ANA, BO, EVE, ADMIN):
                    first.admin("user", "add", user, env={"RUSTPOST_PASSWORD": PASSWORD})
                first.admin("admin", "grant", ADMIN)
                first.start()
                ana, bo = Dav(first, ANA), Dav(first, BO)
                principal, home, gateway, work, _ = test_discovery_and_mkcol(ana)
                href = test_put_get_conflicts(ana, home, work)
                test_groups_and_versions(ana, home)
                test_listing_sync_query(ana, home, href)
                test_me_card(ana, home, href)
                test_photo(ana, home)
                test_directory(first, schema, ana, bo, home, gateway)
                test_sharing(first, schema, ana, bo, home, principal)
                test_auth_and_origin(first)
                second = e2e.Server(binary, second_dir, schema.server_url)
                second.start()
                test_two_processes(first, second, home)
            except Exception:
                for server in (first, second):
                    if server is not None:
                        log = server.workdir / "server.log"
                        if log.exists():
                            print(log.read_text()[-3000:], file=sys.stderr)
                raise
            finally:
                for server in (first, second):
                    if server is not None:
                        server.stop()
    finally:
        schema.drop()
    print("carddav passed")


if __name__ == "__main__":
    main()
