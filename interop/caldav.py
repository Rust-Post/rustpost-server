#!/usr/bin/env python3
"""Scripted CalDAV client test of the running binary (docs/calendar.md 9.1).

Plays the request sequences the target clients use (Apple Calendar,
Thunderbird, DAVx5, CalDav Synchronizer) against a real server over HTTPS:
discovery from /.well-known/caldav to the calendar list; MKCALENDAR and
PROPPATCH of colour; PUT with If-None-Match, a conflicting PUT and a UID
conflict; ctag and ETag listing; multiget; sync-collection from empty,
after changes and deletes, with nresults and with a stale token; a
time-range calendar-query over a recurring event across a DST change, and
expand; free-busy-query and the outbox free/busy POST; a share showing up
in the sharee's home, read-only and then read-write; private-event
redaction; Basic authentication failures and the login limiter; a foreign
Origin refused; and two server processes on one database, where writes
through one are seen by sync through the other.

Shares are created through JMAP when the server offers the calendar
capability (work package B), else directly in the database.

Usage: interop/caldav.py path/to/rustpost [--postgres URL]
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
PASSWORD = e2e.PASSWORD
NS = {
    "D": "DAV:",
    "C": "urn:ietf:params:xml:ns:caldav",
    "CS": "http://calendarserver.org/ns/",
    "A": "http://apple.com/ns/ical/",
}
XMLNS = " ".join(f'xmlns:{p}="{u}"' for p, u in NS.items())
check = e2e.check


class Reply:
    def __init__(self, response, body):
        self.status = response.status
        self.headers = {k.lower(): v for k, v in response.getheaders()}
        self.body = body.decode("utf-8", "replace")

    def xml(self):
        return ET.fromstring(self.body)

    def responses(self):
        """{href: element} of a multistatus."""
        return {r.find("D:href", NS).text: r for r in self.xml().findall("D:response", NS)}


def prop_text(response, path):
    """The text of a property found with status 200 in a D:response."""
    for propstat in response.findall("D:propstat", NS):
        if "200" in propstat.find("D:status", NS).text:
            found = propstat.find(f"D:prop/{path}", NS)
            if found is not None:
                return found
    return None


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

    def put(self, path, ics, headers=None):
        all_headers = {"Content-Type": "text/calendar; charset=utf-8", **(headers or {})}
        return self.request("PUT", path, ics.replace("\n", "\r\n"), all_headers)


def event(uid, start, extra="", zone="Europe/Madrid", summary=None):
    return (
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//interop//caldav.py//EN\n"
        f"BEGIN:VEVENT\nUID:{uid}\nDTSTAMP:20261101T000000Z\n"
        f"DTSTART;TZID={zone}:{start}\nDURATION:PT1H\nSUMMARY:{summary or 'Event ' + uid}\n"
        f"{extra}END:VEVENT\nEND:VCALENDAR\n"
    )


def sync_body(token, limit=None):
    nresults = f"<D:limit><D:nresults>{limit}</D:nresults></D:limit>" if limit else ""
    return (
        f'<D:sync-collection {XMLNS}><D:sync-token>{token}</D:sync-token>'
        f"<D:sync-level>1</D:sync-level>{nresults}<D:prop><D:getetag/></D:prop></D:sync-collection>"
    )


def sync_token(reply):
    return reply.xml().find("D:sync-token", NS).text


def discover(dav):
    """Apple's and Thunderbird's chain: well-known, principal, home."""
    redirect = dav.request("PROPFIND", "/.well-known/caldav", auth=False)
    check(redirect.status == 301 and redirect.headers["location"] == "/dav/",
          "/.well-known/caldav redirects to /dav/ without authentication")
    root = dav.propfind("/dav/", "<D:current-user-principal/>")
    check(root.status == 207, "PROPFIND /dav/ is 207")
    principal = root.xml().find(".//D:current-user-principal/D:href", NS).text
    me = dav.propfind(principal, "<C:calendar-home-set/><C:calendar-user-address-set/>"
                      "<C:schedule-inbox-URL/><C:schedule-outbox-URL/><D:displayname/>")
    home = me.xml().find(".//C:calendar-home-set/D:href", NS).text
    outbox = me.xml().find(".//C:schedule-outbox-URL/D:href", NS).text
    addresses = [h.text for h in me.xml().findall(".//C:calendar-user-address-set/D:href", NS)]
    check(all(h.startswith("/dav/") for h in (principal, home, outbox)), "absolute-path hrefs")
    listing = dav.propfind(home, "<D:resourcetype/><D:displayname/><CS:getctag/>"
                           "<C:supported-calendar-component-set/><D:current-user-privilege-set/>", "1")
    calendars = {
        href: r for href, r in listing.responses().items()
        if r.find(".//D:resourcetype/C:calendar", NS) is not None
    }
    return principal, home, outbox, addresses, calendars, listing


def test_discovery_and_mkcalendar(ana):
    print("discovery, MKCALENDAR and PROPPATCH")
    principal, home, outbox, addresses, calendars, listing = discover(ana)
    check(f"mailto:{ANA}" in addresses, "calendar-user-address-set has the login")
    check(f"{home}default/" in calendars, "the default calendar is listed")
    default = calendars[f"{home}default/"]
    check(prop_text(default, "C:supported-calendar-component-set/C:comp").get("name") == "VEVENT",
          "supported-calendar-component-set is VEVENT")
    check(prop_text(default, ".//D:privilege/D:write-content") is not None, "owner can write")
    check(f"{home}inbox/" in listing.responses() and f"{home}outbox/" in listing.responses(),
          "inbox and outbox are in the home")

    work = f"{home}work/"
    body = (f'<C:mkcalendar {XMLNS}><D:set><D:prop><D:displayname>Work</D:displayname>'
            "<C:supported-calendar-component-set><C:comp name=\"VEVENT\"/></C:supported-calendar-component-set>"
            "</D:prop></D:set></C:mkcalendar>")
    check(ana.request("MKCALENDAR", work, body).status == 201, "MKCALENDAR is 201")
    check(ana.request("MKCALENDAR", work, body).status == 405, "MKCALENDAR on an existing path is 405")
    patch = (f'<D:propertyupdate {XMLNS}><D:set><D:prop><A:calendar-color>#0B6E4FFF</A:calendar-color>'
             "<A:calendar-order>2</A:calendar-order><C:default-alarm-vevent-datetime>x</C:default-alarm-vevent-datetime>"
             "</D:prop></D:set></D:propertyupdate>")
    patched = ana.request("PROPPATCH", work, patch)
    stats = {p.find("D:status", NS).text: [c.tag for c in p.find("D:prop", NS)]
             for p in patched.xml().iter(f"{{{NS['D']}}}propstat")}
    check(patched.status == 207, "PROPPATCH is 207 even with a property we do not keep")
    check(any("200" in s and f"{{{NS['A']}}}calendar-color" in v for s, v in stats.items()),
          "the colour is set (200)")
    check(any("403" in s and f"{{{NS['C']}}}default-alarm-vevent-datetime" in v for s, v in stats.items()),
          "Apple's default alarm gets its own 403 propstat")
    colour = ana.propfind(work, "<A:calendar-color/>").xml().find(".//A:calendar-color", NS).text
    check(colour == "#0B6E4FFF", "colour reads back as #RRGGBBAA")
    return principal, home, outbox, work


def test_put_get_conflicts(ana, home):
    print("PUT, GET, preconditions and UID conflicts")
    cal = f"{home}default/"
    href = f"{cal}9C3E7A1B-0D2F-4E5A-8B6C-7D8E9F0A1B2C.ics"
    text = event("9C3E7A1B-0D2F-4E5A-8B6C-7D8E9F0A1B2C", "20261201T100000",
                 "X-APPLE-TRAVEL-ADVISORY-BEHAVIOR:AUTOMATIC\n")
    created = ana.put(href, text, {"If-None-Match": "*"})
    check(created.status == 201 and created.headers.get("etag"), "PUT If-None-Match: * is 201 with an ETag")
    etag = created.headers["etag"]
    got = ana.request("GET", href)
    check(got.body == text.replace("\n", "\r\n"), "GET returns the text byte for byte")
    check(got.headers["etag"] == etag, "GET has the same ETag")
    check(ana.put(href, text, {"If-None-Match": "*"}).status == 412, "a second If-None-Match PUT is 412")
    check(ana.put(href, text, {"If-Match": '"1-1"'}).status == 412, "a stale If-Match is 412")
    edited = ana.put(href, text.replace("Event", "Edited"), {"If-Match": etag})
    check(edited.status == 204 and edited.headers.get("etag") not in (None, etag), "If-Match edit is 204, new ETag")
    conflict = ana.put(f"{cal}other.ics", text)
    href_in_error = re.search(r"<C:no-uid-conflict><D:href>([^<]+)</D:href></C:no-uid-conflict>", conflict.body)
    check(conflict.status == 403 and href_in_error and href_in_error.group(1) == href,
          "a UID conflict is 403 C:no-uid-conflict naming the existing resource")
    elsewhere = ana.put(f"{home}work/other.ics", text)
    check(elsewhere.status == 403 and "unique-scheduling-object-resource" in elsewhere.body,
          "the same UID in another calendar is refused")
    task = ana.put(f"{cal}task.ics",
                   "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\nBEGIN:VTODO\nUID:t\nEND:VTODO\nEND:VCALENDAR\n")
    check(task.status == 403 and "supported-calendar-component" in task.body, "a VTODO is refused")
    check(ana.put(f"{home}missing/x.ics", text).status == 409, "a PUT into a missing collection is 409")
    return href, edited.headers["etag"]


def test_listing_multiget_sync(ana, home, href):
    print("ctag and ETag listing, multiget, sync-collection")
    cal = f"{home}default/"
    ctag = lambda: prop_text(ana.propfind(cal, "<CS:getctag/>").responses()[cal], "CS:getctag").text
    before = ctag()
    full = ana.report(cal, sync_body(""))
    check(full.status == 207 and href in full.responses(), "sync from an empty token lists the object")
    token = sync_token(full)
    names = [f"{cal}sync-{i}.ics" for i in range(3)]
    for i, name in enumerate(names):
        ana.put(name, event(f"sync-{i}", "20261202T100000"))
    check(ctag() != before, "the ctag moves with a change")
    delta = ana.report(cal, sync_body(token))
    check(set(delta.responses()) == set(names), "sync after changes lists exactly the changes")
    token = sync_token(delta)
    ana.request("DELETE", names[0])
    removed = ana.report(cal, sync_body(token)).responses()
    check(names[0] in removed and "404" in removed[names[0]].find("D:status", NS).text,
          "sync after a delete reports it as 404")
    page = ana.report(cal, sync_body("", limit=2))
    statuses = [r.find("D:status", NS) for r in page.responses().values()]
    check(any(s is not None and "507" in s.text for s in statuses), "nresults truncates with a 507 response")
    rest = ana.report(cal, sync_body(sync_token(page)))
    check(len(rest.responses()) >= 1, "the next page continues from the 507 token")
    stale = ana.report(cal, sync_body("urn:rustpost:sync:1:1"))
    check(stale.status == 403 and "valid-sync-token" in stale.body, "a stale token is 403 valid-sync-token")

    listing = ana.propfind(cal, "<D:getetag/>", "1").responses()
    etags = {h: prop_text(r, "D:getetag").text for h, r in listing.items() if h != cal}
    check(href in etags and len(etags) == 3, "Depth 1 lists every object with its ETag")
    hrefs = "".join(f"<D:href>{h}</D:href>" for h in [href, f"{cal}nope.ics"])
    multiget = ana.report(cal, f'<C:calendar-multiget {XMLNS}><D:prop><D:getetag/><C:calendar-data/>'
                               f"</D:prop>{hrefs}</C:calendar-multiget>").responses()
    data = prop_text(multiget[href], "C:calendar-data").text
    check("SUMMARY:Edited" in data and data.endswith("\r\n"), "multiget returns calendar-data with CRLF")
    check("404" in multiget[f"{cal}nope.ics"].find("D:status", NS).text, "a missing href is a 404 response")
    return token


def test_time_range_and_freebusy(ana, home, outbox):
    print("time-range query over recurrence and DST, expand, free/busy")
    cal = f"{home}default/"
    weekly = f"{cal}weekly.ics"
    ana.put(weekly, event("weekly", "20260323T090000", "RRULE:FREQ=WEEKLY;COUNT=6\n"))
    query = lambda inner, data="": ana.report(cal, (
        f'<C:calendar-query {XMLNS}><D:prop><D:getetag/>{data}</D:prop><C:filter>'
        f'<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">{inner}'
        "</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"))
    week = '<C:time-range start="20260330T000000Z" end="20260331T000000Z"/>'
    check(weekly in query(week).responses(), "the instance after the DST change matches")
    check(weekly not in query('<C:time-range start="20260501T000000Z" end="20260601T000000Z"/>').responses(),
          "no match after COUNT ends")
    expanded = query(week, '<C:calendar-data><C:expand start="20260320T000000Z" end="20260407T000000Z"/></C:calendar-data>')
    data = prop_text(expanded.responses()[weekly], "C:calendar-data").text
    check("DTSTART:20260323T080000Z" in data and "DTSTART:20260330T070000Z" in data,
          "expand gives 09:00 Madrid in UTC on both sides of the change")
    check("RRULE" not in data, "expanded instances have no RRULE")

    fb = ana.report(cal, f'<C:free-busy-query {XMLNS}><C:time-range start="20260330T000000Z" '
                         'end="20260331T000000Z"/></C:free-busy-query>')
    check(fb.status == 200 and "FREEBUSY;FBTYPE=BUSY:20260330T070000Z/20260330T080000Z" in fb.body,
          "free-busy-query returns the busy period")
    request = ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\n"
               "UID:fb\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260330T000000Z\r\nDTEND:20260331T000000Z\r\n"
               f"ORGANIZER:mailto:{BO}\r\nATTENDEE:mailto:{ANA}\r\nATTENDEE:mailto:nobody@else.test\r\n"
               "END:VFREEBUSY\r\nEND:VCALENDAR\r\n")
    return request


def test_outbox(bo_dav, bo_outbox, request):
    answer = bo_dav.request("POST", bo_outbox, request, {"Content-Type": "text/calendar"})
    check(answer.status == 200 and "2.0;Success" in answer.body and "3.7;Invalid calendar user" in answer.body,
          "outbox free/busy POST answers per attendee")
    check("20260330T070000Z/20260330T080000Z" in answer.body, "the local attendee's busy time is in the reply")


def share(server, schema, owner_cookie, owner_id, calendar_id, grantee_id, access):
    """Through JMAP when the server has calendars there, else in the database."""
    response, data = e2e.https(server, "GET", "/jmap/session", cookie=owner_cookie)
    session = json.loads(data)
    if "urn:ietf:params:jmap:calendars" in session.get("capabilities", {}):
        rights = {"mayReadFreeBusy": True, "mayReadItems": True, "mayWriteAll": access == "write"}
        result = e2e.jmap(server, owner_cookie, [["Calendar/set", {
            "accountId": owner_id,
            "update": {f"C{calendar_id}": {f"shareWith/P{grantee_id}": rights}},
        }, "0"]])
        check("updated" in json.dumps(result), f"share ({access}) through JMAP Calendar/set")
        return "jmap"
    db = e2e.Postgres(schema.url)
    try:
        db.execute(
            f"SET search_path TO {schema.name}; "
            f"INSERT INTO calendar_share (account_id, calendar_id, grantee_id, access, created_at) "
            f"VALUES ('{owner_id}', {calendar_id}, '{grantee_id}', '{access}', 0) "
            f"ON CONFLICT (account_id, calendar_id, grantee_id) DO UPDATE SET access = '{access}'; "
            f"UPDATE calendar SET modseq = modseq WHERE account_id = '{owner_id}'"
        )
    finally:
        db.close()
    print(f"  (JMAP calendars not available yet: share ({access}) written to the database)")
    return "sql"


def test_sharing(server, schema, ana, bo, ana_home, ana_principal):
    print("sharing: the calendar in the sharee's home, read-only then read-write; redaction")
    cal = f"{ana_home}default/"
    ana.put(f"{cal}private.ics", event("private", "20261203T100000",
                                       "CLASS:PRIVATE\nDESCRIPTION:Salary talk\nLOCATION:HR\n",
                                       summary="Confidential"))
    token = prop_text(ana.propfind(cal, "<D:sync-token/>").responses()[cal], "D:sync-token").text
    calendar_id = token.split(":")[3]
    ana_id = ana_principal.rstrip("/").rsplit("/", 1)[1]
    bo_principal, bo_home, bo_outbox, _, before, _ = discover(bo)
    bo_id = bo_principal.rstrip("/").rsplit("/", 1)[1]
    cookie = e2e.https(server, "POST", "/api/auth/login", {"username": ANA, "password": PASSWORD})[0]
    cookie = cookie.getheader("set-cookie").split(";")[0]

    share(server, schema, cookie, ana_id, calendar_id, bo_id, "read")
    *_, calendars, _ = discover(bo)
    alias = f"{bo_home}shared.{ana_id}.{calendar_id}/"
    check(alias in calendars, "the shared calendar appears in the sharee's home")
    shared = calendars[alias]
    check(prop_text(shared, "D:resourcetype/CS:shared") is not None, "it is marked CS:shared")
    check(prop_text(shared, ".//D:privilege/D:write") is None, "read share: no write privilege")
    check(prop_text(shared, ".//D:privilege/D:read") is not None, "read share: read privilege")
    private = bo.request("GET", f"{alias}private.ics")
    check(private.status == 200 and "Salary" not in private.body and "SUMMARY" not in private.body
          and "DTSTART" in private.body, "a private event reads redacted, with its time")
    check("VALARM" not in bo.request("GET", f"{alias}9C3E7A1B-0D2F-4E5A-8B6C-7D8E9F0A1B2C.ics").body,
          "sharees get no alarms")
    refused = bo.put(f"{alias}bo.ics", event("bo-1", "20261204T100000"))
    check(refused.status == 403 and "need-privileges" in refused.body, "read share: PUT is 403 need-privileges")
    synced = bo.report(alias, sync_body(""))
    check(synced.status == 207 and len(synced.responses()) >= 3, "the sharee can sync the alias")

    share(server, schema, cookie, ana_id, calendar_id, bo_id, "write")
    *_, calendars, _ = discover(bo)
    check(prop_text(calendars[alias], ".//D:privilege/D:write-content") is not None,
          "write share: write-content privilege")
    written = bo.put(f"{alias}bo.ics", event("bo-1", "20261204T100000"))
    check(written.status == 201, "write share: the sharee can create an event")
    check(ana.request("GET", f"{cal}bo.ics").status == 200, "the owner sees the sharee's event")
    meeting = bo.put(f"{alias}m.ics", event("m", "20261204T110000",
                                             f"ORGANIZER:mailto:{ANA}\nATTENDEE:mailto:x@else.test\n"))
    check(meeting.status == 403 and "allowed-organizer-scheduling-object-change" in meeting.body,
          "a sharee cannot write an event with attendees")
    check(bo.put(f"{alias}private.ics", event("private", "20261203T100000")).status == 403,
          "a sharee cannot change a private event")
    return bo_outbox


def test_auth_and_origin(server):
    print("Basic authentication, the limiter and Origin")
    anonymous = Dav(server, ANA)
    reply = anonymous.request("PROPFIND", "/dav/", auth=False)
    check(reply.status == 401 and "Basic" in reply.headers.get("www-authenticate", ""),
          "no credentials: 401 with a Basic challenge")
    check(Dav(server, ANA, "wrong").request("PROPFIND", "/dav/").status == 401, "a wrong password is 401")
    check(Dav(server, ANA).request("OPTIONS", "/dav/", auth=False).status == 200, "OPTIONS needs no login")
    foreign = Dav(server, ANA).request("PROPFIND", "/dav/", headers={"Origin": "https://evil.test"})
    check(foreign.status == 403, "a foreign Origin is refused")
    statuses = [Dav(server, EVE, f"guess-{i}").request("PROPFIND", "/dav/").status for i in range(11)]
    check(statuses[:10] == [401] * 10 and statuses[10] == 429, "the 11th failed login is 429")
    limited = Dav(server, EVE, f"guess-x").request("PROPFIND", "/dav/")
    check(limited.headers.get("retry-after") == "60", "429 carries Retry-After")
    check(Dav(server, ANA).propfind("/dav/", "<D:current-user-principal/>").status == 207,
          "another user is not affected")


def test_two_processes(first, second, home):
    print("two server processes on one database")
    one, two = Dav(first, ANA), Dav(second, ANA)
    cal = f"{home}default/"
    token = sync_token(two.report(cal, sync_body("")))
    href = f"{cal}two-nodes.ics"
    check(one.put(href, event("two-nodes", "20261210T100000")).status == 201, "written through the first")
    delta = two.report(cal, sync_body(token))
    check(href in delta.responses(), "seen by sync through the second")
    check(two.request("DELETE", href).status == 204, "deleted through the second")
    gone = one.report(cal, sync_body(sync_token(delta))).responses()
    check(href in gone and "404" in gone[href].find("D:status", NS).text, "the first syncs the delete")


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
                for user in (ANA, BO, EVE):
                    first.admin("user", "add", user, env={"RUSTPOST_PASSWORD": PASSWORD})
                first.start()
                ana, bo = Dav(first, ANA), Dav(first, BO)
                principal, home, outbox, _ = test_discovery_and_mkcalendar(ana)
                href, _ = test_put_get_conflicts(ana, home)
                test_listing_multiget_sync(ana, home, href)
                request = test_time_range_and_freebusy(ana, home, outbox)
                bo_outbox = test_sharing(first, schema, ana, bo, home, principal)
                test_outbox(bo, bo_outbox, request)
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
    print("caldav passed")


if __name__ == "__main__":
    main()
