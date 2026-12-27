#!/usr/bin/env python3
"""Scripted autoconfiguration client test of the running binary
(docs/autoconfig.md).

Plays what the clients of the design's matrix send, over HTTPS, and then
configures itself from the answers the way a client would: Outlook's POX
Autodiscover POST on /Autodiscover/Autodiscover.xml, with the IMAP and SMTP
blocks read back and used to log in to IMAP over implicit TLS and to send
through submission; Autodiscover v2 in both URL forms, following its Url to
the POX endpoint; ActiveSync's mobilesync request and the documented error
codes; Thunderbird's three autoconfig URLs, by emailaddress and by Host,
with every announced IMAP and SMTP server (implicit TLS and STARTTLS) and
the CardDAV and CalDAV URLs logged in to; the signed-in user's Apple
configuration profile, read with plistlib and used to log in; case
variants of every path, hostile bodies, and the per-network request limit.

Usage: interop/autoconfig.py path/to/rustpost [--postgres URL]
Standard library only, plus the `openssl` command, like interop/e2e.py,
whose server harness it reuses.
"""

import argparse
import base64
import http.client
import imaplib
import importlib.util
import json
import os
import plistlib
import smtplib
import sys
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("e2e", HERE / "e2e.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

DOMAIN = e2e.DOMAIN
ANA = f"ana@{DOMAIN}"
PASSWORD = e2e.PASSWORD
HOST = e2e.HOST
MAIL_HOST = f"mail.{DOMAIN}"
check = e2e.check

RESPONSE = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"
OUTLOOK = "http://schemas.microsoft.com/exchange/autodiscover/outlook"
MOBILESYNC = "http://schemas.microsoft.com/exchange/autodiscover/mobilesync"
NS = {"r": RESPONSE, "o": f"{OUTLOOK}/responseschema/2006a"}


class Reply:
    def __init__(self, response, body):
        self.status = response.status
        self.headers = {k.lower(): v for k, v in response.getheaders()}
        self.body = body.decode("utf-8", "replace")

    def xml(self):
        return ET.fromstring(self.body)

    def json(self):
        return json.loads(self.body)


def request(server, method, path, host, body=None, headers=None):
    connection = http.client.HTTPSConnection(
        HOST, server.http_port, context=e2e.tls_context(), timeout=20
    )
    all_headers = {"Host": host, **(headers or {})}
    payload = body.encode() if isinstance(body, str) else body
    connection.request(method, path, body=payload, headers=all_headers)
    response = connection.getresponse()
    reply = Reply(response, response.read())
    connection.close()
    return reply


def pox_body(email, schema=f"{OUTLOOK}/responseschema/2006a", ns=f"{OUTLOOK}/requestschema/2006"):
    return (
        '<?xml version="1.0" encoding="utf-8"?>\r\n'
        f'<Autodiscover xmlns="{ns}">\r\n  <Request>\r\n'
        f"    <EMailAddress>{email}</EMailAddress>\r\n"
        f"    <AcceptableResponseSchema>{schema}</AcceptableResponseSchema>\r\n"
        "  </Request>\r\n</Autodiscover>\r\n"
    )


def pox(server, email, path="/Autodiscover/Autodiscover.xml", host=f"autodiscover.{DOMAIN}"):
    # What Outlook sends: text/xml, no cookies, no CSRF header.
    return request(server, "POST", path, host, pox_body(email),
                   {"Content-Type": "text/xml; charset=utf-8", "User-Agent": "Microsoft Office/16.0"})


def error_code(reply):
    found = reply.xml().find("r:Response/r:Error/r:ErrorCode", NS)
    if found is None:
        ms = f"{{{MOBILESYNC}/responseschema/2006}}"
        mobile = reply.xml().find(f"{ms}Response/{ms}Error/{ms}ErrorCode")
        return mobile.text if mobile is not None else None
    return found.text


def protocols(reply):
    """{Type: {child: text}} of the Account's Protocol blocks."""
    account = reply.xml().find("o:Response/o:Account", NS)
    found = {}
    for block in account.findall("o:Protocol", NS):
        values = {child.tag.split("}")[1]: (child.text or "") for child in block}
        found[values["Type"]] = values
    return found


def imap_login(port, security, login):
    if security == "SSL":
        client = imaplib.IMAP4_SSL(HOST, port, ssl_context=e2e.tls_context())
    else:
        client = imaplib.IMAP4(HOST, port)
        client.starttls(ssl_context=e2e.tls_context())
    status, _ = client.login(login, PASSWORD)
    client.select("INBOX", readonly=True)
    client.logout()
    return status == "OK"


def smtp_send(port, security, login, subject):
    if security == "SSL":
        smtp = smtplib.SMTP_SSL(HOST, port, local_hostname="client.test",
                                context=e2e.tls_context(), timeout=10)
    else:
        smtp = smtplib.SMTP(HOST, port, local_hostname="client.test", timeout=10)
        smtp.ehlo("client.test")
        smtp.starttls(context=e2e.tls_context())
    with smtp:
        smtp.ehlo("client.test")
        smtp.login(login, PASSWORD)
        message = (f"From: {login}\r\nTo: {login}\r\nSubject: {subject}\r\n"
                   f"Message-ID: <{subject}@{DOMAIN}>\r\n\r\nconfigured\r\n")
        refused = smtp.sendmail(login, [login], message.encode())
    return refused == {}


def test_pox(server):
    reply = pox(server, "Ana@Example.Test")
    check(reply.status == 200 and reply.headers["content-type"] == "text/xml; charset=utf-8",
          "POX POST on /Autodiscover/Autodiscover.xml is 200 text/xml")
    check(reply.headers.get("cache-control") == "no-store" and "set-cookie" not in reply.headers,
          "the POX answer is no-store and sets no cookie")
    root = reply.xml()
    check(root.find("o:Response/o:Account/o:AccountType", NS).text == "email"
          and root.find("o:Response/o:Account/o:Action", NS).text == "settings",
          "AccountType email, Action settings")
    found = protocols(reply)
    imap, smtp = found["IMAP"], found["SMTP"]
    check(imap["Server"] == MAIL_HOST and imap["Port"] == str(server.imaps_port)
          and imap["SSL"] == "on" and imap["Encryption"] == "SSL",
          "IMAP: the mail host, the announced implicit-TLS port")
    check(smtp["Server"] == MAIL_HOST and smtp["Port"] == str(server.submissions_port)
          and smtp["Encryption"] == "SSL" and smtp["AuthRequired"] == "on",
          "SMTP: implicit-TLS submission, authentication required")
    check(all(p["LoginName"] == ANA and p["SPA"] == "off" and p["DomainRequired"] == "off"
              for p in (imap, smtp)), "LoginName is the full address, SPA and DomainRequired off")
    check(imap_login(int(imap["Port"]), imap["Encryption"], imap["LoginName"]),
          "IMAP login with exactly the POX settings")
    check(smtp_send(int(smtp["Port"]), smtp["Encryption"], smtp["LoginName"], "pox-configured"),
          "submission with exactly the POX settings")

    for path in ("/autodiscover/autodiscover.xml", "/AUTODISCOVER/AUTODISCOVER.XML"):
        same = pox(server, ANA, path=path, host=MAIL_HOST)
        check(protocols(same) == found, f"{path} on the mail host answers the same")
    nobody = pox(server, f"nobody@{DOMAIN}")
    check(protocols(nobody)["IMAP"]["LoginName"] == f"nobody@{DOMAIN}",
          "an address without a mailbox gets settings too (no enumeration)")


def test_pox_errors(server):
    foreign = pox(server, "ana@gmail.com")
    check(foreign.status == 200 and error_code(foreign) == "500" and "gmail" not in foreign.body,
          "a domain not hosted here: error 500, nothing echoed")
    error = foreign.xml().find("r:Response/r:Error", NS)
    check(error.get("Id", "").isdigit() and len(error.get("Time", "")) == 16,
          "the error carries Time and Id")
    get = request(server, "GET", "/Autodiscover/Autodiscover.xml", MAIL_HOST)
    check(error_code(get) == "600", "GET without a request: error 600")
    for body in ("", "garbage", '<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>',
                 pox_body("not-an-address")):
        reply = request(server, "POST", "/autodiscover/autodiscover.xml", MAIL_HOST, body,
                        {"Content-Type": "text/xml"})
        check(error_code(reply) == "600", f"error 600 for {body[:24]!r}")
    mobile = request(server, "POST", "/Autodiscover/Autodiscover.xml", MAIL_HOST,
                     pox_body(ANA, f"{MOBILESYNC}/responseschema/2006",
                              f"{MOBILESYNC}/requestschema/2006"),
                     {"Content-Type": "text/xml"})
    check(error_code(mobile) == "601", "ActiveSync's mobilesync request: error 601")
    big = request(server, "POST", "/autodiscover/autodiscover.xml", MAIL_HOST,
                  "<!--" + "x" * 20000 + "-->", {"Content-Type": "text/xml"})
    check(big.status == 413, "a body over 16 KiB is refused with 413")


def test_json(server):
    host = f"autodiscover.{DOMAIN}"
    forms = [
        f"/autodiscover/autodiscover.json?Email={urllib.parse.quote(ANA)}&Protocol=AutodiscoverV1",
        f"/autodiscover/autodiscover.json/v1.0/{ANA}?Protocol=AutodiscoverV1",
        f"/AutoDiscover/AutoDiscover.json/V1.0/{urllib.parse.quote(ANA)}?protocol=autodiscoverv1&RedirectCount=1",
    ]
    urls = set()
    for path in forms:
        reply = request(server, "GET", path, host)
        check(reply.status == 200 and reply.headers["content-type"].startswith("application/json")
              and reply.json()["Protocol"] == "AutodiscoverV1", f"v2 {path.split('?')[0]}")
        urls.add(reply.json()["Url"])
    check(len(urls) == 1, "every v2 form gives the same Url")
    url = urllib.parse.urlsplit(urls.pop())
    # The test certificate names only localhost, so the mail host.
    check(url.scheme == "https" and url.hostname == MAIL_HOST and url.port == server.http_port
          and url.path == "/autodiscover/autodiscover.xml", "Url is the POX endpoint on the mail host")
    followed = request(server, "POST", url.path, url.hostname, pox_body(ANA),
                       {"Content-Type": "text/xml"})
    check(protocols(followed)["IMAP"]["Port"] == str(server.imaps_port),
          "following Url gives the POX settings")
    for protocol in ("ActiveSync", "Ews", "Rest"):
        reply = request(server, "GET",
                        f"/autodiscover/autodiscover.json/v1.0/{ANA}?Protocol={protocol}", host)
        check(reply.status == 404 and reply.json()["ErrorCode"] == "ProtocolNotSupported",
              f"Protocol={protocol}: 404 ProtocolNotSupported")
    for path, status, code in [
        (f"/autodiscover/autodiscover.json/v1.0/{ANA}", 400, "InvalidProtocol"),
        ("/autodiscover/autodiscover.json/v1.0/%3Cx%3E?Protocol=AutodiscoverV1", 400, "InvalidUser"),
        ("/autodiscover/autodiscover.json/v1.0/ana@gmail.com?Protocol=AutodiscoverV1", 404, "UserNotFound"),
    ]:
        reply = request(server, "GET", path, host)
        check(reply.status == status and reply.json()["ErrorCode"] == code
              and "<x>" not in reply.body and "gmail" not in reply.body, f"{code} ({status})")


def mozilla_servers(root, element):
    found = []
    for server in root.findall(f"emailProvider/{element}"):
        found.append((server.get("type"), server.findtext("hostname"), int(server.findtext("port")),
                      server.findtext("socketType"), server.findtext("username"),
                      server.findtext("authentication")))
    return found


def propfind(server, url):
    parts = urllib.parse.urlsplit(url)
    auth = "Basic " + base64.b64encode(f"{ANA}:{PASSWORD}".encode()).decode()
    body = '<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:current-user-principal/></D:prop></D:propfind>'
    return request(server, "PROPFIND", parts.path, parts.hostname, body,
                   {"Authorization": auth, "Depth": "0", "Content-Type": "application/xml"})


def test_mozilla(server):
    first = request(server, "GET", f"/mail/config-v1.1.xml?emailaddress={urllib.parse.quote(ANA)}",
                    f"autoconfig.{DOMAIN}")
    check(first.status == 200 and first.headers["content-type"] == "text/xml; charset=utf-8",
          "Thunderbird's first URL is 200 text/xml")
    root = first.xml()
    check(root.tag == "clientConfig" and root.get("version") == "1.1"
          and root.find("emailProvider").get("id") == DOMAIN, "clientConfig 1.1 for the domain")
    check("ana" not in first.body, "the address itself is not repeated")
    incoming = mozilla_servers(root, "incomingServer")
    outgoing = mozilla_servers(root, "outgoingServer")
    tail = ("%EMAILADDRESS%", "password-cleartext")
    check(incoming == [("imap", MAIL_HOST, server.imaps_port, "SSL", *tail),
                       ("imap", MAIL_HOST, server.imap_port, "STARTTLS", *tail)],
          "incoming: IMAP implicit TLS, then STARTTLS")
    check(outgoing == [("smtp", MAIL_HOST, server.submissions_port, "SSL", *tail),
                       ("smtp", MAIL_HOST, server.submission_port, "STARTTLS", *tail)],
          "outgoing: submission implicit TLS, then STARTTLS")
    for _, _, port, socket_type, _, _ in incoming:
        check(imap_login(port, socket_type, ANA), f"IMAP {socket_type} login as announced")
    for _, _, port, socket_type, _, _ in outgoing:
        check(smtp_send(port, socket_type, ANA, f"autoconfig-{socket_type.lower()}"),
              f"submission {socket_type} as announced")
    for element in ("addressBook", "calendar"):
        entry = root.find(element)
        url = entry.findtext("serverURL")
        check(url == f"https://{MAIL_HOST}:{server.http_port}/dav/"
              and entry.findtext("authentication") == "http-basic", f"{element} points at /dav/")
        check(propfind(server, url).status == 207, f"{element}: PROPFIND with Basic is 207")

    for path, host in [
        ("/mail/config-v1.1.xml", f"autoconfig.{DOMAIN}"),
        ("/.well-known/autoconfig/mail/config-v1.1.xml", DOMAIN),
        (f"/.well-known/client-autoconfig.xml?emailaddress={ANA}", f"autoconfig.{DOMAIN}"),
        ("/Mail/Config-V1.1.xml", f"autodiscover.{DOMAIN}"),
    ]:
        reply = request(server, "GET", path, host)
        check(reply.status == 200 and reply.body == first.body, f"{path} on {host}")
    head = request(server, "HEAD", "/mail/config-v1.1.xml", f"autoconfig.{DOMAIN}")
    check(head.status == 200 and head.body == ""
          and head.headers["content-length"] == str(len(first.body.encode())), "HEAD")
    for path, host, status in [
        ("/mail/config-v1.1.xml", MAIL_HOST, 404),
        ("/mail/config-v1.1.xml?emailaddress=ana@gmail.com", f"autoconfig.{DOMAIN}", 404),
        ("/mail/config-v1.1.xml?emailaddress=%3Cx%3E", f"autoconfig.{DOMAIN}", 400),
    ]:
        check(request(server, "GET", path, host).status == status, f"{status} for {path} on {host}")


def test_apple_profile(server):
    response, _ = e2e.https(server, "GET", "/api/autoconfig/apple.mobileconfig")
    check(response.status == 401, "the Apple profile needs a session")
    cookie, _ = e2e.web_login(server, ANA)
    response, data = e2e.https(server, "GET", "/api/autoconfig/apple.mobileconfig", cookie=cookie)
    check(response.status == 200
          and response.getheader("Content-Type") == "application/x-apple-aspen-config"
          and response.getheader("Cache-Control") == "no-store",
          "the signed-in user downloads an application/x-apple-aspen-config profile")
    profile = plistlib.loads(data)
    check(profile["PayloadType"] == "Configuration" and profile["PayloadVersion"] == 1,
          "a Configuration profile that plistlib reads")
    payloads = {p["PayloadType"]: p for p in profile["PayloadContent"]}
    check(set(payloads) == {"com.apple.mail.managed", "com.apple.caldav.account",
                            "com.apple.carddav.account"}, "mail, CalDAV and CardDAV payloads")
    mail = payloads["com.apple.mail.managed"]
    check(mail["IncomingMailServerHostName"] == MAIL_HOST
          and mail["IncomingMailServerPortNumber"] == server.imaps_port
          and mail["OutgoingMailServerPortNumber"] == server.submissions_port
          and mail["IncomingMailServerUseSSL"] is True
          and mail["IncomingMailServerUsername"] == ANA
          and not any("Password" in key and key != "OutgoingPasswordSameAsIncomingPassword"
                      for key in mail), "mail payload: announced servers, no password")
    check(imap_login(mail["IncomingMailServerPortNumber"], "SSL", mail["IncomingMailServerUsername"]),
          "IMAP login with the profile's settings")
    caldav = payloads["com.apple.caldav.account"]
    check(caldav["CalDAVPort"] == server.http_port and caldav["CalDAVUsername"] == ANA
          and propfind(server, caldav["CalDAVPrincipalURL"]).status == 207,
          "CalDAV payload: PROPFIND on its URL is 207")
    uuids = [p["PayloadUUID"] for p in profile["PayloadContent"]] + [profile["PayloadUUID"]]
    check(len(set(uuids)) == 4, "every payload has its own UUID")
    again = plistlib.loads(e2e.https(server, "GET", "/api/autoconfig/apple.mobileconfig",
                                     cookie=cookie)[1])
    check(again["PayloadUUID"] == profile["PayloadUUID"],
          "downloading again gives the same UUIDs, so it replaces the installed profile")
    other = plistlib.loads(e2e.https(
        server, "GET", f"/mail/apple.mobileconfig?emailaddress=other@{DOMAIN}")[1])
    check(other["PayloadIdentifier"] != profile["PayloadIdentifier"],
          "another account's profile has its own identifier, so both can be installed")
    me = json.loads(e2e.https(server, "GET", "/api/auth/me", cookie=cookie)[1])
    link = urllib.parse.urlsplit(me["appleProfileUrl"])
    check(link.netloc == f"{MAIL_HOST}:{server.http_port}", "the profile link is on the mail host")
    response, data = e2e.https(server, "GET", f"{link.path}?{link.query}")
    check(response.status == 200 and plistlib.loads(data) == profile,
          "the link gives the same profile without a session")


def test_limit(server):
    statuses = []
    for _ in range(200):
        reply = request(server, "GET", "/mail/config-v1.1.xml", f"autoconfig.{DOMAIN}")
        statuses.append(reply.status)
        if reply.status == 429:
            break
    check(statuses[-1] == 429 and reply.headers.get("retry-after") == "60" and len(statuses) > 50,
          f"limited per client network after {len(statuses) - 1} requests, Retry-After 60")
    other = request(server, "GET", "/api/auth/me", MAIL_HOST)
    check(other.status != 429, "other paths are not counted against it")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--postgres", default=os.environ.get("RUSTPOST_E2E_POSTGRES_URL"))
    args = parser.parse_args()
    if not args.postgres:
        parser.error("needs PostgreSQL: pass --postgres URL or set RUSTPOST_E2E_POSTGRES_URL")
    schema = e2e.Schema(args.postgres)
    print(f"PostgreSQL schema {schema.name}")
    try:
        with tempfile.TemporaryDirectory() as workdir:
            server = e2e.Server(os.path.abspath(args.binary), workdir, schema.server_url)
            try:
                # The harness binds random ports; announce them as public.
                with open(server.config, "a") as config:
                    config.write(
                        f"[autoconfig]\nimaps_port = {server.imaps_port}\n"
                        f"imap_port = {server.imap_port}\n"
                        f"submissions_port = {server.submissions_port}\n"
                        f"submission_port = {server.submission_port}\n"
                        f"https_port = {server.http_port}\n"
                    )
                server.admin("domain", "add", DOMAIN)
                server.admin("user", "add", ANA, env={"RUSTPOST_PASSWORD": PASSWORD})
                server.start()
                test_pox(server)
                test_pox_errors(server)
                test_json(server)
                test_mozilla(server)
                test_apple_profile(server)
                test_limit(server)
            except Exception:
                log = Path(workdir) / "server.log"
                if log.exists():
                    print(log.read_text()[-3000:], file=sys.stderr)
                raise
            finally:
                server.stop()
    finally:
        schema.drop()
    print("autoconfig passed")


if __name__ == "__main__":
    main()
