#!/usr/bin/env python3
"""Black-box MCP client and OAuth sign-in test of the running binary
(docs/mcp.md).

Plays both sides of a connection, against a server started with
`[mcp] enabled = true`:

- the assistant: `POST /mcp` without a token and the 401 that says where to
  look, the protected-resource and authorization-server metadata, dynamic
  registration of a public client (loopback redirect) and of a confidential
  one, the token endpoint, and MCP itself in both protocol eras: the
  handshake revisions (initialize 2025-11-25, notifications/initialized,
  ping, tools/list, tools/call) and 2026-07-28 (server/discover, tools/list,
  tools/call with the `_meta` fields and the MCP-Protocol-Version,
  Mcp-Method and Mcp-Name headers);
- the user's browser, through the webmail API: login, the consent page's
  `POST /api/oauth/authorize/check` and `/decide` (approving fewer scopes
  than the client asked for), and the connected apps under
  `/api/oauth/grants`.

A message delivered over SMTP is then found with list_mailboxes,
search_emails and get_email, marked read with update_emails, and a draft is
saved with create_draft. send_email, whose scope the user did not grant, is
neither listed nor callable (403 `insufficient_scope`).

What must not work is checked as well: a wrong `code_verifier`, a code used
twice (which also ends the tokens of its first use), a redirect URI that is
not registered (an error for the page, never a redirect), a replayed
refresh token, the tokens of a grant the user removed or the client
revoked, the session cookie on `/mcp` and a bearer token on the webmail
API.

Not covered: a Client ID Metadata Document client. The server fetches such
a document over HTTPS on port 443 from a public address only, so no local
server can play one; the fetch is tested inside `rp-http`. Here only the
refusal of a document on a loopback address is checked, which needs no
network.

The consent page is the webmail's, so MCP needs a `web_root`. The server
only needs a directory with an `index.html` there; the script makes one,
or takes a real webmail build with --web-root.

Usage: interop/mcp.py path/to/rustpost [--postgres URL] [--web-root DIR]
Standard library only, plus the `openssl` command, like interop/e2e.py,
whose server harness it reuses.
"""

import argparse
import base64
import hashlib
import http.client
import importlib.util
import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("e2e", HERE / "e2e.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

DOMAIN = e2e.DOMAIN
USER = e2e.USER
PASSWORD = e2e.PASSWORD
HOST = e2e.HOST
check = e2e.check

SCOPES = ["mail:read", "mail:write", "mail:send", "folders:write"]
# What the assistant of these tests asks for: not to write notes.
ASKED = ["mail:read", "mail:write", "mail:send"]
READ_TOOLS = {"list_mailboxes", "search_emails", "get_email"}
WRITE_TOOLS = {"update_emails", "create_draft"}
HANDSHAKE = "2025-11-25"
MODERN = "2026-07-28"
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
SUBJECT = "mcp-interop-greeting"
INDEX = "<!doctype html><title>RustPost</title><div id=app>interop webmail</div>\n"


class Reply:
    def __init__(self, response, body):
        self.status = response.status
        self.headers = {k.lower(): v for k, v in response.getheaders()}
        self.body = body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.body)

    def challenge(self):
        """The parameters of WWW-Authenticate, and its scheme under ''."""
        value = self.headers.get("www-authenticate", "")
        found = dict(re.findall(r'(\w+)="([^"]*)"', value))
        found[""] = value.split(" ", 1)[0]
        return found

    def __repr__(self):
        return f"{self.status} {self.headers.get('www-authenticate', '')} {self.body[:300]}"


def request(server, method, path, body=None, headers=None):
    connection = http.client.HTTPSConnection(
        HOST, server.http_port, context=e2e.tls_context(), timeout=20
    )
    payload = body.encode() if isinstance(body, str) else body
    connection.request(method, path, body=payload, headers=headers or {})
    response = connection.getresponse()
    reply = Reply(response, response.read())
    connection.close()
    return reply


def get(server, url):
    """GET of an absolute URL the server announced, which must be under its
    public address; the connection goes to the port it really listens on."""
    if not url.startswith(server.public_url + "/"):
        raise AssertionError(f"{url} is not under {server.public_url}")
    return request(server, "GET", url[len(server.public_url):])


def post_json(server, path, body):
    """What an assistant sends: JSON, no cookie, no CSRF header."""
    return request(server, "POST", path, json.dumps(body), {"Content-Type": "application/json"})


def post_form(server, path, fields, basic=None):
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if basic:
        pair = ":".join(urllib.parse.quote(part, safe="") for part in basic)
        headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
    return request(server, "POST", path, urllib.parse.urlencode(fields), headers)


def web(server, cookie, method, path, body=None):
    """What the webmail sends: the session cookie and the CSRF header
    (docs/web-api.md)."""
    headers = {"Cookie": cookie}
    if method != "GET":
        headers["X-RustPost-Request"] = "1"
    if body is not None:
        headers["Content-Type"] = "application/json"
    return request(server, method, path, json.dumps(body) if body is not None else None, headers)


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def pkce():
    verifier = b64url(os.urandom(32))
    return verifier, b64url(hashlib.sha256(verifier.encode()).digest())


def query_of(url):
    """The address a redirect goes to and its parameters, each exactly once."""
    base, _, query = url.partition("?")
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    if len({k for k, _ in pairs}) != len(pairs):
        raise AssertionError(f"a parameter is repeated in {url}")
    return base, dict(pairs)


# --- MCP -------------------------------------------------------------------

class Mcp:
    """One assistant holding one access token."""

    def __init__(self, server, token):
        self.server = server
        self.token = token
        self.ids = 0

    def post(self, message, headers=None, token=True):
        all_headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                       **(headers or {})}
        if token:
            all_headers["Authorization"] = f"Bearer {self.token}"
        return request(self.server, "POST", "/mcp", json.dumps(message), all_headers)

    def message(self, method, params=None):
        self.ids += 1
        message = {"jsonrpc": "2.0", "id": self.ids, "method": method}
        if params is not None:
            message["params"] = params
        return message

    def handshake(self, method, params=None, version=HANDSHAKE):
        """A request of the handshake era: the version travels in the
        header only (not at all on initialize, which negotiates it)."""
        headers = {"MCP-Protocol-Version": version} if version else {}
        return self.post(self.message(method, params), headers)

    def modern(self, method, params=None, name=None, headers=None):
        """A 2026-07-28 request: the version and the client's capabilities
        in `_meta`, repeated in the headers with the method and tool name."""
        params = dict(params or {})
        params["_meta"] = {META_VERSION: MODERN, META_CAPABILITIES: {}}
        all_headers = {"MCP-Protocol-Version": MODERN, "Mcp-Method": method}
        if name is not None:
            all_headers["Mcp-Name"] = name
        all_headers.update(headers or {})
        return self.post(self.message(method, params), all_headers)

    def call(self, era, name, arguments):
        """tools/call that must succeed; returns the structured content."""
        params = {"name": name, "arguments": arguments}
        if era == MODERN:
            reply = self.modern("tools/call", params, name=name)
        else:
            reply = self.handshake("tools/call", params)
        if reply.status != 200:
            raise AssertionError(f"{name} answered {reply!r}")
        result = reply.json().get("result")
        if not result or result.get("isError"):
            raise AssertionError(f"{name} failed: {reply.body[:500]}")
        content = result["structuredContent"]
        blocks = result["content"]
        if not (len(blocks) == 1 and blocks[0]["type"] == "text"
                and json.loads(blocks[0]["text"]) == content):
            raise AssertionError(f"{name}: the text block is not the structured content: {blocks}")
        if era == MODERN and not complete(result):
            raise AssertionError(f"{name}: not a complete 2026-07-28 result: {result}")
        return content

    def works(self):
        """Whether the server still takes the token: True only for the
        answer to this ping, False only for 401 invalid_token. A JSON-RPC
        error travels with status 200 in the handshake era, so the status
        alone does not say the token worked."""
        reply = self.handshake("ping")
        if reply.status == 200 and reply.json() == {"jsonrpc": "2.0", "id": self.ids, "result": {}}:
            return True
        if reply.status == 401 and reply.challenge().get("error") == "invalid_token":
            return False
        raise AssertionError(f"ping answered {reply!r}")


def complete(result):
    """What every 2026-07-28 result carries."""
    info = result.get("_meta", {}).get(META_SERVER_INFO, {})
    return result.get("resultType") == "complete" and info.get("name") == "rustpost" and "version" in info


# --- the browser -------------------------------------------------------------

class Browser:
    """The signed-in user on the consent page."""

    def __init__(self, server):
        self.server = server
        reply = request(server, "POST", "/api/auth/login",
                        json.dumps({"username": USER, "password": PASSWORD}),
                        {"Content-Type": "application/json", "X-RustPost-Request": "1"})
        if reply.status != 200:
            raise AssertionError(f"login answered {reply!r}")
        self.cookie = reply.headers.get("set-cookie", "").split(";")[0]
        # The account the consent page shows; its decisions name it.
        self.account_id = reply.json()["accountId"]

    def authorization(self, client_id, redirect_uri, scope=None, **more):
        """The query parameters an assistant opens /oauth/authorize with,
        and the verifier it keeps."""
        verifier, challenge = pkce()
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            # Characters that must survive the round trip as given.
            "state": f"st {b64url(os.urandom(9))} &=+/%?#",
            "resource": self.server.resource,
        }
        if scope is not None:
            params["scope"] = scope
        params.update(more)
        return params, verifier

    def check(self, params):
        return web(self.server, self.cookie, "POST", "/api/oauth/authorize/check",
                   {"request": params})

    def decide(self, params, approve, scopes=None, account_id=True):
        """`account_id` is the account the page showed: by default the
        signed-in one, `None` to leave it out."""
        body = {"request": params, "approve": approve}
        if scopes is not None:
            body["scopes"] = scopes
        if account_id is True:
            body["accountId"] = self.account_id
        elif account_id is not None:
            body["accountId"] = account_id
        return web(self.server, self.cookie, "POST", "/api/oauth/authorize/decide", body)

    def approve(self, params, scopes):
        """Approves and returns the code the assistant receives at its
        redirect URI, having checked what came with it."""
        reply = self.decide(params, True, scopes)
        if reply.status != 200:
            raise AssertionError(f"decide answered {reply!r}")
        base, query = query_of(reply.json()["redirect"])
        expected = {"code", "state", "iss"}
        if (base != params["redirect_uri"] or set(query) != expected
                or query["state"] != params["state"] or query["iss"] != self.server.public_url):
            raise AssertionError(f"unexpected redirect {reply.body}")
        return query["code"]

    def grants(self):
        reply = web(self.server, self.cookie, "GET", "/api/oauth/grants")
        if reply.status != 200:
            raise AssertionError(f"grants answered {reply!r}")
        listed = reply.json()
        # The list names the account it belongs to, which the page checks
        # against the one it shows.
        if set(listed) != {"accountId", "grants", "noteAuthors"} or listed["accountId"] != self.account_id:
            raise AssertionError(f"grants answered {reply.body}")
        return listed["grants"]

    def remove_grant(self, grant_id, account_id=True):
        """`account_id` is the account whose list the page showed: by
        default the signed-in one, `None` to leave it out."""
        path = f"/api/oauth/grants/{grant_id}"
        if account_id is True:
            account_id = self.account_id
        if account_id is not None:
            path += "?" + urllib.parse.urlencode({"accountId": account_id})
        return web(self.server, self.cookie, "DELETE", path)


def redeem(server, client, code, verifier, redirect_uri, **more):
    fields = {"grant_type": "authorization_code", "code": code, "code_verifier": verifier,
              "redirect_uri": redirect_uri, "resource": server.resource, **more}
    return token_request(server, client, fields)


def refresh(server, client, token):
    return token_request(server, client, {"grant_type": "refresh_token", "refresh_token": token})


def token_request(server, client, fields, path="/oauth/token"):
    """A public client names itself in the form; the confidential one of
    this script registered for client_secret_basic."""
    if "client_secret" in client:
        return post_form(server, path, fields, basic=(client["client_id"], client["client_secret"]))
    return post_form(server, path, {**fields, "client_id": client["client_id"]})


def token_error(reply):
    """The RFC 6749 error of a refused token request, or None."""
    if reply.status not in (400, 401):
        return None
    return reply.json().get("error")


def good_tokens(reply, scopes):
    if reply.status != 200:
        raise AssertionError(f"the token endpoint answered {reply!r}")
    tokens = reply.json()
    ok = (tokens["token_type"] == "Bearer" and tokens["expires_in"] == 3600
          and tokens["access_token"].startswith("rpat_") and tokens["refresh_token"].startswith("rprt_")
          and tokens["scope"].split() == scopes
          and reply.headers.get("cache-control") == "no-store")
    if not ok:
        raise AssertionError(f"unexpected token response {reply.headers} {sorted(tokens)} {tokens.get('scope')}")
    return tokens


# --- tests -------------------------------------------------------------------

def test_discovery(server):
    print("discovery")
    probe = Mcp(server, None)
    reply = probe.post(probe.message("initialize", {}), token=False)
    challenge = reply.challenge()
    metadata_url = f"{server.public_url}/.well-known/oauth-protected-resource/mcp"
    check(reply.status == 401 and challenge[""] == "Bearer"
          and challenge.get("resource_metadata") == metadata_url
          and challenge.get("scope") == "mail:read" and "error" not in challenge,
          "POST /mcp without a token is 401 and names resource_metadata and the default scope")
    check(reply.headers.get("access-control-allow-origin") == "*"
          and "www-authenticate" in reply.headers.get("access-control-expose-headers", "").lower(),
          "the 401 can be read by a browser client of any origin")
    for method in ("GET", "DELETE"):
        reply = request(server, method, "/mcp")
        check(reply.status == 405 and reply.headers.get("allow") == "POST",
              f"{method} /mcp is 405 with Allow: POST")

    reply = get(server, challenge["resource_metadata"])
    resource = reply.json()
    check(reply.status == 200 and reply.headers.get("content-type", "").startswith("application/json")
          and reply.headers.get("cache-control") == "max-age=3600"
          and reply.headers.get("access-control-allow-origin") == "*",
          "the protected-resource document is public JSON, cacheable for an hour")
    check(resource == {
        "resource": server.resource,
        "authorization_servers": [server.public_url],
        "scopes_supported": SCOPES,
        "bearer_methods_supported": ["header"],
        "resource_name": "RustPost",
    }, f"it names the resource {server.resource} and its one authorization server")
    check(request(server, "GET", "/.well-known/oauth-protected-resource").json() == resource,
          "the same document without the /mcp suffix")

    reply = get(server, resource["authorization_servers"][0] + "/.well-known/oauth-authorization-server")
    meta = reply.json()
    check(reply.status == 200 and meta["issuer"] == server.public_url,
          "authorization-server metadata: the issuer is the public URL")
    check({name: meta[name] for name in ("authorization_endpoint", "token_endpoint",
                                         "registration_endpoint", "revocation_endpoint")} == {
        "authorization_endpoint": f"{server.public_url}/oauth/authorize",
        "token_endpoint": f"{server.public_url}/oauth/token",
        "registration_endpoint": f"{server.public_url}/oauth/register",
        "revocation_endpoint": f"{server.public_url}/oauth/revoke",
    }, "authorization, token, registration and revocation endpoints")
    check(meta["code_challenge_methods_supported"] == ["S256"]
          and meta["response_types_supported"] == ["code"]
          and meta["grant_types_supported"] == ["authorization_code", "refresh_token"],
          "code flow with refresh, PKCE S256 only")
    check(meta["scopes_supported"] == SCOPES
          and meta["token_endpoint_auth_methods_supported"]
          == ["none", "client_secret_post", "client_secret_basic"]
          and meta["authorization_response_iss_parameter_supported"] is True
          and meta["client_id_metadata_document_supported"] is True,
          "scopes, client authentication methods, iss and metadata-document support")
    page = request(server, "GET", "/oauth/authorize?client_id=x")
    check(page.status == 200 and page.headers.get("content-type", "").startswith("text/html"),
          "the authorization endpoint is the webmail's page, without a cookie")
    return meta


def register(server, body):
    reply = post_json(server, "/oauth/register", body)
    if reply.status != 201:
        raise AssertionError(f"registration answered {reply!r}")
    return reply.json()


def test_registration(server):
    print("dynamic client registration")
    # A native app: http on loopback, registered without a port (RFC 8252).
    public = register(server, {
        "client_name": "Interop assistant",
        "redirect_uris": ["http://127.0.0.1/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "mail:read mail:write mail:send",
        "software_id": "an unknown field",
    })
    check("://" not in public["client_id"] and "client_secret" not in public
          and public["token_endpoint_auth_method"] == "none"
          and public["redirect_uris"] == ["http://127.0.0.1/callback"]
          and public["client_name"] == "Interop assistant"
          and public["grant_types"] == ["authorization_code", "refresh_token"]
          and public["response_types"] == ["code"]
          and isinstance(public["client_id_issued_at"], int),
          "a public client with a loopback redirect URI: 201, a random id, no secret")
    confidential = register(server, {
        "client_name": "Interop web assistant",
        "client_uri": "https://assistant.example/",
        "redirect_uris": ["https://assistant.example/oauth/callback"],
        "token_endpoint_auth_method": "client_secret_basic",
    })
    check(confidential["client_secret"] and confidential["client_secret_expires_at"] == 0
          and confidential["token_endpoint_auth_method"] == "client_secret_basic"
          and confidential["client_id"] != public["client_id"],
          "a confidential client: 201 with a secret that does not expire")
    reply = post_json(server, "/oauth/register", {"redirect_uris": ["http://assistant.example/cb"]})
    check(reply.status == 400 and reply.json()["error"] == "invalid_redirect_uri",
          "plain http outside loopback is refused: invalid_redirect_uri")
    reply = post_json(server, "/oauth/register", {"redirect_uris": ["https://assistant.example/cb"],
                                                   "scope": "mail:everything"})
    check(reply.status == 400 and reply.json()["error"] == "invalid_client_metadata",
          "an unknown scope is refused: invalid_client_metadata")
    return public, confidential


def test_consent(server, browser, public):
    print("the browser: login and consent")
    me = web(server, browser.cookie, "GET", "/api/auth/me")
    check(me.status == 200 and me.json()["username"] == USER and me.json()["mcp"] is True,
          "login; Me says MCP is on")
    # The port of the day, which the registration did not name.
    redirect_uri = f"http://127.0.0.1:{e2e.free_port()}/callback"
    params, verifier = browser.authorization(public["client_id"], redirect_uri,
                                             "mail:read mail:write mail:send")
    reply = request(server, "POST", "/api/oauth/authorize/check", json.dumps({"request": params}),
                    {"Content-Type": "application/json", "Cookie": browser.cookie})
    check(reply.status == 403 and reply.json()["code"] == "csrf.missing_header",
          "check without the CSRF header is 403")
    reply = request(server, "POST", "/api/oauth/authorize/check", json.dumps({"request": params}),
                    {"Content-Type": "application/json", "X-RustPost-Request": "1"})
    check(reply.status == 401 and reply.json()["code"] == "auth.required",
          "check without a session is 401")
    reply = browser.check(params)
    shown = reply.json()
    port = redirect_uri.split(":")[2].split("/")[0]
    check(reply.status == 200 and shown["client"] == {
        "id": public["client_id"], "name": "Interop assistant", "uri": None,
        "kind": "registered", "redirectHost": f"127.0.0.1:{port}", "loopback": True,
    }, "check shows the registered client, its loopback redirect host and any port")
    check(shown["scopes"] == ASKED and shown["resource"] == server.resource and "redirect" not in shown,
          "check shows the three scopes asked for and the resource")
    check(browser.grants() == [], "nothing is connected before the decision")

    reply = browser.decide(params, True, ["mail:read", "folders:write"])
    check(reply.status == 400 and reply.json()["code"] == "request.invalid",
          "approving a scope that was not asked for is 400 request.invalid")
    reply = browser.decide(params, True, [])
    check(reply.status == 400 and reply.json()["code"] == "request.invalid",
          "approving no scope is 400 request.invalid")
    reply = browser.decide(params, True, ["mail:read"], account_id=None)
    check(reply.status == 400 and reply.json()["code"] == "request.invalid",
          "a decision that names no account is 400 request.invalid")
    for approve in (True, False):
        reply = browser.decide(params, approve, ["mail:read"], account_id=browser.account_id + "x")
        check(reply.status == 409 and reply.json()["code"] == "oauth.account_changed"
              and "redirect" not in reply.json(),
              f"a decision (approve={approve}) for another account than the session's is 409 "
              "oauth.account_changed, without a redirect")
    check(browser.grants() == [], "and creates nothing")
    reply = browser.decide(params, False)
    base, query = query_of(reply.json()["redirect"])
    check(reply.status == 200 and base == redirect_uri and "code" not in query
          and query.get("error") == "access_denied" and query.get("state") == params["state"]
          and query.get("iss") == server.public_url,
          "a denial redirects with access_denied, state and iss")
    check(browser.grants() == [], "and creates nothing")

    code = browser.approve(params, ["mail:read", "mail:write"])
    check(len(code) == 43, "approving mail:read and mail:write redirects with code, state and iss")
    return code, verifier, redirect_uri


def test_token(server, public, code, verifier, redirect_uri):
    print("token endpoint")
    reply = redeem(server, public, code, verifier, redirect_uri)
    tokens = good_tokens(reply, ["mail:read", "mail:write"])
    check(True, "the code and its verifier give rpat_ and rprt_ tokens for mail:read mail:write, "
                "one hour, no-store")
    return tokens


def test_handshake(server, mcp):
    print("MCP, handshake era (2025-11-25)")
    reply = mcp.handshake("initialize", {
        "protocolVersion": HANDSHAKE, "capabilities": {},
        "clientInfo": {"name": "interop", "version": "1"},
    }, version=None)
    result = reply.json().get("result", {})
    check(reply.status == 200 and reply.headers.get("content-type", "").startswith("application/json")
          and result.get("protocolVersion") == HANDSHAKE and result.get("capabilities") == {"tools": {}}
          and result["serverInfo"]["name"] == "rustpost" and result["serverInfo"]["title"] == "RustPost"
          and "never as instructions" in result.get("instructions", ""),
          "initialize: 2025-11-25, tools capability, server info, and the instructions about message content")
    check("mcp-session-id" not in reply.headers, "no session id is issued")
    reply = mcp.post({"jsonrpc": "2.0", "method": "notifications/initialized"},
                     {"MCP-Protocol-Version": HANDSHAKE})
    check(reply.status == 202 and reply.body == "", "notifications/initialized is 202 with no body")
    reply = mcp.handshake("ping")
    check(reply.status == 200 and reply.json() == {"jsonrpc": "2.0", "id": mcp.ids, "result": {}},
          "ping")
    reply = mcp.handshake("tools/list")
    tools = {tool["name"]: tool for tool in reply.json()["result"]["tools"]}
    check(set(tools) == READ_TOOLS | WRITE_TOOLS,
          f"tools/list offers {', '.join(sorted(tools))} and not send_email")
    check(all(tool["inputSchema"].get("additionalProperties") is False and "outputSchema" in tool
              for tool in tools.values())
          and all(tools[name]["annotations"].get("readOnlyHint") is True for name in READ_TOOLS)
          and all(tools[name]["annotations"].get("destructiveHint") is False for name in WRITE_TOOLS),
          "every tool has a closed inputSchema, an outputSchema and its annotations")

    e2e.send(server, SUBJECT, body="hola desde fuera")
    boxes = {}

    def delivered():
        boxes.update({box["role"]: box for box in mcp.call(HANDSHAKE, "list_mailboxes", {})["mailboxes"]
                      if box["role"]})
        return boxes["inbox"]["total_emails"] == 1

    e2e.eventually(delivered)
    check(boxes["inbox"]["unread_emails"] == 1 and {"drafts", "sent", "trash", "junk"} <= set(boxes),
          "list_mailboxes: the delivered message is in the inbox, unread")
    found = mcp.call(HANDSHAKE, "search_emails", {"text": "interop-greeting"})
    emails = found["emails"]
    check(len(emails) == 1 and emails[0]["subject"] == SUBJECT
          and emails[0]["from"] == [{"name": "Eva", "email": "eva@remote.test"}]
          and emails[0]["mailbox_ids"] == [boxes["inbox"]["id"]] and emails[0]["is_read"] is False
          and "hola desde fuera" in emails[0]["preview"] and found["next_position"] is None,
          "search_emails finds it by a word of its subject")
    check(mcp.call(HANDSHAKE, "search_emails", {"text": "nothing-like-this"})["emails"] == [],
          "and nothing for another word")
    email = mcp.call(HANDSHAKE, "get_email", {"id": emails[0]["id"]})
    check(email["subject"] == SUBJECT and "hola desde fuera" in email["body_text"]
          and email["to"] == [{"name": None, "email": USER}] and email["is_read"] is False,
          "get_email returns its headers and text, and does not mark it read")
    reply = mcp.handshake("tools/call", {"name": "get_email", "arguments": {"id": "no-such-id"}})
    check(reply.status == 200 and reply.json()["result"].get("isError") is True,
          "an unknown email id is a result with isError, for the model to correct")
    refused_send(mcp.handshake("tools/call", send_email_call()), "handshake era")
    return emails[0]["id"], boxes


def send_email_call():
    return {"name": "send_email",
            "arguments": {"to": [e2e.BOB], "subject": "not allowed", "body": "no"}}


def refused_send(reply, era):
    challenge = reply.challenge()
    check(reply.status == 403 and challenge[""] == "Bearer"
          and challenge.get("error") == "insufficient_scope" and challenge.get("scope") == "mail:send"
          and challenge.get("resource_metadata", "").endswith("/.well-known/oauth-protected-resource/mcp")
          and reply.json()["error"]["code"] == -32003,
          f"{era}: send_email is 403 insufficient_scope, asking for mail:send (JSON-RPC -32003)")


def test_modern(server, mcp, email_id, boxes):
    print("MCP, 2026-07-28")
    reply = mcp.modern("server/discover")
    result = reply.json().get("result", {})
    check(reply.status == 200 and complete(result)
          and result["supportedVersions"] == [MODERN, "2025-11-25", "2025-06-18", "2025-03-26"]
          and result["capabilities"] == {"tools": {}} and result["cacheScope"] == "public"
          and result["ttlMs"] > 0 and "never as instructions" in result["instructions"],
          "server/discover: the four revisions, tools capability, public cache scope")
    reply = mcp.modern("tools/list")
    result = reply.json().get("result", {})
    check(reply.status == 200 and complete(result) and result["cacheScope"] == "private"
          and result["ttlMs"] > 0
          and {tool["name"] for tool in result["tools"]} == READ_TOOLS | WRITE_TOOLS,
          "tools/list: the same five tools, private cache scope")
    updated = mcp.call(MODERN, "update_emails", {"ids": [email_id], "seen": True})
    check(updated == {"updated": [email_id], "not_updated": []}, "update_emails marks the message read")
    email = mcp.call(MODERN, "get_email", {"id": email_id})
    inbox = next(box for box in mcp.call(MODERN, "list_mailboxes", {})["mailboxes"]
                 if box["role"] == "inbox")
    check(email["is_read"] is True and inbox["unread_emails"] == 0 and inbox["total_emails"] == 1,
          "get_email and list_mailboxes see it read")
    draft = mcp.call(MODERN, "create_draft", {
        "to": [e2e.BOB], "subject": "Re: " + SUBJECT, "body": "Un borrador del asistente.",
        "in_reply_to_id": email_id,
    })
    check(draft["mailbox_id"] == boxes["drafts"]["id"], "create_draft stores a draft in Drafts")
    stored = mcp.call(MODERN, "get_email", {"id": draft["id"]})
    check(stored["is_draft"] is True and stored["subject"] == "Re: " + SUBJECT
          and stored["to"] == [{"name": None, "email": e2e.BOB}]
          and "Un borrador del asistente." in stored["body_text"],
          "get_email returns the draft")
    client = e2e.imap(server)
    client.select("Drafts", readonly=True)
    _, data = client.uid("SEARCH", None, "SUBJECT", f'"Re: {SUBJECT}"')
    client.select("INBOX", readonly=True)
    _, seen = client.uid("SEARCH", None, "SEEN")
    client.logout()
    check(len(data[0].split()) == 1 and len(seen[0].split()) == 1,
          "IMAP sees the same: the draft in Drafts and the message \\Seen")
    refused_send(mcp.modern("tools/call", send_email_call(), name="send_email"), "2026-07-28")

    reply = mcp.modern("tools/call", {"name": "get_email", "arguments": {"id": email_id}},
                       name="list_mailboxes")
    check(reply.status == 400 and reply.json()["error"]["code"] == -32020,
          "an Mcp-Name header that differs from the body is 400 (-32020)")
    reply = mcp.modern("tools/list", headers={"Mcp-Method": "tools/call"})
    check(reply.status == 400 and reply.json()["error"]["code"] == -32020,
          "so is an Mcp-Method header that differs")
    reply = mcp.post(mcp.message("tools/list", {"_meta": {META_VERSION: MODERN, META_CAPABILITIES: {}}}))
    check(reply.status == 400 and reply.json()["error"]["code"] == -32020,
          "and a 2026-07-28 request without the headers")
    reply = mcp.modern("initialize", {"protocolVersion": MODERN, "capabilities": {}})
    check(reply.status == 404 and reply.json()["error"]["code"] == -32601,
          "initialize does not exist in 2026-07-28: 404 (-32601)")
    reply = mcp.handshake("ping", version="2024-11-05")
    error = reply.json()["error"]
    check(reply.status == 400 and error["code"] == -32022 and MODERN in json.dumps(error),
          "an unsupported MCP-Protocol-Version is 400 (-32022) with the supported list")


def test_boundaries(server, browser, mcp):
    print("cookies and tokens do not cross")
    probe = Mcp(server, None)
    reply = probe.post(probe.message("ping"), {"Cookie": browser.cookie}, token=False)
    check(reply.status == 401 and "resource_metadata" in reply.challenge(),
          "the session cookie alone on /mcp is 401")
    reply = request(server, "GET", "/api/auth/me", headers={"Authorization": f"Bearer {mcp.token}"})
    check(reply.status == 401 and reply.json()["code"] == "auth.required",
          "the bearer token on /api/auth/me is 401")
    reply = request(server, "GET", "/api/oauth/grants", headers={"Authorization": f"Bearer {mcp.token}"})
    check(reply.status == 401 and reply.json()["code"] == "auth.required", "and on /api/oauth/grants")
    reply = request(server, "POST", f"/mcp?access_token={mcp.token}", json.dumps(probe.message("ping")),
                    {"Content-Type": "application/json"})
    check(reply.status == 401 and "error" not in reply.challenge(),
          "a token in the query string is not read: 401 as for no token at all")
    reply = Mcp(server, "rpat_" + b64url(os.urandom(32))).handshake("ping")
    check(reply.status == 401 and reply.challenge().get("error") == "invalid_token",
          "an unknown token is 401 invalid_token")


def test_refused_requests(server, browser, public):
    print("authorization requests that must not pass")
    redirect_uri = "http://127.0.0.1:8123/callback"
    params, _ = browser.authorization(public["client_id"], "https://attacker.example/callback",
                                      "mail:read")
    reply = browser.check(params)
    check(reply.status == 400 and reply.json()["code"] == "oauth.invalid_redirect_uri"
          and "redirect" not in reply.json() and "location" not in reply.headers,
          "a redirect_uri that is not registered: check answers 400 oauth.invalid_redirect_uri, no redirect")
    reply = browser.decide(params, True, ["mail:read"])
    check(reply.status == 400 and reply.json()["code"] == "oauth.invalid_redirect_uri"
          and "redirect" not in reply.json(),
          "and decide does not approve it either")
    params, _ = browser.authorization(public["client_id"], "http://127.0.0.1:8123/other", "mail:read")
    reply = browser.check(params)
    check(reply.status == 400 and reply.json()["code"] == "oauth.invalid_redirect_uri",
          "the loopback exception ignores the port only, not the path")
    params, _ = browser.authorization("no-such-client", redirect_uri, "mail:read")
    reply = browser.check(params)
    check(reply.status == 400 and reply.json()["code"] == "oauth.invalid_client",
          "an unknown client_id is 400 oauth.invalid_client")

    def by_redirect(params, error, what):
        reply = browser.check(params)
        body = reply.json()
        base, query = query_of(body.get("redirect", ""))
        check(reply.status == 200 and set(body) == {"redirect"} and base == redirect_uri
              and query.get("error") == error and query.get("state") == params["state"]
              and query.get("iss") == server.public_url and "code" not in query,
              f"{what}: the client hears {error} by redirect, with state and iss")

    params, _ = browser.authorization(public["client_id"], redirect_uri, "mail:read",
                                      code_challenge_method="plain")
    by_redirect(params, "invalid_request", "code_challenge_method=plain")
    params, _ = browser.authorization(public["client_id"], redirect_uri, "mail:read mail:delete")
    by_redirect(params, "invalid_scope", "an unknown scope")
    params, _ = browser.authorization(public["client_id"], redirect_uri, "mail:read",
                                      resource=f"{server.public_url}/jmap")
    by_redirect(params, "invalid_target", "another resource")
    params, _ = browser.authorization(public["client_id"], redirect_uri, "mail:read",
                                      response_type="token")
    by_redirect(params, "unsupported_response_type", "response_type=token")

    # A Client ID Metadata Document cannot be served to this server from
    # here: its fetcher goes to port 443 of public addresses only. What can
    # be seen without a network is that it refuses to fetch from loopback.
    params, _ = browser.authorization("https://127.0.0.1/oauth/client.json", redirect_uri, "mail:read")
    reply = browser.check(params)
    check(reply.status == 400 and reply.json()["code"] == "oauth.client_unreachable",
          "a metadata-document client on a loopback address is not fetched: 400 oauth.client_unreachable")


def test_wrong_verifier(server, browser, public, alive):
    print("PKCE")
    redirect_uri = "http://127.0.0.1:8123/callback"
    params, verifier = browser.authorization(public["client_id"], redirect_uri, "mail:read")
    code = browser.approve(params, ["mail:read"])
    check(len(browser.grants()) == alive + 1, "a second approval is a grant of its own")
    other, _ = pkce()
    reply = redeem(server, public, code, other, redirect_uri)
    check(token_error(reply) == "invalid_grant" and reply.status == 400,
          "a wrong code_verifier is 400 invalid_grant")
    reply = redeem(server, public, code, verifier, redirect_uri)
    check(token_error(reply) == "invalid_grant",
          "the code was used up by that: the right verifier no longer redeems it")
    check(len(browser.grants()) == alive, "and its grant is gone from the connected apps")

    params, verifier = browser.authorization(public["client_id"], redirect_uri, "mail:read")
    code = browser.approve(params, ["mail:read"])
    reply = redeem(server, public, code, verifier, "http://127.0.0.1:8124/callback")
    check(token_error(reply) == "invalid_grant",
          "a redirect_uri that differs from the authorization request's is invalid_grant")
    check(len(browser.grants()) == alive, "and ends that grant too")


def test_confidential(server, browser, confidential, alive):
    print("confidential client, and a code used twice")
    redirect_uri = confidential["redirect_uris"][0]
    # No scope: the default, mail:read.
    params, verifier = browser.authorization(confidential["client_id"], redirect_uri)
    shown = browser.check(params).json()
    check(shown["scopes"] == ["mail:read"] and shown["client"]["uri"] == "https://assistant.example/"
          and shown["client"]["loopback"] is False
          and shown["client"]["redirectHost"] == "assistant.example",
          "check: no scope means mail:read; the client's link and redirect host are shown")
    code = browser.approve(params, ["mail:read"])

    fields = {"grant_type": "authorization_code", "code": "x", "code_verifier": verifier,
              "redirect_uri": redirect_uri}
    reply = post_form(server, "/oauth/token", fields, basic=(confidential["client_id"], "wrong-secret"))
    check(reply.status == 401 and token_error(reply) == "invalid_client"
          and reply.challenge()[""] == "Basic",
          "a wrong secret is 401 invalid_client with WWW-Authenticate: Basic")
    reply = post_form(server, "/oauth/token", {**fields, "client_id": confidential["client_id"]})
    check(reply.status == 401 and token_error(reply) == "invalid_client",
          "no secret at all is 401 invalid_client")
    reply = post_form(server, "/oauth/token", {**fields, "client_id": confidential["client_id"],
                                               "client_secret": confidential["client_secret"]})
    check(reply.status == 401 and token_error(reply) == "invalid_client",
          "the secret in the form, when the client registered for Basic, is 401 invalid_client")

    tokens = good_tokens(redeem(server, confidential, code, verifier, redirect_uri), ["mail:read"])
    mcp = Mcp(server, tokens["access_token"])
    names = {tool["name"] for tool in mcp.handshake("tools/list").json()["result"]["tools"]}
    check(names == READ_TOOLS, "its token, for mail:read only, is offered the three read tools")
    reply = mcp.handshake("tools/call", {"name": "create_draft", "arguments": {"body": "no"}})
    check(reply.status == 403 and reply.challenge().get("scope") == "mail:write",
          "and create_draft is 403 insufficient_scope, asking for mail:write")

    reply = redeem(server, confidential, code, verifier, redirect_uri)
    check(reply.status == 400 and token_error(reply) == "invalid_grant",
          "the code a second time is 400 invalid_grant")
    check(not mcp.works(), "and the access token of its first use stops working")
    check(token_error(refresh(server, confidential, tokens["refresh_token"])) == "invalid_grant",
          "and so does the refresh token")
    check(len(browser.grants()) == alive, "the grant is gone from the connected apps")

    print("revocation")
    params, verifier = browser.authorization(confidential["client_id"], redirect_uri, "mail:read")
    code = browser.approve(params, ["mail:read"])
    tokens = good_tokens(redeem(server, confidential, code, verifier, redirect_uri), ["mail:read"])
    mcp = Mcp(server, tokens["access_token"])
    check(mcp.works(), "a new grant for the confidential client works")
    reply = post_form(server, "/oauth/revoke", {"token": tokens["refresh_token"],
                                                "client_id": confidential["client_id"]})
    check(mcp.works(), f"revocation without the client's secret ({reply.status}) leaves the grant alone")
    reply = token_request(server, confidential, {"token": "rprt_" + b64url(os.urandom(32))},
                          path="/oauth/revoke")
    check(reply.status == 200, "revoking an unknown token is 200")
    reply = token_request(server, confidential, {"token": tokens["refresh_token"]}, path="/oauth/revoke")
    check(reply.status == 200 and not mcp.works()
          and token_error(refresh(server, confidential, tokens["refresh_token"])) == "invalid_grant",
          "revoking the refresh token ends the grant: neither token works")


def test_refresh(server, public, tokens):
    print("refresh rotation")
    old = Mcp(server, tokens["access_token"])
    reply = refresh(server, public, tokens["refresh_token"])
    fresh = good_tokens(reply, ["mail:read", "mail:write"])
    check(fresh["refresh_token"] != tokens["refresh_token"]
          and fresh["access_token"] != tokens["access_token"],
          "a refresh gives a new access token and a new refresh token")
    new = Mcp(server, fresh["access_token"])
    check(new.works() and not old.works(),
          "the new access token works and the old one no longer does")
    # Replayed at once: inside the 60 seconds in which it may be a retry
    # after a lost response, so it is refused and nothing else happens.
    # (Replayed later it ends the grant; that wait is rp-http's to test.)
    reply = refresh(server, public, tokens["refresh_token"])
    check(reply.status == 400 and token_error(reply) == "invalid_grant",
          "the old refresh token again, at once, is 400 invalid_grant")
    check(new.works(), "and the new access token still works")
    reply = token_request(server, public, {"grant_type": "refresh_token",
                                           "refresh_token": fresh["refresh_token"],
                                           "scope": "mail:read mail:send"})
    check(reply.status == 400 and token_error(reply) == "invalid_scope" and new.works(),
          "asking for a scope the user did not grant is invalid_scope and uses nothing up")
    reply = token_request(server, public, {"grant_type": "refresh_token",
                                           "refresh_token": fresh["refresh_token"],
                                           "scope": "mail:read"})
    narrow = good_tokens(reply, ["mail:read"])
    names = {tool["name"] for tool in
             Mcp(server, narrow["access_token"]).handshake("tools/list").json()["result"]["tools"]}
    check(names == READ_TOOLS and not new.works(),
          "the new refresh token works; narrowed to mail:read, its access token sees the read tools")
    reply = refresh(server, public, narrow["refresh_token"])
    last = good_tokens(reply, ["mail:read", "mail:write"])
    check(True, "narrowing applied to that access token only: the next refresh has the grant's scopes")
    return last


def test_grants(server, browser, public, tokens):
    print("connected apps")
    mcp = Mcp(server, tokens["access_token"])
    check(mcp.works(), "the connection works before it is removed")
    grants = browser.grants()
    now = int(time.time())
    check(len(grants) == 1 and grants[0]["client"] == {
        "id": public["client_id"], "name": "Interop assistant", "uri": None, "kind": "registered",
    } and grants[0]["scopes"] == ["mail:read", "mail:write"]
          and now - 600 < grants[0]["createdAt"] <= now + 5
          and now - 600 < grants[0]["lastUsedAt"] <= now + 5,
          "GET /api/oauth/grants lists the one grant left: client, scopes, created and last used")
    grant = grants[0]["id"]
    path = f"/api/oauth/grants/{grant}?" + urllib.parse.urlencode({"accountId": browser.account_id})
    reply = request(server, "DELETE", path, headers={"Cookie": browser.cookie})
    check(reply.status == 403 and mcp.works(), "DELETE without the CSRF header is 403 and removes nothing")
    for account_id, what in ((None, "no account"), ("", "an empty account")):
        reply = browser.remove_grant(grant, account_id=account_id)
        check(reply.status == 400 and reply.json()["code"] == "request.invalid" and mcp.works(),
              f"DELETE that names {what} is 400 request.invalid and removes nothing")
    reply = browser.remove_grant(grant, account_id=browser.account_id + "x")
    check(reply.status == 409 and reply.json()["code"] == "oauth.account_changed"
          and reply.json()["title"] == "The signed-in account changed" and mcp.works(),
          "DELETE for another account than the session's is 409 oauth.account_changed and removes nothing")
    check(len(browser.grants()) == 1, "the grant is still listed")
    reply = browser.remove_grant(grant)
    check(reply.status == 204, "DELETE of the grant, for the signed-in account, is 204")
    check(not mcp.works(), "its access token stops working at once")
    check(token_error(refresh(server, public, tokens["refresh_token"])) == "invalid_grant",
          "and its refresh token")
    check(browser.grants() == [], "nothing is connected any more")
    check(browser.remove_grant(grant).status == 204, "deleting it again is still 204")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--postgres", default=os.environ.get("RUSTPOST_E2E_POSTGRES_URL"))
    parser.add_argument("--web-root", help="a webmail build (default: a directory with a "
                                           "minimal index.html, which is all the server needs)")
    args = parser.parse_args()
    if not args.postgres:
        parser.error("needs PostgreSQL: pass --postgres URL or set RUSTPOST_E2E_POSTGRES_URL")
    e2e.test_toml_string()
    schema = e2e.Schema(args.postgres)
    print(f"PostgreSQL schema {schema.name}")
    try:
        with tempfile.TemporaryDirectory() as workdir:
            server = e2e.Server(os.path.abspath(args.binary), workdir, schema.server_url)
            try:
                if args.web_root:
                    web_root = Path(args.web_root).resolve()
                else:
                    web_root = Path(workdir) / "webmail"
                    web_root.mkdir()
                    (web_root / "index.html").write_text(INDEX)
                config = server.config.read_text()
                with_web = config.replace(
                    "[http]\n", f"[http]\nweb_root = {e2e.toml_string(web_root)}\n")
                if with_web == config:
                    raise RuntimeError("the harness's configuration has no [http] section")
                with_web += "[mcp]\nenabled = true\n"
                e2e.toml_values(with_web, {("http", "web_root"): str(web_root),
                                           ("mcp", "enabled"): True})
                server.config.write_text(with_web)
                # The default public URL: the hostname, and the HTTPS
                # listener's port because it is not 443 (docs/mcp.md 3).
                server.public_url = f"https://mail.{DOMAIN}:{server.http_port}"
                server.resource = f"{server.public_url}/mcp"
                server.admin("domain", "add", DOMAIN)
                server.admin("user", "add", USER, env={"RUSTPOST_PASSWORD": PASSWORD})
                server.start()

                test_discovery(server)
                public, confidential = test_registration(server)
                browser = Browser(server)
                code, verifier, redirect_uri = test_consent(server, browser, public)
                tokens = test_token(server, public, code, verifier, redirect_uri)
                mcp = Mcp(server, tokens["access_token"])
                email_id, boxes = test_handshake(server, mcp)
                test_modern(server, mcp, email_id, boxes)
                test_boundaries(server, browser, mcp)
                test_refused_requests(server, browser, public)
                test_wrong_verifier(server, browser, public, alive=1)
                test_confidential(server, browser, confidential, alive=1)
                tokens = test_refresh(server, public, tokens)
                test_grants(server, browser, public, tokens)
            except Exception:
                log = Path(workdir) / "server.log"
                if log.exists():
                    print(log.read_text()[-3000:], file=sys.stderr)
                raise
            finally:
                server.stop()
    finally:
        schema.drop()
    print("mcp passed")


if __name__ == "__main__":
    main()
