#!/usr/bin/env python3
"""IMAP and JMAP converge under random operations (docs/plan.md M2).

Against the running binary, a seeded random mix of changes made through
both protocols and SMTP:

- SMTP deliveries, IMAP APPEND;
- IMAP UID STORE of flags and keywords, UID COPY, UID MOVE, \\Deleted with
  UID EXPUNGE;
- JMAP Email/set of keywords, of mailboxIds (adding and removing
  mailboxes), and destroy.

Every few steps, five views of the account must agree:

1. IMAP, read afresh: every message of every mailbox with its flags.
2. JMAP, read afresh: Email/query and Email/get, and Mailbox/get counts
   against IMAP STATUS.
3. A QRESYNC client that saved the state of each mailbox at the previous
   check and comes back with SELECT (QRESYNC ...): its old copy, plus the
   VANISHED and FETCH responses, must equal the fresh view.
4. A JMAP client that kept its copy of every email and applies
   Email/changes from the state of the previous check, page by page.
5. An IMAP session that stayed selected on INBOX with QRESYNC enabled and
   only hears what NOOP tells it (unsolicited FETCH, VANISHED, EXISTS),
   fetching just the new UIDs.

Usage: interop/sync.py path/to/rustpost [--postgres URL] [--seed N]
       [--steps N]
Standard library only, like interop/e2e.py, whose harness it reuses.
"""

import argparse
import collections
import importlib.util
import imaplib
import json
import os
import random
import re
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("e2e", HERE / "e2e.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

imaplib.Commands.setdefault("MOVE", ("SELECTED",))
imaplib.Commands.setdefault("ENABLE", ("AUTH",))

KEYWORDS = {"$seen": "\\seen", "$flagged": "\\flagged", "$answered": "\\answered",
            "$draft": "\\draft"}
IMAP_FLAGS = ["\\Seen", "\\Flagged", "\\Answered", "$label1", "work"]
JMAP_KEYWORDS = ["$seen", "$flagged", "$answered", "$label1", "work"]
EXTRA_MAILBOX = "Proyectos"

FETCH_ITEM = re.compile(rb"UID (\d+)")
FLAGS_ITEM = re.compile(rb"FLAGS \(([^)]*)\)")


def flags_of(raw):
    """IMAP flags as a frozenset in lowercase, without per-session ones."""
    names = raw.decode().split() if isinstance(raw, bytes) else raw.split()
    return frozenset(n.lower() for n in names if n.lower() not in ("\\deleted", "\\recent"))


def keywords_as_flags(keywords):
    return frozenset(KEYWORDS.get(k.lower(), k.lower()) for k, on in keywords.items() if on)


class Account:
    def __init__(self, server):
        self.server = server
        self.cookie, self.account = e2e.web_login(server, e2e.USER)
        self.imap = e2e.imap(server)
        self.counter = 0

    def jmap(self, calls):
        return e2e.jmap(self.server, self.cookie, calls)

    def mailboxes(self):
        """IMAP name -> JMAP mailbox object."""
        found = self.jmap([["Mailbox/get", {"accountId": self.account}, "m"]])[0][1]["list"]
        return {m["name"] if m["role"] != "inbox" else "INBOX": m for m in found}

    def imap_names(self):
        _, data = self.imap.list()
        names = []
        for line in data:
            name = line.decode().rsplit(' "/" ', 1)[1].strip('"')
            if "\\Noselect" not in line.decode():
                names.append(name)
        return names

    # --- views -------------------------------------------------------------

    def imap_view(self):
        """{mailbox: (uidvalidity, {uid: (subject, flags)})}"""
        view = {}
        for name in self.imap_names():
            self.imap.select(f'"{name}"', readonly=True)
            uidvalidity = int(self.imap.response("UIDVALIDITY")[1][0])
            _, data = self.imap.uid("FETCH", "1:*", "(FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
            messages = {}
            for part in data:
                if not isinstance(part, tuple):
                    continue
                uid = int(FETCH_ITEM.search(part[0]).group(1))
                flags = flags_of(FLAGS_ITEM.search(part[0]).group(1))
                subject = part[1].decode().split(":", 1)[1].strip()
                messages[uid] = (subject, flags)
            view[name] = (uidvalidity, messages)
        return view

    def jmap_emails(self):
        """{email id: (subject, mailbox ids, flags)} and the Email state.
        Email/query needs a mailbox, so each one is asked."""
        state = self.jmap([["Email/get", {"accountId": self.account, "ids": []}, "s"]])[0][1]["state"]
        calls = [["Email/query", {"accountId": self.account, "limit": 256,
                                  "filter": {"inMailbox": m["id"]}}, f"q{i}"]
                 for i, m in enumerate(self.mailboxes().values())]
        ids = set()
        for name, result, _ in self.jmap(calls):
            if name != "Email/query":
                raise AssertionError(f"Email/query failed: {result}")
            ids.update(result["ids"])
        return self.jmap_get(sorted(ids)), state

    def jmap_get(self, ids):
        if not ids:
            return {}
        r = self.jmap([["Email/get", {"accountId": self.account, "ids": ids,
                                      "properties": ["subject", "mailboxIds", "keywords"]}, "g"]])
        if r[0][0] != "Email/get":
            raise AssertionError(f"Email/get failed: {r}")
        return {e["id"]: (e["subject"], frozenset(e["mailboxIds"]),
                          keywords_as_flags(e["keywords"])) for e in r[0][1]["list"]}


def placements_imap(view):
    return collections.Counter(
        (subject, name, flags)
        for name, (_, messages) in view.items()
        for subject, flags in messages.values()
    )


def placements_jmap(emails, names_by_id):
    return collections.Counter(
        (subject, names_by_id[mailbox], flags)
        for subject, mailboxes, flags in emails.values()
        for mailbox in mailboxes
    )


def diff(a, b):
    return {"only_left": dict(a - b), "only_right": dict(b - a)}


class QresyncClient:
    """Remembers each mailbox as of the last check."""

    def __init__(self):
        self.saved = {}

    def remember(self, account, view):
        self.saved = {}
        for name, (uidvalidity, messages) in view.items():
            account.imap.select(f'"{name}"', readonly=True)
            highest = int(account.imap.response("HIGHESTMODSEQ")[1][0])
            self.saved[name] = (uidvalidity, highest,
                                {uid: flags for uid, (_, flags) in messages.items()})

    def check(self, server, view):
        client = e2e.imap(server)
        client.enable("QRESYNC")
        problems = []
        for name, (uidvalidity, highest, known) in self.saved.items():
            if name not in view:
                continue
            client.untagged_responses.clear()
            client.is_readonly = True
            status, data = client._simple_command(
                "EXAMINE", f'"{name}" (QRESYNC ({uidvalidity} {highest}))')
            if status != "OK":
                problems.append(f"{name}: EXAMINE QRESYNC {status} {data}")
                continue
            copy = dict(known)
            for vanished in client.untagged_responses.get("VANISHED", []):
                text = vanished.decode()
                if not text.startswith("(EARLIER) "):
                    problems.append(f"{name}: VANISHED without EARLIER: {text}")
                for part in text.split()[-1].split(","):
                    first, _, last = part.partition(":")
                    for uid in range(int(first), int(last or first) + 1):
                        copy.pop(uid, None)
            for line in client.untagged_responses.get("FETCH", []):
                raw = line if isinstance(line, bytes) else line[0]
                uid = int(FETCH_ITEM.search(raw).group(1))
                copy[uid] = flags_of(FLAGS_ITEM.search(raw).group(1))
            fresh = {uid: flags for uid, (_, flags) in view[name][1].items()}
            if copy != fresh:
                problems.append(f"{name}: QRESYNC copy {copy} != fresh {fresh}")
        # imaplib objects to the READ-ONLY of an EXAMINE it did not track.
        client.untagged_responses.clear()
        client.logout()
        return problems


class IdleInbox:
    """A session that stays on INBOX and only applies what it is told."""

    def __init__(self, server):
        self.client = e2e.imap(server)
        self.client.enable("QRESYNC")
        self.client.select("INBOX")
        _, data = self.client.uid("FETCH", "1:*", "(FLAGS)")
        self.copy = {}
        self.apply_fetches(data)

    def apply_fetches(self, lines):
        for line in lines or []:
            if not line:
                continue
            raw = line if isinstance(line, bytes) else line[0]
            match = FETCH_ITEM.search(raw)
            flags = FLAGS_ITEM.search(raw)
            if match and flags:
                self.copy[int(match.group(1))] = flags_of(flags.group(1))

    def catch_up(self):
        self.client.untagged_responses.clear()
        self.client.noop()
        for vanished in self.client.untagged_responses.pop("VANISHED", []):
            for part in vanished.decode().split()[-1].split(","):
                first, _, last = part.partition(":")
                for uid in range(int(first), int(last or first) + 1):
                    self.copy.pop(uid, None)
        self.apply_fetches(self.client.untagged_responses.pop("FETCH", []))
        newest = max(self.copy, default=0)
        _, data = self.client.uid("FETCH", f"{newest + 1}:*", "(FLAGS)")
        # `n:*` always matches the last message, even below n.
        self.apply_fetches([d for d in data if d and int(FETCH_ITEM.search(
            d if isinstance(d, bytes) else d[0]).group(1)) > newest])
        return self.copy


def step(rng, account, n):
    """One random change; returns a description."""
    names = account.imap_names()
    boxes = account.mailboxes()
    # Weighted so the account grows while every kind of change happens.
    kind = rng.choices(
        ["deliver", "append", "store", "copy", "move", "expunge",
         "jmap-keywords", "jmap-mailboxes", "jmap-destroy"],
        weights=[3, 3, 4, 2, 2, 1, 4, 3, 1],
    )[0]
    subject = f"sync {n}"
    if kind == "deliver":
        e2e.send(account.server, subject)
        return f"deliver {subject!r}"
    if kind == "append":
        name = rng.choice(names)
        message = (f"From: Eva <eva@remote.test>\r\nTo: {e2e.USER}\r\n"
                   f"Subject: {subject}\r\nMessage-ID: <sync-{n}@remote.test>\r\n\r\nhola\r\n")
        flags = rng.choice(["", "(\\Seen)", "(\\Flagged $label1)"])
        account.imap.append(f'"{name}"', flags, None, message.encode())
        return f"append {subject!r} to {name} {flags}"
    if kind.startswith("jmap"):
        emails, _ = account.jmap_emails()
        if not emails:
            return "no emails yet"
        email = rng.choice(sorted(emails))
        if kind == "jmap-keywords":
            keyword = rng.choice(JMAP_KEYWORDS)
            on = rng.random() < 0.6
            patch = {f"keywords/{keyword}": True if on else None}
        elif kind == "jmap-mailboxes":
            box = rng.choice(sorted(boxes.values(), key=lambda m: m["id"]))
            current = emails[email][1]
            on = box["id"] not in current or len(current) == 1
            patch = {f"mailboxIds/{box['id']}": True if on else None}
        else:
            r = account.jmap([["Email/set", {"accountId": account.account, "destroy": [email]}, "d"]])
            return f"jmap destroy {email}: {list(r[0][1].get('destroyed') or [])}"
        r = account.jmap([["Email/set", {"accountId": account.account,
                                         "update": {email: patch}}, "s"]])
        return f"jmap {email} {patch}: {'ok' if r[0][1].get('updated') is not None else r}"
    # IMAP on a random message of a random mailbox.
    name = rng.choice(names)
    account.imap.select(f'"{name}"')
    _, data = account.imap.uid("SEARCH", None, "ALL")
    uids = data[0].split()
    if not uids:
        return f"{name} is empty"
    uid = rng.choice(uids).decode()
    if kind == "store":
        flag = rng.choice(IMAP_FLAGS)
        sign = rng.choice("+-")
        account.imap.uid("STORE", uid, f"{sign}FLAGS", f"({flag})")
        return f"{name} uid {uid} {sign}{flag}"
    if kind in ("copy", "move"):
        target = rng.choice([n for n in names if n != name] or names)
        account.imap.uid(kind.upper(), uid, f'"{target}"')
        return f"{kind} {name} uid {uid} to {target}"
    account.imap.uid("STORE", uid, "+FLAGS", "(\\Deleted)")
    account.imap.uid("EXPUNGE", uid)
    return f"expunge {name} uid {uid}"


def converge(account, qresync, idle, saved_emails, saved_state):
    view = account.imap_view()
    boxes = account.mailboxes()
    names_by_id = {m["id"]: name for name, m in boxes.items()}
    emails, state = account.jmap_emails()
    problems = []

    left, right = placements_imap(view), placements_jmap(emails, names_by_id)
    if left != right:
        problems.append(f"IMAP and JMAP differ: {diff(left, right)}")

    for name, box in boxes.items():
        account.imap.untagged_responses.clear()
        _, data = account.imap.status(f'"{name}"', "(MESSAGES UNSEEN)")
        numbers = dict(re.findall(r"(MESSAGES|UNSEEN) (\d+)", data[0].decode()))
        if (int(numbers["MESSAGES"]), int(numbers["UNSEEN"])) != (box["totalEmails"], box["unreadEmails"]):
            problems.append(f"{name}: STATUS {numbers} vs Mailbox/get "
                            f"{box['totalEmails']}/{box['unreadEmails']}")

    problems += qresync.check(account.server, view)

    if saved_state is not None:
        copy = dict(saved_emails)
        since = saved_state
        for _ in range(1000):
            r = account.jmap([["Email/changes", {"accountId": account.account,
                                                 "sinceState": since, "maxChanges": 7}, "c"]])[0]
            if r[0] != "Email/changes":
                problems.append(f"Email/changes failed: {r}")
                break
            changes = r[1]
            for gone in changes["destroyed"]:
                copy.pop(gone, None)
            copy.update(account.jmap_get(changes["created"] + changes["updated"]))
            since = changes["newState"]
            if not changes["hasMoreChanges"]:
                break
        if copy != emails:
            problems.append(f"Email/changes copy differs: "
                            f"{diff(collections.Counter(copy.items()), collections.Counter(emails.items()))}")

    inbox = idle.catch_up()
    fresh_inbox = {uid: flags for uid, (_, flags) in view["INBOX"][1].items()}
    if inbox != fresh_inbox:
        problems.append(f"idle INBOX copy {inbox} != fresh {fresh_inbox}")

    qresync.remember(account, view)
    return problems, emails, state


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--postgres", default=os.environ.get("RUSTPOST_E2E_POSTGRES_URL"))
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--steps", type=int, default=150)
    parser.add_argument("--every", type=int, default=10)
    args = parser.parse_args()
    if not args.postgres:
        parser.error("needs PostgreSQL: pass --postgres URL or set RUSTPOST_E2E_POSTGRES_URL")
    seed = args.seed if args.seed is not None else random.randrange(1 << 30)
    print(f"seed {seed} (rerun with --seed {seed})")
    rng = random.Random(seed)

    schema = e2e.Schema(args.postgres)
    try:
        with tempfile.TemporaryDirectory() as workdir:
            server = e2e.Server(os.path.abspath(args.binary), workdir, schema.server_url)
            try:
                server.admin("domain", "add", e2e.DOMAIN)
                server.admin("user", "add", e2e.USER, env={"RUSTPOST_PASSWORD": e2e.PASSWORD})
                server.start()
                account = Account(server)
                account.imap.create(EXTRA_MAILBOX)
                for n in range(5):
                    e2e.send(server, f"seed {n}")
                qresync, idle = QresyncClient(), IdleInbox(server)
                problems, emails, state = converge(account, qresync, idle, {}, None)
                history = []
                for n in range(args.steps):
                    history.append(step(rng, account, n))
                    if (n + 1) % args.every == 0 or n + 1 == args.steps:
                        problems, emails, state = converge(account, qresync, idle, emails, state)
                        if problems:
                            print("last steps:\n  " + "\n  ".join(history[-args.every:]))
                            raise AssertionError("\n".join(problems))
                        e2e.check(True, f"step {n + 1}: {len(emails)} emails, "
                                  f"five views agree")
            finally:
                server.stop()
    finally:
        schema.drop()
    print("sync passed")


if __name__ == "__main__":
    main()
