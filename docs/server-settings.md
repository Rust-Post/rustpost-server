# Server settings

What a server administrator changes from the console (Settings) while the
server runs, and what the limits there do. The API is in
[admin-api.md](admin-api.md) ("Server settings").

## 1. The file and the database

The configuration file says how a node starts: its name, its ports, its
database, its certificates. The console shows that part, never with a
credential, and cannot change it.

The settings below live in the database, one document for all nodes:

- Until somebody saves them, the built-in defaults apply, and
  `max_recipients_per_hour` of `[outbound]` comes from the file.
- The first save stores every setting. From then on the file's value has no
  effect.
- A save names the revision it was made from. If somebody else saved in
  between, it is refused and nothing changes.
- The node that took the save applies it at once, the others the
  next time they look: 30 seconds after their last look ended, plus the time
  the database takes to answer. No restart is needed. A database restored from
  a copy applies in the same way.
- Update every node before changing a setting that a new version added: an
  older node saves only the settings it knows.
- When the settings cannot be read, a running node goes on with the ones it
  has. A node that starts then uses the file and the defaults until it can
  read them.

## 2. The settings

| Setting | Default | Range |
|---|---|---|
| Failed logins per user | 10 | 3 to 1000 |
| Failed logins per client | 30 | 5 to 10000 |
| Window for both, in minutes | 15 | 1 to 240 |
| Connections per client, IMAP | 128 | 5 to 2048 |
| Connections per client, SMTP (port 25) | 50 | 2 to 512 |
| Connections per client, submission | 50 | 2 to 512 |
| Connections per client, ManageSieve | 16 | 1 to 1024 |
| Trusted networks | none | 200; at least `/8` (IPv4) or `/16` (IPv6) |
| Trust Microsoft's mail service | on | |
| Recipients per hour and user | 1000 | 1 to 1000000 |

A client is an IPv4 address or an IPv6 `/64`, since a host usually owns the
whole of it.

## 3. Failed logins

Wrong passwords are counted across connections and across protocols: IMAP,
submission, ManageSieve, the web login, CalDAV and CardDAV share the same
counters. The rules are in `crates/rp-net/src/access.rs`; what they mean:

- Past a limit, a login is refused without checking the password, until the
  window has passed.
- Checks that are still running count too, so a burst of parallel guesses
  does not go over a limit. An attempt that finds only running checks in its
  way waits for them, at most 30 seconds: a mail client opens several
  connections at once, and every device reconnects after a restart.
- A network from which the user has logged in during the last 30 days is a
  known one (the last 100 for each user), and its failures are counted
  apart. Strangers who guess at a
  username do not lock its owner out at home.
- A right password forgives the failures of its own counter only. It does
  not forgive the client's: one valid account would otherwise wipe out the
  guesses made at others from the same place.
- A check that could not be made is not a failure: the database failed, or
  the check took more than 20 seconds. A client that leaves changes nothing: its
  password is checked all the same.

The three tries that one connection is allowed hold as well.

## 4. Connections per client

Each mail listener holds a fixed number of connections, and one client only
a share of them, so a single address cannot take every slot. The web server
has a total of its own and no share per client. The totals are not
settings: 2048 on each IMAP port, 512 on each SMTP and submission port,
1024 for ManageSieve.

The defaults are generous because people behind one address (an office, a
mobile carrier) count as one client, and a mail client opens several
connections for each account. A lower limit closes no connection; it only
refuses new ones.

## 5. Trusted networks

A trusted network has no limit as a client, neither of failed logins nor of
connections. The limits per user and the totals hold for it too.

Trust a network when many people arrive from few addresses:

- an office or a VPN behind one address;
- a proxy or load balancer in front of the mail ports, or a container
  network that hides the client's address. All clients then look like one,
  and share its limits. Trusting that address switches the limits per client
  off for everybody, so passing the real address on is better where it can
  be done.

**Microsoft.** The new Outlook for Windows and Outlook for phones sync IMAP
accounts through Microsoft's cloud, so many users arrive from few
addresses. With "Trust Microsoft's mail service" on, the ranges that
Microsoft publishes for Exchange Online are trusted. The list is part of the
program (`crates/rp-net/src/microsoft.rs`, with the date it was read) and is
not downloaded. Microsoft does not document which addresses the sync uses,
so it may come from others; those can be added by hand.

## 6. Recipients per hour

How many recipients each account may send to per hour, over submission, the
webmail and Sieve redirects together. It keeps a stolen password from
sending a large amount of spam. A new value holds at once, and what was
already sent in the hour still counts.

## 7. Counters

The counters of failed logins, connections and recipients are in memory on
each node: with several nodes each counts on its own, and a restart clears
them.

## 8. Tests

- `crates/rp-net/src/access_tests.rs`: a model with random clients, answers
  in any order and settings that change meanwhile, which checks the rules
  after every step.
- `crates/rp-mail/src/server_settings_tests.rs`: validation, saves that
  cross, a store that fails or hangs, a restored copy, other nodes.
- `crates/rp-admin-api/tests/server_settings.rs`: the API.
- The tests of `rp-imap`, `rp-smtp`, `rp-managesieve` and `rp-http` check
  what a client is told.
