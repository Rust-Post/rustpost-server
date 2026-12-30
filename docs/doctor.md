# `rustpost doctor`

Looks an installation over and says what is wrong and what to do about it.
Run it on the server's host, as the server's user, while the server runs:

```sh
rustpost --config /etc/rustpost/rustpost.toml doctor
docker compose exec rustpost rustpost doctor     # with Docker
```

With Docker use `exec`, not `run`: a new container has a network of its own,
where the server's ports do not answer.

| Option | |
|---|---|
| `--domain example.org` | check the DNS of this domain only |
| `--offline` | leave out DNS, DNSSEC, port 25 and smarthosts |
| `--json` | print JSON |
| `--smtp-host HOST` | try this host's SMTP port instead of Gmail's and Outlook.com's; may be repeated |

The exit status is 1 when some check failed or the report could not be written,
else 0. Warnings, and checks
that could not be made, leave it at 0. `RUST_LOG` turns on the log, on
standard error.

## What it checks

| Check | Fails when | Warns when |
|---|---|---|
| `configuration` | the file is missing, does not load, has an `@` in a host name, or setup is not finished (nothing else is checked then); or the server refuses to start with it, or with a file it names | |
| `database` | it cannot be opened (but `unknown` when only doctor's connection is refused, or it does not answer in time), a newer version migrated it, or a migration is damaged | migrations are pending (`serve` applies them) |
| `clock` | | this host and the database differ by more than 5 seconds, not counting the time the question took; not listed otherwise |
| `certificate` | none configured, unreadable, expired, not valid yet, or without the hostname | none issued yet in managed mode, self-signed, no intermediate certificate, or close to its end (14 days, or a fifth of its lifetime if that is less) |
| `dns <domain>` | a required record is missing or wrong | an optional one is, a record could be better, SPF does not seem to name this host but a smarthost sends the domain's mail or the record has terms that are not looked up, or the domain has no DKIM keys yet (its DNS is then not checked) |
| `dns <hostname>` | the hostname has no address, or an address has no PTR back to it. With another `[outbound] hostname`, the PTR is checked for that name's addresses instead, as `dns <that name>` | the PTR is wrong but a smarthost sends all mail; DNSSEC or DANE is not in place |
| `blob store` | a probe cannot be written, read back and deleted, or its directory cannot be synced | its directory does not exist: perhaps a volume that is not mounted |
| `disk` (filesystem blobs) | less than 256 MiB free | less than 1 GiB or 5 % free |
| `listeners` | a configured port does not answer from this host, or another program, or a server with an older configuration, answers on a plain SMTP or IMAP one | |
| `port 25 out` | no other mail server can be reached | they answer with a refusal, often a blocklist |
| `smarthost <host>` | DNS has no address for it, or it does not answer | |
| `dnssec resolver` (not needed when a smarthost sends all mail) | the DNS settings cannot be used, or the resolver strips DNSSEC records with `dnssec = "validate"`: no mail can leave | with `auto`, the resolver strips DNSSEC records, so DANE does not protect outgoing mail |
| `crypto` | `[crypto]` cannot be used; not listed otherwise | |
| `memory` (Linux) | | less than about 512 MiB, by the machine or the container's limit; `unknown` when neither can be read |

With another `[outbound] hostname`, that name needs an address too, unless a
smarthost sends all mail (then it is a warning).

The server's hostname is looked up also when there is no domain yet.

The DNS checks are those of the admin console and of `rustpost dns --check`
([admin-api.md](admin-api.md)). A check that cannot be made, for example because DNS does not answer, is
marked `??` (`unknown` in JSON) and says why. Each step has a time limit
of 30 to 40 seconds. The checks run at the same time, except those that need
the database: the certificate and the domains wait for it, and the domains
go eight at a time.

`port 25 out` is left out when a smarthost
without `sender_domains` takes all mail.

## What it does not do

- It changes nothing, except for the blob store's probe, which it deletes. A
  probe cut off by its time limit may stay behind: a `.probe-…` directory, or
  in S3 an object of about 1 KiB under the all-zero organization.
  In particular it does not migrate the database, unlike the other
  subcommands: PostgreSQL itself refuses any write on its connections.
- It cannot see the server from outside. Ports that answer from the host may
  still be closed by a firewall or not be published by Docker.
- It does not check that a public authority issued the certificate, only that
  it is not self-signed.
- It reads the certificate files, not what the running server presents: after
  replacing them, restart the server.
- It cannot look at the database through a pooler, such as PgBouncer, that
  refuses or drops the read-only setting it connects with.
- It does not sign in to smarthosts, and sends no mail.
