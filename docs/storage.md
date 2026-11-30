# Message storage: blob backends

Message bodies, uploads, queued messages and binary contact values are
blobs: immutable byte strings stored once per organization and addressed by
their SHA-256 hash. Everything else is metadata in PostgreSQL. This
document describes where blobs can live, how to choose, and how to move
them. The code is in `crates/rp-blob` (the `BlobStore` trait, both
backends, the configuration and the probe) and `crates/rustpost/src/blobs.rs`
(`rustpost blobs migrate`).

It implements the blob half of the scaling contract in docs/plan.md
section 3: no local paths in the database, blobs addressed by `org_id` and
hash, and an S3 backend so that several nodes can share one store.

Statements marked **(unverified)** were not confirmed against the real
service; section 8 lists them.

Sources (no other mail server's code was read): the Amazon S3 API reference
(PutObject, CopyObject, multipart upload, consistency model), the
`object_store` 0.14 documentation and source, and the SeaweedFS and Garage
S3 compatibility pages.

---

## 1. The contract every backend keeps

| Property | What it means | Filesystem | S3 |
|---|---|---|---|
| Durable on return | When `put` (or a writer's `finish`) returns, the bytes survive a crash or power cut. Inbound SMTP answers 250 only after that (plan section 4) | temp file, fsync, rename, fsync of the directories | S3 answers PUT, CopyObject and CompleteMultipartUpload only once the object is stored durably |
| Content addressed | The address is the SHA-256 of the bytes; putting the same bytes twice is a no-op | an existing file is kept | a HEAD first; an existing object is kept |
| Org isolation | A blob is found only under the organization that stored it | `<root>/<org>/…` | `<prefix>/<org>/…` |
| Integrity on read | `get` hashes what it read and fails with `Corrupt` if it does not match | yes | yes |
| Streaming writes | A writer takes the content in pieces without holding all of it | streams into a temp file | buffers up to 8 MiB, then a multipart upload (section 2.3) |
| Strong read-after-write | a blob just written is readable by every node | one node only | S3 has been strongly consistent since December 2020; S3-compatible services must be too (section 6) |

The shared test suite (`crates/rp-blob/src/suite.rs`) checks all of this
against each backend: round trip and deduplication, isolation, streamed
blobs equal to `put`, a streamed blob bigger than two parts, abandoned
writers leaving nothing behind, refusal of hashes that are not 64 hex
digits, corruption detected on read, and `exists`/`delete`.

`delete` exists for the probe below and for the garbage collection that a
later milestone adds (the `blob` table already counts references and marks
`gc_after`). Nothing in the server deletes blobs today.

## 2. The backends

### 2.1 Filesystem (`fs`)

Blobs are files at `<path>/<org>/<aa>/<bb>/<hash>`, where `aa` and `bb` are
the first two pairs of hex digits, so no directory holds more than a few
thousand entries per organization. Writes go to `.tmp-<uuid>` beside the
target, are fsynced and renamed into place, and the directories they depend
on are fsynced too.

It is the simplest choice and the default: nothing to run besides the
server and PostgreSQL, the fastest reads, and backups with any file tool.
Its limit is that it belongs to one machine. The directory must be on a
local filesystem that honours fsync; NFS and similar network filesystems
are not supported, because their fsync and rename guarantees vary by
server and mount options **(unverified for any particular one)**.

### 2.2 S3 (`s3`)

Any service that speaks the S3 API: Amazon S3, and S3-compatible services
such as Garage, SeaweedFS, Ceph RGW, Cloudflare R2, Backblaze B2 and MinIO.
Keys follow the filesystem layout under an optional prefix:
`<prefix>/<org>/<aa>/<bb>/<hash>`. A directory of blobs and a bucket of
them therefore line up file for object, which keeps the two backends easy
to compare and lets an operator inspect either the same way.

It is what several nodes need (plan stage S1 and beyond): the bucket is
shared, nodes stay stateless, and capacity and redundancy are the
service's problem. The costs are latency on every read (tens of
milliseconds instead of a page-cache hit), per-request charges on the
public clouds, and one more service to run or pay for.

The client is `object_store` 0.14 (Apache-2.0, part of the Apache Arrow
project) with only its `aws` feature, which brings `reqwest` 0.13 with
rustls on aws-lc-rs: the crypto stack the rest of the server already uses.
No OpenSSL and no `ring` enter the build, and `cargo deny check` passes
without new exceptions. It was chosen over the AWS SDK for Rust (much
larger, and its default TLS stack changed between releases) and over a
hand-written SigV4 client (more code to get right, no GCS or Azure later):
`object_store` already implements Google Cloud Storage and Azure Blob
Storage behind the same trait, so those backends are a feature flag and a
configuration section away (section 7).

Requests are retried by `object_store` with exponential backoff (up to 10
times within 3 minutes, its default), each with a 2-minute timeout and a
10-second connect timeout. A plain `http://` endpoint is accepted, with a
warning in the log, for tests and closed networks.

### 2.3 Streaming writes to S3

A streamed blob's hash, and so its key, is known only at the end. The
writer therefore:

1. buffers up to 8 MiB (`PART_SIZE`); a blob that ends there is sent with
   one PUT, exactly like `put`;
2. beyond that, starts a multipart upload to `<prefix>/.tmp/<uuid>` and
   sends each full 8 MiB part as soon as it is complete, so at most one
   part is held in memory per writer (all parts but the last have the same
   size, which Cloudflare R2 requires);
3. on `finish`, sends the last part, completes the upload, and copies the
   object to its address with CopyObject (skipped if the address already
   exists), then deletes the temporary object.

A dropped writer aborts its multipart upload in the background. If the
process dies first, the incomplete upload and any temporary object stay in
the bucket. Add two lifecycle rules to the bucket: abort incomplete
multipart uploads after 1 day, and expire objects under `<prefix>/.tmp/`
after 1 day. Nothing else should be expired.

CopyObject handles objects up to 5 GiB, far above the largest message or
upload the server accepts (`max_upload_size`, 50 MB by default).

## 3. Configuration

```toml
[blobs]
backend = "s3"                 # "fs" (default) or "s3"

[blobs.fs]
path = "/var/lib/rustpost/blobs"

[blobs.s3]
bucket = "rustpost-mail"
region = "eu-west-1"           # default us-east-1; "auto" for Cloudflare R2
endpoint = "https://s3.example.net"   # leave out for AWS
prefix = "mail"                # optional; keys start with mail/
force_path_style = true        # default: true with an endpoint, false for AWS
access_key_id = "AKIA..."
secret_access_key_file = "/etc/rustpost/s3-secret"
```

- `backend` picks the section that serves. Both sections may be present;
  the other one is then only the target of `rustpost blobs migrate`.
- Files from before this change say `[blobs] path = "..."`. That still
  works and means `backend = "fs"` with that path; writing both `path` and
  `[blobs.fs] path` is refused.
- With `endpoint`, requests go to `https://endpoint/bucket/key` (path
  style), which every S3-compatible service accepts. Without it they go to
  `https://bucket.s3.<region>.amazonaws.com/key` (virtual-hosted style, as
  AWS prefers). `force_path_style` overrides either default.
- Mistakes are refused when the file is read, with the setting named: an
  unknown backend, a backend without its section, a bucket name with
  spaces or slashes, an endpoint that is not `http(s)://host[/path]` or
  that carries credentials, a prefix with `.` or `..` segments.

### 3.1 Credentials

The secret access key never goes in the configuration file, which tends to
be pasted into issues and kept in version control. A file containing
`secret_access_key = ...` is refused with an explanation. The credentials
are, in order:

1. `RUSTPOST_S3_ACCESS_KEY_ID` and `RUSTPOST_S3_SECRET_ACCESS_KEY` from the
   environment, each overriding its counterpart below;
2. `access_key_id` in the file and the contents of
   `secret_access_key_file` (a file holding only the secret; a trailing
   newline is ignored, and a warning is logged if its mode lets others read
   it). Docker and Kubernetes secrets mounted as files fit here;
3. when neither of the above names anything: `AWS_ACCESS_KEY_ID`,
   `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`;
4. otherwise the EC2 instance's role, from the instance metadata service.

A key id without a secret, or a secret without a key id, is an error
rather than a silent fallback. The secret is held in a type whose `Debug`
and `Display` print `<redacted>`, so it cannot reach a log line through a
`{:?}` of the configuration; a test checks it.

### 3.2 Checking a backend

`rustpost blobs check` probes the backend in use, `rustpost blobs check
--backend s3` the other section. The probe (`rp_blob::check`, which the
setup wizard's "Test" button also runs) writes about 1 KiB of random
bytes under the nil organization (`00000000-0000-0000-0000-000000000000`,
which no real organization has), reads it back, compares bytes and hash,
checks `exists`, deletes it and checks that it is gone. It gives up after
30 seconds, retrying at most twice. A failure says which step failed and
why, without credentials. On the filesystem it leaves empty directories
under the nil organization's directory, which are harmless.

## 4. Choosing

| | `fs` | `s3` |
|---|---|---|
| Nodes | one | one or many (stages S1 and S2) |
| Extra services | none | an S3 service, run or rented |
| Read latency | local disk, page cache | a network round trip per blob |
| Cost | the disk | storage plus requests (public clouds) |
| Backups | file tools, snapshots | bucket versioning or replication |
| Failure domain | the machine's disk | the service's |

Start with `fs` for a single server: it is what the plan's S0 stage
assumes, and moving later is a command (section 5). Pick `s3` when a
second node is planned, when the disk of one machine is too small or too
fragile, or when the hosting already offers an object store.

Whatever the backend, back it up together with PostgreSQL: the database
says which blobs exist, the backend holds their bytes, and neither is
useful alone.

## 5. Moving between backends

```sh
# 1. Add the target's section next to the one in use, e.g. [blobs.s3],
#    and test it:
rustpost blobs check --backend s3
# 2. Copy, while the server keeps running:
rustpost blobs migrate --to s3
# 3. Stop the server, copy what arrived meanwhile, switch, start:
rustpost blobs migrate --to s3
#    then set backend = "s3" in [blobs] and start the server.
```

`--to-config FILE` takes the target from another file's `[blobs]` section
instead (a whole configuration file works too; with `--to` as well, that
names which of its sections).

What the command does:

- It refuses when the target is the backend in use, and probes the target
  before reading anything.
- It walks every address the database refers to: the `blob` table (emails,
  queued messages, contact values, expired uploads) and the `upload` table
  (uploads still in use, which `blob` only learns about when they expire),
  in pages of 1000 ordered by `(org_id, hash)`, each page read from the
  tables' indexes so the last page costs what the first did.
- For each address it skips blobs already in the target (a HEAD or a
  `stat`), otherwise reads the blob from the source (which checks its
  hash), writes it to the target and reads it back from the target to
  check the hash again. `--verify-existing` also reads back blobs that were
  already there, and replaces any that are damaged in the target.
- It copies 8 blobs at a time (`--concurrency`) and prints a line of
  progress per page.
- It never writes to, or deletes from, the source.

Because already-copied blobs are skipped, it is idempotent and resumable:
interrupt it at any point and run the same command again. Running it a
second time after stopping the server is what makes the switch complete,
since mail that arrived during the first run went only to the source.

At the end it lists blobs it could not copy (the command then fails and
says not to switch) and blobs that are in neither backend (the database
refers to them but the source has lost them; switching does not make
anything worse), and prints the `[blobs]` section to put in the file.
Addresses do not change, so mail clients do not resync and nothing in the
database is rewritten. The old backend can be removed once the server has
run on the new one for a while.

## 6. S3-compatible services

What the backend uses: PutObject, GetObject, HeadObject, DeleteObject,
CopyObject, CreateMultipartUpload, UploadPart, CompleteMultipartUpload,
AbortMultipartUpload and, in the tests only, ListObjectsV2. It needs
strong read-after-write consistency, which is what lets another node read
a message right after it was acknowledged.

| Service | Notes |
|---|---|
| Amazon S3 | no `endpoint`; virtual-hosted style; instance roles work |
| SeaweedFS | the tests run against it (4.55, Apache-2.0): `scripts/s3-test.sh`; it creates a missing bucket on the first write of an admin key |
| Garage | the plan's reference; path style, `region = "garage"` or as configured **(unverified)** |
| Cloudflare R2 | `region = "auto"`, `endpoint = "https://<account>.r2.cloudflarestorage.com"` **(unverified)** |
| Backblaze B2 | `endpoint = "https://s3.<region>.backblazeb2.com"` **(unverified)** |
| MinIO | works with path style; note that the community edition's repository is archived **(unverified)** |

## 7. Adding a backend

A backend is a type that implements `BlobStore`, a variant of
`rp_blob::Backend` with its settings, a `[blobs.<name>]` section in
`BlobsConfig`, a line in `rp_blob::open` and `rp_blob::check`, and a test
that runs `suite::run` against it. For Google Cloud Storage or Azure, the
`object_store` features `gcp` or `azure` provide the client; the code of
`S3BlobStore` would mostly carry over, since only the builder differs.

## 8. Testing, and what is unverified

- `cargo test -p rp-blob` runs the suite against the filesystem always,
  and against S3 when `RUSTPOST_TEST_S3_URL` is set, for example
  `http://KEY:SECRET@127.0.0.1:58333/rustpost-test`. Without the variable
  the S3 tests print that they are skipped and pass (unlike the PostgreSQL
  tests, which fail: S3 is optional for the server, PostgreSQL is not).
  Each run writes under a prefix of its own and deletes it afterwards.
- `scripts/s3-test.sh` starts SeaweedFS in Docker with a bucket and prints
  the variable; CI runs it before the tests, and `scripts/docker-test.sh`
  does the same on its network.
- `crates/rustpost/src/blobs.rs` tests the migration between two
  filesystem stores on PostgreSQL: everything copied once, a second run
  copying only what is new, a blob lost from the source reported, and a
  damaged copy in the target replaced with `--verify-existing`.

Not verified: the services marked above other than SeaweedFS; instance
roles on EC2; lifecycle rules; behaviour under a real network partition
(the retry settings are `object_store`'s defaults); throughput of a large
migration.
