//! The notes rules of `rp_store::note` under concurrency: a seeded model
//! test, and direct tests of what the model cannot see.
//!
//! The model test runs random batches of operations at once against one
//! store: notes written with and without keys and with grants alive or
//! deleted, the user's moves, copies and deletions, attempts to put
//! messages into the notes folder or folders under it, deletion of the
//! folder, and grants made, deleted, and deleted with their client's
//! notes. After every batch it checks rules 1 to 6 against the database.
//! A failure prints the seed and the trace; `RUSTPOST_NOTES_SEED` runs a
//! seed again (the steps repeat; how PostgreSQL interleaves them does not)
//! and `RUSTPOST_NOTES_BATCHES` sets the length.

use crate::PostgresStore;
use crate::testing;
use rp_core::{BlobHash, EmailId, MailboxId};
use rp_store::note::{NOTES_ROLE, NewNote, NoteWritten};
use rp_store::{
    Account, EmailChange, Mailbox, MailboxChange, NewEmail, NewMailbox, NewOauthGrant, OauthClient,
    OauthClock, OauthGranted, Refusal, Store, StoreError,
};
use sqlx::Row;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::Arc;

const SEED_VAR: &str = "RUSTPOST_NOTES_SEED";
const BATCHES_VAR: &str = "RUSTPOST_NOTES_BATCHES";
const DEFAULT_BATCHES: usize = 120;
const KEYS: [&str; 2] = ["daily", "weekly"];
const KINDS: [&str; 4] = ["brief", "summary", "note", "tasks"];
const REDIRECT: &str = "https://app.example/cb";

/// xorshift64, as the other randomized tests: no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> Option<T> {
        (!items.is_empty()).then(|| items[self.below(items.len())])
    }
}

fn seed() -> u64 {
    match std::env::var(SEED_VAR) {
        Ok(value) => value
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("{SEED_VAR} is not a number: {value}")),
        Err(_) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |t| t.as_nanos() as u64),
    }
    .max(1)
}

#[derive(Clone)]
struct AccountInfo {
    account: Account,
    inbox: MailboxId,
    archive: MailboxId,
    /// A folder of the user's, to move under the notes folder.
    work: MailboxId,
}

#[derive(Clone)]
struct GrantInfo {
    id: String,
    account: usize,
    client: usize,
    /// The batch in which a deletion of it returned it.
    deleted: Option<usize>,
}

/// What `write_note` recorded, as the model knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NoteModel {
    account: usize,
    client: String,
    grant: String,
    kind: String,
    key: Option<String>,
    about: Vec<EmailId>,
    sources: Vec<EmailId>,
    written: usize,
}

/// One operation, with everything it names resolved before the batch
/// from what the database held then.
#[derive(Clone, Debug)]
enum Op {
    Write {
        account: usize,
        grant: String,
        kind: &'static str,
        key: Option<&'static str>,
        about: Vec<EmailId>,
        sources: Vec<EmailId>,
        bogus: bool,
    },
    Deliver {
        account: usize,
    },
    AppendIntoNotes {
        account: usize,
        folder: MailboxId,
        /// Into the INBOX and the folder at once, as a JMAP create may ask.
        beside_inbox: bool,
    },
    CopyIntoNotes {
        account: usize,
        folder: MailboxId,
        uid: u32,
    },
    MoveNoteOut {
        account: usize,
        folder: MailboxId,
        uid: u32,
        email: EmailId,
    },
    CopyNoteOut {
        account: usize,
        folder: MailboxId,
        uid: u32,
        email: EmailId,
    },
    AddNotesMailbox {
        account: usize,
        folder: MailboxId,
        email: EmailId,
    },
    DropArchive {
        account: usize,
        email: EmailId,
    },
    CreateUnder {
        account: usize,
        folder: Mailbox,
        by_path: bool,
    },
    MoveUnder {
        account: usize,
        folder: MailboxId,
    },
    RenameFolder {
        account: usize,
        folder: MailboxId,
    },
    DestroyFolder {
        account: usize,
        folder: MailboxId,
    },
    DestroyEmail {
        account: usize,
        email: EmailId,
    },
    DeleteGrant {
        grant: usize,
    },
    DeleteGrantWithNotes {
        grant: usize,
        remove: bool,
    },
    NewGrant {
        account: usize,
        client: usize,
    },
}

impl Op {
    fn account(&self) -> usize {
        match self {
            Op::Write { account, .. }
            | Op::Deliver { account }
            | Op::AppendIntoNotes { account, .. }
            | Op::CopyIntoNotes { account, .. }
            | Op::MoveNoteOut { account, .. }
            | Op::CopyNoteOut { account, .. }
            | Op::AddNotesMailbox { account, .. }
            | Op::DropArchive { account, .. }
            | Op::CreateUnder { account, .. }
            | Op::MoveUnder { account, .. }
            | Op::RenameFolder { account, .. }
            | Op::DestroyFolder { account, .. }
            | Op::DestroyEmail { account, .. }
            | Op::NewGrant { account, .. } => *account,
            Op::DeleteGrant { .. } | Op::DeleteGrantWithNotes { .. } => usize::MAX,
        }
    }

    /// Operations whose every success breaks rule 1 or 2.
    fn must_fail(&self) -> bool {
        matches!(
            self,
            Op::AppendIntoNotes { .. }
                | Op::CopyIntoNotes { .. }
                | Op::AddNotesMailbox { .. }
                | Op::CreateUnder { .. }
                | Op::MoveUnder { .. }
                | Op::RenameFolder { .. }
        )
    }
}

/// What an operation did.
#[derive(Debug)]
enum Outcome {
    Written(NoteWritten),
    Removed(Option<Vec<EmailId>>),
    Done,
    Refused(Refusal),
    Missing,
    Failed(String),
}

fn outcome<T>(result: rp_store::Result<T>) -> Outcome {
    match result {
        Ok(_) => Outcome::Done,
        Err(StoreError::Refused(why)) => Outcome::Refused(why),
        Err(StoreError::NotFound(_)) => Outcome::Missing,
        Err(error) => Outcome::Failed(error.to_string()),
    }
}

/// What the database held before a batch, per account.
#[derive(Default, Clone)]
struct Snapshot {
    folder: Option<Mailbox>,
    /// (uid, email) in the notes folder, the INBOX and Archive.
    in_folder: Vec<(u32, EmailId)>,
    inbox: Vec<(u32, EmailId)>,
    archive: Vec<EmailId>,
    emails: Vec<EmailId>,
}

struct World {
    store: Arc<PostgresStore>,
    accounts: Vec<AccountInfo>,
    clients: Vec<OauthClient>,
    grants: Vec<GrantInfo>,
    notes: BTreeMap<(usize, EmailId), NoteModel>,
    /// The last batch in which an operation named the email.
    touched: HashMap<(usize, EmailId), usize>,
    /// Emails an operation was allowed to destroy, with the batch.
    may_be_gone: HashMap<(usize, EmailId), usize>,
    /// Batches in which an account's notes folder was destroyed.
    folder_gone: Vec<(usize, usize)>,
    /// Removals with notes: (batch, account, client, grant).
    removals: Vec<(usize, usize, String, String)>,
    next_grant: usize,
    trace: String,
}

async fn setup() -> World {
    let store = Arc::new(testing::store().await);
    let org = store.create_org("o").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let mut accounts = Vec::new();
    for (i, name) in ["ana", "ben"].iter().enumerate() {
        let account = store
            .create_account(org, &format!("{name}@example.org"), name)
            .await
            .unwrap();
        store
            .create_web_session(&format!("session-{i}"), account.id, 1_000, i64::MAX)
            .await
            .unwrap();
        let by_name = |name: &'static str| {
            let store = store.clone();
            async move {
                store
                    .mailbox_by_name(account.id, name)
                    .await
                    .unwrap()
                    .unwrap()
                    .id
            }
        };
        let work = store
            .create_mailbox(
                account.id,
                NewMailbox {
                    parent_id: None,
                    name: "Work".into(),
                    subscribed: true,
                },
            )
            .await
            .unwrap()
            .id;
        // Ben already has a folder named IA: the notes folder takes "IA 2".
        if *name == "ben" {
            store
                .create_mailbox(
                    account.id,
                    NewMailbox {
                        parent_id: None,
                        name: "IA".into(),
                        subscribed: true,
                    },
                )
                .await
                .unwrap();
        }
        accounts.push(AccountInfo {
            inbox: by_name("INBOX").await,
            archive: by_name("Archive").await,
            work,
            account: account.clone(),
        });
    }
    let mut clients = Vec::new();
    for name in ["one", "two"] {
        let client = OauthClient {
            id: format!("https://{name}.example/client.json"),
            kind: rp_store::OAUTH_CLIENT_METADATA.into(),
            name: name.into(),
            uri: None,
            redirect_uris: vec![REDIRECT.into()],
            auth_method: "none".into(),
            secret_hash: None,
            created_at: 1_000,
            fetched_at: Some(1_000),
            last_used_at: None,
            version: 0,
        };
        clients.push(
            store
                .oauth()
                .save_oauth_metadata_client(client, None)
                .await
                .unwrap()
                .unwrap(),
        );
    }
    let mut world = World {
        store,
        accounts,
        clients,
        grants: Vec::new(),
        notes: BTreeMap::new(),
        touched: HashMap::new(),
        may_be_gone: HashMap::new(),
        folder_gone: Vec::new(),
        removals: Vec::new(),
        next_grant: 0,
        trace: String::new(),
    };
    for account in 0..2 {
        for client in 0..2 {
            let grant = make_grant(&world.store, &world, account, client, world.next_grant)
                .await
                .expect("a grant for the setup");
            world.next_grant += 1;
            world.grants.push(grant);
        }
    }
    world
}

async fn make_grant(
    store: &PostgresStore,
    world: &World,
    account: usize,
    client: usize,
    n: usize,
) -> Option<GrantInfo> {
    let id = format!("grant-{n}");
    let client_row = &world.clients[client];
    let new = NewOauthGrant {
        id: id.clone(),
        account_id: world.accounts[account].account.id,
        client_id: client_row.id.clone(),
        client_version: client_row.version,
        scope: "folders:write".into(),
        resource: "https://mail.example.org/mcp".into(),
        clock: OauthClock::at(2_000),
        session_hash: format!("session-{account}"),
        session_clock: OauthClock::at(2_000),
        session_idle: 1_000_000_000,
        code_hash: format!("code-{n}"),
        redirect_uri: REDIRECT.into(),
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
        code_ttl: 1_000_000_000,
    };
    match store.oauth().create_oauth_grant(new).await.unwrap() {
        OauthGranted::Created => Some(GrantInfo {
            id,
            account,
            client,
            deleted: None,
        }),
        other => panic!("grant not made: {other:?}"),
    }
}

fn new_email(account: &Account, mailbox: MailboxId, tag: u64) -> NewEmail {
    NewEmail {
        org_id: account.org_id,
        account_id: account.id,
        mailbox_id: mailbox,
        extra_mailboxes: Vec::new(),
        keywords: Default::default(),
        blob_hash: BlobHash(format!("{tag:0>64}")),
        size: 100,
        internal_date: 1_700_000_000,
        sys_flags: 0,
        meta: "{}".into(),
        imip: false,
        crypto_inbox: false,
        autocrypt_from: None,
    }
}

async fn snapshot(store: &PostgresStore, info: &AccountInfo) -> Snapshot {
    let account = info.account.id;
    let folder = store.notes().notes_folder(account).await.unwrap();
    let rows = |mailbox: MailboxId| async move {
        store
            .messages(account, mailbox)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.uid, row.email_id))
            .collect::<Vec<_>>()
    };
    let in_folder = match &folder {
        Some(folder) => rows(folder.id).await,
        None => Vec::new(),
    };
    let emails: Vec<EmailId> =
        sqlx::query_scalar("SELECT id FROM email WHERE account_id = $1 ORDER BY id")
            .bind(account.to_string())
            .fetch_all(&store.pool)
            .await
            .unwrap();
    Snapshot {
        folder,
        in_folder,
        inbox: rows(info.inbox).await,
        archive: rows(info.archive)
            .await
            .into_iter()
            .map(|(_, e)| e)
            .collect(),
        emails,
    }
}

fn generate(world: &mut World, rng: &mut Rng, snaps: &[Snapshot], batch: usize) -> Op {
    let account = rng.below(world.accounts.len());
    let snap = &snaps[account];
    let folder = snap.folder.clone();
    let note_rows = &snap.in_folder;
    loop {
        let op = match rng.below(20) {
            0..=5 => {
                // Mostly live grants, sometimes one deleted before.
                let live = rng.chance(85);
                let mine: Vec<usize> = (0..world.grants.len())
                    .filter(|g| world.grants[*g].account == account)
                    .filter(|g| !live || world.grants[*g].deleted.is_none())
                    .collect();
                let Some(grant) = rng.pick(&mine) else {
                    continue;
                };
                let grant = world.grants[grant].id.clone();
                let mut about = Vec::new();
                let mut sources = Vec::new();
                for _ in 0..rng.below(3) {
                    if let Some(e) = rng.pick(&snap.emails) {
                        about.push(e);
                    }
                }
                for _ in 0..rng.below(4) {
                    if let Some(e) = rng.pick(&snap.emails) {
                        sources.push(e);
                    }
                }
                let bogus = rng.chance(5);
                if bogus {
                    sources.push(9_000_000_000 + rng.below(1000) as i64);
                }
                Op::Write {
                    account,
                    grant,
                    kind: KINDS[rng.below(KINDS.len())],
                    key: if rng.chance(70) {
                        Some(KEYS[rng.below(KEYS.len())])
                    } else {
                        None
                    },
                    about,
                    sources,
                    bogus,
                }
            }
            6 => Op::Deliver { account },
            7 => match &folder {
                Some(f) => Op::AppendIntoNotes {
                    account,
                    folder: f.id,
                    beside_inbox: rng.chance(50),
                },
                None => continue,
            },
            8 => match (&folder, rng.pick(&snap.inbox)) {
                (Some(f), Some((uid, _))) => Op::CopyIntoNotes {
                    account,
                    folder: f.id,
                    uid,
                },
                _ => continue,
            },
            9 => match (&folder, rng.pick(note_rows)) {
                (Some(f), Some((uid, email))) => Op::MoveNoteOut {
                    account,
                    folder: f.id,
                    uid,
                    email,
                },
                _ => continue,
            },
            10 => match (&folder, rng.pick(note_rows)) {
                (Some(f), Some((uid, email))) => Op::CopyNoteOut {
                    account,
                    folder: f.id,
                    uid,
                    email,
                },
                _ => continue,
            },
            11 => match (&folder, rng.pick(&snap.inbox)) {
                (Some(f), Some((_, email))) => Op::AddNotesMailbox {
                    account,
                    folder: f.id,
                    email,
                },
                _ => continue,
            },
            12 => {
                let both: Vec<EmailId> = note_rows
                    .iter()
                    .map(|(_, e)| *e)
                    .filter(|e| snap.archive.contains(e))
                    .collect();
                match rng.pick(&both) {
                    Some(email) => Op::DropArchive { account, email },
                    None => continue,
                }
            }
            13 => match &folder {
                Some(f) => {
                    let by_path = rng.chance(50);
                    let folder = f.clone();
                    match rng.below(3) {
                        0 => Op::CreateUnder {
                            account,
                            folder,
                            by_path,
                        },
                        1 => Op::MoveUnder {
                            account,
                            folder: folder.id,
                        },
                        _ => Op::RenameFolder {
                            account,
                            folder: folder.id,
                        },
                    }
                }
                None => continue,
            },
            14 => match &folder {
                Some(f) if rng.chance(30) => Op::DestroyFolder {
                    account,
                    folder: f.id,
                },
                _ => continue,
            },
            15 => match rng.pick(note_rows) {
                Some((_, email)) => Op::DestroyEmail { account, email },
                None => continue,
            },
            16 | 17 => {
                let live: Vec<usize> = (0..world.grants.len())
                    .filter(|g| world.grants[*g].deleted.is_none())
                    .collect();
                match rng.pick(&live) {
                    _ if rng.chance(60) => continue,
                    Some(grant) if rng.chance(40) => Op::DeleteGrant { grant },
                    Some(grant) => Op::DeleteGrantWithNotes {
                        grant,
                        remove: rng.chance(80),
                    },
                    None => continue,
                }
            }
            _ => Op::NewGrant {
                account,
                client: rng.below(world.clients.len()),
            },
        };
        // What the user touches, for rules 5 and 6.
        let named = match &op {
            Op::MoveNoteOut { email, .. }
            | Op::CopyNoteOut { email, .. }
            | Op::DropArchive { email, .. }
            | Op::DestroyEmail { email, .. } => Some(*email),
            _ => None,
        };
        if let Some(email) = named {
            world.touched.insert((account, email), batch);
        }
        return op;
    }
}

async fn run(store: Arc<PostgresStore>, world_view: Arc<WorldView>, op: Op, tag: u64) -> Outcome {
    let info = |account: usize| &world_view.accounts[account];
    match &op {
        Op::Write { .. } => match store.notes().write_note(world_view.note(&op, tag)).await {
            Ok(written) => Outcome::Written(written),
            Err(error) => Outcome::Failed(error.to_string()),
        },
        Op::Deliver { account } => {
            let info = info(*account);
            outcome(
                store
                    .deliver(new_email(&info.account, info.inbox, tag))
                    .await,
            )
        }
        Op::AppendIntoNotes {
            account,
            folder,
            beside_inbox,
        } => {
            let info = info(*account);
            let email = if *beside_inbox {
                NewEmail {
                    extra_mailboxes: vec![*folder],
                    ..new_email(&info.account, info.inbox, tag)
                }
            } else {
                new_email(&info.account, *folder, tag)
            };
            outcome(store.deliver(email).await)
        }
        Op::CopyIntoNotes {
            account,
            folder,
            uid,
        } => {
            let info = info(*account);
            outcome(
                store
                    .copy_messages(info.account.id, info.inbox, vec![*uid], *folder)
                    .await,
            )
        }
        Op::MoveNoteOut {
            account,
            folder,
            uid,
            ..
        } => {
            let info = info(*account);
            outcome(
                store
                    .move_messages(info.account.id, *folder, vec![*uid], info.archive)
                    .await,
            )
        }
        Op::CopyNoteOut {
            account,
            folder,
            uid,
            ..
        } => {
            let info = info(*account);
            outcome(
                store
                    .copy_messages(info.account.id, *folder, vec![*uid], info.archive)
                    .await,
            )
        }
        Op::AddNotesMailbox {
            account,
            folder,
            email,
        } => {
            let change = EmailChange {
                add_mailboxes: vec![*folder],
                ..EmailChange::default()
            };
            outcome(
                store
                    .update_email(info(*account).account.id, *email, change)
                    .await,
            )
        }
        Op::DropArchive { account, email } => {
            let info = info(*account);
            let change = EmailChange {
                remove_mailboxes: vec![info.archive],
                ..EmailChange::default()
            };
            outcome(store.update_email(info.account.id, *email, change).await)
        }
        Op::CreateUnder {
            account,
            folder,
            by_path,
        } => {
            let id = info(*account).account.id;
            if *by_path {
                let path = vec![folder.name.clone(), "x".into(), "y".into()];
                outcome(store.create_mailbox_path(id, path, true).await)
            } else {
                let new = NewMailbox {
                    parent_id: Some(folder.id),
                    name: "x".into(),
                    subscribed: true,
                };
                outcome(store.create_mailbox(id, new).await)
            }
        }
        Op::MoveUnder { account, folder } => {
            let info = info(*account);
            let change = MailboxChange {
                name: None,
                parent_id: Some(Some(*folder)),
                subscribed: None,
            };
            outcome(
                store
                    .update_mailbox(info.account.id, info.work, change)
                    .await,
            )
        }
        Op::RenameFolder { account, folder } => {
            let change = MailboxChange {
                name: Some("Elsewhere".into()),
                parent_id: None,
                subscribed: None,
            };
            outcome(
                store
                    .update_mailbox(info(*account).account.id, *folder, change)
                    .await,
            )
        }
        Op::DestroyFolder { account, folder } => outcome(
            store
                .destroy_mailbox(info(*account).account.id, *folder, true)
                .await,
        ),
        Op::DestroyEmail { account, email } => outcome(
            store
                .destroy_emails(info(*account).account.id, vec![*email])
                .await,
        ),
        Op::DeleteGrant { grant } => {
            let grant = &world_view.grants[*grant];
            let account = info(grant.account).account.id;
            match store
                .oauth()
                .delete_oauth_grant(&grant.id, Some(account))
                .await
            {
                Ok(found) => Outcome::Removed(found.map(|_| Vec::new())),
                Err(error) => Outcome::Failed(error.to_string()),
            }
        }
        Op::DeleteGrantWithNotes { grant, remove } => {
            let grant = &world_view.grants[*grant];
            let account = info(grant.account).account.id;
            match store
                .notes()
                .delete_grant_with_notes(account, &grant.id, *remove)
                .await
            {
                Ok(found) => Outcome::Removed(found.map(|removed| removed.notes)),
                Err(error) => Outcome::Failed(error.to_string()),
            }
        }
        Op::NewGrant { .. } => Outcome::Done,
    }
}

/// What the tasks of a batch read: the parts of the world that do not
/// change during it.
struct WorldView {
    accounts: Vec<AccountInfo>,
    grants: Vec<GrantInfo>,
    clients: Vec<OauthClient>,
}

impl WorldView {
    fn note(&self, op: &Op, tag: u64) -> NewNote {
        let Op::Write {
            account,
            grant,
            kind,
            key,
            about,
            sources,
            ..
        } = op
        else {
            unreachable!()
        };
        let info = &self.accounts[*account];
        let client = self
            .grants
            .iter()
            .find(|g| &g.id == grant)
            .map(|g| &self.clients[g.client])
            .unwrap();
        NewNote {
            org_id: info.account.org_id,
            account_id: info.account.id,
            grant_id: grant.clone(),
            client_id: client.id.clone(),
            client_name: client.name.clone(),
            kind: (*kind).into(),
            key: key.map(str::to_owned),
            about: about.clone(),
            sources: sources.clone(),
            folder_name: "IA".into(),
            blob_hash: BlobHash(format!("{tag:0>64}")),
            size: 200,
            internal_date: 1_700_000_000,
            meta: "{}".into(),
            created_at: 1_700_000_000 + tag as i64,
        }
    }
}

/// A note row as the database holds it.
struct NoteRow {
    account: usize,
    email: EmailId,
    model: NoteModel,
    /// Whether its only mailbox is the notes folder, and whether it is in it.
    only_in_folder: bool,
}

async fn note_rows(world: &World) -> Vec<NoteRow> {
    let mut found = Vec::new();
    for (index, info) in world.accounts.iter().enumerate() {
        let rows = sqlx::query(
            "SELECT n.email_id, n.kind, n.client_id, n.grant_id, n.note_key, n.about, n.sources, \
             (SELECT array_agg(m.mailbox_id) FROM mailbox_message m \
              WHERE m.account_id = n.account_id AND m.email_id = n.email_id) \
             = ARRAY(SELECT b.id FROM mailbox b WHERE b.account_id = n.account_id \
                     AND b.role = 'notes') AS only_in_folder \
             FROM note n WHERE n.account_id = $1 ORDER BY n.email_id",
        )
        .bind(info.account.id.to_string())
        .fetch_all(&world.store.pool)
        .await
        .unwrap();
        for row in rows {
            let email: EmailId = row.get("email_id");
            found.push(NoteRow {
                account: index,
                email,
                model: NoteModel {
                    account: index,
                    client: row.get("client_id"),
                    grant: row.get("grant_id"),
                    kind: row.get("kind"),
                    key: row.get("note_key"),
                    about: row.get("about"),
                    sources: row.get("sources"),
                    written: 0,
                },
                only_in_folder: row
                    .get::<Option<bool>, _>("only_in_folder")
                    .unwrap_or(false),
            });
        }
    }
    found
}

/// Checks rules 1 to 6 after a batch; returns what is broken.
async fn check(world: &World) -> Vec<String> {
    let mut broken = Vec::new();
    let pool = &world.store.pool;

    // Rule 1: every message in a notes folder has a note row.
    let strays: Vec<(String, i64)> = sqlx::query(
        "SELECT m.account_id, m.email_id FROM mailbox_message m JOIN mailbox b \
         ON b.account_id = m.account_id AND b.id = m.mailbox_id \
         WHERE b.role = $1 AND NOT EXISTS (SELECT 1 FROM note n \
           WHERE n.account_id = m.account_id AND n.email_id = m.email_id)",
    )
    .bind(NOTES_ROLE)
    .fetch_all(pool)
    .await
    .unwrap()
    .iter()
    .map(|row| (row.get(0), row.get(1)))
    .collect();
    if !strays.is_empty() {
        broken.push(format!(
            "rule 1: messages in the notes folder without a note: {strays:?}"
        ));
    }

    // Rule 2: no children, nothing named under it, one per account.
    let children: Vec<String> = sqlx::query_scalar(
        "SELECT c.name FROM mailbox c JOIN mailbox p \
         ON p.account_id = c.account_id \
         AND (c.parent_id = p.id OR c.name LIKE p.name || '/%') \
         WHERE p.role = $1",
    )
    .bind(NOTES_ROLE)
    .fetch_all(pool)
    .await
    .unwrap();
    if !children.is_empty() {
        broken.push(format!(
            "rule 2: mailboxes under the notes folder: {children:?}"
        ));
    }
    for (index, info) in world.accounts.iter().enumerate() {
        let folders: Vec<String> =
            sqlx::query_scalar("SELECT name FROM mailbox WHERE account_id = $1 AND role = $2")
                .bind(info.account.id.to_string())
                .bind(NOTES_ROLE)
                .fetch_all(pool)
                .await
                .unwrap();
        // "IA" unless a folder of the user's has that name: Ben has one
        // from the start, and a path made after the folder went may take
        // it too.
        let named = |name: &String| {
            name.strip_prefix("IA").is_some_and(|rest| {
                rest.is_empty()
                    || rest
                        .strip_prefix(' ')
                        .is_some_and(|n| n.parse::<u32>().is_ok())
            }) && !(index == 1 && name == "IA")
        };
        if folders.len() > 1 || !folders.iter().all(named) {
            broken.push(format!(
                "rule 2: account {index} has notes folders {folders:?}"
            ));
        }
    }

    let rows = note_rows(world).await;
    let in_db: HashSet<(usize, EmailId)> = rows.iter().map(|r| (r.account, r.email)).collect();

    // Rule 3: each row is what write_note recorded; and no row the model
    // does not know.
    for row in &rows {
        match world.notes.get(&(row.account, row.email)) {
            None => broken.push(format!(
                "rule 3: note {} of account {} was never written",
                row.email, row.account
            )),
            Some(model) => {
                let mut seen = row.model.clone();
                seen.written = model.written;
                // The key is the one thing that changes (rule 4).
                seen.key = model.key.clone();
                if &seen != model {
                    broken.push(format!(
                        "rule 3: note {} reads {:?}, was written as {model:?}",
                        row.email, row.model
                    ));
                }
                if row.model.key.is_some() && row.model.key != model.key {
                    broken.push(format!(
                        "rule 3: note {} holds key {:?}, was written with {:?}",
                        row.email, row.model.key, model.key
                    ));
                }
            }
        }
    }

    // Rule 4: of the notes written with a key, only the newest may hold
    // it, and it does while it exists.
    let mut newest: HashMap<(usize, String, String), EmailId> = HashMap::new();
    for ((account, email), model) in &world.notes {
        if let Some(key) = &model.key {
            let slot = newest
                .entry((*account, model.client.clone(), key.clone()))
                .or_insert(*email);
            *slot = (*slot).max(*email);
        }
    }
    for row in &rows {
        if let Some(key) = &row.model.key {
            let newest = newest[&(row.account, row.model.client.clone(), key.clone())];
            if row.email != newest {
                broken.push(format!(
                    "rule 4: note {} holds key {key} of {}, but {newest} is newer",
                    row.email, row.model.client
                ));
            }
        }
    }
    for ((account, client, key), email) in &newest {
        if let Some(row) = rows
            .iter()
            .find(|r| r.account == *account && r.email == *email)
            && row.model.key.as_deref() != Some(key.as_str())
        {
            broken.push(format!(
                "rule 4: note {email} of {client} lost key {key} with no newer note"
            ));
        }
    }

    // Rule 5: no note of a grant written after the batch it was deleted in.
    for ((account, email), model) in &world.notes {
        let grant = world.grants.iter().find(|g| g.id == model.grant).unwrap();
        if let Some(deleted) = grant.deleted
            && model.written > deleted
        {
            broken.push(format!(
                "rule 5: note {email} of account {account} written in batch {} under {}, \
                 deleted in batch {deleted}",
                model.written, grant.id
            ));
        }
    }

    // Rules 5 and 6: after a removal with notes, no note of the client
    // written before it is left only in the folder, unless the user
    // touched it since.
    for (removed_in, account, client, grant) in &world.removals {
        for row in rows
            .iter()
            .filter(|r| r.account == *account && &r.model.client == client && r.only_in_folder)
        {
            let model = &world.notes[&(row.account, row.email)];
            let earlier = model.written < *removed_in
                || (model.written == *removed_in && &model.grant == grant);
            let touched = world
                .touched
                .get(&(row.account, row.email))
                .is_some_and(|at| at >= removed_in);
            if earlier && !touched {
                broken.push(format!(
                    "rule 6: note {} of {client} (written in batch {}) survived the removal \
                     of {grant} in batch {removed_in}",
                    row.email, model.written
                ));
            }
        }
    }

    // Notes go only for a reason: the user destroyed them, the folder
    // went, a write replaced them or a removal took them.
    for (account, email) in world.notes.keys() {
        if in_db.contains(&(*account, *email)) {
            continue;
        }
        let model = &world.notes[&(*account, *email)];
        let reason = world.may_be_gone.contains_key(&(*account, *email))
            || world
                .folder_gone
                .iter()
                .any(|(at, a)| a == account && *at >= model.written);
        if !reason {
            broken.push(format!(
                "note {email} of account {account} is gone for no reason"
            ));
        }
    }
    broken
}

#[tokio::test]
async fn notes_keep_their_rules_under_random_concurrent_changes() {
    let seed = seed();
    let batches = std::env::var(BATCHES_VAR)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_BATCHES);
    let mut rng = Rng(seed);
    let mut world = setup().await;
    let mut tag = 1u64;
    // Some mail to link to.
    for account in 0..world.accounts.len() {
        for _ in 0..3 {
            let info = &world.accounts[account];
            world
                .store
                .deliver(new_email(&info.account, info.inbox, tag))
                .await
                .unwrap();
            tag += 1;
        }
    }

    for batch in 1..=batches {
        let mut snaps = Vec::new();
        for info in &world.accounts {
            snaps.push(snapshot(&world.store, info).await);
        }
        // What was outside the folder before the batch: a removal may not
        // take it unless the batch touched it (rule 6).
        let mut outside = HashSet::new();
        for row in note_rows(&world).await {
            if !row.only_in_folder {
                outside.insert((row.account, row.email));
            }
        }

        let size = 1 + rng.below(5);
        let mut ops = Vec::new();
        for _ in 0..size {
            ops.push(generate(&mut world, &mut rng, &snaps, batch));
        }
        // Grants are made before the batch runs: they are setup, not a race.
        for op in &ops {
            if let Op::NewGrant { account, client } = op
                && let Some(grant) =
                    make_grant(&world.store, &world, *account, *client, world.next_grant).await
            {
                world.next_grant += 1;
                world.grants.push(grant);
            }
        }
        let view = Arc::new(WorldView {
            accounts: world.accounts.clone(),
            grants: world.grants.clone(),
            clients: world.clients.clone(),
        });
        let mut tasks = Vec::new();
        for op in ops {
            let task = tokio::spawn(run(world.store.clone(), view.clone(), op.clone(), tag));
            tasks.push((op, tag, task));
            tag += 1;
        }

        let mut failures = Vec::new();
        let _ = writeln!(world.trace, "batch {batch}:");
        let mut results = Vec::new();
        for (op, tag, task) in tasks {
            let outcome = task.await.unwrap();
            let _ = writeln!(world.trace, "  {op:?} -> {outcome:?}");
            results.push((op, tag, outcome));
        }
        // Writes first, in the order they committed (their email ids
        // grow with it): one may replace another's note, and a removal in
        // the same batch may take what they wrote.
        results.sort_by_key(|(_, _, outcome)| match outcome {
            Outcome::Written(NoteWritten::Written { email_id, .. }) => (0, *email_id),
            Outcome::Written(_) => (1, 0),
            _ => (2, 0),
        });
        let mut unknown_ids = Vec::new();
        let destroyed_now: HashSet<usize> = results
            .iter()
            .filter_map(|(op, _, outcome)| match (op, outcome) {
                (Op::DestroyFolder { account, .. }, Outcome::Done) => Some(*account),
                _ => None,
            })
            .collect();
        for (op, _tag, outcome) in results {
            if let Outcome::Failed(error) = &outcome {
                failures.push(format!("{op:?} failed: {error}"));
            }
            if op.must_fail() {
                match &outcome {
                    // Made the path anew after the folder went in the same
                    // batch: a folder of the user's (rule 2 is checked on
                    // the database below).
                    Outcome::Done
                        if matches!(op, Op::CreateUnder { by_path: true, .. })
                            && destroyed_now.contains(&op.account()) => {}
                    Outcome::Done => failures.push(format!("rules 1-2: {op:?} succeeded")),
                    Outcome::Refused(
                        Refusal::NotesMailbox | Refusal::RoleMailbox | Refusal::NoMailbox,
                    )
                    | Outcome::Missing => {}
                    other => failures.push(format!("{op:?} refused as {other:?}")),
                }
            }
            match (&op, &outcome) {
                (
                    Op::Write {
                        account,
                        grant,
                        kind,
                        key,
                        about,
                        sources,
                        bogus,
                    },
                    Outcome::Written(written),
                ) => {
                    let info = world.grants.iter().find(|g| &g.id == grant).unwrap();
                    match written {
                        NoteWritten::Written {
                            email_id, replaced, ..
                        } => {
                            if *bogus {
                                failures.push(format!("{op:?} wrote with an unknown id"));
                            }
                            if let Some(old) = replaced {
                                world.may_be_gone.insert((*account, *old), batch);
                                let touched = world
                                    .touched
                                    .get(&(*account, *old))
                                    .is_some_and(|at| *at == batch);
                                if outside.contains(&(*account, *old)) && !touched {
                                    failures.push(format!(
                                        "rule 4: {op:?} destroyed {old}, which was outside the \
                                         folder"
                                    ));
                                }
                                let model = world.notes.get(&(*account, *old));
                                if model.map(|m| m.key.as_deref()) != Some(key.as_deref())
                                    || model.map(|m| m.client.as_str())
                                        != Some(world.clients[info.client].id.as_str())
                                {
                                    failures.push(format!(
                                        "rule 4: {op:?} replaced {old}, not its own note"
                                    ));
                                }
                            }
                            world.notes.insert(
                                (*account, *email_id),
                                NoteModel {
                                    account: *account,
                                    client: world.clients[info.client].id.clone(),
                                    grant: grant.clone(),
                                    kind: (*kind).into(),
                                    key: key.map(str::to_owned),
                                    about: about.clone(),
                                    sources: sources.clone(),
                                    written: batch,
                                },
                            );
                        }
                        // Checked below: the grant must be deleted by now.
                        NoteWritten::GrantGone => {}
                        // An id may have gone during the batch; checked
                        // below.
                        NoteWritten::UnknownEmails(ids) => {
                            unknown_ids.extend(ids.iter().map(|id| (*account, *id)));
                        }
                    }
                }
                (Op::DestroyEmail { account, email }, Outcome::Done) => {
                    world.may_be_gone.insert((*account, *email), batch);
                }
                (Op::DestroyFolder { account, .. }, Outcome::Done) => {
                    world.folder_gone.push((batch, *account));
                }
                (Op::DestroyFolder { .. }, Outcome::Refused(why)) => {
                    failures.push(format!("{op:?} refused: {why:?}"));
                }
                (Op::DeleteGrant { grant }, Outcome::Removed(Some(_))) => {
                    world.grants[*grant].deleted = Some(batch);
                }
                (Op::DeleteGrantWithNotes { grant, remove }, Outcome::Removed(Some(notes))) => {
                    let info = world.grants[*grant].clone();
                    world.grants[*grant].deleted = Some(batch);
                    let client = world.clients[info.client].id.clone();
                    if *remove {
                        world
                            .removals
                            .push((batch, info.account, client.clone(), info.id.clone()));
                    } else if !notes.is_empty() {
                        failures.push(format!("{op:?} removed notes it was not asked to"));
                    }
                    for email in notes {
                        world.may_be_gone.insert((info.account, *email), batch);
                        match world.notes.get(&(info.account, *email)) {
                            Some(model) if model.client == client => {}
                            _ => failures.push(format!(
                                "rule 6: removal of {} took {email}, not a note of {client}",
                                info.id
                            )),
                        }
                        let touched = world
                            .touched
                            .get(&(info.account, *email))
                            .is_some_and(|at| *at == batch);
                        if outside.contains(&(info.account, *email)) && !touched {
                            failures.push(format!(
                                "rule 6: removal of {} took {email}, which was outside the folder",
                                info.id
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
        // An id refused as unknown is no email now (ids are never reused).
        for (account, id) in unknown_ids {
            let exists: Option<i64> =
                sqlx::query_scalar("SELECT id FROM email WHERE account_id = $1 AND id = $2")
                    .bind(world.accounts[account].account.id.to_string())
                    .bind(id)
                    .fetch_optional(&world.store.pool)
                    .await
                    .unwrap();
            if exists.is_some() {
                failures.push(format!(
                    "email {id} of account {account} refused as unknown"
                ));
            }
        }
        // A write refused for its grant: the grant is deleted by now.
        let deleted_now: Vec<bool> = world.grants.iter().map(|g| g.deleted.is_some()).collect();
        for line in world
            .trace
            .lines()
            .rev()
            .take_while(|l| !l.starts_with("batch"))
        {
            if line.contains("GrantGone") {
                let alive = world
                    .grants
                    .iter()
                    .zip(&deleted_now)
                    .any(|(g, gone)| !gone && line.contains(&format!("grant: \"{}\"", g.id)));
                if alive {
                    failures.push(format!("GrantGone for a live grant: {line}"));
                }
            }
        }

        failures.extend(check(&world).await);
        if batch == batches {
            // What the run reached, to see that it tests something.
            let count = |what: &str| world.trace.matches(what).count();
            eprintln!(
                "notes model (seed {seed}): {} notes written, {} replaced, {} refused for the \
                 grant, {} unknown ids, {} removals with notes, {} folder deletions, \
                 {} NotesMailbox refusals, {} role refusals",
                world.notes.len(),
                count("replaced: Some"),
                count("GrantGone"),
                count("UnknownEmails"),
                world.removals.len(),
                world.folder_gone.len(),
                count("Refused(NotesMailbox)"),
                count("Refused(RoleMailbox)"),
            );
        }
        if !failures.is_empty() {
            panic!(
                "notes model test failed (seed {seed}, {SEED_VAR}={seed} to run it again), \
                 batch {batch}:\n{}\n\ntrace:\n{}",
                failures.join("\n"),
                world.trace
            );
        }
    }
}

/// One account with one grant of one client, a message in the INBOX, and
/// the note `write` makes.
struct Direct {
    world: World,
}

impl Direct {
    async fn new() -> Self {
        Self {
            world: setup().await,
        }
    }

    fn store(&self) -> &Arc<PostgresStore> {
        &self.world.store
    }

    fn view(&self) -> WorldView {
        WorldView {
            accounts: self.world.accounts.clone(),
            grants: self.world.grants.clone(),
            clients: self.world.clients.clone(),
        }
    }

    fn note(&self, key: Option<&'static str>, tag: u64) -> NewNote {
        let op = Op::Write {
            account: 0,
            grant: self.world.grants[0].id.clone(),
            kind: "summary",
            key,
            about: Vec::new(),
            sources: Vec::new(),
            bogus: false,
        };
        self.view().note(&op, tag)
    }

    async fn write(
        &self,
        key: Option<&'static str>,
        tag: u64,
    ) -> (EmailId, MailboxId, Option<EmailId>) {
        match self
            .store()
            .notes()
            .write_note(self.note(key, tag))
            .await
            .unwrap()
        {
            NoteWritten::Written {
                email_id,
                mailbox_id,
                replaced,
            } => (email_id, mailbox_id, replaced),
            other => panic!("not written: {other:?}"),
        }
    }
}

/// Rule 5 against a deletion that does not take the account's lock: a
/// write that finds the grant while the deletion is under way waits for
/// it, and then writes nothing. Without the share lock on the grant it
/// would read the row the deletion has not committed yet, and write.
#[tokio::test]
async fn a_note_waits_for_a_grant_deletion_under_way() {
    let direct = Direct::new().await;
    let grant = direct.world.grants[0].id.clone();
    let mut deletion = direct.store().pool.begin().await.unwrap();
    sqlx::query("DELETE FROM oauth_grant WHERE id = $1")
        .bind(&grant)
        .execute(&mut *deletion)
        .await
        .unwrap();
    let store = direct.store().clone();
    let note = direct.note(None, 1);
    let write = tokio::spawn(async move { store.notes().write_note(note).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !write.is_finished(),
        "the write did not wait for the deletion"
    );
    deletion.commit().await.unwrap();
    assert_eq!(write.await.unwrap(), NoteWritten::GrantGone);
}

/// Rule 1 for a copy that finds none of its messages: still refused, so
/// IMAP answers NO and not an OK that copied nothing into the folder.
#[tokio::test]
async fn copying_nothing_into_the_notes_folder_is_refused() {
    let direct = Direct::new().await;
    let (_, folder, _) = direct.write(None, 1).await;
    let info = &direct.world.accounts[0];
    for result in [
        direct
            .store()
            .copy_messages(info.account.id, info.inbox, vec![999], folder)
            .await,
        direct
            .store()
            .move_messages(info.account.id, info.inbox, vec![999], folder)
            .await,
    ] {
        assert!(matches!(
            result,
            Err(StoreError::Refused(Refusal::NotesMailbox))
        ));
    }
}

/// Rule 4: a note the user also filed elsewhere is theirs. Writing again
/// with its key leaves its message where it is and moves the key.
#[tokio::test]
async fn a_replaced_note_the_user_filed_keeps_its_message() {
    let direct = Direct::new().await;
    let (first, folder, _) = direct.write(Some("daily"), 1).await;
    let info = &direct.world.accounts[0];
    let uid = direct
        .store()
        .messages(info.account.id, folder)
        .await
        .unwrap()[0]
        .uid;
    direct
        .store()
        .copy_messages(info.account.id, folder, vec![uid], info.archive)
        .await
        .unwrap();
    let (second, _, replaced) = direct.write(Some("daily"), 2).await;
    assert_eq!(replaced, None);
    let (notes, _) = direct
        .store()
        .notes()
        .list_notes(info.account.id, Default::default())
        .await
        .unwrap();
    let key_of = |id| {
        notes
            .iter()
            .find(|n| n.email_id == id)
            .map(|n| n.key.clone())
    };
    assert_eq!(key_of(first), Some(None));
    assert_eq!(key_of(second), Some(Some("daily".to_owned())));

    // Only in the folder, it is replaced and goes.
    let (third, _, replaced) = direct.write(Some("daily"), 3).await;
    assert_eq!(replaced, Some(second));
    assert!(
        direct
            .store()
            .email(info.account.id, second)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        direct
            .store()
            .email(info.account.id, first)
            .await
            .unwrap()
            .is_some()
    );
    let _ = third;
}
