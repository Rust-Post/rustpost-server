//! The notes rules of `rp_store::note` under concurrency: a seeded model
//! test, and direct tests of what the model cannot see.
//!
//! The model test runs random batches of operations at once against one
//! store: notes written with and without keys and with grants alive or
//! deleted, the user's moves, copies and deletions, attempts to put
//! messages into the notes folder or folders under it, deletion of the
//! folder, and grants made, deleted, and deleted with their client's
//! notes. After every batch it checks rules 1 to 6 against the database.
//! A failure prints the seed and the trace. `RUSTPOST_NOTES_SEED` starts
//! from a seed again, which need not give the same steps: the next one
//! depends on how PostgreSQL interleaved those before. The trace is the
//! record of what failed. `RUSTPOST_NOTES_BATCHES` sets the length.

use crate::PostgresStore;
use crate::testing;
use rp_core::{BlobHash, EmailId, MailboxId};
use rp_store::note::{NOTES_ROLE, NewNote, NoteQuery, NoteWritten};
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
    /// Moves a message from Archive back into the notes folder: a note
    /// may come back (undo, restore), anything else may not (rule 1).
    ReturnNote {
        account: usize,
        folder: MailboxId,
        uid: u32,
        email: EmailId,
    },
    /// Takes a client's notes out of the folder without touching grants.
    RemoveClientNotes {
        account: usize,
        client: usize,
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
            | Op::ReturnNote { account, .. }
            | Op::RemoveClientNotes { account, .. }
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

/// A copy or move: one that found none of its messages did nothing.
fn moved(result: rp_store::Result<Vec<(u32, u32)>>) -> Outcome {
    match result {
        Ok(pairs) if pairs.is_empty() => Outcome::Missing,
        other => outcome(other),
    }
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
    archive: Vec<(u32, EmailId)>,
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
        quota: rp_store::QuotaCheck::Enforce,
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
        archive: rows(info.archive).await,
        emails,
    }
}

fn generate(world: &mut World, rng: &mut Rng, snaps: &[Snapshot], batch: usize) -> Op {
    let account = rng.below(world.accounts.len());
    let snap = &snaps[account];
    let folder = snap.folder.clone();
    let note_rows = &snap.in_folder;
    loop {
        let op = match rng.below(21) {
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
                    .filter(|e| snap.archive.iter().any(|(_, a)| a == e))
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
            19 => match (&folder, rng.pick(&snap.archive)) {
                (Some(f), Some((uid, email))) => Op::ReturnNote {
                    account,
                    folder: f.id,
                    uid,
                    email,
                },
                _ => continue,
            },
            20 if rng.chance(30) => Op::RemoveClientNotes {
                account,
                client: rng.below(world.clients.len()),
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
                    Some(grant) => Op::DeleteGrantWithNotes { grant },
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
            | Op::ReturnNote { email, .. }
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
            moved(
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
            moved(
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
            moved(
                store
                    .copy_messages(info.account.id, *folder, vec![*uid], info.archive)
                    .await,
            )
        }
        Op::ReturnNote {
            account,
            folder,
            uid,
            ..
        } => {
            let info = info(*account);
            moved(
                store
                    .move_messages(info.account.id, info.archive, vec![*uid], *folder)
                    .await,
            )
        }
        Op::RemoveClientNotes { account, client } => {
            let client = &world_view.clients[*client].id;
            match store
                .notes()
                .remove_client_notes(info(*account).account.id, client)
                .await
            {
                Ok(taken) => Outcome::Removed(Some(taken)),
                Err(error) => Outcome::Failed(error.to_string()),
            }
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
        Op::DeleteGrantWithNotes { grant } => {
            let grant = &world_view.grants[*grant];
            let client = &world_view.clients[grant.client].id;
            let account = info(grant.account).account.id;
            match store
                .notes()
                .delete_grant_with_notes(account, &grant.id, client)
                .await
            {
                Ok(removed) => Outcome::Removed(Some(removed.notes)),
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
    in_folder: bool,
}

async fn note_rows(world: &World) -> Vec<NoteRow> {
    let mut found = Vec::new();
    for (index, info) in world.accounts.iter().enumerate() {
        let rows = sqlx::query(
            "SELECT n.email_id, n.kind, n.client_id, n.grant_id, n.note_key, n.about, n.sources, \
             (SELECT array_agg(m.mailbox_id) FROM mailbox_message m \
              WHERE m.account_id = n.account_id AND m.email_id = n.email_id) \
             = ARRAY(SELECT b.id FROM mailbox b WHERE b.account_id = n.account_id \
                     AND b.role = 'notes') AS only_in_folder, \
             EXISTS (SELECT 1 FROM mailbox_message m JOIN mailbox b \
                     ON b.account_id = m.account_id AND b.id = m.mailbox_id \
                     WHERE m.account_id = n.account_id AND m.email_id = n.email_id \
                     AND b.role = 'notes') AS in_folder \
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
                in_folder: row.get("in_folder"),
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

    // Whatever moved, the mailboxes' counts are what they hold.
    let counts: Vec<String> = sqlx::query_scalar(
        "SELECT b.account_id || ' ' || b.name FROM mailbox b \
         WHERE b.total <> (SELECT COUNT(*) FROM mailbox_message m \
           WHERE m.account_id = b.account_id AND m.mailbox_id = b.id)",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    if !counts.is_empty() {
        broken.push(format!("mailboxes with a wrong total: {counts:?}"));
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
            match newest.get(&(row.account, row.model.client.clone(), key.clone())) {
                Some(newest) if row.email == *newest => {}
                Some(newest) => broken.push(format!(
                    "rule 4: note {} holds key {key} of {}, but {newest} is newer",
                    row.email, row.model.client
                )),
                None => broken.push(format!(
                    "rule 4: note {} holds key {key}, which {} never wrote with",
                    row.email, row.model.client
                )),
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
    // written before it is left in the folder, unless the user touched it
    // since.
    for (removed_in, account, client, grant) in &world.removals {
        for row in rows
            .iter()
            .filter(|r| r.account == *account && &r.model.client == client && r.in_folder)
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

    // Connected apps count each client's notes in the folder, which is
    // what a removal takes.
    for (index, info) in world.accounts.iter().enumerate() {
        let mut counted: Vec<(String, u64)> = world
            .store
            .notes()
            .note_authors(info.account.id)
            .await
            .unwrap()
            .into_iter()
            .map(|author| (author.client_id, author.notes))
            .collect();
        counted.sort();
        let mut expected: BTreeMap<String, u64> = BTreeMap::new();
        for row in rows.iter().filter(|r| r.account == index && r.in_folder) {
            *expected.entry(row.model.client.clone()).or_default() += 1;
        }
        let expected: Vec<(String, u64)> = expected.into_iter().collect();
        if counted != expected {
            broken.push(format!(
                "account {index}: connected apps count {counted:?}, the folder holds {expected:?}"
            ));
        }
    }

    // Notes go only for a reason: the user destroyed them, the folder
    // went with them only in it, a write replaced them or a removal took
    // them.
    for (account, email) in world.notes.keys() {
        if in_db.contains(&(*account, *email)) {
            continue;
        }
        if !world.may_be_gone.contains_key(&(*account, *email)) {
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
        let mut took_out = Vec::new();
        let destroyed_now: HashSet<usize> = results
            .iter()
            .filter_map(|(op, _, outcome)| match (op, outcome) {
                (Op::DestroyFolder { account, .. }, Outcome::Done) => Some(*account),
                _ => None,
            })
            .collect();
        let made_path: HashSet<usize> = results
            .iter()
            .filter_map(|(op, _, outcome)| match (op, outcome) {
                (
                    Op::CreateUnder {
                        account,
                        by_path: true,
                        ..
                    },
                    Outcome::Done,
                ) => Some(*account),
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
                    // Another such one then finds that path taken.
                    Outcome::Refused(Refusal::NameTaken)
                        if matches!(op, Op::CreateUnder { by_path: true, .. })
                            && destroyed_now.contains(&op.account())
                            && made_path.contains(&op.account()) => {}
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
                (Op::DeleteGrantWithNotes { grant }, Outcome::Removed(Some(notes))) => {
                    let info = world.grants[*grant].clone();
                    // It may have gone before, some other way.
                    world.grants[*grant].deleted.get_or_insert(batch);
                    let client = world.clients[info.client].id.clone();
                    let removal = (batch, info.account, client, info.id.clone());
                    took_out.push((removal, notes.clone()));
                }
                (Op::RemoveClientNotes { account, client }, Outcome::Removed(Some(notes))) => {
                    let client = world.clients[*client].id.clone();
                    took_out.push(((batch, *account, client, String::new()), notes.clone()));
                }
                (Op::ReturnNote { account, email, .. }, outcome) => {
                    let note = world.notes.contains_key(&(*account, *email));
                    match outcome {
                        Outcome::Refused(Refusal::NotesMailbox) if note => {
                            failures.push(format!("rule 1: {op:?}: a note could not come back"))
                        }
                        Outcome::Done if !note => {
                            failures.push(format!("rule 1: {op:?}: mail went into the folder"))
                        }
                        Outcome::Refused(why)
                            if !matches!(why, Refusal::NotesMailbox | Refusal::NoMailbox) =>
                        {
                            failures.push(format!("{op:?} refused as {why:?}"))
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        // A deleted folder takes the notes that were only in it: not one the
        // user had filed elsewhere, unless the batch touched it.
        for account in destroyed_now {
            let notes: Vec<EmailId> = world
                .notes
                .keys()
                .filter(|(a, _)| *a == account)
                .map(|(_, email)| *email)
                .collect();
            for email in notes {
                let touched = world.touched.get(&(account, email)) == Some(&batch);
                if touched || !outside.contains(&(account, email)) {
                    world.may_be_gone.insert((account, email), batch);
                }
            }
        }
        // Rule 6: what a removal took was its client's notes; those only in
        // the folder went, those the user had filed elsewhere stay there.
        for ((at, account, client, grant), notes) in took_out {
            for email in &notes {
                match world.notes.get(&(account, *email)) {
                    Some(model) if model.client == client => {}
                    _ => failures.push(format!(
                        "rule 6: removal of {client}'s notes took {email}, not one of them"
                    )),
                }
                let touched = world
                    .touched
                    .get(&(account, *email))
                    .is_some_and(|t| *t == batch);
                if outside.contains(&(account, *email)) && !touched {
                    let exists: Option<i64> = sqlx::query_scalar(
                        "SELECT id FROM email WHERE account_id = $1 AND id = $2",
                    )
                    .bind(world.accounts[account].account.id.to_string())
                    .bind(email)
                    .fetch_optional(&world.store.pool)
                    .await
                    .unwrap();
                    if exists.is_none() {
                        failures.push(format!(
                            "rule 6: removal of {client}'s notes destroyed {email}, which the \
                             user had filed elsewhere"
                        ));
                    }
                } else {
                    world.may_be_gone.insert((account, *email), batch);
                }
            }
            world.removals.push((at, account, client, grant));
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
    testing::wait_for_waiter(&mut deletion, "the write did not wait for the deletion").await;
    deletion.commit().await.unwrap();
    assert_eq!(write.await.unwrap(), NoteWritten::GrantGone);
}

/// Rule 1: a note the user moved out (to Trash, say) comes back, as an
/// undo or a restore does; other mail does not get in, nor a copy of a
/// note, which is a new email.
#[tokio::test]
async fn a_note_comes_back_and_other_mail_does_not() {
    let direct = Direct::new().await;
    let (note, folder, _) = direct.write(None, 1).await;
    let info = &direct.world.accounts[0];
    let account = info.account.id;
    let store = direct.store();
    let uid = store.messages(account, folder).await.unwrap()[0].uid;
    store
        .move_messages(account, folder, vec![uid], info.archive)
        .await
        .unwrap();
    let back = store.messages(account, info.archive).await.unwrap()[0].uid;
    store
        .move_messages(account, info.archive, vec![back], folder)
        .await
        .unwrap();
    assert_eq!(
        store.messages(account, folder).await.unwrap()[0].email_id,
        note
    );

    let mail = store
        .deliver(new_email(&info.account, info.inbox, 2))
        .await
        .unwrap();
    let refused = store
        .move_messages(account, info.inbox, vec![mail.uid], folder)
        .await;
    assert!(matches!(
        refused,
        Err(StoreError::Refused(Refusal::NotesMailbox))
    ));
    // A copy of the note into the folder that holds it is a new email.
    let uid = store.messages(account, folder).await.unwrap()[0].uid;
    let copied = store
        .copy_messages(account, folder, vec![uid], folder)
        .await;
    assert!(matches!(
        copied,
        Err(StoreError::Refused(Refusal::NotesMailbox))
    ));
}

/// Rule 6: the count connected apps show is what a removal takes out of
/// the folder; a note the user also filed elsewhere stays there, and one
/// the user moved out is not part of it.
#[tokio::test]
async fn removal_takes_every_note_out_of_the_folder() {
    let direct = Direct::new().await;
    let (filed, folder, _) = direct.write(None, 1).await;
    let (only, _, _) = direct.write(None, 2).await;
    let (moved, _, _) = direct.write(None, 3).await;
    let info = &direct.world.accounts[0];
    let account = info.account.id;
    let store = direct.store();
    let in_folder = store.messages(account, folder).await.unwrap();
    let uid_of = |id| in_folder.iter().find(|row| row.email_id == id).unwrap().uid;
    store
        .copy_messages(account, folder, vec![uid_of(filed)], info.archive)
        .await
        .unwrap();
    store
        .move_messages(account, folder, vec![uid_of(moved)], info.archive)
        .await
        .unwrap();
    let authors = store.notes().note_authors(account).await.unwrap();
    assert_eq!(authors[0].notes, 2);
    let grant = &direct.world.grants[0];
    let before = store.state(account, "email").await.unwrap();
    let removed = store
        .notes()
        .delete_grant_with_notes(account, &grant.id, &direct.world.clients[grant.client].id)
        .await
        .unwrap();
    assert_eq!(removed.grant.unwrap().id, grant.id);
    assert_eq!(removed.notes, vec![filed, only]);
    // Sessions and JMAP clients hear of each.
    let mut changed: Vec<(String, i64, String)> = store
        .changes_since(account, before, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|change| (change.kind, change.object_id, change.op))
        .collect();
    changed.retain(|(kind, _, _)| kind == "email");
    changed.sort();
    changed.dedup();
    assert_eq!(
        changed,
        vec![
            ("email".to_owned(), filed, "u".to_owned()),
            ("email".to_owned(), only, "d".to_owned()),
        ]
    );
    assert!(store.messages(account, folder).await.unwrap().is_empty());
    assert!(store.email(account, only).await.unwrap().is_none());
    let archived: Vec<EmailId> = store
        .messages(account, info.archive)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.email_id)
        .collect();
    assert_eq!(archived, vec![filed, moved]);
    assert!(
        store
            .notes()
            .note_authors(account)
            .await
            .unwrap()
            .is_empty()
    );
}

/// Rules 5 and 6: an app's notes go although its grant went first, some
/// other way (it expired, the app revoked it, another tab removed it):
/// with the removal the user asked for then, and by client alone.
#[tokio::test]
async fn notes_of_an_app_without_a_grant_can_go() {
    let direct = Direct::new().await;
    let (note, folder, _) = direct.write(None, 1).await;
    let account = direct.world.accounts[0].account.id;
    let store = direct.store();
    let grant = &direct.world.grants[0];
    store
        .oauth()
        .delete_oauth_grant(&grant.id, Some(account))
        .await
        .unwrap()
        .unwrap();
    let client = &direct.world.clients[grant.client].id;
    let removed = store
        .notes()
        .delete_grant_with_notes(account, &grant.id, client)
        .await
        .unwrap();
    assert_eq!(removed.grant, None);
    assert_eq!(removed.notes, vec![note]);
    assert!(store.messages(account, folder).await.unwrap().is_empty());

    let live = direct
        .world
        .grants
        .iter()
        .find(|g| g.account == 0 && g.client != grant.client)
        .unwrap();
    let op = Op::Write {
        account: 0,
        grant: live.id.clone(),
        kind: "note",
        key: None,
        about: Vec::new(),
        sources: Vec::new(),
        bogus: false,
    };
    let written = store.notes().write_note(direct.view().note(&op, 2)).await;
    let NoteWritten::Written { email_id, .. } = written.unwrap() else {
        panic!("not written");
    };
    let other = &direct.world.clients[live.client].id;
    let taken = store.notes().remove_client_notes(account, client).await;
    assert_eq!(taken.unwrap(), Vec::<EmailId>::new());
    let taken = store.notes().remove_client_notes(account, other).await;
    assert_eq!(taken.unwrap(), vec![email_id]);
}

/// Rule 6: a note the user files elsewhere while its app's notes are taken
/// out stays there. A removal that read the notes before it had the
/// account's lock would still see it only in the folder, and destroy it.
#[tokio::test]
async fn a_note_filed_during_a_removal_is_kept() {
    let direct = Direct::new().await;
    let (note, folder, _) = direct.write(None, 1).await;
    let info = &direct.world.accounts[0];
    let account = info.account.id;
    let store = direct.store().clone();
    let mut filing = store.pool.begin().await.unwrap();
    let change = EmailChange {
        add_mailboxes: vec![info.archive],
        ..EmailChange::default()
    };
    crate::ops::update_email(&mut filing, account, note, change)
        .await
        .unwrap();
    let client = direct.world.clients[direct.world.grants[0].client]
        .id
        .clone();
    let removal = {
        let store = store.clone();
        tokio::spawn(async move { store.notes().remove_client_notes(account, &client).await })
    };
    testing::wait_for_waiter(&mut filing, "the removal did not wait").await;
    filing.commit().await.unwrap();
    assert_eq!(removal.await.unwrap().unwrap(), vec![note]);
    assert!(store.messages(account, folder).await.unwrap().is_empty());
    let archived = store.messages(account, info.archive).await.unwrap();
    assert_eq!(archived[0].email_id, note);
}

/// A note's links to messages that are gone are left out.
#[tokio::test]
async fn links_to_deleted_messages_are_left_out() {
    let direct = Direct::new().await;
    let info = &direct.world.accounts[0];
    let account = info.account.id;
    let store = direct.store();
    let mut mail = Vec::new();
    for tag in [10, 11] {
        let new = new_email(&info.account, info.inbox, tag);
        mail.push(store.deliver(new).await.unwrap().email_id);
    }
    let mut note = direct.note(None, 1);
    note.about = mail.clone();
    note.sources = mail.clone();
    store.notes().write_note(note).await.unwrap();
    store.destroy_emails(account, vec![mail[0]]).await.unwrap();
    let all = NoteQuery::default();
    let (found, _) = store.notes().list_notes(account, all).await.unwrap();
    assert_eq!(found[0].about, vec![mail[1]]);
    assert_eq!(found[0].sources, vec![mail[1]]);
}

/// The count and the page are of one moment, so a caller that pages until
/// the count does not stop before the last note.
#[tokio::test]
async fn a_list_and_its_count_are_of_one_moment() {
    let direct = Direct::new().await;
    let account = direct.world.accounts[0].account.id;
    let store = direct.store().clone();
    let writer = {
        let store = store.clone();
        let notes: Vec<NewNote> = (1..60).map(|tag| direct.note(None, tag)).collect();
        tokio::spawn(async move {
            for note in notes {
                store.notes().write_note(note).await.unwrap();
            }
        })
    };
    while !writer.is_finished() {
        let all = NoteQuery::default();
        let (found, total) = store.notes().list_notes(account, all).await.unwrap();
        assert_eq!(found.len() as u64, total);
    }
    writer.await.unwrap();
}

/// The folder takes the first free name, however many are taken.
#[tokio::test]
async fn the_folder_finds_a_free_name() {
    let direct = Direct::new().await;
    let account = direct.world.accounts[0].account.id;
    let store = direct.store();
    for n in 1..=101 {
        let new = NewMailbox {
            parent_id: None,
            name: if n == 1 {
                "IA".into()
            } else {
                format!("IA {n}")
            },
            subscribed: true,
        };
        store.create_mailbox(account, new).await.unwrap();
    }
    direct.write(None, 1).await;
    let folder = store.notes().notes_folder(account).await.unwrap().unwrap();
    assert_eq!(folder.name, "IA 102");
}

/// Connected apps name an app as its newest note does.
#[tokio::test]
async fn an_author_goes_by_its_newest_name() {
    let direct = Direct::new().await;
    for (tag, name, created_at) in [(1, "New", 200), (2, "Old", 100)] {
        let mut note = direct.note(None, tag);
        note.client_name = name.into();
        note.created_at = created_at;
        direct.store().notes().write_note(note).await.unwrap();
    }
    let account = direct.world.accounts[0].account.id;
    let authors = direct.store().notes().note_authors(account).await.unwrap();
    assert_eq!(authors.len(), 1);
    assert_eq!(
        (authors[0].client_name.as_str(), authors[0].notes),
        ("New", 2)
    );
}

/// Rule 5's lock order: a removal with notes takes the account before the
/// grant, as `write_note` does. The other order deadlocks when the two
/// meet on one grant, which the random batches rarely make happen.
#[tokio::test]
async fn removals_and_writes_do_not_deadlock() {
    let mut direct = Direct::new().await;
    let start = direct.world.next_grant;
    for n in 0..40 {
        let grant = make_grant(&direct.world.store, &direct.world, 0, 0, start + n)
            .await
            .unwrap();
        direct.world.grants.push(grant);
    }
    let account = direct.world.accounts[0].account.id;
    let view = direct.view();
    let mut tasks = Vec::new();
    for (n, grant) in direct.world.grants.iter().skip(4).enumerate() {
        let op = Op::Write {
            account: 0,
            grant: grant.id.clone(),
            kind: "note",
            key: None,
            about: Vec::new(),
            sources: Vec::new(),
            bogus: false,
        };
        let note = view.note(&op, 100 + n as u64);
        let store = direct.store().clone();
        tasks.push(tokio::spawn(async move {
            store.notes().write_note(note).await.map(|_| ())
        }));
        let store = direct.store().clone();
        let id = grant.id.clone();
        let client = direct.world.clients[grant.client].id.clone();
        tasks.push(tokio::spawn(async move {
            store
                .notes()
                .delete_grant_with_notes(account, &id, &client)
                .await
                .map(|_| ())
        }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }
}

/// Every query is the account's own: email ids are per account, so the
/// same number names another account's email, note or grant.
#[tokio::test]
async fn notes_stay_in_their_account() {
    let direct = Direct::new().await;
    let world = &direct.world;
    let store = direct.store();
    let (ana, ben) = (&world.accounts[0], &world.accounts[1]);
    let (note, _, _) = direct.write(None, 1).await;
    // Ben has an email with the same id as Ana's note, and one with an id
    // Ana has not reached.
    let mut ben_email = 0;
    while ben_email < note + 20 {
        ben_email = store
            .deliver(new_email(&ben.account, ben.inbox, 2))
            .await
            .unwrap()
            .email_id;
    }
    let by_ids = NoteQuery {
        ids: Some(vec![note]),
        ..Default::default()
    };
    let (found, total) = store
        .notes()
        .list_notes(ben.account.id, by_ids)
        .await
        .unwrap();
    assert!(found.is_empty() && total == 0);
    assert!(
        store
            .notes()
            .note_authors(ben.account.id)
            .await
            .unwrap()
            .is_empty()
    );

    // Ben's grant cannot write for Ana, nor Ana's for Ben.
    let ana_grant = world.grants.iter().find(|g| g.account == 0).unwrap();
    let ben_grant = world.grants.iter().find(|g| g.account == 1).unwrap();
    let op = Op::Write {
        account: 0,
        grant: ben_grant.id.clone(),
        kind: "note",
        key: None,
        about: Vec::new(),
        sources: Vec::new(),
        bogus: false,
    };
    let written = store
        .notes()
        .write_note(direct.view().note(&op, 3))
        .await
        .unwrap();
    assert_eq!(written, NoteWritten::GrantGone);
    // Ana's note cannot name Ben's email.
    let mut note_about = direct.note(None, 4);
    note_about.sources = vec![ben_email];
    let written = store.notes().write_note(note_about).await.unwrap();
    assert_eq!(written, NoteWritten::UnknownEmails(vec![ben_email]));
    // Ben cannot remove Ana's grant.
    let removed = store
        .notes()
        .delete_grant_with_notes(
            ben.account.id,
            &ana_grant.id,
            &world.clients[ana_grant.client].id,
        )
        .await
        .unwrap();
    assert_eq!(removed.grant, None);
    assert!(removed.notes.is_empty());
    assert!(direct.write(None, 5).await.0 > 0);
    assert!(store.email(ana.account.id, note).await.unwrap().is_some());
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
