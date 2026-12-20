//! The folder tools (docs/virtual-folders.md 6): `write_note` and
//! `list_notes`. An assistant writes notes for the user (a brief, the
//! summary of a day, a note, a task list) into the notes folder, which the
//! webmail and IMAP show like any other folder. Writing a note needs
//! `folders:write` only: it reads and changes no mail.
//!
//! The server, not the assistant, decides how a note looks to the user:
//! its sender, its subject prefix and its footer. What the assistant
//! writes is only the title and the Markdown of the body.

use crate::mail::{clip, object};
use crate::tool::{Annotations, Args, Tool, ToolCtx, ToolError, ToolFuture, ToolResult};
use rp_mail::note::{
    MAX_BODY_CHARS, MAX_KEY_CHARS, MAX_NOTE_ABOUT, MAX_NOTE_SOURCES, MAX_TITLE_CHARS, NOTE_KINDS,
    NoteAuthor, NoteInput, NoteQuery, NoteWritten,
};
use serde_json::{Value, json};

const FOLDERS_WRITE: &str = "folders:write";

/// Default and largest page of `list_notes`.
const DEFAULT_PAGE: u64 = 20;
const MAX_PAGE: u64 = 50;
/// Characters of a title `list_notes` returns.
const MAX_LISTED_TITLE_CHARS: usize = 300;

macro_rules! handler {
    ($function:ident) => {{
        fn boxed<'a>(ctx: &'a ToolCtx<'a>, args: Args) -> ToolFuture<'a> {
            Box::pin($function(ctx, args))
        }
        boxed
    }};
}

pub static TOOLS: &[Tool] = &[
    Tool {
        name: "write_note",
        title: "Write a note",
        description: "Writes a note for the user into their notes folder (shown as \"IA\"): a \
            brief, the summary of a day, a note or a task list. The user reads it in the webmail \
            and in any mail app, signed with your name. Give `key` for a note you may write again \
            (\"daily-2026-12-10\"): writing with the same key replaces your earlier note, and a \
            call retried after a timeout does not leave two. Without a key every call writes a \
            new note, also one that ended without an answer. Name in `about` the emails the note \
            is about (it is shown on top of them) and in `sources` those it draws on (they are \
            listed under it); their ids come from search_emails. The body is Markdown; images \
            and HTML are shown as text.",
        scope: FOLDERS_WRITE,
        input_schema: write_note_input,
        output_schema: write_note_output,
        annotations: Annotations {
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: false,
        },
        handler: handler!(write_note),
    },
    Tool {
        name: "list_notes",
        title: "List your notes",
        description: "Lists the notes you wrote for this user, newest first, with their key, \
            kind and title, and whether each is still in the notes folder. The user may have \
            moved or deleted any of them.",
        scope: FOLDERS_WRITE,
        input_schema: list_notes_input,
        output_schema: list_notes_output,
        annotations: Annotations {
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
        },
        handler: handler!(list_notes),
    },
];

fn kinds() -> Vec<&'static str> {
    NOTE_KINDS.iter().map(|(kind, _)| *kind).collect()
}

fn email_ids_schema(max: usize, description: &str) -> Value {
    json!({
        "type": "array",
        "items": { "type": "string", "minLength": 1, "maxLength": 32 },
        "maxItems": max,
        "description": description,
    })
}

fn write_note_input() -> Value {
    object(
        json!({
            "kind": {
                "type": "string",
                "enum": kinds(),
                "description": "brief: what to know before something; summary: what happened; \
                    note: anything else to keep; tasks: a list of things to do (Markdown task \
                    list items, \"- [ ] ...\").",
            },
            "title": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_TITLE_CHARS,
                "description": "One line; the subject shows it after the kind, as \"[Summary] ...\".",
            },
            "body": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_BODY_CHARS,
                "description": "The note in Markdown.",
            },
            "key": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_KEY_CHARS,
                "description": "Letters, digits, '.', '_' and '-'. Replaces your note with the \
                    same key.",
            },
            "about": email_ids_schema(MAX_NOTE_ABOUT, "Ids of the emails the note is about."),
            "sources": email_ids_schema(MAX_NOTE_SOURCES, "Ids of the emails the note draws on."),
        }),
        &["kind", "title", "body"],
    )
}

fn write_note_output() -> Value {
    object(
        json!({
            "id": { "type": "string", "description": "The id of the note's email." },
            "mailbox_id": { "type": "string", "description": "The notes folder." },
            "replaced": {
                "type": ["string", "null"],
                "description": "The id of your earlier note with the same key, now removed; null \
                    if there was none or the user had filed it elsewhere, where it stays.",
            },
        }),
        &["id", "mailbox_id", "replaced"],
    )
}

fn list_notes_input() -> Value {
    object(
        json!({
            "kind": { "type": "string", "enum": kinds() },
            "limit": { "type": "integer", "minimum": 1, "maximum": MAX_PAGE },
            "position": { "type": "integer", "minimum": 0 },
        }),
        &[],
    )
}

fn list_notes_output() -> Value {
    let note = object(
        json!({
            "id": { "type": "string" },
            "key": { "type": ["string", "null"] },
            "kind": { "type": "string" },
            "title": { "type": ["string", "null"], "description": "The note's subject." },
            "created_at": { "type": "string", "description": "RFC 3339, UTC." },
            "in_notes_folder": { "type": "boolean" },
        }),
        &[
            "id",
            "key",
            "kind",
            "title",
            "created_at",
            "in_notes_folder",
        ],
    );
    object(
        json!({
            "notes": { "type": "array", "items": note },
            "total": { "type": "integer", "minimum": 0 },
            "next_position": {
                "type": ["integer", "null"],
                "description": "Pass as position for the next page; null on the last.",
            },
        }),
        &["notes", "total", "next_position"],
    )
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The email ids of `name`, or the error naming the first that is not one.
fn email_ids(args: &Args, name: &str) -> Result<Vec<i64>, ToolError> {
    let Some(Value::Array(list)) = args.get(name) else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::with_capacity(list.len());
    for value in list {
        match value.as_str().and_then(rp_jmap::email_id) {
            Some(id) => ids.push(id),
            // Not repeated: the text is the model's, not the server's.
            None => {
                return Err(ToolError::failed(format!(
                    "`{name}` holds something that is no email id. Ids come from search_emails."
                )));
            }
        }
    }
    Ok(ids)
}

fn string(args: &Args, name: &str) -> String {
    args.get(name)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

async fn write_note(ctx: &ToolCtx<'_>, args: Args) -> ToolResult {
    let input = NoteInput {
        kind: string(&args, "kind"),
        title: string(&args, "title"),
        body: string(&args, "body"),
        key: args.get("key").and_then(Value::as_str).map(str::to_owned),
        about: email_ids(&args, "about")?,
        sources: email_ids(&args, "sources")?,
    };
    if let Err(why) = rp_mail::note::check_note(&input) {
        return Err(ToolError::Failed(why));
    }
    let caller = ctx.caller;
    let author = NoteAuthor {
        grant_id: caller.grant_id,
        client_id: caller.client_id,
        client_name: caller.client_name,
    };
    let written = ctx
        .mail
        .write_note(caller.account, author, input, now())
        .await
        .map_err(|error| {
            if error.refusal() == Some(rp_mail::Refusal::OverQuota) {
                // docs/quota.md 4.
                return ToolError::failed(
                    "The user's mailbox is full: the note does not fit in their quota. \
                     Nothing was written.",
                );
            }
            tracing::error!(%error, "writing a note failed");
            ToolError::Internal
        })?;
    match written {
        NoteWritten::Written {
            email_id,
            mailbox_id,
            replaced,
        } => Ok(json!({
            "id": rp_jmap::email_jmap_id(email_id),
            "mailbox_id": rp_jmap::mailbox_jmap_id(mailbox_id),
            "replaced": replaced.map(rp_jmap::email_jmap_id),
        })),
        NoteWritten::GrantGone => Err(ToolError::failed(
            "This app's access ended while the call ran: the user disconnected it, or it \
             expired. Nothing was written.",
        )),
        NoteWritten::UnknownEmails(ids) => {
            let ids: Vec<String> = ids.into_iter().map(rp_jmap::email_jmap_id).collect();
            Err(ToolError::failed(format!(
                "No email has the id {}: it may have been deleted. Nothing was written.",
                ids.join(", ")
            )))
        }
    }
}

async fn list_notes(ctx: &ToolCtx<'_>, args: Args) -> ToolResult {
    let limit = args
        .get("limit")
        .and_then(crate::schema::integer)
        .map_or(DEFAULT_PAGE, |n| n as u64);
    let position = args
        .get("position")
        .and_then(crate::schema::integer)
        .map_or(0, |n| n as u64);
    let account = ctx.caller.account;
    let query = NoteQuery {
        client_id: Some(ctx.caller.client_id.to_owned()),
        kind: args.get("kind").and_then(Value::as_str).map(str::to_owned),
        position,
        limit: Some(limit),
        ..NoteQuery::default()
    };
    let internal = |error: rp_mail::MailError| {
        tracing::error!(%error, "listing notes failed");
        ToolError::Internal
    };
    let (notes, total) = ctx.mail.notes(account.id, query).await.map_err(internal)?;
    let mut listed = Vec::with_capacity(notes.len());
    for note in &notes {
        // The subject is the server's: "[Kind] title".
        let title = ctx
            .mail
            .email_meta(account.id, note.email_id)
            .await
            .ok()
            .and_then(|meta| meta.envelope.subject)
            .map(|subject| clip(&subject, MAX_LISTED_TITLE_CHARS));
        listed.push(json!({
            "id": rp_jmap::email_jmap_id(note.email_id),
            "key": note.key,
            "kind": note.kind,
            "title": title,
            "created_at": rp_mime::timestamp_rfc3339(note.created_at),
            "in_notes_folder": note.in_folder,
        }));
    }
    let next = position + notes.len() as u64;
    Ok(json!({
        "notes": listed,
        "total": total,
        "next_position": (next < total && !notes.is_empty()).then_some(next),
    }))
}
