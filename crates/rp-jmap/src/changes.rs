//! `Mailbox/changes` and `Email/changes` (RFC 8620 5.2, RFC 8621 2.2 and
//! 4.3), from the account's change log.
//!
//! A state is a position in the account's change sequence (`docs/plan.md`
//! 3): the Email state is the last email change, the Mailbox state the last
//! mailbox or email change, because a mailbox's counts move with its mail.
//! The log is never purged, so every past state can be answered.
//!
//! The current state is read before the log, so the answer never claims to
//! cover a change it did not include. Several entries for one object
//! collapse into one: created then changed is created, changed then
//! destroyed is destroyed, and created then destroyed within the window is
//! left out, as RFC 8620 5.2 suggests.

use crate::ids;
use crate::mailbox::{email_state, mailbox_state};
use crate::request::{Args, Ctx, MethodError, MethodResult};
use rp_core::Seq;
use serde_json::{Value, json};
use std::collections::HashMap;

/// The most ids one answer carries, whatever `maxChanges` asks.
const MAX_CHANGES: usize = 5000;
/// Log entries read per query.
const PAGE: i64 = 1000;

#[derive(Default)]
struct Window {
    created: Vec<i64>,
    updated: Vec<i64>,
    destroyed: Vec<i64>,
    /// An entry of a kind that is not the one asked for was seen.
    other: bool,
    new_state: Seq,
    has_more: bool,
}

/// `(first op, last op)` per object, in order of first appearance.
struct Collected {
    order: Vec<i64>,
    ops: HashMap<i64, (String, String)>,
}

fn since_state(ctx: &Ctx<'_>, args: &Args) -> Result<Seq, MethodError> {
    ctx.check_account(args)?;
    match args.get("sinceState") {
        Some(Value::String(text)) => text.parse::<Seq>().map_err(|_| cannot("unknown state")),
        _ => Err(MethodError::invalid("sinceState is required")),
    }
}

pub(crate) fn max_changes(args: &Args) -> Result<usize, MethodError> {
    match args.get("maxChanges") {
        None | Some(Value::Null) => Ok(MAX_CHANGES),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(n) if n > 0 => Ok((n as usize).min(MAX_CHANGES)),
            _ => Err(MethodError::invalid(
                "maxChanges must be a positive integer",
            )),
        },
        _ => Err(MethodError::invalid(
            "maxChanges must be a positive integer",
        )),
    }
}

fn cannot(why: &str) -> MethodError {
    MethodError::new("cannotCalculateChanges", why)
}

/// Reads the log after `since` up to `upto` for objects of `kind`, stopping
/// before the entry that would take the answer over `max` ids.
async fn window(
    ctx: &Ctx<'_>,
    kind: &str,
    since: Seq,
    upto: Seq,
    max: usize,
) -> Result<Window, MethodError> {
    let mut out = Window {
        new_state: upto,
        ..Window::default()
    };
    let mut collected = Collected {
        order: Vec::new(),
        ops: HashMap::new(),
    };
    let mut after = since;
    'pages: loop {
        let page = ctx.mail.changes_since(ctx.account.id, after, PAGE).await?;
        let full = page.len() as i64 == PAGE;
        for change in page {
            if change.seq > upto {
                break 'pages;
            }
            if change.kind == kind {
                match collected.ops.get_mut(&change.object_id) {
                    Some(ops) => ops.1 = change.op.clone(),
                    None => {
                        if collected.order.len() == max {
                            // Everything up to the previous entry is in.
                            out.has_more = true;
                            out.new_state = after;
                            break 'pages;
                        }
                        collected.order.push(change.object_id);
                        collected
                            .ops
                            .insert(change.object_id, (change.op.clone(), change.op.clone()));
                    }
                }
            } else {
                out.other = true;
            }
            after = change.seq;
        }
        if !full {
            break;
        }
    }
    for id in collected.order {
        let (first, last) = &collected.ops[&id];
        match (first.as_str() != "c", last.as_str() != "d") {
            (false, true) => out.created.push(id),
            (true, true) => out.updated.push(id),
            (true, false) => out.destroyed.push(id),
            (false, false) => {}
        }
    }
    Ok(out)
}

fn current(text: &str) -> Seq {
    text.parse().unwrap_or(0)
}

pub(crate) async fn email_changes(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let since = since_state(ctx, args)?;
    let max = max_changes(args)?;
    let upto = current(&email_state(ctx).await?);
    if since > upto || since < 0 {
        return Err(cannot("unknown state"));
    }
    let window = window(ctx, "email", since, upto, max).await?;
    let list = |ids: &[i64]| ids.iter().map(|&id| ids::email(id)).collect::<Vec<_>>();
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": since.to_string(),
        "newState": window.new_state.to_string(),
        "hasMoreChanges": window.has_more,
        "created": list(&window.created),
        "updated": list(&window.updated),
        "destroyed": list(&window.destroyed),
    }))
}

pub(crate) async fn mailbox_changes(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let since = since_state(ctx, args)?;
    let max = max_changes(args)?;
    let upto = current(&mailbox_state(ctx).await?);
    if since > upto || since < 0 {
        return Err(cannot("unknown state"));
    }
    let mut window = window(ctx, "mailbox", since, upto, max).await?;
    if window.other {
        // Mail changed, so any mailbox's counts may have: name them all.
        // `updatedProperties` stays null (anything may have changed): the
        // log does not tell a count change from a rename.
        let mailboxes = ctx.mail.mailboxes(ctx.account.id).await?;
        for mailbox in mailboxes {
            if !window.created.contains(&mailbox.id) && !window.updated.contains(&mailbox.id) {
                window.updated.push(mailbox.id);
            }
        }
        let total = window.created.len() + window.updated.len() + window.destroyed.len();
        if total > max {
            return Err(cannot(
                "too many changes for maxChanges: fetch the mailboxes again",
            ));
        }
    }
    let list = |ids: &[i64]| ids.iter().map(|&id| ids::mailbox(id)).collect::<Vec<_>>();
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": since.to_string(),
        "newState": window.new_state.to_string(),
        "hasMoreChanges": window.has_more,
        "created": list(&window.created),
        "updated": list(&window.updated),
        "destroyed": list(&window.destroyed),
        "updatedProperties": Value::Null,
    }))
}
