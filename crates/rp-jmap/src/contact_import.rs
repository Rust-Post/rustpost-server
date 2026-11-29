//! `ContactCard/import` (docs/contacts.md section 5.7): a `.vcf` upload
//! stored card by card, as the file has them.

use crate::address_book::set_failure;
use crate::ids;
use crate::request::{Args, ContactsAccount, Ctx, MethodError, MethodResult, null_if_empty};
use rp_contacts::{ContactsError, ContactsErrorKind, MAX_IMPORT_SIZE, OnDuplicate, Refusal};
use serde_json::{Map, Value, json};

pub(crate) async fn import(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let account = ctx.contacts_account(args, false)?;
    let (ContactsAccount::Own(owner) | ContactsAccount::Shared(owner)) = account else {
        unreachable!("the directory account is refused above");
    };
    let book = match args.get("addressBookId").and_then(Value::as_str) {
        Some(id) => ctx
            .resolve_id(id)
            .and_then(|id| ids::parse_address_book(&id))
            .ok_or_else(|| MethodError::new("notFound", "no such address book"))?,
        None => return Err(MethodError::invalid("addressBookId is required")),
    };
    let on_duplicate = match args.get("onDuplicate") {
        None | Some(Value::Null) => OnDuplicate::Skip,
        Some(v) if v == "skip" => OnDuplicate::Skip,
        Some(v) if v == "replace" => OnDuplicate::Replace,
        Some(v) if v == "copy" => OnDuplicate::Copy,
        _ => return Err(MethodError::invalid("onDuplicate is skip, replace or copy")),
    };
    let Some(hash) = args
        .get("blobId")
        .and_then(Value::as_str)
        .and_then(ids::parse_upload_blob)
    else {
        return Err(MethodError::invalid("blobId must name an upload"));
    };
    let Some(upload) = ctx.mail.upload(ctx.account.id, &hash).await? else {
        return Err(MethodError::new("notFound", "no such upload"));
    };
    if upload.size > MAX_IMPORT_SIZE as u64 {
        return Err(MethodError::new("tooLarge", "imports are at most 5 MiB"));
    }
    let bytes = ctx.mail.upload_bytes(ctx.account, &upload).await?;
    let report = match ctx
        .contacts()
        .import(&ctx.contacts_actor(), owner.id, book, &bytes, on_duplicate)
        .await
    {
        Ok(report) => report,
        Err(ContactsError::Refused(Refusal::TooLarge)) => {
            return Err(MethodError::new(
                "tooLarge",
                "imports are at most 5 MiB and 5,000 cards",
            ));
        }
        Err(ContactsError::Invalid(why)) => {
            return Err(MethodError::invalid(format!(
                "the file is not vCard: {why}"
            )));
        }
        Err(error) => return Err(error.into()),
    };
    let created: Map<String, Value> = report
        .created
        .iter()
        .map(|(index, id)| (index.to_string(), json!(ids::card(*id))))
        .collect();
    let skipped: Vec<Value> = report
        .skipped
        .iter()
        .map(|s| json!({ "index": s.index, "uid": s.uid, "existingId": ids::card(s.existing) }))
        .collect();
    let mut not_created = Map::new();
    for (index, kind) in report.not_created {
        let error = match kind {
            ContactsErrorKind::Invalid(why) => ContactsError::Invalid(why),
            ContactsErrorKind::Refused(why) => ContactsError::Refused(why),
            ContactsErrorKind::Other(why) => {
                tracing::error!(%why, "importing a card failed");
                not_created.insert(
                    index.to_string(),
                    serde_json::json!({ "type": "serverFail", "description": "internal server error" }),
                );
                continue;
            }
        };
        not_created.insert(index.to_string(), set_failure(error, "vcard")?);
    }
    Ok(json!({
        "accountId": account.id(),
        "oldState": report.old_state.to_string(),
        "newState": report.new_state.to_string(),
        "created": null_if_empty(created),
        "skipped": skipped,
        "notCreated": null_if_empty(not_created),
    }))
}
