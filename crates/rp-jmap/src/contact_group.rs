//! `ContactGroup/expand` (docs/contacts.md section 5.7): a group's members
//! resolved to addresses, for the composer.

use crate::ids;
use crate::request::{Args, ContactsAccount, Ctx, MethodError, MethodResult};
use crate::rp_contacts::{ContactsError, Refusal};
use serde_json::{Value, json};

pub(crate) async fn expand(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let account = ctx.contacts_account(args, false)?;
    let (ContactsAccount::Own(owner) | ContactsAccount::Shared(owner)) = account else {
        unreachable!("the directory account is refused above");
    };
    let Some(Value::String(id)) = args.get("id") else {
        return Err(MethodError::invalid("id is required"));
    };
    let Some(number) = ids::parse_card(id) else {
        return Err(MethodError::new("notFound", "no such card"));
    };
    let expansion = match ctx
        .contacts()
        .expand_group(&ctx.contacts_actor(), owner.id, number)
        .await
    {
        Ok(expansion) => expansion,
        Err(ContactsError::Refused(Refusal::NotAGroup)) => {
            return Err(MethodError::invalid("the card is not a group"));
        }
        Err(error) => return Err(error.into()),
    };
    let members: Vec<Value> = expansion
        .members
        .iter()
        .map(|m| {
            json!({
                "name": m.name,
                "email": m.email,
                "contactId": m.card.map(ids::card),
            })
        })
        .collect();
    Ok(json!({
        "accountId": account.id(),
        "id": id,
        "members": members,
        "unresolved": expansion.unresolved,
    }))
}
