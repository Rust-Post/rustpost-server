//! Address books and sharing (docs/contacts.md 3.2, 3.4).

use crate::access::{Operation, check};
use crate::{
    Access, Account, AccountId, Actor, AddressBookId, BookChange, BookView, Contacts,
    ContactsError, NewBook, Refusal, Result, Share, ShareAccess, unix_now,
};
use rp_store::contacts::{
    AddressBookRecord, AddressBookUpdate, BookShareRecord, BookShareViewUpdate, NewAddressBook,
    SharedBook,
};

/// A book name: 1 to 255 octets without control characters.
pub fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 255 && !name.chars().any(char::is_control)
}

/// A slug of a book created over CardDAV: `[A-Za-z0-9._-]{1,64}`, not
/// `directory` and not starting with `shared.` (docs/contacts.md 4.1).
pub fn valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && slug != "directory"
        && !slug.starts_with("shared.")
        && slug != "."
        && slug != ".."
}

fn owner_view(owner: AccountId, record: AddressBookRecord, shares: &[BookShareRecord]) -> BookView {
    BookView {
        owner,
        id: record.id,
        slug: record.slug,
        name: record.name,
        description: record.description,
        sort_order: record.sort_order.clamp(0, u32::MAX as i64) as u32,
        is_default: record.is_default,
        is_subscribed: true,
        access: Access::Owner,
        modseq: record.modseq,
        tombstone_floor: record.tombstone_floor,
        shares: shares
            .iter()
            .filter(|s| s.book_id == record.id)
            .map(|s| Share {
                grantee: s.grantee,
                login: s.grantee_login.clone(),
                display_name: s.grantee_name.clone(),
                access: ShareAccess::parse(&s.access),
            })
            .collect(),
    }
}

fn sharee_view(shared: SharedBook) -> BookView {
    let SharedBook { owner, book, share } = shared;
    BookView {
        owner: owner.account.id,
        id: book.id,
        slug: book.slug,
        name: share.name.unwrap_or(book.name),
        description: book.description,
        sort_order: share.sort_order.clamp(0, u32::MAX as i64) as u32,
        is_default: false,
        is_subscribed: share.is_subscribed,
        access: match ShareAccess::parse(&share.access) {
            ShareAccess::Write => Access::Write,
            ShareAccess::Read => Access::Read,
        },
        modseq: book.modseq,
        tombstone_floor: book.tombstone_floor,
        shares: Vec::new(),
    }
}

impl Contacts {
    /// The actor's own books, default first.
    pub(crate) async fn own_books(&self, actor: &Actor<'_>) -> Result<Vec<BookView>> {
        let owner = actor.account.id;
        let shares = self.store.book_shares_by_owner(owner).await?;
        Ok(self
            .store
            .books(owner)
            .await?
            .into_iter()
            .map(|r| owner_view(owner, r, &shares))
            .collect())
    }

    /// Books of other accounts shared with the actor, subscribed or not.
    pub(crate) async fn shared_books(&self, actor: &Actor<'_>) -> Result<Vec<BookView>> {
        Ok(self
            .store
            .books_shared_with(actor.account.id)
            .await?
            .into_iter()
            .filter(|s| !s.owner.disabled)
            .map(sharee_view)
            .collect())
    }

    /// Own books plus those shared with the actor (subscribed or not).
    pub async fn books(&self, actor: &Actor<'_>) -> Result<Vec<BookView>> {
        let mut out = self.own_books(actor).await?;
        out.extend(self.shared_books(actor).await?);
        Ok(out)
    }

    /// The books of one owner the actor can see.
    pub async fn books_of(&self, actor: &Actor<'_>, owner: AccountId) -> Result<Vec<BookView>> {
        if owner == actor.account.id {
            return self.own_books(actor).await;
        }
        Ok(self
            .shared_books(actor)
            .await?
            .into_iter()
            .filter(|b| b.owner == owner)
            .collect())
    }

    pub async fn book(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: AddressBookId,
    ) -> Result<BookView> {
        self.books_of(actor, owner)
            .await?
            .into_iter()
            .find(|b| b.id == id)
            .ok_or(ContactsError::NotFound)
    }

    /// One of the actor's own books by its CardDAV slug.
    pub async fn book_by_slug(&self, actor: &Actor<'_>, slug: &str) -> Result<BookView> {
        let owner = actor.account.id;
        let record = self
            .store
            .book_by_slug(owner, slug)
            .await?
            .ok_or(ContactsError::NotFound)?;
        let shares = self.store.book_shares_by_owner(owner).await?;
        Ok(owner_view(owner, record, &shares))
    }

    /// The access the actor has to a book, or `None` (not shared).
    pub(crate) async fn access_to(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: AddressBookId,
    ) -> Result<Option<BookView>> {
        match self.book(actor, owner, id).await {
            Ok(view) => Ok(Some(view)),
            Err(ContactsError::NotFound) => Ok(None),
            Err(other) => Err(other),
        }
    }

    /// Checks `operation` on a book and returns the actor's view of it.
    pub(crate) async fn checked(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: AddressBookId,
        operation: Operation,
    ) -> Result<BookView> {
        let view = self.access_to(actor, owner, id).await?;
        check(view.as_ref().map(|v| v.access), operation)?;
        view.ok_or(ContactsError::NotFound)
    }

    pub async fn create_book(&self, actor: &Actor<'_>, new: NewBook) -> Result<BookView> {
        if !valid_name(&new.name) {
            return Err(ContactsError::Refused(Refusal::InvalidName));
        }
        if new
            .description
            .as_deref()
            .is_some_and(|d| d.len() > 4096 || d.contains('\0'))
        {
            return Err(ContactsError::Refused(Refusal::InvalidName));
        }
        let slug = match new.slug {
            Some(slug) if valid_slug(&slug) => slug,
            Some(_) => return Err(ContactsError::Refused(Refusal::InvalidSlug)),
            None => uuid::Uuid::new_v4().to_string(),
        };
        let owner = actor.account.id;
        let record = self
            .store
            .create_book(
                owner,
                NewAddressBook {
                    slug,
                    name: new.name,
                    description: new.description,
                    sort_order: i64::from(new.sort_order),
                    now: unix_now(),
                },
            )
            .await?;
        self.changed(owner);
        Ok(owner_view(owner, record, &[]))
    }

    pub async fn update_book(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: AddressBookId,
        change: BookChange,
    ) -> Result<BookView> {
        let view = self
            .checked(actor, owner, id, Operation::ChangeOwnView)
            .await?;
        if let Some(Some(name)) = &change.name
            && !valid_name(name)
        {
            return Err(ContactsError::Refused(Refusal::InvalidName));
        }
        if view.access == Access::Owner {
            if change.description.is_some() || change.name.is_some() || change.sort_order.is_some()
            {
                self.store
                    .update_book(
                        owner,
                        id,
                        AddressBookUpdate {
                            // The owner's name cannot be cleared.
                            name: change.name.flatten(),
                            description: change.description,
                            sort_order: change.sort_order.map(i64::from),
                        },
                    )
                    .await?;
                self.changed(owner);
            }
        } else {
            if change.description.is_some() {
                return Err(ContactsError::Forbidden);
            }
            self.store
                .update_book_share_view(
                    owner,
                    id,
                    actor.account.id,
                    BookShareViewUpdate {
                        name: change.name,
                        sort_order: change.sort_order.map(i64::from),
                        is_subscribed: change.is_subscribed,
                    },
                )
                .await?;
            self.changed(owner);
            self.changed(actor.account.id);
        }
        self.book(actor, owner, id).await
    }

    /// Owner only. The default book cannot be destroyed (`DefaultBook`).
    pub async fn destroy_book(
        &self,
        actor: &Actor<'_>,
        id: AddressBookId,
        remove_cards: bool,
    ) -> Result<()> {
        let owner = actor.account.id;
        let view = self
            .checked(actor, owner, id, Operation::ManageBook)
            .await?;
        self.store.destroy_book(owner, id, remove_cards).await?;
        self.changed(owner);
        for share in view.shares {
            self.changed(share.grantee);
        }
        Ok(())
    }

    pub async fn set_default_book(&self, actor: &Actor<'_>, id: AddressBookId) -> Result<()> {
        let owner = actor.account.id;
        self.checked(actor, owner, id, Operation::ManageBook)
            .await?;
        self.store.set_default_book(owner, id).await?;
        self.changed(owner);
        Ok(())
    }

    // --- sharing (owner only) ------------------------------------------

    pub async fn share(
        &self,
        actor: &Actor<'_>,
        id: AddressBookId,
        grantee: AccountId,
        access: ShareAccess,
    ) -> Result<()> {
        let owner = actor.account.id;
        self.checked(actor, owner, id, Operation::ManageBook)
            .await?;
        if grantee == owner {
            return Err(ContactsError::Refused(Refusal::ShareWithSelf));
        }
        if self.account(grantee).await?.is_none() {
            return Err(ContactsError::Refused(Refusal::NotLocalUser));
        }
        self.store
            .share_book(owner, id, grantee, access.as_str(), unix_now())
            .await?;
        self.changed(owner);
        self.changed(grantee);
        Ok(())
    }

    pub async fn unshare(
        &self,
        actor: &Actor<'_>,
        id: AddressBookId,
        grantee: AccountId,
    ) -> Result<()> {
        let owner = actor.account.id;
        self.checked(actor, owner, id, Operation::ManageBook)
            .await?;
        if self.store.unshare_book(owner, id, grantee).await? {
            self.changed(owner);
            self.changed(grantee);
        }
        Ok(())
    }

    /// Owners whose books the actor can see, for the JMAP session.
    pub async fn sharers(&self, actor: &Actor<'_>) -> Result<Vec<Account>> {
        let mut out: Vec<Account> = Vec::new();
        for shared in self.store.books_shared_with(actor.account.id).await? {
            if !shared.owner.disabled && !out.iter().any(|a| a.id == shared.owner.account.id) {
                out.push(shared.owner.account);
            }
        }
        Ok(out)
    }
}
