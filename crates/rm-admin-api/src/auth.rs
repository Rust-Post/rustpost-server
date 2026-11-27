//! Who is asking and what their grants let them touch.

use crate::Admin;
use crate::error::ApiError;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use rm_core::{domain_of, normalize_address};
use rm_mail::Account;
use rm_mail::admin::{AccountInfo, Actor, Grant, ROLE_DOMAIN_ADMIN, ROLE_SERVER_ADMIN};
use std::collections::BTreeSet;

/// The signed-in account, put in the request's extensions by the web
/// server, which owns cookies and sessions. Without it a request is
/// anonymous.
#[derive(Clone, Debug)]
pub struct Caller {
    pub account: Account,
    /// The session's token, so a password change can keep this session.
    pub session_token: String,
}

/// A caller holding at least one admin grant.
pub struct Authz {
    pub caller: Caller,
    pub grants: Vec<Grant>,
    server: bool,
    domains: BTreeSet<String>,
}

impl FromRequestParts<Admin> for Authz {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, admin: &Admin) -> Result<Self, ApiError> {
        let caller = parts
            .extensions
            .get::<Caller>()
            .cloned()
            .ok_or_else(ApiError::auth_required)?;
        let grants = admin.mail.grants(caller.account.id).await?;
        let server = grants.iter().any(|g| g.role == ROLE_SERVER_ADMIN);
        let domains: BTreeSet<String> = grants
            .iter()
            .filter(|g| g.role == ROLE_DOMAIN_ADMIN)
            .map(|g| g.scope.clone())
            .collect();
        if !server && domains.is_empty() {
            return Err(ApiError::forbidden());
        }
        Ok(Self {
            caller,
            grants,
            server,
            domains,
        })
    }
}

impl Authz {
    pub fn is_server_admin(&self) -> bool {
        self.server
    }

    pub fn require_server_admin(&self) -> Result<(), ApiError> {
        if self.server {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    pub fn covers_domain(&self, domain: &str) -> bool {
        self.server || self.domains.contains(&normalize_address(domain))
    }

    pub fn require_domain(&self, domain: &str) -> Result<(), ApiError> {
        if self.covers_domain(domain) {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    /// The address's domain must be one this caller manages. An address
    /// without a domain passes, so validation can name the problem.
    pub fn require_address(&self, address: &str) -> Result<(), ApiError> {
        match domain_of(&normalize_address(address)) {
            Some(domain) => self.require_domain(domain),
            None => Ok(()),
        }
    }

    /// The domains a list may show, given the request's `domain` filter.
    /// `None` is every domain.
    pub fn list_domains(&self, filter: Option<String>) -> Result<Option<Vec<String>>, ApiError> {
        match filter {
            Some(domain) => {
                let domain = normalize_address(&domain);
                self.require_domain(&domain)?;
                Ok(Some(vec![domain]))
            }
            None if self.server => Ok(None),
            None => Ok(Some(self.domains.iter().cloned().collect())),
        }
    }

    /// Server-wide for a server_admin, else the managed domains.
    pub fn scope(&self) -> Option<Vec<String>> {
        if self.server {
            None
        } else {
            Some(self.domains.iter().cloned().collect())
        }
    }

    pub fn can_view(&self, user: &AccountInfo) -> bool {
        domain_of(&user.account.login).is_some_and(|d| self.covers_domain(d))
    }

    /// A domain admin may change users of their domains, but not anyone
    /// holding more power than they do: otherwise resetting a server
    /// admin's password would make them one.
    pub fn can_manage(&self, user: &AccountInfo) -> bool {
        if self.server {
            return true;
        }
        self.can_view(user)
            && user
                .grants
                .iter()
                .all(|g| g.role == ROLE_DOMAIN_ADMIN && self.domains.contains(&g.scope))
    }

    pub fn actor(&self) -> Actor {
        Actor {
            account: self.caller.account.id,
            session_token: Some(self.caller.session_token.clone()),
        }
    }
}
