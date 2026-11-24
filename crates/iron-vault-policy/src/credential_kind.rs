// SPDX-License-Identifier: MPL-2.0
//! Names a credential record's kind, so activation can check that a route's slot suits it
//! ([spec §6](../../../design/iron-vault-specification.md#6-credential-records-and-configuration),
//! [future spec §2.2](../../../design/future-specifications.md#22-credential-kinds)).
//!
//! The kinds themselves live in `iron-vault-kinds`; this crate only names them so activation can refuse a route whose
//! slot its credential's kind cannot fill.

use std::fmt;

use crate::slot::Slot;

/// The kind a credential record declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialKind {
    /// A stored provider key, sent as is (`kind = "static"`).
    Static,
    /// A username and password, sent as `Authorization: Basic` (`kind = "basic"`).
    Basic,
    /// An OAuth client record: one provider app's client ID and secret and its sealed provider definition
    /// (`kind = "oauth_client"`, [oauth.md § Records](../../../design/oauth.md#records)).
    OAuthClient,
    /// An OAuth account record: one signed-in account, whose access token is injected
    /// (`kind = "oauth_refresh"`, [oauth.md § Records](../../../design/oauth.md#records)).
    OAuthRefresh,
}

impl CredentialKind {
    /// Returns `true` if and only if a credential of this kind can fill `slot`. A [`Static`](Self::Static) key fills a
    /// header or query slot. A [`Basic`](Self::Basic) credential fills only a [`Slot::Basic`], since anywhere else its
    /// token would travel without its `Basic` scheme. An [`OAuthClient`](Self::OAuthClient) record fills no slot: its
    /// secret goes only to its provider's endpoints. An [`OAuthRefresh`](Self::OAuthRefresh) record fills only a header
    /// slot, since a bearer token in a query parameter lands in logs and `Referer` headers
    /// ([RFC 6750 §5.3](https://www.rfc-editor.org/rfc/rfc6750#section-5.3)).
    ///
    /// The match names every kind and slot, so a new kind, such as an HMAC secret, does not compile until it has its
    /// own rule and cannot fall into a header or query slot by default.
    pub fn fills(self, slot: &Slot) -> bool {
        match (self, slot) {
            (CredentialKind::Static, Slot::Header(_) | Slot::Query(_)) => true,
            (CredentialKind::Static, Slot::Basic) => false,
            (CredentialKind::Basic, Slot::Basic) => true,
            (CredentialKind::Basic, Slot::Header(_) | Slot::Query(_)) => false,
            (CredentialKind::OAuthClient, Slot::Header(_) | Slot::Query(_) | Slot::Basic) => false,
            (CredentialKind::OAuthRefresh, Slot::Header(_)) => true,
            (CredentialKind::OAuthRefresh, Slot::Query(_) | Slot::Basic) => false,
        }
    }

    /// The slots this kind fills, as a sentence an activation error ends with.
    pub fn slot_rule(self) -> &'static str {
        match self {
            CredentialKind::Static => "a static key fills a header or query slot",
            CredentialKind::Basic => "a basic credential fills only a basic slot",
            CredentialKind::OAuthClient => "an OAuth client record fills no slot; a route names an OAuth account record",
            CredentialKind::OAuthRefresh => "an OAuth account record fills only a header slot",
        }
    }

    /// The kind's name as a record declares it.
    pub fn as_str(self) -> &'static str {
        match self {
            CredentialKind::Static => "static",
            CredentialKind::Basic => "basic",
            CredentialKind::OAuthClient => "oauth_client",
            CredentialKind::OAuthRefresh => "oauth_refresh",
        }
    }
}

/// The kind's name as a record declares it.
impl fmt::Display for CredentialKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kind_fills_only_its_slots() {
        let query = Slot::Query("k".parse().unwrap());
        assert!(CredentialKind::Static.fills(&query) && !CredentialKind::Static.fills(&Slot::Basic));
        assert!(CredentialKind::Basic.fills(&Slot::Basic) && !CredentialKind::Basic.fills(&query));
    }

    #[test]
    fn every_kind_and_slot_pair_has_its_rule() {
        let header = Slot::Header(crate::slot::HeaderSlot::new("x-api-key".parse().unwrap(), "{}".parse().unwrap()).unwrap());
        let query = Slot::Query("k".parse().unwrap());
        let table = [
            (CredentialKind::Static, &header, true),
            (CredentialKind::Static, &query, true),
            (CredentialKind::Static, &Slot::Basic, false),
            (CredentialKind::Basic, &header, false),
            (CredentialKind::Basic, &query, false),
            (CredentialKind::Basic, &Slot::Basic, true),
            (CredentialKind::OAuthClient, &header, false),
            (CredentialKind::OAuthClient, &query, false),
            (CredentialKind::OAuthClient, &Slot::Basic, false),
            (CredentialKind::OAuthRefresh, &header, true),
            (CredentialKind::OAuthRefresh, &query, false),
            (CredentialKind::OAuthRefresh, &Slot::Basic, false),
        ];
        table
            .iter()
            .for_each(|(kind, slot, want)| assert_eq!(kind.fills(slot), *want, "{kind:?} in {slot:?}"));
    }
}
