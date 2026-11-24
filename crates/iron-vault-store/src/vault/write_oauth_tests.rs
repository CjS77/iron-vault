// SPDX-License-Identifier: MPL-2.0
//! Updates in place of an OAuth account record: a refresh may change its refresh token and refresh marker, nothing else.

use iron_vault_kinds::{OAuthAccount, RefreshMarker, VerifiedAccount};
use iron_vault_policy::Port;
use secrecy::ExposeSecret;

use super::tests::{identity, n};
use super::*;
use crate::fault_fs::FaultFs;
use crate::test_dir::TestDir;
use crate::{PermittedOrigins, Source};

const CLIENT: &str = "16fd2706-8baf-433b-82eb-8c7fada847da";
const OTHER_CLIENT: &str = "886313e1-3b8a-4372-9b90-0c9aee199e5d";
const GMAIL: &str = "https://www.googleapis.com/auth/gmail.send";

/// The parts of an account record a test varies.
struct Account {
    refresh_token: &'static str,
    client: &'static str,
    scopes: &'static [&'static str],
    subject: &'static str,
    marker: RefreshMarker,
}

const HELD: Account = Account {
    refresh_token: "1//rt-v1",
    client: CLIENT,
    scopes: &[GMAIL],
    subject: "1084",
    marker: RefreshMarker::Clear,
};

impl Account {
    fn material(&self) -> CredentialMaterial {
        let scopes = self.scopes.iter().map(|scope| n(scope)).collect();
        let verified = VerifiedAccount::new(
            "https://accounts.google.com".to_owned(),
            self.subject.to_owned(),
            "a@example.com".to_owned(),
        );
        let account = OAuthAccount::new(self.refresh_token.into(), n(self.client), scopes, verified.unwrap(), self.marker);
        CredentialMaterial::OAuthAccount(account.unwrap())
    }

    fn record(&self, id: RecordId) -> CredentialRecord {
        CredentialRecord::new(id, n("gmail"), self.material(), gmail_origins(), Source::DirectEntry).unwrap()
    }
}

fn gmail_origins() -> PermittedOrigins {
    PermittedOrigins::new([(n("gmail.googleapis.com"), Port::HTTPS)].into()).unwrap()
}

/// A vault holding [`HELD`] as `gmail`.
struct Held {
    _dir: TestDir,
    lock: StateDirLock,
    fs: FaultFs,
    vault: Vault,
    id: RecordId,
}

impl Held {
    fn new(label: &str) -> Self {
        let dir = TestDir::new(label);
        let lock = StateDirLock::acquire(dir.path()).unwrap();
        let fs = FaultFs::new();
        let mut vault = Vault::create(&lock, &fs, identity()).unwrap();
        let (id, _) = vault.add(&lock, &fs, n("gmail"), HELD.material(), gmail_origins()).unwrap();
        Self {
            _dir: dir,
            lock,
            fs,
            vault,
            id,
        }
    }

    fn update(&mut self, account: &Account) -> Result<WriteReport, VaultError> {
        self.vault.update_in_place(&self.lock, &self.fs, self.id, account.record(self.id))
    }

    /// Checks that `account` is refused with `refused` before any file is touched.
    fn assert_refused(&mut self, account: &Account, refused: VaultError) {
        let calls = self.fs.trace().len();
        assert_eq!(self.update(account).unwrap_err(), refused);
        assert_eq!(self.fs.trace().len(), calls);
        assert_eq!(self.held().refresh_token().expose_secret(), HELD.refresh_token);
    }

    fn held(&self) -> &OAuthAccount {
        match self.vault.record(&n("gmail")).map(CredentialRecord::material) {
            Some(CredentialMaterial::OAuthAccount(account)) => account,
            other => panic!("not an account record: {other:?}"),
        }
    }
}

#[test]
fn an_update_in_place_may_change_the_refresh_token_and_marker() {
    let mut held = Held::new("write-oauth-refresh");
    let rotated = Account {
        refresh_token: "1//rt-v2",
        marker: RefreshMarker::Set,
        ..HELD
    };
    held.update(&rotated).unwrap();
    assert_eq!(held.vault.record_id_of(&n("gmail")), Some(held.id));
    assert_eq!(held.held().refresh_token().expose_secret(), "1//rt-v2");
    assert_eq!(held.held().marker(), RefreshMarker::Set);
}

#[test]
fn an_update_in_place_refuses_another_client_record_and_touches_no_file() {
    let mut held = Held::new("write-oauth-client");
    let id = held.id;
    let moved = Account {
        client: OTHER_CLIENT,
        ..HELD
    };
    held.assert_refused(&moved, VaultError::RecordClientChanged { id });
}

#[test]
fn an_update_in_place_refuses_other_scopes_and_touches_no_file() {
    let mut held = Held::new("write-oauth-scopes");
    let id = held.id;
    [&[GMAIL, "openid"][..], &[]].into_iter().for_each(|scopes| {
        held.assert_refused(&Account { scopes, ..HELD }, VaultError::RecordScopesChanged { id });
    });
}

#[test]
fn an_update_in_place_refuses_another_verified_account_and_touches_no_file() {
    let mut held = Held::new("write-oauth-account");
    let id = held.id;
    let other = Account { subject: "2001", ..HELD };
    held.assert_refused(&other, VaultError::RecordAccountChanged { id });
}
