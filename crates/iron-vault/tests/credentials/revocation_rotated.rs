// SPDX-License-Identifier: MPL-2.0
//! Revocation of the newest refresh token of a rotating account (design/oauth.md § Removal, § Rotating refresh): once a
//! rotating refresh's completion write has failed, the provider's new refresh token is only in the record's token slot,
//! and the record on disk still holds the retired one. `rm`, and a login through another client, revoke the slot's token.

use crate::common;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use common::approval_harness::{APPROVAL_PASSPHRASE, Captured, Fixture, captured_logs};
use common::mock_upstream::{Reply, Script, Step};
use iron_vault::admin::protocol::{AdminResponse, LoginOutcome};
use iron_vault::service_context::ServiceContext;
use iron_vault::serving_snapshot::Admission;
use iron_vault::token_slots::AcquireRefusal;
use iron_vault_kinds::{CredentialMaterial, RefreshMarker};
use iron_vault_store::{OsFs, StateFileName, StoreFs};
use secrecy::ExposeSecret;

use super::login::{
    CLIENT_ID, CLIENT_SECRET, OTHER_CLIENT_ID, OTHER_CLIENT_SECRET, Provider, REFRESH_TOKEN, consented, enroll, enroll_as, login,
    record_named, run, run_present, token_answer,
};
use super::revocation::{assert_revoked_token, rm};

/// The refresh token the provider rotates to at the first refresh.
const ROTATED: &str = "ROTATED-REFRESH-0d93b7";
/// The access token of that refresh, which the slot holds back.
const ROTATED_ACCESS: &str = "ROTATED-ACCESS-4e8a21";

/// The real filesystem, except that a rename into a record file fails while the flag is set.
#[derive(Clone, Default)]
struct RecordWrites(Arc<AtomicBool>);

impl RecordWrites {
    fn fail(&self, failing: bool) {
        self.0.store(failing, Ordering::SeqCst);
    }
}

impl StoreFs for RecordWrites {
    type File = fs::File;

    fn create_private(&self, path: &Path) -> io::Result<fs::File> {
        OsFs.create_private(path)
    }

    fn write_all(&self, file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
        OsFs.write_all(file, bytes)
    }

    fn sync_file(&self, file: &fs::File) -> io::Result<()> {
        OsFs.sync_file(file)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let record = to
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| StateFileName::record_parts(name).is_some());
        match record && self.0.load(Ordering::SeqCst) {
            true => Err(io::Error::other("injected fault")),
            false => OsFs.rename(from, to),
        }
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        OsFs.remove_file(path)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        OsFs.sync_dir(dir)
    }

    fn list_dir(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        OsFs.list_dir(dir)
    }

    fn read_bounded(&self, path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
        OsFs.read_bounded(path, max_len)
    }
}

/// A rotating definition with an RFC 7009 revocation endpoint, served by the test provider on `port`.
fn definition(port: u16) -> String {
    format!(
        r#"authorize = "https://localhost:{port}/authorize"
token = "https://localhost:{port}/token"
scopes = "optional"
account = {{ style = "userinfo", url = "https://localhost:{port}/user", subject = "id", display = "login" }}
rotation = "always"
client_auth = "client_secret_post"
revoke = {{ style = "rfc7009", url = "https://localhost:{port}/revoke" }}
resource_hosts = ["api.acme.example"]
"#
    )
}

/// A provider for [`definition`] whose token endpoint answers its second request, the first refresh, with [`ROTATED`],
/// setting `fs` to fail record writes before it answers, so the completion write fails. Every other token request is a
/// login's, answered with [`REFRESH_TOKEN`].
async fn provider(fixture: &Fixture, fs: &RecordWrites) -> Provider {
    let (calls, fs) = (AtomicUsize::new(0), fs.clone());
    let script = Script::by_target("application/json", move |target| {
        let body = match target {
            _ if target.starts_with("/user") => r#"{"id":"u-17","login":"naomi"}"#.to_owned(),
            _ if target.starts_with("/revoke") => "{}".to_owned(),
            _ if calls.fetch_add(1, Ordering::SeqCst) == 1 => {
                fs.fail(true);
                format!(r#"{{"access_token":"{ROTATED_ACCESS}","expires_in":28800,"refresh_token":"{ROTATED}"}}"#)
            }
            _ => token_answer(Some("read"), None),
        };
        vec![Step::Chunk(body.into_bytes())]
    });
    Provider::start_on(fixture.ca(), &["localhost"], Reply::Script(script), None).await
}

/// A ready service on `fs` with the account record `credential` of the client record `acme_client`, whose first refresh
/// rotated its refresh token to [`ROTATED`] and failed the completion write.
async fn rotated_unstored(
    fixture: &Fixture,
    fs: &RecordWrites,
    provider: &Provider,
    credential: &str,
) -> Arc<ServiceContext<RecordWrites>> {
    let service = fixture.ready_on(fs.clone()).await;
    enroll(&service, "acme_client", &definition(provider.address().port())).await;
    let request = login(credential, "acme_client", &["read"], "api.acme.example", "naomi");
    run(&service, provider, request, Some(consented)).await.result();
    let Admission::Serve(snapshot) = service.holder().load() else {
        panic!("the service is not serving");
    };
    let (account, client) = (
        record_named(fixture, credential).unwrap(),
        record_named(fixture, "acme_client").unwrap(),
    );
    let sender = (provider.clients())().unwrap();

    let refreshed = snapshot.token_slots().acquire(&account, &client, &sender).await;

    assert_eq!(refreshed.unwrap_err(), AcquireRefusal::TokenUnavailable);
    fs.fail(false);
    let record = record_named(fixture, credential).unwrap();
    let CredentialMaterial::OAuthAccount(held) = record.material() else {
        panic!("not an account record");
    };
    assert_eq!(
        (held.refresh_token().expose_secret(), held.marker()),
        (REFRESH_TOKEN, RefreshMarker::Set)
    );
    service
}

/// No refresh token reaches the log or what the owner was shown.
fn assert_no_refresh_token(logs: &Captured, shown: &str) {
    let text = logs.text();
    [ROTATED, ROTATED_ACCESS, REFRESH_TOKEN].iter().for_each(|secret| {
        assert!(!text.contains(secret), "{secret} reached the log:\n{text}");
        assert!(!shown.contains(secret), "{secret} was shown:\n{shown}");
    });
}

#[tokio::test]
async fn rm_revokes_the_refresh_token_a_failed_completion_write_left_in_the_slot() {
    const CREDENTIAL: &str = "acme_rm_rotated";
    let logs = captured_logs();
    let (fixture, fs) = (Fixture::new().await, RecordWrites::default());
    let provider = provider(&fixture, &fs).await;
    let service = rotated_unstored(&fixture, &fs, &provider, CREDENTIAL).await;

    let removed = rm(&service, &provider, CREDENTIAL).await;

    assert!(matches!(removed.response, AdminResponse::Success), "{removed:?}");
    assert!(record_named(&fixture, CREDENTIAL).is_none());
    assert_revoked_token(&provider, ROTATED, (CLIENT_ID, CLIENT_SECRET));
    assert_no_refresh_token(&logs, &format!("{removed:?}"));
}

#[tokio::test]
async fn a_login_through_another_client_revokes_the_refresh_token_a_failed_completion_write_left_in_the_slot() {
    const CREDENTIAL: &str = "acme_changed_rotated";
    let logs = captured_logs();
    let (fixture, fs) = (Fixture::new().await, RecordWrites::default());
    let provider = provider(&fixture, &fs).await;
    let service = rotated_unstored(&fixture, &fs, &provider, CREDENTIAL).await;
    let other = definition(provider.address().port());
    enroll_as(&service, "acme_other", &other, (OTHER_CLIENT_ID, OTHER_CLIENT_SECRET)).await;
    let again = login(CREDENTIAL, "acme_other", &["read"], "api.acme.example", "naomi");

    let logged_in = run_present(&service, &provider, again, APPROVAL_PASSPHRASE).await;

    assert_eq!(logged_in.result().outcome, LoginOutcome::AccountChanged, "{logged_in:?}");
    assert_revoked_token(&provider, ROTATED, (CLIENT_ID, CLIENT_SECRET));
    assert_no_refresh_token(&logs, &logged_in.shown());
}
