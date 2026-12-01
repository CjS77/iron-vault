// SPDX-License-Identifier: MPL-2.0
//! `replace` over OAuth records (design/oauth.md § Records, design/credential-commands.md § Vault change check).
//! An account record that loaded is refused before any notice or prompt, whether it is healthy, needs login or is
//! unusable: nothing is written, nothing is sent to the provider and no grant is dropped. A damaged account record can
//! still be repaired, and a client record no account record names can still be replaced.

use crate::common;

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use common::approval_harness::{
    APPROVAL_PASSPHRASE, Captured, Exchanged, Fixture, captured_logs, converse, error_code, send, serve_admin_with,
};
use iron_vault::admin::dispatch::Handlers;
use iron_vault::admin::protocol::{AdminRequest, AdminResponse, ErrorCode, Frame, RequestedOrigin};
use iron_vault::admin::server::Limits;
use iron_vault::service_context::ServiceContext;
use iron_vault::service_state::ServiceState;
use iron_vault::standing::{CredentialStanding, NeedsLoginCause, OAuthSummary, Standing, UnusableCause};
use iron_vault_kinds::CredentialMaterial;
use iron_vault_policy::{CredentialKind, Port, ProviderDefinition};
use iron_vault_store::RecordDamage;
use secrecy::ExposeSecret;
use tokio::net::UnixStream;

use super::login::{Provider, REFRESH_TOKEN, enroll, events_for, record_named};
use super::login_again::{account_record, seed_needs_login, signed_in};

/// Typed at each prompt after owner presence: a static key, or a Basic username and password.
const NEW_SECRET: &str = "REPLACE-ACCOUNT-SECRET-5d20";

/// Runs `request` with its provider requests going to `provider`. It answers every prompt a `replace` could reach, so a
/// `replace` that should be refused but is not goes on to commit.
async fn ask(service: &Arc<ServiceContext>, provider: &Provider, request: AdminRequest) -> Exchanged {
    let handlers = Handlers::for_service(service).with_provider_clients(service, provider.clients());
    let (path, stop) = serve_admin_with(service, handlers, Limits::default());
    let mut stream = UnixStream::connect(path).await.unwrap();
    send(&mut stream, &Frame::Request(request)).await;
    let exchanged = converse(&mut stream, &[APPROVAL_PASSPHRASE, NEW_SECRET, NEW_SECRET]).await;
    let _ = stop.send(());
    exchanged
}

/// `replace credential` as a `kind` permitted at the account record's own origin, which no route uses, so the vault
/// change check passes.
fn replace_request(credential: &str, kind: CredentialKind) -> AdminRequest {
    AdminRequest::Replace {
        name: credential.to_owned(),
        kind,
        origins: vec![RequestedOrigin {
            host: "gmail.googleapis.com".to_owned(),
            port: Port::HTTPS,
        }],
    }
}

async fn provider(fixture: &Fixture) -> Provider {
    Provider::start(fixture.ca(), String::new(), String::new()).await
}

/// What `list` answers for `credential` over the admin socket.
async fn listed(service: &Arc<ServiceContext>, provider: &Provider, credential: &str) -> CredentialStanding {
    let AdminResponse::List {
        credentials: Some(credentials),
    } = ask(service, provider, AdminRequest::List).await.response
    else {
        panic!("expected the credential list");
    };
    let found = credentials.into_iter().find(|listed| listed.name.as_str() == credential);
    found.unwrap_or_else(|| panic!("`list` does not show {credential}"))
}

/// Every file in the state directory with its bytes.
fn state_files(fixture: &Fixture) -> BTreeMap<String, Vec<u8>> {
    let entries = fs::read_dir(fixture.path("state")).unwrap().map(Result::unwrap);
    entries
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| (entry.file_name().into_string().unwrap(), fs::read(entry.path()).unwrap()))
        .collect()
}

fn refresh_token(fixture: &Fixture, credential: &str) -> String {
    match account_record(fixture, credential).material() {
        CredentialMaterial::OAuthAccount(account) => account.refresh_token().expose_secret().to_owned(),
        other => panic!("not an account record: {:?}", other.kind()),
    }
}

/// No audit event says that a change of `credential` was authorized, that it was replaced, or that its grant's
/// revocation was tried.
fn assert_no_change_event(logs: &Captured, credential: &str) {
    [
        "credential.change-authorized",
        "credential.replaced",
        "credential.revoked",
        "credential.revoke-failed",
    ]
    .iter()
    .for_each(|event| assert!(events_for(logs, event, credential).is_empty(), "{event}: {}", logs.text()));
}

/// Checks that `replace` of the account record `credential`, whose standing is `standing` and refresh token `token`, as a
/// `kind` is refused before any notice or prompt and changes nothing. It is asked twice: the second would be `busy` if
/// the first kept the service-wide lock.
async fn assert_refused(
    fixture: &Fixture,
    service: &Arc<ServiceContext>,
    (credential, standing, token): (&str, Standing, &str),
    kind: CredentialKind,
) {
    let (logs, provider) = (captured_logs(), provider(fixture).await);
    let (record_id, files) = (account_record(fixture, credential).id(), state_files(fixture));
    let shown = listed(service, &provider, credential).await;
    assert_eq!(shown.standing, standing);

    for _ in 0..2 {
        let exchanged = ask(service, &provider, replace_request(credential, kind)).await;

        assert_eq!(error_code(&exchanged.response), ErrorCode::CredentialInvalid, "{exchanged:?}");
        let AdminResponse::Error { message, .. } = &exchanged.response else {
            unreachable!()
        };
        assert_eq!(
            message,
            "`replace` does not change an OAuth account record: `login` replaces it, and `rm` removes it"
        );
        assert_eq!((exchanged.notices.as_str(), exchanged.prompts.len()), ("", 0));
    }

    assert_eq!(account_record(fixture, credential).id(), record_id);
    assert_eq!(refresh_token(fixture, credential), token);
    assert_eq!(state_files(fixture), files, "a file in the state directory changed");
    assert!(provider.requests().is_empty(), "the provider was asked");
    assert_no_change_event(&logs, credential);
    let still = listed(service, &provider, credential).await;
    assert_eq!(still, shown);
    let summary = still.summary.expect("`list` shows no summary");
    assert_eq!(summary.kind, CredentialKind::OAuthRefresh);
    assert!(matches!(summary.oauth, Some(OAuthSummary::Account(_))), "{summary:?}");
    assert_eq!(service.state().await, ServiceState::Ready);
}

#[tokio::test]
async fn replace_of_a_signed_in_account_as_static_is_refused_before_any_notice() {
    const CREDENTIAL: &str = "gmail_replace_static";
    let fixture = Fixture::new().await;
    let (service, _) = signed_in(&fixture, CREDENTIAL, &[]).await;

    let account = (CREDENTIAL, Standing::Healthy, REFRESH_TOKEN);
    assert_refused(&fixture, &service, account, CredentialKind::Static).await;
}

#[tokio::test]
async fn replace_of_a_signed_in_account_as_basic_is_refused_before_any_notice() {
    const CREDENTIAL: &str = "gmail_replace_basic";
    let fixture = Fixture::new().await;
    let (service, _) = signed_in(&fixture, CREDENTIAL, &[]).await;

    let account = (CREDENTIAL, Standing::Healthy, REFRESH_TOKEN);
    assert_refused(&fixture, &service, account, CredentialKind::Basic).await;
}

#[tokio::test]
async fn replace_of_an_account_that_needs_login_is_refused_before_any_notice() {
    const CREDENTIAL: &str = "gmail_replace_needs_login";
    let fixture = Fixture::new().await;
    seed_needs_login(&fixture, CREDENTIAL);
    let service = fixture.ready().await;

    let account = (CREDENTIAL, Standing::NeedsLogin(NeedsLoginCause::Uncertain), "seeded-refresh");
    assert_refused(&fixture, &service, account, CredentialKind::Static).await;
}

#[tokio::test]
async fn replace_of_an_unusable_account_is_refused_before_any_notice() {
    const CREDENTIAL: &str = "gmail_replace_unusable";
    let fixture = Fixture::new().await;
    let (service, client) = signed_in(&fixture, CREDENTIAL, &[]).await;
    fs::remove_file(fixture.record_file(&client).unwrap()).unwrap();
    assert_eq!(service.reload().await, Ok(ServiceState::Ready));

    let account = (CREDENTIAL, Standing::Unusable(UnusableCause::ClientDamaged), REFRESH_TOKEN);
    assert_refused(&fixture, &service, account, CredentialKind::Static).await;
}

#[tokio::test]
async fn replace_repairs_a_damaged_account_record() {
    const CREDENTIAL: &str = "gmail_replace_damaged";
    let fixture = Fixture::new().await;
    let (service, _) = signed_in(&fixture, CREDENTIAL, &[]).await;
    let provider = provider(&fixture).await;
    let damaged = account_record(&fixture, CREDENTIAL).id();
    fs::remove_file(fixture.record_file(&damaged).unwrap()).unwrap();
    assert_eq!(service.reload().await, Ok(ServiceState::Ready));
    assert_eq!(
        listed(&service, &provider, CREDENTIAL).await.standing,
        Standing::Damaged(RecordDamage::Missing)
    );

    let exchanged = ask(&service, &provider, replace_request(CREDENTIAL, CredentialKind::Static)).await;

    assert!(matches!(exchanged.response, AdminResponse::Replace { .. }), "{exchanged:?}");
    let repaired = listed(&service, &provider, CREDENTIAL).await;
    assert_eq!(repaired.standing, Standing::Healthy);
    assert_eq!(repaired.summary.unwrap().kind, CredentialKind::Static);
    assert_ne!(account_record(&fixture, CREDENTIAL).id(), damaged);
    assert!(provider.requests().is_empty(), "the provider was asked");
    assert_eq!(service.state().await, ServiceState::Ready);
}

#[tokio::test]
async fn replace_changes_a_client_record_no_account_record_names() {
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let client = enroll(&service, "unused_client", ProviderDefinition::shipped("google").unwrap()).await;
    let provider = provider(&fixture).await;

    let exchanged = ask(&service, &provider, replace_request("unused_client", CredentialKind::Static)).await;

    let AdminResponse::Replace { record_id } = exchanged.response else {
        panic!("expected success, got {:?}", exchanged.response);
    };
    assert_ne!(record_id, client);
    let replaced = record_named(&fixture, "unused_client").unwrap();
    assert_eq!((replaced.id(), replaced.kind()), (record_id, CredentialKind::Static));
    assert_eq!(service.state().await, ServiceState::Ready);
}
