// SPDX-License-Identifier: MPL-2.0
//! `add --kind oauth-client` end to end over a real admin socket (oauth.md § Client enrollment): the definition is read
//! before any prompt, the owner sees what the record will seal, the client ID and secret are prompted for, and the record
//! seals the definition with its endpoints as the permitted origins. A client record fills no route slot, so a config
//! naming it as a route's credential does not activate.

use iron_vault_policy::ProviderDefinition;

use super::*;

const CLIENT_ID: &str = "CLIENT-ID-1f0a.apps.example";
const CLIENT_SECRET: &str = "CLIENT-SECRET-9c27e4";

/// A definition the owner wrote, whose endpoints are the mock upstream's origin, so a route to it fails on its kind alone.
fn acme_definition(fixture: &Fixture) -> String {
    let port = fixture.upstream.port();
    format!(
        r#"authorize = "https://localhost:{port}/authorize"
token = "https://localhost:{port}/token"
scopes = "none"
account = {{ style = "userinfo", url = "https://localhost:{port}/user", subject = "id", display = "login" }}
rotation = "always"
client_auth = "client_secret_post"
revoke = {{ style = "none" }}
resource_hosts = ["api.acme.example"]
"#
    )
}

fn enroll(name: &str, definition: &str) -> AdminRequest {
    AdminRequest::AddOAuthClient {
        name: name.to_owned(),
        definition: definition.to_owned(),
    }
}

/// What one enrollment showed the owner: the notices' text, the prompts, and how it ended.
struct Enrolled {
    notices: String,
    exchanged: Exchanged,
}

/// Sends `request`, collecting the notices, and answers the prompts in turn with `answers`.
async fn exchange_with_notices(service: &Arc<ServiceContext>, request: AdminRequest, answers: &[&str]) -> Enrolled {
    let (path, stop) = serve_admin(service);
    let mut stream = UnixStream::connect(path).await.unwrap();
    send(&mut stream, &Frame::Request(request)).await;
    let (mut notices, mut prompts, mut answers) = (String::new(), Vec::new(), answers.iter());
    let response = loop {
        match read_frame(&mut stream).await {
            Frame::Response(response) => break response,
            Frame::Notice(notice) => notices.push_str(&notice.text),
            Frame::Prompt(prompt) => {
                prompts.push(prompt);
                let answer = answers.next().expect("a prompt beyond the answers given");
                let input = OwnerInput::new(Zeroizing::new(answer.as_bytes().to_vec()));
                send(&mut stream, &Frame::OwnerInput(input)).await;
            }
            other => panic!("unexpected frame {other:?}"),
        }
    };
    let _ = stop.send(());
    Enrolled {
        notices,
        exchanged: Exchanged { prompts, response },
    }
}

/// The client ID prompt, echoed, then the client secret prompt, not echoed.
fn client_prompts(name: &str) -> Vec<Prompt> {
    let client_id = Prompt {
        label: format!("Client ID for {name}"),
        secret: false,
        switchable: false,
    };
    vec![client_id, secret_prompt(&format!("Client secret for {name}"))]
}

/// Checks that the record `record_id` seals `definition` with the typed client ID and secret, and that its origins are
/// the definition's endpoints.
fn assert_sealed(fixture: &Fixture, record_id: &RecordId, definition: &str) {
    let record = fixture.record(record_id);
    let expected = ProviderDefinition::from_toml(definition).unwrap();
    assert_eq!(record.kind(), CredentialKind::OAuthClient);
    assert_eq!(record.origins().as_set(), &expected.endpoint_origins());
    match record.material() {
        CredentialMaterial::OAuthClient(client) => {
            assert_eq!(
                (client.client_id(), client.client_secret().expose_secret()),
                (CLIENT_ID, CLIENT_SECRET)
            );
            assert_eq!(client.provider(), &expected);
        }
        other => panic!("expected an OAuth client, got {other:?}"),
    }
}

fn assert_no_client_secret(logs: &Captured) {
    let text = logs.text();
    assert!(!text.contains(CLIENT_SECRET), "the client secret reached the log:\n{text}");
}

#[tokio::test]
async fn a_shipped_definition_is_shown_then_sealed_with_the_typed_client_and_its_endpoints_as_origins() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let google = ProviderDefinition::shipped("google").unwrap();

    let enrolled = exchange_with_notices(&service, enroll("shipped_google", google), &[CLIENT_ID, CLIENT_SECRET]).await;

    let record_id = added(&enrolled.exchanged.response);
    assert_eq!(enrolled.exchanged.prompts, client_prompts("shipped_google"));
    assert_sealed(&fixture, &record_id, google);
    let notices = &enrolled.notices;
    [
        "OAuth client shipped_google will seal this provider definition:",
        "  token = \"https://oauth2.googleapis.com/token\"",
        "  resource_hosts = [\"gmail.googleapis.com\", \"www.googleapis.com\"]",
        "Its permitted origins, the only ones the record can reach: accounts.google.com:443, oauth2.googleapis.com:443",
    ]
    .iter()
    .for_each(|line| assert!(notices.contains(line), "missing {line:?} in:\n{notices}"));
    assert!(!notices.contains(CLIENT_SECRET) && !notices.contains(CLIENT_ID), "{notices}");

    // The captured log is shared by every test of this binary, so only this test's name counts.
    let of_this_client = |event: &str| {
        let events = logs.events(event).into_iter();
        events.filter(|record| record["credential"] == "shipped_google").collect::<Vec<_>>()
    };
    let enrolled_events = of_this_client("credential.oauth-client-added");
    let [event] = enrolled_events.as_slice() else {
        panic!("expected one enrollment event: {}", logs.text());
    };
    assert_eq!(event["token_host"], "oauth2.googleapis.com");
    assert_audit_record(event, "INFO", &["credential", "token_host"]);
    assert!(of_this_client("credential.added").is_empty(), "{}", logs.text());
    assert_no_client_secret(&logs);
    assert_no_secret(&logs);
}

#[tokio::test]
async fn an_owner_written_definition_is_sealed_and_listed_with_its_token_host() {
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let definition = acme_definition(&fixture);

    let exchanged = exchange(&service, enroll("acme_client", &definition), &[CLIENT_ID, CLIENT_SECRET]).await;

    let record_id = added(&exchanged.response);
    assert_sealed(&fixture, &record_id, &definition);
    assert_eq!(fixture.record(&record_id).origins(), &fixture.origins());
    let listed = service.list().await.unwrap();
    let entry = listed.iter().find(|credential| credential.name.as_str() == "acme_client").unwrap();
    let summary = entry.summary.as_ref().unwrap();
    assert_eq!(summary.kind, CredentialKind::OAuthClient);
    assert_eq!(summary.token_host().map(ToString::to_string).as_deref(), Some("localhost"));
}

#[tokio::test]
async fn an_invalid_definition_is_refused_before_any_prompt_naming_the_field() {
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let manifest = fixture.manifest_bytes();
    let without_token = ProviderDefinition::shipped("google")
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("token"))
        .collect::<Vec<_>>()
        .join("\n");
    let public_suffix = acme_definition(&fixture).replace("api.acme.example", "co.uk");
    let unknown_field = format!("{}token_lifetime = 3600\n", acme_definition(&fixture));
    let http_endpoint = acme_definition(&fixture).replace("token = \"https://", "token = \"http://");

    let cases = [
        (without_token, "token"),
        (public_suffix, "co.uk names a public suffix"),
        (unknown_field, "unknown field `token_lifetime`"),
        (http_endpoint, "must start with \"https://\""),
    ];
    for (definition, rule) in cases {
        let refused = exchange(&service, enroll("acme_client", &definition), &[]).await;
        let (code, message) = error_of(&refused.response);
        assert_eq!((code, refused.prompts.len()), (ErrorCode::CredentialInvalid, 0), "{message}");
        assert!(
            message.starts_with("invalid provider definition") && message.contains(rule),
            "{message}"
        );
    }
    let bad_name = exchange(&service, enroll("Q-client", ProviderDefinition::shipped("google").unwrap()), &[]).await;
    assert_eq!(
        (error_of(&bad_name.response).0, bad_name.prompts.len()),
        (ErrorCode::CredentialInvalid, 0)
    );
    assert_eq!(fixture.manifest_bytes(), manifest);
}

#[tokio::test]
async fn an_empty_client_id_or_secret_is_refused_naming_the_field_and_writes_nothing() {
    let logs = captured_logs();
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let manifest = fixture.manifest_bytes();
    let google = ProviderDefinition::shipped("google").unwrap();

    let no_id = exchange(&service, enroll("google_client", google), &["", CLIENT_SECRET]).await;
    let no_secret = exchange(&service, enroll("google_client", google), &[CLIENT_ID, ""]).await;

    let (id_code, id_message) = error_of(&no_id.response);
    let (secret_code, secret_message) = error_of(&no_secret.response);
    assert_eq!((id_code, secret_code), (ErrorCode::CredentialInvalid, ErrorCode::CredentialInvalid));
    assert!(id_message.contains("client ID is empty"), "{id_message}");
    assert!(secret_message.contains("client secret is empty"), "{secret_message}");
    assert!(
        !id_message.contains(CLIENT_SECRET) && !secret_message.contains(CLIENT_ID),
        "{id_message} {secret_message}"
    );
    assert_eq!(fixture.manifest_bytes(), manifest);
    assert_no_client_secret(&logs);
}

#[tokio::test]
async fn a_config_naming_the_client_record_as_a_route_credential_does_not_activate() {
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    added(
        &exchange(
            &service,
            enroll("acme_client", &acme_definition(&fixture)),
            &[CLIENT_ID, CLIENT_SECRET],
        )
        .await
        .response,
    );

    let config = fixture.config(&[("fx", "fx_key"), ("acme", "acme_client")]).into_bytes();
    let request = AdminRequest::ConfigApprove(ProposedConfig::new(config).unwrap());
    let refused = exchange(&service, request, &["yes", APPROVAL_PASSPHRASE]).await;

    let (_, message) = error_of(&refused.response);
    assert!(message.contains("an OAuth client record fills no slot"), "{message}");
    assert_eq!(service.state().await, ServiceState::Ready);
    assert_eq!(get(&fixture, "acme").await.status, 404);
}
