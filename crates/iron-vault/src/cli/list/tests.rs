// SPDX-License-Identifier: MPL-2.0
use iron_vault::standing::{NeedsLoginCause, Standing, UnusableCause};
use iron_vault_policy::{CredentialKind, Rotation};
use iron_vault_store::RecordDamage;

use super::*;

fn healthy(name: &str, kind: CredentialKind, origins: &[(&str, u16)]) -> CredentialStanding {
    CredentialStanding {
        name: name.parse().unwrap(),
        standing: Standing::Healthy,
        unavailable_routes: Vec::new(),
        summary: Some(RecordSummary {
            kind,
            origins: origins
                .iter()
                .map(|(host, port)| (host.parse().unwrap(), (*port).try_into().unwrap()))
                .collect(),
            oauth: match kind {
                CredentialKind::OAuthClient => Some(OAuthSummary::Client(ClientSummary {
                    token_host: "oauth2.googleapis.com".parse().unwrap(),
                    rotation: Rotation::Never,
                })),
                CredentialKind::OAuthRefresh => Some(OAuthSummary::Account(AccountSummary {
                    client: Some("google".parse().unwrap()),
                    display_name: "alice@example.com".to_owned(),
                    issuer: "https://accounts.google.com".to_owned(),
                    scopes: ["email", "openid"].map(|scope| scope.to_owned().try_into().unwrap()).to_vec(),
                })),
                _ => None,
            },
        }),
    }
}

fn account(standing: Standing) -> CredentialStanding {
    let mut gmail = healthy("gmail", CredentialKind::OAuthRefresh, &[("gmail.googleapis.com", 443)]);
    gmail.standing = standing;
    gmail
}

fn account_summary(credential: &mut CredentialStanding) -> &mut AccountSummary {
    match credential.summary.as_mut().and_then(|summary| summary.oauth.as_mut()) {
        Some(OAuthSummary::Account(account)) => account,
        other => panic!("expected an account summary, got {other:?}"),
    }
}

const GMAIL_KIND: &str = "oauth_refresh (client google, account \"alice@example.com\", issuer \"https://accounts.google.com\", scopes \
                          email openid)";

fn damaged(name: &str) -> CredentialStanding {
    CredentialStanding {
        name: name.parse().unwrap(),
        standing: Standing::Damaged(RecordDamage::Missing),
        unavailable_routes: Vec::new(),
        summary: None,
    }
}

#[test]
fn each_credential_is_one_line_of_name_kind_origins_and_standing() {
    let credentials = [
        damaged("brave_key"),
        healthy("fx_key", CredentialKind::Static, &[("api.fx.example", 443), ("[::1]", 8443)]),
        healthy("web", CredentialKind::Basic, &[("web.example", 443)]),
    ];

    assert_eq!(
        render(Some(&credentials)),
        "brave_key  unknown  unknown  damaged (missing)\n\
         fx_key  static  api.fx.example:443,[::1]:8443  healthy\n\
         web  basic  web.example:443  healthy\n"
    );
}

#[test]
fn an_account_record_prints_its_client_verified_account_scopes_and_each_standing() {
    let standings = [
        (Standing::Healthy, "healthy"),
        (Standing::NeedsLogin(NeedsLoginCause::Refused), "needs login (refused)"),
        (Standing::NeedsLogin(NeedsLoginCause::Uncertain), "needs login (uncertain)"),
        (Standing::Unusable(UnusableCause::ClientMissing), "unusable (client missing)"),
        (Standing::Unusable(UnusableCause::ClientDamaged), "unusable (client damaged)"),
        (Standing::Unusable(UnusableCause::NotAClient), "unusable (not a client record)"),
        (
            Standing::Unusable(UnusableCause::OriginOutsideResourceHosts),
            "unusable (origin outside resource hosts)",
        ),
    ];
    standings.into_iter().for_each(|(standing, text)| {
        assert_eq!(
            render(Some(&[account(standing)])),
            format!("gmail  {GMAIL_KIND}  gmail.googleapis.com:443  {text}\n")
        );
    });
}

#[test]
fn a_damaged_account_record_prints_its_kind_and_origins_as_unknown() {
    let mut gmail = damaged("gmail");
    gmail.standing = Standing::Damaged(RecordDamage::Substituted);
    assert_eq!(render(Some(&[gmail])), "gmail  unknown  unknown  damaged (substituted)\n");
}

#[test]
fn an_account_without_scopes_or_a_known_client_says_so() {
    let mut gmail = account(Standing::Healthy);
    let summary = account_summary(&mut gmail);
    summary.client = None;
    summary.scopes.clear();
    assert_eq!(
        render(Some(&[gmail])),
        "gmail  oauth_refresh (client unknown, account \"alice@example.com\", issuer \"https://accounts.google.com\", scopes \
         none)  gmail.googleapis.com:443  healthy\n"
    );
}

#[test]
fn a_hostile_display_name_or_issuer_cannot_forge_a_field_or_a_line() {
    let mut gmail = account(Standing::Healthy);
    let summary = account_summary(&mut gmail);
    summary.display_name = "eve\", issuer \"https://accounts.google.com".to_owned();
    summary.issuer = "x\u{202e}y\\".to_owned();
    let text = render(Some(&[gmail]));
    assert_eq!(text.lines().count(), 1);
    assert!(
        text.contains(r#"account "eve\", issuer \"https://accounts.google.com", issuer "x\u{202e}y\\", scopes"#),
        "{text}"
    );
}

#[test]
fn an_oauth_client_names_its_token_host_and_rotation_beside_its_kind() {
    let never = healthy("google", CredentialKind::OAuthClient, &[("oauth2.googleapis.com", 443)]);
    let mut always = healthy("acme", CredentialKind::OAuthClient, &[("oauth2.googleapis.com", 443)]);
    if let Some(OAuthSummary::Client(client)) = always.summary.as_mut().and_then(|summary| summary.oauth.as_mut()) {
        client.rotation = Rotation::Always;
    }
    assert_eq!(
        render(Some(&[always, never])),
        "acme  oauth_client (token oauth2.googleapis.com, rotation always)  oauth2.googleapis.com:443  healthy\n\
         google  oauth_client (token oauth2.googleapis.com, rotation never)  oauth2.googleapis.com:443  healthy\n"
    );
}

#[test]
fn an_open_vault_without_credentials_prints_nothing() {
    assert_eq!(render(Some(&[])), "");
}

#[test]
fn a_locked_vault_prints_the_credentials_as_unknown() {
    assert_eq!(render(None), "credentials: unknown while the vault is locked\n");
}

#[test]
fn the_same_list_prints_the_same_bytes() {
    let credentials = [healthy("fx_key", CredentialKind::Static, &[("api.fx.example", 443)])];
    assert_eq!(render(Some(&credentials)), render(Some(&credentials)));
}
