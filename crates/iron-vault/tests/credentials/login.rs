// SPDX-License-Identifier: MPL-2.0
//! `login` over a real admin socket against a running service context, before the service side of paste-back login
//! exists (design/oauth.md § Login): the service answers `not-implemented` before any notice or prompt.

#![cfg(target_os = "linux")]

use crate::common;

use common::approval_harness::{Fixture, converse, error_code, send, serve_admin};
use iron_vault::admin::protocol::{AdminRequest, ErrorCode, Frame, RequestedOrigin};
use iron_vault_policy::Port;

#[tokio::test]
async fn login_answers_not_implemented_before_any_notice_or_prompt() {
    let fixture = Fixture::new().await;
    let service = fixture.ready().await;
    let (path, stop) = serve_admin(&service);
    let request = AdminRequest::Login {
        name: "gmail".to_owned(),
        client: "google_client".to_owned(),
        scopes: vec!["email".to_owned()],
        origins: vec![RequestedOrigin {
            host: "gmail.googleapis.com".to_owned(),
            port: Port::HTTPS,
        }],
        account: "naomi@example.com".to_owned(),
    };
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    send(&mut stream, &Frame::Request(request)).await;

    let answered = converse(&mut stream, &[]).await;

    assert_eq!(error_code(&answered.response), ErrorCode::NotImplemented);
    assert!(answered.prompts.is_empty(), "{answered:?}");
    assert!(answered.notices.is_empty(), "{answered:?}");
    let _ = stop.send(());
}
