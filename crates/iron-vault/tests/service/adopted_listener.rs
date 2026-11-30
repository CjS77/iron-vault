// SPDX-License-Identifier: MPL-2.0
//! A protected install's TCP listener on a socket systemd passed, through approvals that change only its token header or
//! its TLS files (glossary: *Listener rebuild*): it keeps serving, under the new settings only, and no connection opened
//! under the old ones stays open.

use crate::common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::WAIT;
use common::approval_harness::{APPROVAL_PASSPHRASE, Fixture, approve_request, converse, send, spawn_owner_admin};
use common::proxy_harness::{CallerRequest, Response, TOKEN_BYTES, TOKEN_HEADER, Via, token_hash, token_of};
use common::tls_dir::TlsDir;
use iron_vault::admin::protocol::AdminResponse;
use iron_vault::service_context::ServiceContext;
use iron_vault::socket_activation::{AdoptedSocket, PassedSockets};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::TlsConnector;

/// How soon a connection the service closed is seen to end. An approval answers only once they are closed, so this is far
/// below the handshake timeout, which would close a stalled handshake anyway.
const PROMPTLY: Duration = Duration::from_secs(2);

/// A protected service whose approved config does not name `wide` yet, and the address of the socket systemd passed for it.
async fn protected() -> (Fixture, Arc<ServiceContext>, SocketAddr) {
    let fixture = Fixture::new().await;
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let passed = PassedSockets::from(BTreeMap::from([("wide".parse().unwrap(), AdoptedSocket::Tcp(socket))]));
    let service = fixture.ready_protected(passed).await;
    (fixture, service, address)
}

/// Approves the fixture's config with the listener `wide` on `address` with the lines `extra`, and checks that every
/// listener is open.
async fn approve_wide(fixture: &Fixture, service: &Arc<ServiceContext>, address: SocketAddr, extra: &str) {
    let config = format!(
        "{}\n[listeners.wide]\naddress = \"{address}\"\n{extra}\n\n\
         [callers.wide-caller]\nlistener = \"wide\"\ntoken_hash = \"{hash}\"\nroutes = [\"fx\"]\n",
        fixture.config("fx"),
        hash = token_hash(TOKEN_BYTES),
    );
    let (path, stop, task) = spawn_owner_admin(service);
    let mut stream = UnixStream::connect(path).await.unwrap();
    send(&mut stream, &approve_request(&config)).await;
    let approved = converse(&mut stream, &["yes", APPROVAL_PASSPHRASE]).await;
    let _ = stop.send(());
    task.await.unwrap();
    assert!(matches!(approved.response, AdminResponse::ConfigApprove(_)), "{approved:?}");
    assert_eq!(service.status().await.listener_failures, []);
}

fn tls_lines(tls: &TlsDir) -> String {
    let (certificate, key) = (tls.path("server.crt"), tls.path("server.key"));
    format!("tls_certificate = \"{}\"\ntls_key = \"{}\"", certificate.display(), key.display())
}

/// A TLS client config that trusts only `tls`'s self-signed certificate.
fn trusting(tls: &TlsDir) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(tls.path("server.crt")).unwrap()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

fn localhost() -> ServerName<'static> {
    ServerName::try_from("localhost").unwrap()
}

async fn connect(address: SocketAddr) -> TcpStream {
    tokio::time::timeout(WAIT, TcpStream::connect(address)).await.unwrap().unwrap()
}

async fn connect_tls(address: SocketAddr, client: Arc<ClientConfig>) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let stream = connect(address).await;
    tokio::time::timeout(WAIT, TlsConnector::from(client).connect(localhost(), stream))
        .await
        .unwrap()
}

/// A `GET` on the route, with the caller's token in the header named `header`.
fn token_in(header: &str) -> CallerRequest {
    CallerRequest::get("/fx/latest").header(header, &token_of(TOKEN_BYTES))
}

/// Sends `request` on `stream` and reads to the end of the connection.
async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, request: &CallerRequest) -> Response {
    stream.write_all(&request.to_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut raw)).await.unwrap().unwrap();
    Response::parse(&String::from_utf8(raw).unwrap())
}

/// Sends `request` on `stream` without `Connection: close`, reads its whole `200` response, and leaves `stream` open.
async fn served_and_kept_alive(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), request: &CallerRequest) {
    let request = String::from_utf8(request.to_bytes()).unwrap().replace("Connection: close\r\n", "");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = String::new();
    while !raw.ends_with("0\r\n\r\n") {
        let mut buf = [0; 1024];
        let read = tokio::time::timeout(WAIT, stream.read(&mut buf)).await.unwrap().unwrap();
        assert!(read > 0, "the connection closed early: {raw}");
        raw.push_str(std::str::from_utf8(&buf[..read]).unwrap());
    }
    assert_eq!(Response::parse(&raw).status, 200, "{raw}");
}

/// Checks that the service has closed `stream`: it ends or fails, rather than waiting for bytes.
async fn assert_closed(mut stream: impl AsyncRead + Unpin) {
    let mut rest = Vec::new();
    let ended = tokio::time::timeout(PROMPTLY, stream.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "the connection is still open");
}

/// Sends a ClientHello on a new connection and reads the start of the server's answer to it, leaving the handshake
/// unfinished.
async fn half_open_handshake(address: SocketAddr, client: Arc<ClientConfig>) -> TcpStream {
    let mut hello = Vec::new();
    ClientConnection::new(client, localhost()).unwrap().write_tls(&mut hello).unwrap();
    let mut stream = connect(address).await;
    stream.write_all(&hello).await.unwrap();
    let mut answer = [0; 1];
    tokio::time::timeout(WAIT, stream.read_exact(&mut answer)).await.unwrap().unwrap();
    stream
}

#[tokio::test]
async fn a_new_token_header_replaces_the_old_one_and_closes_its_connections() {
    let (fixture, service, address) = protected().await;
    let bearer = CallerRequest::get("/fx/latest").signed(Via::Tcp);
    approve_wide(&fixture, &service, address, "").await;
    let mut old = connect(address).await;
    served_and_kept_alive(&mut old, &bearer).await;

    approve_wide(&fixture, &service, address, &format!("token_header = \"{TOKEN_HEADER}\"")).await;

    assert_closed(old).await;
    assert_eq!(exchange(connect(address).await, &token_in(TOKEN_HEADER)).await.status, 200);
    let served = fixture.upstream().requests().len();
    assert_eq!(exchange(connect(address).await, &bearer).await.status, 401);
    assert_eq!(fixture.upstream().requests().len(), served, "the old header reached the upstream");

    approve_wide(&fixture, &service, address, "token_header = \"X-Second-Token\"").await;

    assert_eq!(exchange(connect(address).await, &token_in("X-Second-Token")).await.status, 200);
    let served = fixture.upstream().requests().len();
    assert_eq!(exchange(connect(address).await, &token_in(TOKEN_HEADER)).await.status, 401);
    assert_eq!(fixture.upstream().requests().len(), served, "the old header reached the upstream");
}

#[tokio::test]
async fn turning_tls_on_and_changing_its_files_closes_every_connection_opened_before() {
    let (fixture, service, address) = protected().await;
    let (first, second) = (TlsDir::new("adopted-1", true, 0o600), TlsDir::new("adopted-2", true, 0o600));
    let bearer = CallerRequest::get("/fx/latest").signed(Via::Tcp);
    approve_wide(&fixture, &service, address, "").await;
    let mut plain = connect(address).await;
    served_and_kept_alive(&mut plain, &bearer).await;

    approve_wide(&fixture, &service, address, &tls_lines(&first)).await;

    assert_closed(plain).await;
    let mut session = connect_tls(address, trusting(&first)).await.unwrap();
    served_and_kept_alive(&mut session, &bearer).await;
    let handshake = half_open_handshake(address, trusting(&first)).await;

    approve_wide(&fixture, &service, address, &tls_lines(&second)).await;

    assert_closed(session).await;
    assert_closed(handshake).await;
    let new = connect_tls(address, trusting(&second)).await.unwrap();
    assert_eq!(exchange(new, &bearer).await.status, 200);
    let refused = connect_tls(address, trusting(&first)).await.unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData, "{refused}");
}
