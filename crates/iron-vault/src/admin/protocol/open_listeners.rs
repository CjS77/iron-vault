// SPDX-License-Identifier: MPL-2.0
//! The open listeners in the status report and their field encoding
//! ([admin protocol: status](../../../../../design/admin-protocol.md#status), tag 20).
//!
//! The value is one entry after another, in strictly ascending name order:
//!
//! ```text
//! size  part
//! 1     name length n, 1 to 64
//! n     name
//! 1     kind: 01 TCP without TLS, 02 TCP with TLS, 03 Unix socket
//! 1     bound endpoint length e, 0 (unknown) to 108
//! e     bound endpoint: a socket address for kinds 01 and 02, an absolute path for kind 03
//! ```

use std::fmt::Display;
use std::net::SocketAddr;
use std::str::FromStr;

use super::FrameError;
use super::status::{put_name, take_in, take_name_in};
use crate::open_listener_entry::{BoundEndpoint, OpenListenerEntry};

pub(super) const TAG_OPEN_LISTENERS: u16 = 20;

/// The most entries a decoder accepts: more than a config of
/// [`MAX_CONFIG_LEN`](iron_vault_store::MAX_CONFIG_LEN) bytes can name.
const MAX_OPEN_LISTENERS: usize = 4096;
/// The longest bound endpoint, in bytes: the size of Linux's `sun_path`, which also fits every socket address.
const MAX_ENDPOINT_LEN: usize = 108;

const KIND_HTTP: u8 = 1;
const KIND_HTTPS: u8 = 2;
const KIND_UNIX: u8 = 3;

/// Encodes the value of tag 20.
pub(super) fn encode(listeners: &[OpenListenerEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    listeners.iter().for_each(|listener| {
        put_name(&mut out, listener.name.as_str());
        let (kind, endpoint) = match &listener.endpoint {
            BoundEndpoint::Tcp { address, tls } => (if *tls { KIND_HTTPS } else { KIND_HTTP }, text(address.as_ref())),
            BoundEndpoint::UnixSocket(path) => (KIND_UNIX, text(path.as_ref())),
        };
        out.push(kind);
        put_name(&mut out, &endpoint);
    });
    out
}

/// The bound endpoint's text, empty when it is unknown. No socket reports one over [`MAX_ENDPOINT_LEN`], and the decoder
/// would refuse the whole report for one, so it counts as unknown.
fn text(endpoint: Option<&impl Display>) -> String {
    endpoint
        .map(ToString::to_string)
        .filter(|text| text.len() <= MAX_ENDPOINT_LEN)
        .unwrap_or_default()
}

/// Reads the value of tag 20.
pub(super) fn decode(mut rest: &[u8]) -> Result<Vec<OpenListenerEntry>, FrameError> {
    let listeners = std::iter::from_fn(|| (!rest.is_empty()).then(|| take_listener(&mut rest)))
        .take(MAX_OPEN_LISTENERS + 1)
        .collect::<Result<Vec<_>, _>>()?;
    let ascending = listeners.windows(2).all(|pair| pair[0].name < pair[1].name);
    (ascending && listeners.len() <= MAX_OPEN_LISTENERS)
        .then_some(listeners)
        .ok_or_else(invalid)
}

fn take_listener(rest: &mut &[u8]) -> Result<OpenListenerEntry, FrameError> {
    let name = take_name_in(TAG_OPEN_LISTENERS, rest)?;
    let kind = take_in(TAG_OPEN_LISTENERS, rest, 1)?[0];
    let len = usize::from(take_in(TAG_OPEN_LISTENERS, rest, 1)?[0]);
    let text = take_in(TAG_OPEN_LISTENERS, rest, len)?;
    let endpoint = match kind {
        KIND_HTTP | KIND_HTTPS => BoundEndpoint::Tcp {
            address: read_address(text)?,
            tls: kind == KIND_HTTPS,
        },
        KIND_UNIX => BoundEndpoint::UnixSocket(read(text)?),
        _ => return Err(invalid()),
    };
    Ok(OpenListenerEntry { name, endpoint })
}

/// Reads a socket address. A bound socket always has a port, so port 0 is refused.
fn read_address(text: &[u8]) -> Result<Option<SocketAddr>, FrameError> {
    match read::<SocketAddr>(text)? {
        Some(address) if address.port() == 0 => Err(invalid()),
        address => Ok(address),
    }
}

/// Reads a bound endpoint: `None` when empty, or a value that prints as exactly `text`.
fn read<T: FromStr + Display>(text: &[u8]) -> Result<Option<T>, FrameError> {
    match text {
        [] => Ok(None),
        _ if text.len() > MAX_ENDPOINT_LEN => Err(invalid()),
        _ => std::str::from_utf8(text)
            .ok()
            .and_then(|text| text.parse::<T>().ok().filter(|value| value.to_string() == text))
            .map(Some)
            .ok_or_else(invalid),
    }
}

fn invalid() -> FrameError {
    FrameError::InvalidValue(TAG_OPEN_LISTENERS)
}

#[cfg(test)]
mod tests;
