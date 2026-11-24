// SPDX-License-Identifier: MPL-2.0
//! A provider definition's endpoints and its loopback redirect
//! ([oauth.md § Provider definitions](../../../../design/oauth.md#provider-definitions)).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize, Serializer};
use thiserror::Error;
use url::Url;

use crate::host::Host;
use crate::port::Port;
use crate::upstream::{UpstreamUrl, UpstreamUrlError};

/// The redirect a definition gets when it names none: the port both shipped definitions register.
const DEFAULT_REDIRECT_PORT: u16 = 42213;

/// An endpoint the service sends provider requests to, or the browser visits: an HTTPS URL with no user info, query or
/// fragment.
///
/// It follows the rules of a route's [`UpstreamUrl`], so the one canonical form is checked the same way, except that
/// a trailing slash after a non-empty path is kept: a provider may route `/token/` and `/token` differently.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct ProviderEndpoint {
    url: Url,
    host: Host,
    port: Port,
}

/// Why an endpoint was refused. The message names the rule, never the URL.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("an endpoint follows the rules for a route's upstream URL: {0}")]
pub struct ProviderEndpointError(#[from] UpstreamUrlError);

impl ProviderEndpoint {
    /// The endpoint as a URL, in its canonical form.
    pub fn as_url(&self) -> &Url {
        &self.url
    }

    /// The host and port the endpoint's requests go to.
    pub fn origin(&self) -> (Host, Port) {
        (self.host.clone(), self.port)
    }
}

impl FromStr for ProviderEndpoint {
    type Err = ProviderEndpointError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let upstream: UpstreamUrl = raw.parse()?;
        let slash = match raw.ends_with('/') && !upstream.base_segments().is_empty() {
            true => "/",
            false => "",
        };
        let canonical = format!("{upstream}{slash}");
        let url = Url::parse(&canonical)
            .ok()
            .filter(|url| url.as_str() == canonical)
            .ok_or(UpstreamUrlError::Reinterpreted)?;
        Ok(Self {
            url,
            host: upstream.host().clone(),
            port: upstream.port(),
        })
    }
}

impl TryFrom<String> for ProviderEndpoint {
    type Error = ProviderEndpointError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        raw.parse()
    }
}

impl fmt::Display for ProviderEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.url.as_str())
    }
}

impl Serialize for ProviderEndpoint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.url.as_str())
    }
}

/// The loopback address the provider sends the browser back to, exactly `http://127.0.0.1:<port>/`.
///
/// Nothing listens there and the owner pastes the address back, so a name that DNS could resolve elsewhere, or a path or
/// query, would only add places for a code to leak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Redirect(Port);

/// Why a redirect was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("redirect must be exactly http://127.0.0.1:<port>/, with a port from 1 to 65535 and nothing else")]
pub struct RedirectError;

impl Redirect {
    /// The port on the loopback address.
    pub fn port(self) -> Port {
        self.0
    }
}

impl Default for Redirect {
    /// `http://127.0.0.1:42213/`.
    fn default() -> Self {
        Self(Port::try_from(DEFAULT_REDIRECT_PORT).unwrap_or(Port::HTTPS))
    }
}

/// Matching the whole text leaves no room for user info, another host, a path, a query or a fragment.
impl FromStr for Redirect {
    type Err = RedirectError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        raw.strip_prefix("http://127.0.0.1:")
            .and_then(|rest| rest.strip_suffix('/'))
            .and_then(|port| port.parse().ok())
            .map(Self)
            .ok_or(RedirectError)
    }
}

impl TryFrom<String> for Redirect {
    type Error = RedirectError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        raw.parse()
    }
}

impl fmt::Display for Redirect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "http://127.0.0.1:{}/", self.0)
    }
}

impl Serialize for Redirect {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(raw: &str) -> Result<ProviderEndpoint, UpstreamUrlError> {
        raw.parse::<ProviderEndpoint>().map_err(|ProviderEndpointError(e)| e)
    }

    #[test]
    fn an_endpoint_keeps_its_path_and_trailing_slash() {
        let token = endpoint("https://OAuth2.googleapis.com/token").unwrap();
        assert_eq!(token.to_string(), "https://oauth2.googleapis.com/token");
        assert_eq!(token.origin(), ("oauth2.googleapis.com".parse().unwrap(), Port::HTTPS));
        assert_eq!(endpoint("https://h.example/a/").unwrap().to_string(), "https://h.example/a/");
        assert_eq!(endpoint("https://h.example").unwrap().to_string(), "https://h.example/");
        assert_eq!(endpoint("https://h.example:8443/t").unwrap().origin().1.get(), 8443);
    }

    #[test]
    fn an_endpoint_that_is_not_plain_https_is_refused() {
        assert_eq!(endpoint("http://h.example/token"), Err(UpstreamUrlError::NotHttps));
        assert_eq!(endpoint("https://user@h.example/token"), Err(UpstreamUrlError::UserInfo));
        assert_eq!(endpoint("https://h.example/token?x=1"), Err(UpstreamUrlError::Query));
        assert_eq!(endpoint("https://h.example/token#x"), Err(UpstreamUrlError::Fragment));
    }

    #[test]
    fn the_default_redirect_is_port_42213() {
        assert_eq!(Redirect::default().to_string(), "http://127.0.0.1:42213/");
        assert_eq!("http://127.0.0.1:42213/".parse(), Ok(Redirect::default()));
        assert_eq!("http://127.0.0.1:1/".parse::<Redirect>().map(|r| r.port().get()), Ok(1));
        assert_eq!("http://127.0.0.1:65535/".parse::<Redirect>().map(|r| r.port().get()), Ok(65535));
    }

    #[test]
    fn every_other_redirect_is_refused() {
        [
            "https://127.0.0.1:42213/",
            "http://localhost:42213/",
            "http://[::1]:42213/",
            "http://127.0.0.2:42213/",
            "http://127.0.0.1/",
            "http://127.0.0.1:0/",
            "http://127.0.0.1:65536/",
            "http://127.0.0.1:042213/",
            "http://127.0.0.1:42213",
            "http://127.0.0.1:42213/cb",
            "http://127.0.0.1:42213/?x=1",
            "http://127.0.0.1:42213/#x",
            "http://u@127.0.0.1:42213/",
            "HTTP://127.0.0.1:42213/",
        ]
        .into_iter()
        .for_each(|raw| assert_eq!(raw.parse::<Redirect>(), Err(RedirectError), "{raw}"));
    }
}
