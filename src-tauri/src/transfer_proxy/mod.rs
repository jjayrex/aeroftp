// SPDX-License-Identifier: GPL-3.0-or-later
//! Outbound storage connections. The CLI may pin a proxy for this process.
//! A saved profile override takes priority over the shared vault setting. An unavailable
//! route is an error, never a request to try the destination directly.

pub(crate) mod profile;
mod socks4_http;
mod tunnel;
pub use profile::Route;
pub(crate) use profile::{key as profile_key, PREFIX as PROFILE_PREFIX};

use crate::credential_store::{off_async_worker, CredentialError, CredentialStore};
use serde::{Deserialize, Serialize};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub(crate) const ACCOUNT: &str = "__sys_transfer_proxy";
const UNAVAILABLE: &str = "Could not read the transfer proxy. Check the vault and proxy settings.";
const LOCKED: &str = "Unlock the vault to use the saved transfer proxy.";
static CLI_PROXY: OnceLock<Arc<Proxy>> = OnceLock::new();

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Socks4,
    Socks4a,
    Socks5,
    Http,
}

impl Kind {
    fn uses_user_id(self) -> bool {
        matches!(self, Self::Socks4 | Self::Socks4a)
    }
}

/// This is the only shape returned to the frontend. A saved password can
/// only be reused for this exact combination of protocol, host, port and user.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Endpoint {
    kind: Kind,
    host: String,
    port: u16,
    username: String,
}

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proxy {
    #[zeroize(skip)]
    endpoint: Endpoint,
    password: String,
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TransferProxy([redacted])")
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn bare_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// Accept a bare DNS name or IP literal only. Canonicalizing before building
/// a CONNECT request also rules out headers, userinfo and port injection.
fn host_name(host: &str) -> io::Result<String> {
    let bad = || invalid("Enter a host name or IP address without a port, path or credentials.");
    if let Ok(ip) = bare_host(host).parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if host.is_empty()
        || host.len() > 1024
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '%')
    {
        return Err(bad());
    }
    let name = url::Host::parse(host).map_err(|_| bad())?.to_string();
    if name.len() > 253
        || name.trim_end_matches('.').split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    {
        return Err(bad());
    }
    Ok(name)
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl Proxy {
    fn validate(mut self) -> io::Result<Self> {
        let endpoint = &mut self.endpoint;
        endpoint.host = host_name(&endpoint.host)?;
        if endpoint.port == 0 {
            return Err(invalid("Proxy port must be between 1 and 65535."));
        }
        let user = &endpoint.username;
        if endpoint.kind.uses_user_id() {
            if !self.password.is_empty() {
                return Err(invalid("SOCKS4 and SOCKS4a accept a user ID only."));
            }
        } else if user.is_empty() != self.password.is_empty() {
            return Err(invalid(
                "Enter both proxy username and password, or leave both empty.",
            ));
        }
        if user.len() > 255 || self.password.len() > 255 || user.chars().any(char::is_control) {
            return Err(invalid("Proxy username and password must each fit in 255 bytes. Check the username for control characters."));
        }
        if endpoint.kind == Kind::Http && user.contains(':') {
            return Err(invalid("HTTP proxy usernames cannot contain a colon."));
        }
        Ok(self)
    }

    pub(crate) fn address(&self) -> (&str, u16) {
        (&self.endpoint.host, self.endpoint.port)
    }

    fn http_proxy(self: &Arc<Self>) -> io::Result<reqwest::Proxy> {
        if self.endpoint.kind.uses_user_id() && !self.endpoint.username.is_empty() {
            return socks4_http::with_user_id(self.clone());
        }
        let scheme = match self.endpoint.kind {
            Kind::Socks4 => "socks4",
            Kind::Socks4a => "socks4a",
            Kind::Socks5 => "socks5h", // resolve the destination at the proxy
            Kind::Http => "http",
        };
        let addr = authority(&self.endpoint.host, self.endpoint.port);
        let mut url = url::Url::parse(&format!("{scheme}://{addr}"))
            .map_err(|_| invalid("Invalid proxy address."))?;
        if !self.endpoint.username.is_empty() {
            // The reqwest matcher percent-decodes userinfo. Encode even
            // literal % sequences and URI delimiters exactly once.
            use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
            let encode =
                |s: &str| Zeroizing::new(utf8_percent_encode(s, NON_ALPHANUMERIC).to_string());
            url.set_username(&encode(&self.endpoint.username))
                .map_err(|_| invalid("Invalid proxy user."))?;
            url.set_password(Some(&encode(&self.password)))
                .map_err(|_| invalid("Invalid proxy password."))?;
        }
        // An address rejected by the underlying HTTP matcher would mean
        // no proxy matched, which is not an acceptable fallback.
        url.as_str()
            .parse::<http::Uri>()
            .map_err(|_| invalid("Invalid proxy URI."))?;
        reqwest::Proxy::all(url).map_err(|_| invalid("Invalid proxy configuration."))
    }
}

fn saved(store: &CredentialStore) -> io::Result<Option<Proxy>> {
    match store.get_internal_secret(ACCOUNT) {
        Ok(value) => serde_json::from_str::<Proxy>(&value)
            .map_err(|_| io::Error::other(UNAVAILABLE))?
            .validate()
            .map(Some),
        Err(CredentialError::NotFound(_)) => Ok(None),
        Err(_) => Err(io::Error::other(UNAVAILABLE)),
    }
}

/// A URL-based CLI transfer may be the first operation requiring a vault.
pub fn needs_unlock() -> io::Result<bool> {
    if CLI_PROXY.get().is_some() || CredentialStore::from_cache().is_some() {
        return Ok(false);
    }
    CredentialStore::has_transfer_proxy().map_err(|_| io::Error::other(UNAVAILABLE))
}

#[cfg(test)]
tokio::task_local! { static TEST_PROXY: Arc<Proxy>; }

pub(crate) fn current() -> io::Result<Option<Arc<Proxy>>> {
    if let Some(proxy) = CLI_PROXY
        .get()
        .cloned()
        .or_else(|| Route::capture().selected())
    {
        return Ok(Some(proxy));
    }
    #[cfg(test)]
    return Ok(TEST_PROXY.try_with(Arc::clone).ok());

    #[cfg(not(test))]
    {
        off_async_worker(|| {
            if let Some(store) = CredentialStore::from_cache() {
                return saved(&store).map(|p| p.map(Arc::new));
            }
            if CredentialStore::has_transfer_proxy().map_err(|_| io::Error::other(UNAVAILABLE))? {
                return Err(io::Error::other(LOCKED));
            }
            Ok(None)
        })
    }
}

/// The command line never takes credentials in a URL.
fn cli_endpoint(address: &str, username: &str) -> io::Result<Endpoint> {
    let bad = || {
        invalid("Use socks4://, socks4a://, socks5:// or http:// with host:port and no credentials or path.")
    };
    let (scheme, addr) = address.split_once("://").ok_or_else(bad)?;
    let kind = match scheme {
        "socks4" => Kind::Socks4,
        "socks4a" => Kind::Socks4a,
        "socks5" | "socks5h" => Kind::Socks5,
        "http" => Kind::Http,
        _ => return Err(bad()),
    };
    let (host, port) = addr.rsplit_once(':').ok_or_else(bad)?;
    if addr.contains('@') || (host.contains(':') && !host.starts_with('[')) {
        return Err(bad());
    }
    Ok(Endpoint {
        kind,
        host: host_name(host)?,
        port: port.parse().ok().filter(|p| *p != 0).ok_or_else(bad)?,
        username: username.to_owned(),
    })
}

fn cli_proxy(
    address: &str,
    username: Option<&str>,
    password: impl FnOnce() -> io::Result<String>,
) -> io::Result<Proxy> {
    let endpoint = cli_endpoint(address, username.unwrap_or_default())?;
    let password = if username.is_some() && !endpoint.kind.uses_user_id() {
        password()?
    } else {
        String::new()
    };
    Proxy { endpoint, password }.validate()
}

pub fn set_cli_proxy(
    address: &str,
    username: Option<&str>,
    password: impl FnOnce() -> io::Result<String>,
) -> io::Result<()> {
    let proxy = cli_proxy(address, username, password)?;
    CLI_PROXY
        .set(Arc::new(proxy))
        .map_err(|_| invalid("Proxy already set."))
}

pub(crate) async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    match current()? {
        Some(proxy) => proxy.connect(host, port).await,
        None => TcpStream::connect((bare_host(host), port)).await,
    }
}

/// Several providers have infallible constructors. Keep a client usable for
/// request construction but refuse every dial if the route could not be read.
fn routed_builder(route: io::Result<Option<Arc<Proxy>>>) -> reqwest::ClientBuilder {
    let mut builder = reqwest::Client::builder();
    if matches!(&route, Ok(Some(p)) if p.endpoint.kind == Kind::Socks4 && p.endpoint.username.is_empty())
    {
        builder = builder.dns_resolver(Arc::new(socks4_http::PreferV4));
    }
    match route.and_then(|proxy| proxy.map(|p| p.http_proxy()).transpose()) {
        Ok(Some(proxy)) => builder.proxy(proxy),
        Ok(None) => builder, // preserve existing system HTTP proxy behavior
        Err(error) => {
            let message = error.to_string();
            builder
                .no_proxy()
                .connector_layer(tower::filter::FilterLayer::new(move |_| {
                    Err(io::Error::other(message.clone()))
                }))
        }
    }
}

pub fn http_builder() -> reqwest::ClientBuilder {
    routed_builder(current())
}

/// Additional HTTP calls made by the CLI after opening a storage provider,
/// such as checking a generated share link, follow that profile too.
pub fn profile_http_builder(
    profile_id: Option<&str>,
    owner: Option<i64>,
) -> io::Result<reqwest::ClientBuilder> {
    Ok(Route::load(profile_id, owner)?.build(http_builder))
}

pub(crate) fn http_client() -> reqwest::Client {
    http_builder()
        .build()
        .expect("default transfer HTTP client")
}

fn open_store() -> Result<CredentialStore, String> {
    CredentialStore::from_cache()
        .map(|s| s.reopen())
        .ok_or_else(|| LOCKED.into())
}

fn draft(store: &CredentialStore, proxy: Proxy) -> io::Result<Proxy> {
    draft_for(store, None, None, proxy)
}

fn draft_for(
    store: &CredentialStore,
    owner: Option<i64>,
    profile_id: Option<&str>,
    mut proxy: Proxy,
) -> io::Result<Proxy> {
    if !proxy.endpoint.kind.uses_user_id()
        && !proxy.endpoint.username.is_empty()
        && proxy.password.is_empty()
    {
        let saved = profile::saved_for(store, owner, profile_id)?
            .filter(|s| s.endpoint == proxy.endpoint)
            .ok_or_else(|| invalid("Enter the password for this proxy and username."))?;
        proxy.password.clone_from(&saved.password);
    }
    proxy.validate()
}

#[tauri::command]
pub(crate) async fn get_transfer_proxy(
    webview: tauri::Webview,
    profile_id: Option<String>,
) -> Result<Option<Endpoint>, String> {
    crate::only_main_window(webview.label(), "get_transfer_proxy")?;
    let store = open_store()?;
    off_async_worker(|| profile::saved_for(&store, None, profile_id.as_deref()))
        .map(|proxy| proxy.map(|p| p.endpoint.clone()))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn save_transfer_proxy(
    webview: tauri::Webview,
    proxy: Option<Proxy>,
) -> Result<(), String> {
    crate::only_main_window(webview.label(), "save_transfer_proxy")?;
    let store = open_store()?;
    off_async_worker(|| {
        let result = if let Some(proxy) = proxy {
            let proxy = draft(&store, proxy).map_err(|e| e.to_string())?;
            let value = Zeroizing::new(
                serde_json::to_string(&proxy).map_err(|_| "Cannot encode proxy settings.")?,
            );
            store.store_internal(ACCOUNT, &value)
        } else {
            store.delete_internal(ACCOUNT)
        };
        result.map_err(|_| "Could not save proxy settings in the vault.".to_string())
    })
}

#[tauri::command]
pub(crate) async fn test_transfer_proxy(
    webview: tauri::Webview,
    proxy: Proxy,
    profile_id: Option<String>,
    host: String,
    port: u16,
) -> Result<u64, String> {
    crate::only_main_window(webview.label(), "test_transfer_proxy")?;
    let store = open_store()?;
    let proxy = off_async_worker(|| draft_for(&store, None, profile_id.as_deref(), proxy))
        .map_err(|e| e.to_string())?;
    let started = Instant::now();
    tokio::time::timeout(Duration::from_secs(10), proxy.connect(&host, port))
        .await
        .map_err(|_| "Proxy test timed out.")?
        .map_err(|e| e.to_string())?;
    Ok(started.elapsed().as_millis() as u64)
}

#[cfg(test)]
mod tests;
