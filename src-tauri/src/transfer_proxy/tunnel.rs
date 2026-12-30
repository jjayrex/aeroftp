// SPDX-License-Identifier: GPL-3.0-or-later
//! FTP and SSH servers can send their greeting in the same packet as the
//! proxy reply. Consume exactly the handshake, leaving the socket unbuffered.

use super::{authority, host_name, invalid, Kind, Proxy};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::io;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

pub(crate) const TIMEOUT: Duration = Duration::from_secs(30);

impl Proxy {
    pub(crate) async fn connect(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let timeout = crate::providers::http_limits::limit(TIMEOUT);
        tokio::time::timeout(timeout, async {
            let stream = TcpStream::connect(self.address()).await.map_err(|e| {
                io::Error::new(e.kind(), format!("Cannot connect to transfer proxy: {e}"))
            })?;
            self.tunnel(stream, host, port).await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Proxy connection timed out"))?
    }

    /// Implicit FTPS supplies its own socket to the proxy.
    pub(crate) async fn tunnel(
        &self,
        mut stream: TcpStream,
        host: &str,
        port: u16,
    ) -> io::Result<TcpStream> {
        let host = host_name(host)?;
        if port == 0 {
            return Err(invalid("Destination port must be between 1 and 65535."));
        }
        match self.endpoint.kind {
            Kind::Http => self.http_connect(&mut stream, &host, port).await?,
            Kind::Socks4 | Kind::Socks4a => self.socks4_connect(&mut stream, &host, port).await?,
            Kind::Socks5 => self.socks5_connect(&mut stream, &host, port).await?,
        }
        Ok(stream)
    }

    async fn http_connect(&self, stream: &mut TcpStream, host: &str, port: u16) -> io::Result<()> {
        let target = authority(host, port);
        let mut request =
            Zeroizing::new(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"));
        if !self.endpoint.username.is_empty() {
            let auth = Zeroizing::new(format!("{}:{}", self.endpoint.username, self.password));
            request.push_str("Proxy-Authorization: Basic ");
            STANDARD.encode_string(auth.as_bytes(), &mut request);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await?;

        let mut response = Vec::with_capacity(512);
        while !response.ends_with(b"\r\n\r\n") {
            if response.len() >= 16 * 1024 {
                return Err(invalid("HTTP proxy response headers too large."));
            }
            response.push(stream.read_u8().await?);
        }
        let mut headers = [httparse::EMPTY_HEADER; 100];
        let mut reply = httparse::Response::new(&mut headers);
        let malformed = || invalid("Malformed HTTP CONNECT response.");
        if !reply
            .parse(&response)
            .map_err(|_| malformed())?
            .is_complete()
        {
            return Err(malformed());
        }
        // Never echo a proxy-supplied reason, header or body into the log.
        match reply.code {
            Some(200..=299) => Ok(()),
            Some(407) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "HTTP proxy authentication failed (407).",
            )),
            Some(code) => Err(io::Error::other(format!(
                "HTTP proxy refused CONNECT ({code})."
            ))),
            None => Err(malformed()),
        }
    }

    async fn socks4_connect(
        &self,
        stream: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> io::Result<()> {
        // SOCKS4a adds a name after USERID only for a hostname. Literal
        // IPv4 addresses use the original SOCKS4 encoding in both modes.
        let address = match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => Some(ip),
            Ok(IpAddr::V6(_)) => return Err(invalid("SOCKS4 does not support IPv6 destinations.")),
            Err(_) if self.endpoint.kind == Kind::Socks4a => None,
            Err(_) => Some(
                tokio::net::lookup_host((host, port))
                    .await?
                    .find_map(|addr| match addr.ip() {
                        IpAddr::V4(ip) => Some(ip),
                        IpAddr::V6(_) => None,
                    })
                    .ok_or_else(|| invalid("SOCKS4 requires an IPv4 destination."))?,
            ),
        };
        let mut request = vec![4, 1];
        request.extend_from_slice(&port.to_be_bytes());
        if let Some(ip) = address {
            let octets = ip.octets();
            if octets[..3] == [0, 0, 0] && octets[3] != 0 {
                return Err(invalid(
                    "This IPv4 address is reserved for SOCKS4a name lookup.",
                ));
            }
            request.extend_from_slice(&octets);
        } else {
            request.extend_from_slice(&[0, 0, 0, 1]);
        }
        request.extend_from_slice(self.endpoint.username.as_bytes());
        request.push(0);
        if address.is_none() {
            request.extend_from_slice(host.as_bytes());
            request.push(0);
        }
        stream.write_all(&request).await?;
        let mut reply = [0; 8];
        stream.read_exact(&mut reply).await?;
        match (reply[0], reply[1]) {
            (0, 90) => Ok(()),
            (0, 91) => Err(io::Error::other(
                "SOCKS4 proxy rejected the connection (91).",
            )),
            (0, 92) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS4 proxy could not reach the ident service (92).",
            )),
            (0, 93) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS4 proxy rejected the user ID (93).",
            )),
            _ => Err(invalid("Malformed SOCKS4 reply.")),
        }
    }

    async fn socks5_connect(
        &self,
        stream: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> io::Result<()> {
        let user = &self.endpoint.username;
        let method = if user.is_empty() { 0 } else { 2 };
        stream.write_all(&[5, 1, method]).await?;
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await?;
        if reply != [5, method] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 proxy rejected the authentication method.",
            ));
        }
        if method == 2 {
            // RFC 1929, both lengths checked in Proxy::validate.
            let mut auth = Zeroizing::new(vec![1, user.len() as u8]);
            auth.extend_from_slice(user.as_bytes());
            auth.push(self.password.len() as u8);
            auth.extend_from_slice(self.password.as_bytes());
            stream.write_all(&auth).await?;
            stream.read_exact(&mut reply).await?;
            if reply != [1, 0] {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 proxy authentication failed.",
                ));
            }
        }

        let mut request = vec![5, 1, 0];
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                request.extend_from_slice(&[3, host.len() as u8]);
                request.extend_from_slice(host.as_bytes());
            }
        }
        request.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&request).await?;
        let mut header = [0; 4];
        stream.read_exact(&mut header).await?;
        if header[0] != 5 || header[2] != 0 {
            return Err(invalid("Malformed SOCKS5 reply."));
        }
        if header[1] != 0 {
            let reason = match header[1] {
                2 => "connection not allowed",
                3 => "network unreachable",
                4 => "host unreachable",
                5 => "connection refused",
                6 => "TTL expired",
                7 => "command unsupported",
                8 => "address type unsupported",
                _ => "proxy failure",
            };
            return Err(io::Error::other(format!(
                "SOCKS5 proxy: {reason} ({}).",
                header[1]
            )));
        }
        let len = match header[3] {
            1 => 4,
            4 => 16,
            3 => stream.read_u8().await? as usize,
            _ => return Err(invalid("Invalid SOCKS5 address type.")),
        };
        if len == 0 {
            return Err(invalid("Empty SOCKS5 bound address."));
        }
        let mut bound = [0; 257];
        stream.read_exact(&mut bound[..len + 2]).await?;
        Ok(())
    }
}
