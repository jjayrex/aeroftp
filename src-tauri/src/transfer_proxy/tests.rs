// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::providers::{FtpConfig, FtpProvider, FtpTlsMode, StorageProvider};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn proxy(kind: Kind, port: u16, auth: bool) -> Proxy {
    Proxy {
        endpoint: Endpoint {
            kind,
            host: "127.0.0.1".into(),
            port,
            username: if auth { "fred".into() } else { String::new() },
        },
        password: if auth && !kind.uses_user_id() {
            "a@%20".into()
        } else {
            String::new()
        },
    }
    .validate()
    .unwrap()
}

async fn listener(kind: Kind, auth: bool) -> (TcpListener, Arc<Proxy>) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    (tcp, Arc::new(proxy(kind, port, auth)))
}

#[test]
fn rejects_bad_addresses_without_echoing_input() {
    for address in [
        "ftp://host:42",
        "socks5://host:0",
        "http://host:65536",
        "http://a:secret@host:80",
        "http://host/path:80",
        "http://host\r\nsecret:80",
    ] {
        let Err(error) = cli_endpoint(address, "") else {
            panic!("invalid address accepted")
        };
        assert!(!error.to_string().contains("secret"));
    }
    assert_eq!(cli_endpoint("socks5://[::1]:1080", "").unwrap().host, "::1");
    assert!(host_name("bad\r\nHost: other").is_err());
    let mut huge = proxy(Kind::Socks5, 1080, true);
    huge.password = "a".repeat(256);
    assert!(huge.validate().is_err());
}

#[test]
fn socks4_user_id_needs_no_password_or_saved_credential() {
    for scheme in ["socks4", "socks4a"] {
        let address = format!("{scheme}://proxy.example:1080");
        let proxy = cli_proxy(&address, Some("fred"), || {
            panic!("unexpected password prompt")
        })
        .unwrap();
        assert!(proxy.password.is_empty());
        assert_eq!(proxy.endpoint.username, "fred");
        let encoded = serde_json::to_string(&proxy).unwrap();
        let mut restored = profile::decode(Some(&encoded)).unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&restored.endpoint).unwrap()["kind"],
            scheme
        );
        restored.password = "unused".into();
        assert!(restored.validate().is_err());
        assert!(cli_proxy(&address, Some("bad\0id"), || panic!()).is_err());
        assert!(cli_proxy(&address, Some(&"x".repeat(256)), || panic!()).is_err());
    }
}

#[test]
fn password_stays_in_reserved_vault_record_and_is_bound_to_endpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("vault.db");
    let key = [29; 32];
    CredentialStore::write_test_vault(&path, &key);
    let store = CredentialStore::from_verified_key(&path, &key);
    let user_id = draft(&store, proxy(Kind::Socks4a, 1080, true)).unwrap();
    assert_eq!(user_id.endpoint.username, "fred");
    assert!(user_id.password.is_empty());
    let record = proxy(Kind::Http, 8080, true);
    store
        .store_internal(ACCOUNT, &serde_json::to_string(&record).unwrap())
        .unwrap();
    assert!(store.get_secret(ACCOUNT).is_err());
    assert!(store.delete(ACCOUNT).is_err());
    let mut edit = saved(&store).unwrap().unwrap();
    assert!(!format!("{edit:?}").contains(&record.password));
    assert!(!serde_json::to_string(&edit.endpoint)
        .unwrap()
        .contains(&record.password));
    edit.password.clear();
    let mut kept = draft(&store, edit).unwrap();
    assert_eq!(kept.password, record.password);
    kept.password.clear();
    kept.endpoint.port += 1;
    assert!(draft(&store, kept).is_err());
    store.store_internal(ACCOUNT, "bad record").unwrap();
    assert!(saved(&store).is_err());
    store.delete_internal(ACCOUNT).unwrap();
    assert!(saved(&store).unwrap().is_none());
}

async fn headers(stream: &mut TcpStream) -> String {
    let mut buf = vec![];
    while !buf.ends_with(b"\r\n\r\n") {
        assert!(buf.len() < 4096);
        buf.push(stream.read_u8().await.unwrap());
    }
    String::from_utf8(buf).unwrap()
}

#[tokio::test]
async fn socks4_and_4a_route_tcp_and_http_with_and_without_user_id() {
    for (kind, host, remote_dns) in [
        (Kind::Socks4, "localhost", false),
        (Kind::Socks4a, "files.invalid", true),
        (Kind::Socks4a, "127.0.0.1", false),
    ] {
        for identified in [false, true] {
            let (listener, route) = listener(kind, identified).await;
            let server = tokio::spawn(async move {
                for port in [22u16, 8081, 443] {
                    let (mut client, _) = listener.accept().await.unwrap();
                    let mut request = [0; 8];
                    client.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request[..2], &[4, 1]);
                    assert_eq!(&request[2..4], &port.to_be_bytes());
                    if remote_dns {
                        assert_eq!(&request[4..7], &[0, 0, 0]);
                        assert_ne!(request[7], 0);
                    } else {
                        assert_eq!(&request[4..], &[127, 0, 0, 1]);
                    }
                    let mut rest = if identified {
                        b"fred\0".to_vec()
                    } else {
                        vec![0]
                    };
                    if remote_dns {
                        rest.extend_from_slice(b"files.invalid\0");
                    }
                    let mut received = vec![0; rest.len()];
                    client.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, rest);
                    if port == 22 {
                        client
                            .write_all(b"\x00\x5a\0\0\0\0\0\0SSH-2.0-test\r\n")
                            .await
                            .unwrap();
                    } else if port == 443 {
                        client.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await.unwrap();
                        // The client must start TLS through this tunnel.
                        let mut hello = [0; 6];
                        client.read_exact(&mut hello).await.unwrap();
                        assert_eq!(&hello[..2], &[22, 3]);
                        assert_eq!(hello[5], 1);
                    } else {
                        client.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await.unwrap();
                        let get = headers(&mut client).await;
                        assert!(get.starts_with("GET /object HTTP/1.1"));
                        assert!(!get.to_ascii_lowercase().contains("proxy-authorization"));
                        client
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfile")
                            .await
                            .unwrap();
                    }
                }
            });
            tokio::time::timeout(
                Duration::from_secs(5),
                TEST_PROXY.scope(route, async {
                    let mut stream = connect(host, 22).await.unwrap();
                    let mut greeting = String::new();
                    stream.read_to_string(&mut greeting).await.unwrap();
                    assert_eq!(greeting, "SSH-2.0-test\r\n");
                    let http = http_client();
                    let result = http.get(format!("http://{host}:8081/object")).send().await;
                    let body = result.unwrap().text().await.unwrap();
                    assert_eq!(body, "file");
                    // The fixture closes the socket after the ClientHello.
                    assert!(http
                        .get(format!("https://{host}/object"))
                        .send()
                        .await
                        .is_err());
                    server.await.unwrap();
                }),
            )
            .await
            .unwrap();
        }
    }
}

#[tokio::test]
async fn socks4_rejects_bad_replies_and_ipv6_without_trying_directly() {
    for (version, status) in [(0, 91), (0, 92), (0, 93), (0, 99), (4, 90)] {
        let (listener, route) = listener(Kind::Socks4, false).await;
        let server = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            client.read_exact(&mut [0; 9]).await.unwrap();
            client
                .write_all(&[version, status, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let err = route.connect("127.0.0.1", 22).await.unwrap_err();
        assert!(err.to_string().contains("SOCKS4"));
        server.await.unwrap();
    }
    for kind in [Kind::Socks4, Kind::Socks4a] {
        let (_listener, route) = listener(kind, false).await;
        for host in ["[::1]", "0.0.0.1"] {
            assert_eq!(
                route.connect(host, 22).await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}

#[tokio::test]
async fn http_basic_ipv6_and_server_first_greeting() {
    let (listener, route) = listener(Kind::Http, true).await;
    let server = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let request = headers(&mut client).await;
        assert!(request.starts_with("CONNECT [::1]:22 HTTP/1.1\r\nHost: [::1]:22\r\n"));
        assert!(request.contains("Proxy-Authorization: Basic ZnJlZDphQCUyMA==\r\n"));
        client
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nSSH-2.0-test\r\n")
            .await
            .unwrap();
    });
    let mut stream = route.connect("::1", 22).await.unwrap();
    let mut greeting = String::new();
    stream.read_to_string(&mut greeting).await.unwrap();
    assert_eq!(greeting, "SSH-2.0-test\r\n");
    server.await.unwrap();
}

async fn socks_handshake(stream: &mut TcpStream, port: u16) {
    let mut buf = [0; 3];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, [5, 1, 2]);
    stream.write_all(&[5, 2]).await.unwrap();
    let mut auth = [0; 12];
    stream.read_exact(&mut auth).await.unwrap();
    assert_eq!(&auth, b"\x01\x04fred\x05a@%20");
    stream.write_all(&[1, 0]).await.unwrap();
    let mut target = [0; 20];
    stream.read_exact(&mut target).await.unwrap();
    assert_eq!(&target[..18], b"\x05\x01\x00\x03\x0dfiles.invalid");
    assert_eq!(&target[18..], &port.to_be_bytes());
    stream
        .write_all(&[5, 0, 0, 3, 1, b'x', 0, 0])
        .await
        .unwrap();
}

#[tokio::test]
async fn socks5_delegates_dns_and_authenticates_tcp_and_http_clients() {
    let (listener, route) = listener(Kind::Socks5, true).await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        socks_handshake(&mut stream, 22).await;
        stream.write_all(b"hello").await.unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        socks_handshake(&mut stream, 8081).await;
        let request = headers(&mut stream).await;
        assert!(request.starts_with("GET /object HTTP/1.1"));
        assert!(!request.to_ascii_lowercase().contains("proxy-authorization"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfile")
            .await
            .unwrap();
    });
    TEST_PROXY
        .scope(route, async {
            let mut ssh = connect("files.invalid", 22).await.unwrap();
            let mut buf = [0; 5];
            ssh.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            let body = http_client()
                .get("http://files.invalid:8081/object")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert_eq!(body, "file");
        })
        .await;
    server.await.unwrap();
}

#[tokio::test]
async fn ssh_handshake_through_socks5_checks_the_destination_key() {
    use russh::keys::{Algorithm, PrivateKey, PublicKey, PublicKeyOrCertificate};
    struct Server;
    impl russh::server::Handler for Server {
        type Error = russh::Error;
    }
    struct Pinned(PublicKey);
    impl russh::client::Handler for Pinned {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            received: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(matches!(received, PublicKeyOrCertificate::PublicKey { key, .. } if key == &self.0))
        }
    }

    let (listener, route) = listener(Kind::Socks5, false).await;
    let key = PrivateKey::random(&mut rand_010::rng(), Algorithm::Ed25519).unwrap();
    let handler = Pinned(key.public_key().clone());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        socket.write_all(&[5, 0]).await.unwrap();
        let mut target = [0; 20];
        socket.read_exact(&mut target).await.unwrap();
        assert_eq!(&target, b"\x05\x01\x00\x03\x0dfiles.invalid\x00\x16");
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let config = russh::server::Config {
            keys: vec![key],
            ..Default::default()
        };
        russh::server::run_stream(Arc::new(config), socket, Server)
            .await
            .unwrap()
    });
    tokio::time::timeout(
        Duration::from_secs(5),
        TEST_PROXY.scope(route, async {
            let config = russh::client::Config {
                preferred: crate::ssh_client_config::preferred(),
                ..Default::default()
            };
            let _session =
                crate::ssh_client_config::connect(Arc::new(config), "files.invalid", 22, handler)
                    .await
                    .unwrap();
            let _server = server.await.unwrap();
        }),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn https_client_authenticates_the_connect_request() {
    let (listener, route) = listener(Kind::Http, true).await;
    let server = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let request = headers(&mut client).await;
        assert!(request.starts_with("CONNECT files.invalid:443 HTTP/1.1\r\n"));
        assert!(request
            .lines()
            .any(|line| line.split_once(": ").is_some_and(|(header, value)| {
                header.eq_ignore_ascii_case("proxy-authorization")
                    && value == "Basic ZnJlZDphQCUyMA=="
            })));
        client
            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .await
            .unwrap();
    });
    tokio::time::timeout(
        Duration::from_secs(5),
        TEST_PROXY.scope(route, async {
            let result = http_client()
                .get("https://files.invalid/object")
                .send()
                .await;
            assert!(result.unwrap_err().is_connect());
            server.await.unwrap();
        }),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn refused_tunnel_and_unreadable_route_never_dial_directly() {
    let (proxy_listener, route) = listener(Kind::Http, false).await;
    let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = destination.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = proxy_listener.accept().await.unwrap();
        let request = headers(&mut stream).await;
        assert!(!request.contains("Proxy-Authorization"));
        stream
            .write_all(b"HTTP/1.1 407 secret\r\n\r\n")
            .await
            .unwrap();
    });
    let error = route.connect("127.0.0.1", port).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(!error.to_string().contains("secret"));
    server.await.unwrap();
    let client = routed_builder(Err(io::Error::other(LOCKED)))
        .build()
        .unwrap();
    assert!(client
        .get(format!("http://127.0.0.1:{port}"))
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(50), destination.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn ftp_provider_uses_proxy_for_login_and_passive_payload() {
    let (listener, route) = listener(Kind::Http, false).await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(headers(&mut stream)
            .await
            .starts_with("CONNECT files.invalid:21 "));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n220 ready\r\n")
            .await
            .unwrap();
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        let mut data = None;
        while let Some(line) = lines.next_line().await.unwrap() {
            let response = match line.split_whitespace().next().unwrap() {
                "USER" => "331 password\r\n",
                "PASS" => "230 logged in\r\n",
                "PWD" => "257 \"/\"\r\n",
                "FEAT" => "500 unsupported\r\n",
                "SIZE" => "213 4\r\n",
                "PASV" => {
                    write
                        .write_all(b"227 Passive (203,0,113,1,16,1)\r\n")
                        .await
                        .unwrap();
                    let (mut channel, _) = listener.accept().await.unwrap();
                    assert!(headers(&mut channel)
                        .await
                        .starts_with("CONNECT files.invalid:4097 "));
                    channel.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                    data = Some(channel);
                    continue;
                }
                "RETR" => {
                    write.write_all(b"150 data\r\n").await.unwrap();
                    let mut data = data.take().unwrap();
                    data.write_all(b"file").await.unwrap();
                    data.shutdown().await.unwrap();
                    write.write_all(b"226 done\r\n").await.unwrap();
                    return;
                }
                _ => "200 ok\r\n",
            };
            write.write_all(response.as_bytes()).await.unwrap();
        }
        panic!("no download");
    });
    // Build under the profile scope, then dial outside it. Both sessions
    // must keep this override even when the global proxy is unavailable.
    let mut ftp = Route::for_test(route).build(|| {
        FtpProvider::new(FtpConfig {
            host: "files.invalid".into(),
            port: 21,
            username: "test".into(),
            password: String::from("fixture").into(),
            initial_path: None,
            tls_mode: FtpTlsMode::None,
            verify_cert: true,
            trust_pasv_address: false,
        })
    });
    tokio::time::timeout(
        Duration::from_secs(5),
        TEST_PROXY.scope(Arc::new(proxy(Kind::Http, 1, false)), async {
            ftp.connect().await.unwrap();
            assert_eq!(ftp.download_to_bytes("/file").await.unwrap(), b"file");
            server.await.unwrap();
        }),
    )
    .await
    .unwrap();
}
