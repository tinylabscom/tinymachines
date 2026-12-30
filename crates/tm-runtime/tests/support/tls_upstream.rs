//! A local TLS stand-in for the Anthropic API, shared by the connector tests.

use crate::claude::upstream::{Credential, Error, Upstream};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;

pub const KEY: &str = "sk-test-0000";
pub const CA: &[u8] = include_bytes!("upstream-ca.pem");
pub const LEAF: &[u8] = include_bytes!("upstream-leaf.pem");
pub const LEAF_KEY: &[u8] = include_bytes!("upstream-leaf.key.pem");

pub fn credential(contents: &str, mode: u32) -> Result<Credential, Error> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("tm-upstream-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join(format!("key-{}", contents.len()));
    std::fs::write(&path, contents).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("mode");
    let loaded = Credential::load(&path);
    std::fs::remove_dir_all(dir).expect("cleanup");
    loaded
}

pub type Tls = StreamOwned<ServerConnection, std::net::TcpStream>;
pub type Reply = Box<dyn FnOnce(&mut Tls) + Send>;

/// Serve one connection; `reply` writes the response after the request is read.
pub fn serve(
    reply: impl FnOnce(&mut Tls) + Send + 'static,
) -> (SocketAddr, mpsc::Receiver<String>) {
    serve_each(vec![Box::new(reply)])
}

/// Serve one connection for each of `replies`, in turn.
pub fn serve_each(replies: Vec<Reply>) -> (SocketAddr, mpsc::Receiver<String>) {
    let certs = CertificateDer::pem_slice_iter(LEAF)
        .collect::<Result<Vec<_>, _>>()
        .expect("leaf");
    let key = PrivateKeyDer::from_pem_slice(LEAF_KEY).expect("key");
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .expect("server config");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    let (sent, seen) = mpsc::channel();
    let config = Arc::new(config);
    thread::spawn(move || {
        for reply in replies {
            let (socket, _) = listener.accept().expect("accept");
            let conn = ServerConnection::new(config.clone()).expect("conn");
            let mut tls = StreamOwned::new(conn, socket);
            let mut reader = BufReader::new(&mut tls);
            let mut head = String::new();
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().expect("length");
                }
                let end = line == "\r\n";
                head.push_str(&line);
                if end {
                    break;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).expect("body");
            head.push_str(&String::from_utf8(body).expect("utf8"));
            drop(reader);
            let _ = sent.send(head);
            reply(&mut tls);
        }
    });
    (address, seen)
}

pub fn upstream(address: SocketAddr) -> Upstream {
    let root = CertificateDer::from_pem_slice(CA).expect("ca");
    Upstream::pinned("api.anthropic.com", address, root).expect("upstream")
}

pub fn chunked(tls: &mut impl Write, parts: &[&str]) {
    tls.write_all(
        b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n",
    )
    .expect("head");
    for part in parts {
        write!(tls, "{:x}\r\n{part}\r\n", part.len()).expect("chunk");
    }
    tls.write_all(b"0\r\n\r\n").expect("end");
    tls.flush().expect("flush");
}

pub fn event(json: &str) -> String {
    format!("event: x\ndata: {json}\n\n")
}

pub fn stream() -> Vec<String> {
    vec![
        event(r#"{"type":"message_start","message":{"id":"m"}}"#),
        event(
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"O"}}"#,
        ),
        event(r#"{"type":"ping"}"#),
        event(
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"K"}}"#,
        ),
        event(
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}"#,
        ),
        event(r#"{"type":"message_stop"}"#),
    ]
}
