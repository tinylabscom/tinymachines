//! The host connector against a local TLS stand-in for the Anthropic API.

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Barrier};
use std::thread;
use tm_runtime::claude;
use tm_runtime::claude::upstream::{Cancellation, Credential, Error, Upstream};

#[path = "support/tls_upstream.rs"]
mod stand_in;
use stand_in::{CA, KEY, LEAF, chunked, credential, event, serve, stream, upstream};

/// The text of one `content_block_delta` line, or nothing for any other line.
fn delta(line: &[u8]) -> String {
    let Some(data) = line.strip_prefix(b"data:") else {
        return String::new();
    };
    let event: serde_json::Value = serde_json::from_slice(data).expect("event json");
    event["delta"]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn run(
    address: SocketAddr,
    prompt: &str,
) -> (
    Result<tm_runtime::claude::upstream::Completion, Error>,
    String,
) {
    let key = credential(KEY, 0o600).expect("key");
    let mut text = String::new();
    let outcome = upstream(address).turn(&key, prompt, 256, &Cancellation::default(), |line| {
        text.push_str(&delta(line));
        Ok(())
    });
    (outcome, text)
}

#[test]
fn streams_text_and_sends_only_host_built_request() {
    let (address, seen) = serve(|tls| {
        let events = stream();
        // Split one event across chunks to exercise the decoder.
        let joined = events.concat();
        let (a, b) = joined.split_at(40);
        chunked(tls, &[a, b]);
    });
    let (outcome, text) = run(address, "Reply with OK.");
    let done = outcome.expect("completed");
    assert_eq!(text, "OK");
    assert_eq!(done.stop_reason.as_deref(), Some("end_turn"));
    assert_eq!(done.output_tokens, Some(2));
    assert!(!done.key_exchange.is_empty());
    assert!(done.received > 0);
    let request = seen.recv().expect("request");
    assert!(request.starts_with("POST /v1/messages HTTP/1.1\r\n"));
    assert!(request.contains(&format!("x-api-key: {KEY}\r\n")));
    assert!(request.contains("anthropic-version: 2023-06-01\r\n"));
    assert!(request.contains("host: api.anthropic.com\r\n"));
    let body = request.split("\r\n\r\n").nth(1).expect("body");
    let json: serde_json::Value = serde_json::from_str(body).expect("json");
    assert_eq!(json["model"], "claude-sonnet-4-6");
    assert_eq!(json["max_tokens"], 256);
    assert_eq!(json["stream"], true);
    assert_eq!(json["messages"][0]["content"], "Reply with OK.");
    assert!(!request.to_lowercase().contains("authorization"));
}

#[test]
fn refuses_non_success_status_without_reading_a_body() {
    let (address, _) = serve(|tls| {
        tls.write_all(b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 2\r\n\r\n{}")
            .expect("reply");
        tls.flush().expect("flush");
    });
    assert!(matches!(run(address, "x").0, Err(Error::Status(401))));
}

#[test]
fn refuses_streams_that_end_early_or_report_errors() {
    let (address, _) = serve(|tls| chunked(tls, &[&stream()[..2].concat()]));
    assert!(matches!(run(address, "x").0, Err(Error::Protocol(_))));
    let (address, _) = serve(|tls| {
        chunked(
            tls,
            &[&event(
                r#"{"type":"error","error":{"type":"overloaded_error"}}"#,
            )],
        );
    });
    assert!(matches!(run(address, "x").0, Err(Error::Stream(kind)) if kind == "overloaded_error"));
}

#[test]
fn refuses_malformed_framing_and_encodings() {
    for reply in [
        &b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n",
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabcXX",
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\n",
        b"garbage\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\ndata: not json\n",
    ] {
        let (address, _) = serve(move |tls| {
            tls.write_all(reply).expect("reply");
            tls.flush().expect("flush");
        });
        assert!(
            matches!(run(address, "x").0, Err(Error::Protocol(_))),
            "{reply:?}"
        );
    }
}

#[test]
fn accepts_chunk_trailers_and_refuses_a_chunk_cut_short() {
    let (address, _) = serve(|tls| {
        let events = stream().concat();
        write!(
            tls,
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{:x};ext=1\r\n{events}\r\n0\r\nx-trailer: 1\r\n\r\n",
            events.len()
        )
        .expect("reply");
        tls.flush().expect("flush");
    });
    assert_eq!(run(address, "x").1, "OK");
    let (address, _) = serve(|tls| {
        tls.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n9\r\nabc")
            .expect("reply");
        tls.flush().expect("flush");
    });
    assert!(matches!(run(address, "x").0, Err(Error::Connect(_))));
}

#[test]
fn refuses_one_line_beyond_the_event_bound() {
    let (address, _) = serve(|tls| {
        let long = "x".repeat(300 * 1024);
        let _ = tls.write_all(format!("HTTP/1.1 200 OK\r\n\r\n: {long}\n").as_bytes());
        let _ = tls.flush();
    });
    assert!(matches!(run(address, "x").0, Err(Error::Protocol(_))));
}

#[test]
fn refuses_responses_over_the_bound_derived_from_the_request() {
    let (address, _) = serve(|tls| {
        tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").expect("head");
        let filler = format!(": {}\n", "x".repeat(8 * 1024));
        // 256 tokens allow about 320 KiB; send more.
        for _ in 0..80 {
            if tls.write_all(filler.as_bytes()).is_err() {
                return;
            }
        }
    });
    assert!(matches!(
        run(address, "x").0,
        Err(Error::Protocol(_) | Error::Connect(_))
    ));
}

#[test]
fn does_not_send_the_credential_to_an_unverified_server() {
    let (address, seen) = serve(|_| {});
    // Trust a different root: the handshake must fail before any request.
    let other = CertificateDer::from_pem_slice(LEAF).expect("leaf");
    let wrong = Upstream::pinned("api.anthropic.com", address, other);
    if let Ok(wrong) = wrong {
        let key = credential(KEY, 0o600).expect("key");
        let outcome = wrong.turn(&key, "x", 256, &Cancellation::default(), |_| Ok(()));
        assert!(matches!(outcome, Err(Error::Connect(_))));
    }
    assert!(
        seen.recv_timeout(std::time::Duration::from_millis(300))
            .is_err()
    );
    // The right root but the wrong name is also refused.
    let (address, seen) = serve(|_| {});
    let root = CertificateDer::from_pem_slice(CA).expect("ca");
    let named = Upstream::pinned("evil.example", address, root).expect("upstream");
    let key = credential(KEY, 0o600).expect("key");
    assert!(matches!(
        named.turn(&key, "x", 256, &Cancellation::default(), |_| Ok(())),
        Err(Error::Connect(_))
    ));
    assert!(
        seen.recv_timeout(std::time::Duration::from_millis(300))
            .is_err()
    );
}

#[test]
fn cancellation_interrupts_a_stalled_turn() {
    let gate = Arc::new(Barrier::new(2));
    let held = gate.clone();
    let (address, seen) = serve(move |tls| {
        tls.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
            .expect("head");
        tls.flush().expect("flush");
        held.wait();
    });
    let cancellation = Arc::new(Cancellation::default());
    let stop = cancellation.clone();
    let canceller = thread::spawn(move || {
        seen.recv().expect("request arrived");
        stop.cancel();
    });
    let key = credential(KEY, 0o600).expect("key");
    let outcome = upstream(address).turn(&key, "x", 256, &cancellation, |_| Ok(()));
    assert!(matches!(outcome, Err(Error::Cancelled)), "{outcome:?}");
    canceller.join().expect("canceller");
    gate.wait();
    // Cancelling before a turn starts also fails it.
    let early = Cancellation::default();
    early.cancel();
    let (address, _) = serve(|_| {});
    assert!(matches!(
        upstream(address).turn(&key, "x", 256, &early, |_| Ok(())),
        Err(Error::Cancelled)
    ));
}

#[test]
fn the_credential_file_must_be_private_and_one_token() {
    assert!(format!("{:?}", Upstream::anthropic()).contains("api.anthropic.com"));
    assert!(matches!(credential(KEY, 0o644), Err(Error::Credential(_))));
    assert!(matches!(credential(KEY, 0o640), Err(Error::Credential(_))));
    assert!(matches!(credential("", 0o600), Err(Error::Credential(_))));
    assert!(matches!(
        credential("two words", 0o600),
        Err(Error::Credential(_))
    ));
    assert!(credential(&format!("{KEY}\n"), 0o600).is_ok());
    let key = credential(KEY, 0o600).expect("key");
    assert!(!format!("{key:?}").contains(KEY));
    assert!(matches!(
        Credential::load(std::path::Path::new("/nonexistent/key")),
        Err(Error::Credential("unreadable"))
    ));
    assert!(matches!(
        Credential::load(&std::env::temp_dir()),
        Err(Error::Credential(_))
    ));
    for error in [
        Error::Credential("x"),
        Error::Connect(std::io::Error::other("x")),
        Error::Cancelled,
        Error::Status(500),
        Error::Protocol("x"),
        Error::Stream("x".into()),
    ] {
        assert!(!error.to_string().contains(KEY));
    }
}

/// Qualification against the real API; skipped unless the key file is named.
#[test]
fn real_turn_streams_from_the_anthropic_api_when_provisioned() {
    let Some(path) = std::env::var_os("TM_CLAUDE_KEY_FILE") else {
        return;
    };
    let key = Credential::load(std::path::Path::new(&path)).expect("key file");
    let mut text = String::new();
    let done = Upstream::anthropic()
        .turn(
            &key,
            "Reply with exactly: OK",
            32,
            &Cancellation::default(),
            |line| {
                text.push_str(&delta(line));
                Ok(())
            },
        )
        .expect("real turn");
    assert!(!text.trim().is_empty());
    assert!(done.output_tokens.is_some_and(|n| n >= 1));
    println!(
        "real turn: {} bytes of text, stop {:?}, {} tokens, group {}, {} bytes received",
        text.len(),
        done.stop_reason,
        done.output_tokens.unwrap_or(0),
        done.key_exchange,
        done.received
    );
}

#[test]
fn a_model_grant_needs_a_private_key_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("tm-grant-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("key");
    std::fs::write(&path, KEY).expect("write");
    for (mode, granted) in [(0o644, false), (0o600, true)] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("mode");
        assert_eq!(
            tm_runtime::mailbox::ModelGrant::anthropic(&path).is_ok(),
            granted
        );
    }
    std::fs::remove_dir_all(dir).expect("clean");
}

// Only Linux leaves the connect waiting; macOS resets it. The unit test beside
// `Cancellation` covers other hosts.
#[cfg(target_os = "linux")]
#[test]
fn cancelling_a_turn_returns_while_its_connect_is_still_stalled() {
    // A listener that never accepts stops answering once its backlog is full.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut queued = Vec::new();
    while let Ok(stream) =
        std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(200))
    {
        queued.push(stream);
    }

    let cancellation = Arc::new(Cancellation::default());
    let (done, returned) = std::sync::mpsc::channel();
    let stop = cancellation.clone();
    thread::spawn(move || {
        let key = credential(KEY, 0o600).unwrap();
        let result = upstream(address).turn(&key, "hi", 16, &stop, |_| Ok(()));
        let _ = done.send(result.map(|_| ()).map_err(|error| error.to_string()));
    });
    thread::sleep(std::time::Duration::from_millis(300));
    cancellation.cancel();

    let result = returned
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the turn outlived its cancellation");
    assert_eq!(result, Err("Claude turn cancelled".to_owned()));
}

#[test]
fn a_silent_upstream_fails_the_turn() {
    let (address, _seen) = serve(|_| thread::sleep(std::time::Duration::from_secs(5)));
    let silent = upstream(address).silence(std::time::Duration::from_millis(300));
    let key = credential(KEY, 0o600).unwrap();
    let started = std::time::Instant::now();
    let result = silent.turn(&key, "hi", 16, &Cancellation::default(), |_| Ok(()));
    assert!(matches!(result, Err(Error::Silent)), "{result:?}");
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
}
