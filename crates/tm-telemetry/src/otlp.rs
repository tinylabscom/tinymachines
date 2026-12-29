//! Snapshot a short-lived command's bounded operation summaries as OTLP/HTTP JSON.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing_subscriber::layer::Context;
use tracing_subscriber::{Layer, registry::LookupSpan};

const MAX_SPANS: usize = 16;
// The whole export: name resolution, connection, request and status.
const DEADLINE: Duration = Duration::from_secs(1);

pub(super) struct Export {
    endpoint: Endpoint,
    capture: Capture,
}

impl Export {
    pub(super) fn new(base: &OsStr) -> Option<Self> {
        let endpoint = endpoint(base.to_str()?)?;
        Some(Self {
            endpoint,
            capture: Capture {
                batch: Arc::new(Mutex::new(Batch::default())),
            },
        })
    }

    pub(super) fn layer(&self) -> Capture {
        self.capture.clone()
    }

    pub(super) fn finish(self) {
        let Batch { spans, dropped } = std::mem::take(&mut *self.capture.batch());
        if dropped > 0 {
            eprintln!("telemetry: OTLP dropped {dropped} spans before export");
        }
        if !spans.is_empty() && self.send(&spans).is_none() {
            eprintln!("telemetry: OTLP export failed; command result unchanged");
        }
    }

    fn send(&self, spans: &[Span]) -> Option<()> {
        let payload = json!({"resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "tinymachine"}}]},
            "scopeSpans": [{"scope": {"name": "tinymachine.host"}, "spans": spans.iter().map(Span::json).collect::<Vec<_>>() }]
        }]});
        let body = serde_json::to_vec(&payload).ok()?;
        let endpoint = self.endpoint.clone();
        let (sent, outcome) = mpsc::channel();
        // Name resolution cannot be interrupted, so a late export is left behind.
        thread::spawn(move || {
            let delivered = endpoint.connect().and_then(|socket| {
                let mut roots = RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                endpoint.post(socket, roots, &body)
            });
            let _ = sent.send(delivered.is_ok());
        });
        outcome.recv_timeout(DEADLINE).ok()?.then_some(())
    }
}

/// Where one request goes. No proxy, redirect or retry.
#[derive(Clone, Debug, PartialEq)]
struct Endpoint {
    tls: bool,
    host: String,
    port: u16,
    authority: String,
    path: String,
}

impl Endpoint {
    fn connect(&self) -> io::Result<TcpStream> {
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in (self.host.as_str(), self.port).to_socket_addrs()? {
            match TcpStream::connect(address) {
                Ok(socket) => return Ok(socket),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    fn post(&self, socket: TcpStream, roots: RootCertStore, body: &[u8]) -> io::Result<()> {
        if !self.tls {
            return self.exchange(socket, body);
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from(self.host.clone()).map_err(io::Error::other)?;
        let session = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
        self.exchange(StreamOwned::new(session, socket), body)
    }

    /// Send the request and read no further than the status code.
    fn exchange(&self, mut stream: impl Read + Write, body: &[u8]) -> io::Result<()> {
        write!(
            stream,
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.authority,
            body.len()
        )?;
        stream.write_all(body)?;
        stream.flush()?;
        let mut status = [0; 12];
        stream.read_exact(&mut status)?;
        match status {
            [
                b'H',
                b'T',
                b'T',
                b'P',
                b'/',
                b'1',
                b'.',
                _,
                b' ',
                b'2',
                b'0'..=b'9',
                b'0'..=b'9',
            ] => Ok(()),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

// Nothing that could split the request line or a header gets through. Plain
// HTTP is only accepted for literal loopback socket addresses used in dev.
fn endpoint(base: &str) -> Option<Endpoint> {
    if base.len() > 2_048
        || base
            .bytes()
            .any(|b| !b.is_ascii_graphic() || matches!(b, b'@' | b'?' | b'#' | b'\\'))
    {
        return None;
    }
    let (scheme, rest) = base.split_once("://")?;
    let (authority, prefix) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let tls = match scheme {
        "https" => true,
        "http"
            if authority
                .parse::<SocketAddr>()
                .is_ok_and(|addr| addr.ip().is_loopback()) =>
        {
            false
        }
        _ => return None,
    };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split_once(']')?
    } else {
        authority.split_at(authority.find(':').unwrap_or(authority.len()))
    };
    let port = if port.is_empty() {
        443
    } else {
        port.strip_prefix(':')?.parse().ok()?
    };
    (!host.is_empty()).then(|| Endpoint {
        tls,
        host: host.into(),
        port,
        authority: authority.into(),
        path: format!("{}/v1/traces", prefix.trim_end_matches('/')),
    })
}

#[derive(Clone)]
pub(super) struct Capture {
    batch: Arc<Mutex<Batch>>,
}

impl Capture {
    fn batch(&self) -> MutexGuard<'_, Batch> {
        // Nothing panics while holding the lock, so a poisoned batch is intact.
        self.batch.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Default)]
struct Batch {
    spans: Vec<Span>,
    dropped: usize,
}

impl<S: tracing::Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Capture {
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let name = match (attrs.metadata().target(), attrs.metadata().name()) {
            ("tinymachine::config", "config.load") => "config.load",
            ("tinymachine::policy", "policy.resolve") => "policy.resolve",
            _ => return,
        };
        let Some(span) = ctx.span(id) else { return };
        let Some(start) = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|since| u64::try_from(since.as_nanos()).ok())
        else {
            return;
        };
        let mut trace = [0; 16];
        if SystemRandom::new().fill(&mut trace).is_err() || trace == [0; 16] {
            let mut batch = self.batch();
            batch.dropped = batch.dropped.saturating_add(1);
            return;
        }
        let mut fields = Fields::default();
        attrs.record(&mut fields);
        span.extensions_mut().insert(Pending {
            name,
            trace: u128::from_be_bytes(trace),
            start,
            clock: Instant::now(),
            fields,
        });
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id)
            && let Some(pending) = span.extensions_mut().get_mut::<Pending>()
        {
            values.record(&mut pending.fields);
        }
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(&id) else { return };
        let Some(pending) = span.extensions_mut().remove::<Pending>() else {
            return;
        };
        let (Some(operation), Some(outcome)) = (pending.fields.operation, pending.fields.outcome)
        else {
            return;
        };
        let elapsed = u64::try_from(pending.clock.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let mut batch = self.batch();
        if batch.spans.len() == MAX_SPANS {
            batch.dropped = batch.dropped.saturating_add(1);
        } else {
            batch.spans.push(Span {
                trace: pending.trace,
                operation,
                outcome,
                denied: pending.fields.denied,
                name: pending.name,
                start: pending.start,
                end: pending.start.saturating_add(elapsed),
            });
        }
    }
}

struct Pending {
    name: &'static str,
    trace: u128,
    start: u64,
    clock: Instant,
    fields: Fields,
}

#[derive(Default)]
struct Fields {
    operation: Option<u64>,
    outcome: Option<&'static str>,
    denied: bool,
}

impl Visit for Fields {
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}

    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "operation_id" && value != 0 {
            self.operation = Some(value);
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        match (field.name(), value) {
            ("outcome", "ok") => self.outcome = Some("ok"),
            ("outcome", "refused") => self.outcome = Some("refused"),
            ("reason", "missing_owner_grant") => self.denied = true,
            _ => {}
        }
    }
}

struct Span {
    trace: u128,
    operation: u64,
    name: &'static str,
    start: u64,
    end: u64,
    outcome: &'static str,
    denied: bool,
}

impl Span {
    fn json(&self) -> Value {
        let mut attributes = vec![
            json!({"key": "operation_id", "value": {"stringValue": self.operation.to_string()}}),
            json!({"key": "outcome", "value": {"stringValue": self.outcome}}),
        ];
        if self.denied {
            attributes
                .push(json!({"key": "reason", "value": {"stringValue": "missing_owner_grant"}}));
        }
        json!({"traceId": format!("{:032x}", self.trace), "spanId": format!("{:016x}", self.operation), "name": self.name, "kind": 1,
            "startTimeUnixNano": self.start.to_string(), "endTimeUnixNano": self.end.to_string(), "attributes": attributes})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::{ServerConfig, ServerConnection};
    use std::net::TcpListener;
    use tracing_subscriber::layer::SubscriberExt;

    const CA: &[u8] = include_bytes!("../../tm-runtime/tests/support/upstream-ca.pem");
    const LEAF: &[u8] = include_bytes!("../../tm-runtime/tests/support/upstream-leaf.pem");
    const LEAF_KEY: &[u8] = include_bytes!("../../tm-runtime/tests/support/upstream-leaf.key.pem");

    #[test]
    fn endpoint_refuses_cleartext_remote_hosts_and_credentials() {
        let parts = |base| endpoint(base).map(|e| (e.tls, e.host, e.port, e.path));
        assert_eq!(
            parts("https://collector.example/otel/"),
            Some((
                true,
                "collector.example".into(),
                443,
                "/otel/v1/traces".into()
            ))
        );
        assert_eq!(
            parts("http://[::1]:4318"),
            Some((false, "::1".into(), 4318, "/v1/traces".into()))
        );
        for invalid in [
            "http://collector.example:4318",
            "http://localhost:4318",
            "https://user:pass@collector.example",
            "https://collector.example/#fragment",
            "https://collector.example?secret=value",
            "https://collector.example/\r\nHost: other",
            "https://collector.example:port",
            "https://[::1",
            "https://[::1]4318",
            "file:///etc/passwd",
            "https://",
        ] {
            assert!(endpoint(invalid).is_none(), "accepted {invalid}");
        }
    }

    type Served = thread::JoinHandle<io::Result<()>>;

    /// Serve one TLS request with the model connector's test certificate.
    fn collector(status: &'static str) -> io::Result<(SocketAddr, Served)> {
        let certs = CertificateDer::pem_slice_iter(LEAF)
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        let key = PrivateKeyDer::from_pem_slice(LEAF_KEY).map_err(io::Error::other)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(io::Error::other)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let served = thread::spawn(move || -> io::Result<()> {
            let (socket, _) = listener.accept()?;
            let session = ServerConnection::new(Arc::new(config)).map_err(io::Error::other)?;
            let mut tls = StreamOwned::new(session, socket);
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"{}") && tls.read_exact(&mut byte).is_ok() {
                request.push(byte[0]);
            }
            // A client that refused the certificate is already gone.
            let _ = write!(tls, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
            let _ = tls.flush();
            Ok(())
        });
        Ok((address, served))
    }

    #[test]
    fn https_delivery_needs_a_trusted_name_and_a_success_status() -> io::Result<()> {
        let mut trusted = RootCertStore::empty();
        let ca = CertificateDer::from_pem_slice(CA).map_err(io::Error::other)?;
        trusted.add(ca).map_err(io::Error::other)?;
        for (base, roots, status, delivered) in [
            ("https://api.anthropic.com", trusted.clone(), "200 OK", true),
            (
                "https://api.anthropic.com",
                trusted.clone(),
                "503 Busy",
                false,
            ),
            ("https://other.example", trusted, "200 OK", false),
            (
                "https://api.anthropic.com",
                RootCertStore::empty(),
                "200 OK",
                false,
            ),
        ] {
            let (address, served) = collector(status)?;
            let endpoint = endpoint(base).ok_or(io::ErrorKind::InvalidInput)?;
            let outcome = endpoint.post(TcpStream::connect(address)?, roots, b"{}");
            assert_eq!(outcome.is_ok(), delivered, "{base} {status}: {outcome:?}");
            served.join().map_err(|_| io::ErrorKind::Other)??;
        }
        Ok(())
    }

    #[test]
    fn capture_is_bounded_and_does_not_record_other_spans_or_fields() -> Result<(), &'static str> {
        let capture = Capture {
            batch: Arc::new(Mutex::new(Batch::default())),
        };
        let subscriber = tracing_subscriber::registry().with(capture.clone());
        tracing::subscriber::with_default(subscriber, || {
            let unrelated = tracing::info_span!(target: "other", "config.load", operation_id = 1_u64, outcome = "ok");
            drop(unrelated);
            // An operation that never reports an outcome claims nothing.
            drop(
                tracing::info_span!(target: "tinymachine::policy", "policy.resolve", operation_id = 99_u64),
            );
            for operation_id in 1..=20_u64 {
                let span = tracing::info_span!(target: "tinymachine::policy", "policy.resolve", operation_id, outcome = tracing::field::Empty, reason = tracing::field::Empty, private_path = "/private", debug_path = ?"/private");
                span.record("outcome", "refused");
                span.record("reason", "missing_owner_grant");
            }
        });
        let batch = capture.batch.lock().map_err(|_| "poisoned capture")?;
        assert_eq!(batch.spans.len(), MAX_SPANS);
        assert_eq!(batch.dropped, 4);
        let first = batch.spans.first().ok_or("missing first span")?;
        assert_eq!(first.operation, 1);
        let encoded = first.json().to_string();
        assert!(encoded.contains("missing_owner_grant"));
        assert!(!encoded.contains("/private"));
        Ok(())
    }
}
