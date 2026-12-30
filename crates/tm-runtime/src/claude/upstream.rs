//! The host's one outbound operation: a streamed Messages turn.
//!
//! The request is built here from fixed constants and the authorized prompt;
//! no guest bytes, headers or identity are forwarded. The credential is held
//! by the host, read from a private file, and written only to the certificate
//! verified TLS 1.3 connection to the approved origin.

use serde_json::json;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// The only origin that may receive the credential.
pub const ORIGIN: &str = "api.anthropic.com";
const PORT: u16 = 443;
// How long the upstream may send or take nothing before the turn fails. It
// bounds silence, never a turn's length. The official SDKs default to the same.
const SILENCE: Duration = Duration::from_secs(10 * 60);
const ROUTE: &str = "/v1/messages";
// One SSE line carries at most one event; a text delta is far smaller.
const MAX_LINE: usize = 256 * 1024;
// Generous per-token wire size (event framing, JSON escapes), plus headers.
const BYTES_PER_TOKEN: usize = 1024;
const HEADER_ALLOWANCE: usize = 64 * 1024;

/// What went wrong, without prompt, reply or credential bytes.
#[derive(Debug)]
pub enum Error {
    /// The credential file is missing, shared, not a regular file or malformed.
    Credential(&'static str),
    /// The connection or TLS handshake failed.
    Connect(io::Error),
    /// The connection went quiet for longer than the upstream allows.
    Silent,
    /// The turn was cancelled by its owner.
    Cancelled,
    /// The upstream answered with this non-success status.
    Status(u16),
    /// The upstream broke the protocol or exceeded the response bound.
    Protocol(&'static str),
    /// The model stream reported this error type.
    Stream(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Credential(why) => write!(f, "Claude credential refused: {why}"),
            Self::Connect(error) => write!(f, "cannot reach the Claude upstream: {error}"),
            Self::Silent => f.write_str("Claude upstream went silent"),
            Self::Cancelled => f.write_str("Claude turn cancelled"),
            Self::Status(code) => write!(f, "Claude upstream refused the request: HTTP {code}"),
            Self::Protocol(why) => write!(f, "invalid Claude upstream response: {why}"),
            Self::Stream(kind) => write!(f, "Claude stream reported {kind}"),
        }
    }
}

impl std::error::Error for Error {}

/// The end-user API key, held by the host and never printed.
pub struct Credential(Vec<u8>);

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential(..)")
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

impl Credential {
    /// Read the key from a regular file with mode 0600.
    ///
    /// # Errors
    /// Refuses any other mode, a file that is not regular, or content that
    /// is not one printable token.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let mut file = std::fs::File::open(path).map_err(|_| Error::Credential("unreadable"))?;
        let meta = file
            .metadata()
            .map_err(|_| Error::Credential("unreadable"))?;
        if !meta.is_file() {
            return Err(Error::Credential("not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o777 != 0o600 {
                return Err(Error::Credential("mode is not 0600"));
            }
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|_| Error::Credential("unreadable"))?;
        while bytes.last().is_some_and(u8::is_ascii_whitespace) {
            bytes.pop();
        }
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_graphic) {
            wipe(&mut bytes);
            return Err(Error::Credential("not a single printable token"));
        }
        Ok(Self(bytes))
    }
}

/// Where the connection goes and which roots vouch for it.
#[derive(Debug)]
pub struct Upstream {
    name: String,
    address: Option<std::net::SocketAddr>,
    roots: RootCertStore,
    silence: Duration,
}

impl Upstream {
    /// The Anthropic API, verified against the public web roots; the name is
    /// resolved when the turn connects.
    pub fn anthropic() -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self {
            name: ORIGIN.into(),
            address: None,
            roots,
            silence: SILENCE,
        }
    }

    /// A stand-in endpoint for tests: connect to `address`, expect `name`
    /// signed by `root`.
    ///
    /// # Errors
    /// Fails if the root certificate is not valid DER.
    pub fn pinned(
        name: &str,
        address: std::net::SocketAddr,
        root: CertificateDer<'static>,
    ) -> Result<Self, rustls::Error> {
        let mut roots = RootCertStore::empty();
        roots.add(root)?;
        Ok(Self {
            name: name.into(),
            address: Some(address),
            roots,
            silence: SILENCE,
        })
    }

    /// Allow the connection to be silent for `silence` rather than ten minutes.
    #[must_use]
    pub fn silence(mut self, silence: Duration) -> Self {
        self.silence = silence;
        self
    }
}

/// Lets the invocation owner interrupt a turn in flight.
#[derive(Debug, Default)]
pub struct Cancellation {
    cancelled: AtomicBool,
    socket: Mutex<Option<TcpStream>>,
    // Wakes a turn still waiting for its connection.
    connecting: Mutex<Option<Sender<Option<io::Result<TcpStream>>>>>,
}

impl Cancellation {
    /// Stop the turn: a wait to connect, read or write ends at once.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(waiting) = self.connecting.lock().ok().and_then(|mut s| s.take()) {
            let _ = waiting.send(None);
        }
        if let Some(socket) = self.socket.lock().ok().and_then(|mut s| s.take()) {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    /// Run `open` aside: neither name resolution nor a connect can be
    /// interrupted, so a cancelled turn leaves it behind to fail on its own.
    fn connect(
        &self,
        open: impl FnOnce() -> io::Result<TcpStream> + Send + 'static,
    ) -> Result<TcpStream, Error> {
        let (send, receive) = mpsc::channel();
        *self
            .connecting
            .lock()
            .map_err(|_| Error::Connect(io::ErrorKind::Other.into()))? = Some(send.clone());
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(Error::Cancelled);
        }
        std::thread::spawn(move || {
            let _ = send.send(Some(open()));
        });
        match receive.recv() {
            Ok(Some(opened)) => opened.map_err(Error::Connect),
            _ => Err(Error::Cancelled),
        }
    }

    fn attach(&self, socket: &TcpStream) -> io::Result<()> {
        *self.socket.lock().map_err(|_| io::ErrorKind::Other)? = Some(socket.try_clone()?);
        if self.cancelled.load(Ordering::SeqCst) {
            self.cancel();
        }
        Ok(())
    }
}

/// How a finished turn ended, for the audit record.
#[derive(Debug, Eq, PartialEq)]
pub struct Completion {
    /// The model's stop reason, if it sent one.
    pub stop_reason: Option<String>,
    /// Output tokens the upstream reported, if any.
    pub output_tokens: Option<u64>,
    /// The key exchange group the connection negotiated.
    pub key_exchange: String,
    /// Response bytes read from the connection.
    pub received: usize,
}

impl Upstream {
    /// Send one streamed turn and hand each line of the event stream, without
    /// its terminator and blank separators included, to `on_line`.
    ///
    /// # Errors
    /// Reports connection, status, protocol, bound and stream failures.
    pub fn turn(
        &self,
        credential: &Credential,
        prompt: &str,
        max_tokens: u16,
        cancellation: &Cancellation,
        mut on_line: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<Completion, Error> {
        let result = self.exchange(credential, prompt, max_tokens, cancellation, &mut on_line);
        match result {
            Err(Error::Connect(_) | Error::Protocol(_))
                if cancellation.cancelled.load(Ordering::SeqCst) =>
            {
                Err(Error::Cancelled)
            }
            other => other,
        }
    }

    fn exchange(
        &self,
        credential: &Credential,
        prompt: &str,
        max_tokens: u16,
        cancellation: &Cancellation,
        on_line: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<Completion, Error> {
        let socket = match self.address {
            Some(address) => cancellation.connect(move || TcpStream::connect(address))?,
            None => {
                let name = self.name.clone();
                cancellation.connect(move || TcpStream::connect((name.as_str(), PORT)))?
            }
        };
        socket
            .set_read_timeout(Some(self.silence))
            .and_then(|()| socket.set_write_timeout(Some(self.silence)))
            .map_err(Error::Connect)?;
        cancellation.attach(&socket).map_err(Error::Connect)?;
        let mut tls = StreamOwned::new(self.connection()?, socket);

        let body = json!({
            "model": super::MODEL,
            "max_tokens": max_tokens,
            "stream": true,
            "messages": [{"role": "user", "content": prompt}],
        })
        .to_string();
        let mut request = Vec::with_capacity(512 + body.len());
        request.extend_from_slice(
            format!(
                "POST {ROUTE} HTTP/1.1\r\nhost: {}\r\nconnection: close\r\n\
                 accept: text/event-stream\r\ncontent-type: application/json\r\n\
                 anthropic-version: {}\r\ncontent-length: {}\r\nx-api-key: ",
                self.name,
                super::API_VERSION,
                body.len()
            )
            .as_bytes(),
        );
        request.extend_from_slice(&credential.0);
        request.extend_from_slice(b"\r\n\r\n");
        request.extend_from_slice(body.as_bytes());
        let sent = tls.write_all(&request).and_then(|()| tls.flush());
        wipe(&mut request);
        sent.map_err(|error| silent(Error::Connect(error)))?;

        let key_exchange = tls
            .conn
            .negotiated_key_exchange_group()
            .map_or_else(String::new, |group| format!("{:?}", group.name()));
        let bound = usize::from(max_tokens) * BYTES_PER_TOKEN + HEADER_ALLOWANCE;
        let mut reader = BufReader::new(Counted::new(tls, bound));
        let mut completion = read_response(&mut reader, on_line).map_err(silent)?;
        completion.key_exchange = key_exchange;
        completion.received = reader.get_ref().seen;
        Ok(completion)
    }

    fn connection(&self) -> Result<ClientConnection, Error> {
        let mut config = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Error::Connect(io::Error::other(e)))?
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        config.enable_sni = true;
        let name = ServerName::try_from(self.name.clone())
            .map_err(|e| Error::Connect(io::Error::other(e)))?;
        ClientConnection::new(Arc::new(config), name)
            .map_err(|e| Error::Connect(io::Error::other(e)))
    }
}

/// A read or write that waited out the socket's limit.
fn silent(error: Error) -> Error {
    match error {
        Error::Connect(io)
            if matches!(
                io.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Error::Silent
        }
        other => other,
    }
}

/// Reads at most `left` bytes from the connection, however it is framed.
struct Counted<R> {
    inner: R,
    left: usize,
    seen: usize,
}

impl<R> Counted<R> {
    fn new(inner: R, bound: usize) -> Self {
        Self {
            inner,
            left: bound,
            seen: 0,
        }
    }
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let room = buf.len().min(self.left);
        if room == 0 && !buf.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "response bound"));
        }
        let n = self.inner.read(&mut buf[..room])?;
        self.left -= n;
        self.seen += n;
        Ok(n)
    }
}

/// One line without its terminator; `None` at a clean end of stream.
pub(crate) fn read_line(reader: &mut impl BufRead) -> Result<Option<Vec<u8>>, Error> {
    let mut line = Vec::new();
    let n = reader
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', &mut line)
        .map_err(|e| match e.kind() {
            io::ErrorKind::InvalidData => Error::Protocol("response framing or bound"),
            _ => Error::Connect(e),
        })?;
    if n == 0 {
        return Ok(None);
    }
    if line.last() != Some(&b'\n') {
        return Err(Error::Protocol("line too long or truncated"));
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(line))
}

fn read_response(
    reader: &mut impl BufRead,
    on_line: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> Result<Completion, Error> {
    let status = read_line(reader)?.ok_or(Error::Protocol("no status line"))?;
    let status = std::str::from_utf8(&status)
        .ok()
        .and_then(|s| s.strip_prefix("HTTP/1.1 "))
        .and_then(|s| s.get(..3))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(Error::Protocol("bad status line"))?;
    let mut chunked = false;
    loop {
        let header = read_line(reader)?.ok_or(Error::Protocol("truncated headers"))?;
        if header.is_empty() {
            break;
        }
        let header = String::from_utf8_lossy(&header).to_ascii_lowercase();
        if let Some(value) = header.strip_prefix("transfer-encoding:") {
            chunked = value.trim() == "chunked";
        }
        if header.starts_with("content-encoding:") {
            return Err(Error::Protocol("encoded response"));
        }
    }
    if status != 200 {
        return Err(Error::Status(status));
    }
    if chunked {
        read_events(&mut BufReader::new(Chunked::new(reader)), on_line)
    } else {
        read_events(reader, on_line)
    }
}

/// Decodes HTTP/1.1 chunked framing.
pub(crate) struct Chunked<R> {
    inner: R,
    left: u64,
    done: bool,
}

impl<R: BufRead> Chunked<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            left: 0,
            done: false,
        }
    }

    fn next_chunk(&mut self) -> io::Result<()> {
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "bad chunk framing");
        let line = read_line(&mut self.inner)
            .map_err(|_| bad())?
            .ok_or_else(bad)?;
        let size = std::str::from_utf8(&line).map_err(|_| bad())?;
        let size = size.split(';').next().unwrap_or("").trim();
        self.left = u64::from_str_radix(size, 16).map_err(|_| bad())?;
        if self.left == 0 {
            // Trailers end at an empty line.
            while !read_line(&mut self.inner)
                .map_err(|_| bad())?
                .ok_or_else(bad)?
                .is_empty()
            {}
            self.done = true;
        }
        Ok(())
    }
}

impl<R: BufRead> Read for Chunked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 && !self.done {
            self.next_chunk()?;
        }
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        let room = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..room])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n as u64;
        if self.left == 0 {
            let mut crlf = [0; 2];
            self.inner.read_exact(&mut crlf)?;
            if &crlf != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "bad chunk framing",
                ));
            }
        }
        Ok(n)
    }
}

fn read_events(
    reader: &mut impl BufRead,
    on_line: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> Result<Completion, Error> {
    let mut done = Completion {
        stop_reason: None,
        output_tokens: None,
        key_exchange: String::new(),
        received: 0,
    };
    let mut stopped = false;
    while let Some(line) = read_line(reader)? {
        // Only well-formed events reach the caller.
        let Some(data) = line.strip_prefix(b"data:") else {
            on_line(&line).map_err(Error::Connect)?;
            continue;
        };
        let event: serde_json::Value =
            serde_json::from_slice(data).map_err(|_| Error::Protocol("event is not JSON"))?;
        on_line(&line).map_err(Error::Connect)?;
        match event["type"].as_str() {
            Some("message_delta") => {
                done.stop_reason = event["delta"]["stop_reason"].as_str().map(str::to_owned);
                done.output_tokens = event["usage"]["output_tokens"].as_u64();
            }
            Some("message_stop") => stopped = true,
            Some("error") => {
                return Err(Error::Stream(
                    event["error"]["type"]
                        .as_str()
                        .unwrap_or("unknown")
                        .to_owned(),
                ));
            }
            _ => {}
        }
    }
    if stopped {
        Ok(done)
    } else {
        Err(Error::Protocol("stream ended before message_stop"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_fips_build_uses_the_fips_module() {
        let fips = cfg!(feature = "fips");
        assert_eq!(aws_lc_rs::try_fips_mode().is_ok(), fips);
        assert_eq!(default_provider().fips(), fips);
    }

    #[test]
    fn a_name_that_does_not_resolve_is_a_connect_failure() {
        let mut upstream = Upstream::anthropic();
        upstream.name = "nowhere.invalid".into();
        let discard = |_: &[u8]| Ok(());
        let result = upstream.turn(
            &Credential(b"key".to_vec()),
            "hi",
            1,
            &Cancellation::default(),
            discard,
        );
        assert!(matches!(result, Err(Error::Connect(_))), "{result:?}");
    }

    #[test]
    fn a_chunk_cut_short_is_not_a_complete_answer() {
        let mut body = Chunked {
            inner: io::Cursor::new(b"5\r\nab".to_vec()),
            left: 0,
            done: false,
        };
        let error = body.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_socket_opened_after_cancellation_is_shut_at_once() -> io::Result<()> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let mut socket = TcpStream::connect(listener.local_addr()?)?;
        let _peer = listener.accept()?;
        let cancellation = Cancellation::default();
        cancellation.cancel();
        cancellation.attach(&socket)?;
        assert_eq!(socket.read(&mut [0])?, 0);
        Ok(())
    }

    #[test]
    fn cancelling_leaves_a_stalled_connect_behind() {
        let cancellation = Arc::new(Cancellation::default());
        let (started, connecting) = mpsc::channel();
        let (release, stalled) = mpsc::channel::<()>();
        let (done, returned) = mpsc::channel();
        let stop = cancellation.clone();
        std::thread::spawn(move || {
            let result = stop.connect(move || {
                let _ = started.send(());
                let _ = stalled.recv();
                Err(io::ErrorKind::TimedOut.into())
            });
            let _ = done.send(matches!(result, Err(Error::Cancelled)));
        });
        connecting.recv().expect("the connect starts");
        cancellation.cancel();
        let cancelled = returned
            .recv_timeout(Duration::from_secs(5))
            .expect("the connect outlived its cancellation");
        assert!(cancelled);
        drop(release);
    }
}
