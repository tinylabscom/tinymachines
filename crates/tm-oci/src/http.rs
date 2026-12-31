//! A blocking HTTPS GET for talking to servers that may be hostile.
//!
//! One request per connection. Every length, header and address the server
//! chooses is bounded or checked before it is used.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::{Error, guard};

const MAX_REDIRECTS: usize = 5;
/// Bytes of status line and headers in one answer, or of its trailers.
const MAX_HEAD: usize = 64 * 1024;
const MAX_CHUNK_LINE: usize = 1024;

/// An absolute `http` or `https` URL that is safe to put in a request.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Url {
    https: bool,
    /// Lowercase, an IPv6 address without its brackets.
    host: String,
    port: u16,
    /// Path and query, starting with `/`.
    path: String,
}

impl Url {
    /// Refuses user information, and bytes that could end the request line.
    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        Self::parts(text).ok_or(Error::BadResponse("bad URL"))
    }

    fn parts(text: &str) -> Option<Self> {
        if !text.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
            return None;
        }
        let (scheme, rest) = text.split('#').next()?.split_once("://")?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let (host, port) = match authority.strip_prefix('[') {
            Some(rest) => {
                let (host, port) = rest.split_once(']')?;
                (host.parse::<Ipv6Addr>().ok()?.to_string(), port)
            }
            None => {
                let (host, port) =
                    authority.split_at(authority.find(':').unwrap_or(authority.len()));
                let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
                if host.is_empty() || !host.bytes().all(allowed) {
                    return None;
                }
                (host.to_ascii_lowercase(), port)
            }
        };
        let port = match port.strip_prefix(':') {
            Some(port) => decimal(port)?.try_into().ok()?,
            None if port.is_empty() => Self::default_port(https),
            None => return None,
        };
        let slash = if path.starts_with('/') { "" } else { "/" };
        Some(Self {
            https,
            host,
            port,
            path: format!("{slash}{path}"),
        })
    }

    fn default_port(https: bool) -> u16 {
        if https { 443 } else { 80 }
    }

    /// Where a `Location` seen at this URL leads.
    fn join(&self, location: &str) -> Result<Self, Error> {
        let scheme = if self.https { "https" } else { "http" };
        if location.starts_with("//") {
            return Self::parse(&format!("{scheme}:{location}"));
        }
        let first = location.split(['/', '?', '#']).next().unwrap_or("");
        if first.contains(':') {
            return Self::parse(location);
        }
        let base = self.path.split('?').next().unwrap_or("");
        let directory = &base[..base.rfind('/').map_or(0, |slash| slash + 1)];
        let base = match location.bytes().next() {
            Some(b'/') => "",
            Some(b'?') => base,
            Some(b'#') | None => return Err(Error::BadResponse("bad redirect")),
            Some(_) => directory,
        };
        Self::parse(&format!("{scheme}://{}{base}{location}", self.authority()))
    }

    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == Self::default_port(self.https) {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Whether a token for one of these may be sent to the other.
    pub(crate) fn same_origin(&self, other: &Self) -> bool {
        (self.https, &self.host, self.port) == (other.https, &other.host, other.port)
    }

    /// Adds a query parameter.
    pub(crate) fn query(&mut self, name: &str, value: &str) {
        self.path
            .push(if self.path.contains('?') { '&' } else { '?' });
        self.path.push_str(name);
        self.path.push('=');
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                self.path.push(char::from(byte));
            } else {
                self.path.push_str(&format!("%{byte:02X}"));
            }
        }
    }

    fn unreachable(&self, error: io::Error) -> Error {
        Error::Unreachable {
            host: self.host.clone(),
            error,
        }
    }

    fn forbidden(&self, why: &'static str) -> Error {
        Error::Forbidden {
            host: self.host.clone(),
            why,
        }
    }
}

/// Digits only: `parse` alone would take a sign.
fn decimal(text: &str) -> Option<u64> {
    if text.bytes().all(|b| b.is_ascii_digit()) {
        text.parse().ok()
    } else {
        None
    }
}

/// Makes requests, over HTTPS to public addresses only.
#[derive(Debug)]
pub(crate) struct Client {
    /// How long to wait to resolve a name, to connect, or for the next bytes.
    pub(crate) silence: Duration,
    /// The one address plain HTTP may reach. Only tests set it.
    pub(crate) loopback: Option<SocketAddr>,
}

impl Client {
    /// Follows redirects, and gives up at `deadline` however steadily the
    /// server sends. `token` goes to the origin of `url` and nowhere else.
    pub(crate) fn get(
        &self,
        mut url: Url,
        accept: &str,
        mut token: Option<&str>,
        deadline: Instant,
    ) -> Result<Response, Error> {
        for _ in 0..=MAX_REDIRECTS {
            let mut request = format!(
                "GET {} HTTP/1.1\r\nhost: {}\r\nconnection: close\r\n\
                 user-agent: tinymachine\r\naccept: {accept}\r\n",
                url.path,
                url.authority()
            );
            if let Some(token) = token {
                request.push_str(&format!("authorization: Bearer {token}\r\n"));
            }
            request.push_str("\r\n");
            let stream = self.exchange(&url, request.as_bytes(), deadline)?;
            let response = Response::read(stream, url)?;
            if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            let location = response
                .one("location")?
                .ok_or(Error::BadResponse("redirect without a location"))?;
            url = response.url.join(location)?;
            if !url.same_origin(&response.url) {
                token = None;
            }
        }
        Err(Error::BadResponse("too many redirects"))
    }

    /// Sends `request` and returns the stream its answer arrives on.
    fn exchange(
        &self,
        url: &Url,
        request: &[u8],
        deadline: Instant,
    ) -> Result<Box<dyn Read>, Error> {
        let mut socket = Timed {
            socket: self.connect(url, deadline)?,
            silence: self.silence,
            deadline,
        };
        let sent: io::Result<Box<dyn Read>> = if url.https {
            let mut tls = StreamOwned::new(tls(&url.host).map_err(|e| url.unreachable(e))?, socket);
            tls.write_all(request)
                .and_then(|()| tls.flush())
                .map(|()| Box::new(tls) as _)
        } else {
            socket.write_all(request).map(|()| Box::new(socket) as _)
        };
        sent.map_err(|error| url.unreachable(error))
    }

    /// Connects to an address that was checked, so a second lookup cannot
    /// swap in another.
    fn connect(&self, url: &Url, deadline: Instant) -> Result<TcpStream, Error> {
        if !url.https && self.loopback.is_none() {
            return Err(url.forbidden("not HTTPS"));
        }
        let wait = || remaining(self.silence, deadline).map_err(|e| url.unreachable(e));
        let addresses = resolve(&url.host, url.port, wait()?).map_err(|e| url.unreachable(e))?;
        for address in &addresses {
            if url.https {
                if let Some(why) = guard::classify(address.ip()) {
                    return Err(url.forbidden(why));
                }
            } else if Some(*address) != self.loopback {
                return Err(url.forbidden("not HTTPS"));
            }
        }
        let mut last = io::Error::other("the name has no address");
        for address in addresses {
            match TcpStream::connect_timeout(&address, wait()?) {
                Ok(socket) => return Ok(socket),
                Err(error) => last = error,
            }
        }
        Err(url.unreachable(last))
    }
}

/// `silence`, or less when `deadline` is nearer.
fn remaining(silence: Duration, deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the download took too long",
        ));
    }
    Ok(left.min(silence))
}

/// A lookup cannot be interrupted, so a slow one is left behind on its thread.
fn resolve(host: &str, port: u16, wait: Duration) -> io::Result<Vec<SocketAddr>> {
    let (send, receive) = mpsc::channel();
    let host = host.to_owned();
    std::thread::spawn(move || {
        let _ = send.send((host.as_str(), port).to_socket_addrs());
    });
    match receive.recv_timeout(wait) {
        Ok(addresses) => Ok(addresses?.collect()),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "name lookup timed out",
        )),
    }
}

fn tls(host: &str) -> io::Result<ClientConnection> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(default_provider().into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)
}

/// A socket on which no wait outlasts `silence` or the deadline.
struct Timed {
    socket: TcpStream,
    silence: Duration,
    deadline: Instant,
}

/// Unix reports a socket timeout as `WouldBlock`.
fn timed_out(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::WouldBlock {
        io::Error::new(io::ErrorKind::TimedOut, "the server stopped sending")
    } else {
        error
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let wait = remaining(self.silence, self.deadline)?;
        self.socket.set_read_timeout(Some(wait))?;
        loop {
            match self.socket.read(buf) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                read => return read.map_err(timed_out),
            }
        }
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let wait = remaining(self.silence, self.deadline)?;
        self.socket.set_write_timeout(Some(wait))?;
        self.socket.write(buf).map_err(timed_out)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

/// An answer whose body has not been read.
pub(crate) struct Response {
    pub(crate) status: u16,
    /// Where it came from, after redirects.
    pub(crate) url: Url,
    /// Names are lowercase.
    headers: Vec<(String, String)>,
    reader: BufReader<Box<dyn Read>>,
}

impl Response {
    fn read(stream: Box<dyn Read>, url: Url) -> Result<Self, Error> {
        let mut reader = BufReader::new(stream);
        let mut left = MAX_HEAD;
        let status = line(&mut reader, &mut left, &url)?;
        let status = status
            .strip_prefix("HTTP/1.1 ")
            .map(|rest| rest.split(' ').next().unwrap_or(""))
            .filter(|code| code.len() == 3)
            .and_then(decimal)
            .and_then(|code| u16::try_from(code).ok())
            .ok_or(Error::BadResponse("bad status line"))?;
        let mut headers = Vec::new();
        loop {
            let header = line(&mut reader, &mut left, &url)?;
            if header.is_empty() {
                break;
            }
            // A space in the name is a folded line, or a header some other
            // reader would see differently.
            let (name, value) = header
                .split_once(':')
                .filter(|(name, _)| !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic()))
                .ok_or(Error::BadResponse("bad header"))?;
            headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
        Ok(Self {
            status,
            url,
            headers,
            reader,
        })
    }

    /// Every value of a header.
    pub(crate) fn all(&self, name: &str) -> impl Iterator<Item = &str> {
        self.headers
            .iter()
            .filter(move |(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The value of a header that must not be repeated.
    fn one(&self, name: &str) -> Result<Option<&str>, Error> {
        let mut values = self.all(name);
        let value = values.next();
        if values.next().is_some() {
            return Err(Error::BadResponse("repeated header"));
        }
        Ok(value)
    }

    /// Hands the body of a successful answer to `sink`, never more than
    /// `limit` bytes. An error may come after some were handed over.
    pub(crate) fn body(mut self, limit: u64, sink: Sink) -> Result<(), Error> {
        if self.status != 200 {
            return Err(Error::Status {
                host: self.url.host,
                code: self.status,
            });
        }
        let length = self.one("content-length")?;
        match (self.one("transfer-encoding")?, length) {
            (None, Some(length)) => {
                let length = Some(length)
                    .filter(|length| !length.is_empty())
                    .and_then(decimal)
                    .ok_or(Error::BadResponse("bad content length"))?;
                if length > limit {
                    return Err(TOO_LONG);
                }
                self.pass_exactly(length, sink)
            }
            (Some(coding), None) if coding.eq_ignore_ascii_case("chunked") => {
                self.pass_chunks(limit, sink)
            }
            (Some(_), _) => Err(Error::BadResponse("unsupported transfer encoding")),
            (None, None) => self.pass_to_end(limit, sink),
        }
    }

    fn pass_chunks(&mut self, mut limit: u64, sink: Sink) -> Result<(), Error> {
        loop {
            let size = line(&mut self.reader, &mut { MAX_CHUNK_LINE }, &self.url)?;
            let size = size.split(';').next().unwrap_or("").trim_end();
            if !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::BadResponse("bad chunk"));
            }
            let size =
                u64::from_str_radix(size, 16).map_err(|_| Error::BadResponse("bad chunk"))?;
            if size == 0 {
                break;
            }
            limit = limit.checked_sub(size).ok_or(TOO_LONG)?;
            self.pass_exactly(size, sink)?;
            if !line(&mut self.reader, &mut { MAX_CHUNK_LINE }, &self.url)?.is_empty() {
                return Err(Error::BadResponse("bad chunk"));
            }
        }
        let mut left = MAX_HEAD;
        while !line(&mut self.reader, &mut left, &self.url)?.is_empty() {}
        Ok(())
    }

    fn pass_exactly(&mut self, mut left: u64, sink: Sink) -> Result<(), Error> {
        while left > 0 {
            match self.pass(left, sink)? {
                0 => return Err(Error::BadResponse("body cut short")),
                passed => left -= passed,
            }
        }
        Ok(())
    }

    fn pass_to_end(&mut self, mut limit: u64, sink: Sink) -> Result<(), Error> {
        loop {
            match self.pass(limit, sink)? {
                0 if self.buffered()?.is_empty() => return Ok(()),
                0 => return Err(TOO_LONG),
                passed => limit -= passed,
            }
        }
    }

    /// Hands over the next bytes, at most `most`, and says how many.
    fn pass(&mut self, most: u64, sink: Sink) -> Result<u64, Error> {
        let bytes = self.buffered()?;
        let bytes = &bytes[..bytes.len().min(usize::try_from(most).unwrap_or(usize::MAX))];
        sink(bytes)?;
        let passed = bytes.len();
        self.reader.consume(passed);
        Ok(passed as u64)
    }

    /// The next bytes without consuming them; none at the end of the stream.
    fn buffered(&mut self) -> Result<&[u8], Error> {
        self.reader
            .fill_buf()
            .map_err(|error| self.url.unreachable(error))
    }
}

/// Takes body bytes as they arrive.
type Sink<'a> = &'a mut dyn FnMut(&[u8]) -> io::Result<()>;

const TOO_LONG: Error = Error::BadResponse("body too long");

/// The next line without its ending. Its length is taken from `left`.
fn line(reader: &mut impl BufRead, left: &mut usize, url: &Url) -> Result<String, Error> {
    let mut line = Vec::new();
    let read = reader
        .take(*left as u64)
        .read_until(b'\n', &mut line)
        .map_err(|error| url.unreachable(error))?;
    *left -= read;
    if line.pop() != Some(b'\n') {
        return Err(Error::BadResponse("line too long or cut short"));
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| Error::BadResponse("header is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    fn read(raw: &[u8]) -> Result<Response, Error> {
        Response::read(Box::new(io::Cursor::new(raw.to_vec())), url("https://a/"))
    }

    fn body(head: &str, body: &str, limit: u64) -> Result<Vec<u8>, Error> {
        let mut got = Vec::new();
        read(format!("HTTP/1.1 200 OK\r\n{head}\r\n{body}").as_bytes())?.body(
            limit,
            &mut |bytes| {
                got.extend_from_slice(bytes);
                Ok(())
            },
        )?;
        Ok(got)
    }

    #[test]
    fn urls_that_could_mislead_are_refused() {
        for bad in [
            "",
            "a/b",
            "ftp://a/",
            "file:///etc/passwd",
            "https://",
            "https:///x",
            "https://user@a/",
            "https://a:b@c/",
            "https://a\\@b/",
            "https://a/ b",
            "https://a/\r\nx: y",
            "https://a:/",
            "https://a:+1/",
            "https://a:65536/",
            "https://a%2eb/",
            "https://é/",
            "https://[::1/",
            "https://[::1]x/",
            "https://[fe80::1%25en0]/",
            "https://[127.0.0.1]/",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(url("HTTPS://A.b:443/x#y"), url("https://a.b/x"));
        assert_eq!(url("https://a?x=/").path, "/?x=/");
        assert_eq!(url("https://[0:0::1]:5/").authority(), "[::1]:5");
    }

    #[test]
    fn a_location_is_resolved_against_the_url_it_came_from() {
        let base = url("https://a:5/b/c?d=/e");
        for (location, want) in [
            ("https://x/y", "https://x/y"),
            ("http://x/y", "http://x/y"),
            ("//x/y", "https://x/y"),
            ("/y?z=https://q", "https://a:5/y?z=https://q"),
            ("y", "https://a:5/b/y"),
            ("?y", "https://a:5/b/c?y"),
        ] {
            assert_eq!(base.join(location).unwrap(), url(want), "{location}");
        }
        for bad in ["", "#x", "javascript:x", "https:x", "//u@x/", "/a b"] {
            assert!(base.join(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_origin_is_scheme_host_and_port() {
        let a = url("https://a/x");
        assert!(a.same_origin(&url("https://A:443/y")));
        for other in [
            "https://a:444/",
            "http://a:443/",
            "https://b/",
            "https://a./",
        ] {
            assert!(!a.same_origin(&url(other)), "{other}");
        }
    }

    #[test]
    fn query_values_are_escaped() {
        let mut url = url("https://a/t?x=1");
        url.query("s", "a b&c=\r\n:/~");
        assert_eq!(url.path, "/t?x=1&s=a%20b%26c%3D%0D%0A%3A%2F~");
    }

    #[test]
    fn bodies_are_read_however_they_are_framed() {
        assert_eq!(body("Content-Length: 3\r\n", "abc", 3).unwrap(), b"abc");
        assert_eq!(body("", "abc", 3).unwrap(), b"abc");
        assert_eq!(
            body(
                "Transfer-Encoding: Chunked\r\n",
                "2;x=y\r\nab\r\n1\r\nc\r\n0\r\nt: u\r\n\r\n",
                3
            )
            .unwrap(),
            b"abc"
        );
        assert_eq!(body("content-length: 0\r\n", "", 0).unwrap(), b"");
    }

    #[test]
    fn bad_framing_is_refused() {
        let chunked = "transfer-encoding: chunked\r\n";
        let long = "0".repeat(MAX_CHUNK_LINE);
        for (head, text) in [
            // Over the limit of 3, however framed.
            ("content-length: 4\r\n", "abcd"),
            ("content-length: 18446744073709551615\r\n", ""),
            ("content-length: 99999999999999999999999\r\n", ""),
            ("", "abcd"),
            (chunked, "4\r\nabcd\r\n0\r\n\r\n"),
            (chunked, "2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n"),
            (chunked, "ffffffffffffffff\r\nab"),
            (chunked, "1ffffffffffffffff\r\nab"),
            // Short.
            ("content-length: 3\r\n", "ab"),
            (chunked, "3\r\nab"),
            (chunked, "2\r\nab\r\n"),
            (chunked, "2\r\nab\r\n0\r\n"),
            // Malformed or ambiguous.
            ("content-length: +3\r\n", "abc"),
            ("content-length: \r\n", "abc"),
            ("content-length: 3, 3\r\n", "abc"),
            ("content-length: 3\r\ncontent-length: 3\r\n", "abc"),
            (
                "content-length: 3\r\ntransfer-encoding: chunked\r\n",
                "0\r\n\r\n",
            ),
            ("transfer-encoding: gzip, chunked\r\n", "0\r\n\r\n"),
            ("content-length : 3\r\n", "abc"),
            ("a: b\r\n content-length: 3\r\n", "abc"),
            ("no colon\r\n", "abc"),
            (chunked, "+2\r\nab\r\n0\r\n\r\n"),
            (chunked, "\r\n"),
            (chunked, "2\r\nabXX0\r\n\r\n"),
            (chunked, &long),
        ] {
            let got = body(head, text, 3);
            assert!(got.is_err(), "{head:?} {text:?}: {got:?}");
        }
    }

    #[test]
    fn a_head_is_bounded_and_well_formed() {
        for raw in [
            "",
            "HTTP/1.1 200 OK\r\n",
            "HTTP/1.0 200 OK\r\n\r\n",
            "HTTP/1.1 +20 OK\r\n\r\n",
            "HTTP/1.1 2000\r\n\r\n",
            "HTTP/1.1 20\r\n\r\n",
        ] {
            assert!(read(raw.as_bytes()).is_err(), "{raw:?}");
        }
        assert_eq!(read(b"HTTP/1.1 404\r\n\r\n").unwrap().status, 404);
        let long = format!("HTTP/1.1 200 OK\r\nx: {}\r\n\r\n", "y".repeat(60 << 10));
        assert!(read(long.as_bytes()).is_ok());
        for flood in ["a: b\r\n".repeat(MAX_HEAD / 5), "x".repeat(MAX_HEAD + 1)] {
            let got = read(format!("HTTP/1.1 200 OK\r\n{flood}\r\n\r\n").as_bytes());
            assert!(matches!(got, Err(Error::BadResponse(_))));
        }
    }

    #[test]
    fn only_success_has_a_body() {
        let response = read(b"HTTP/1.1 429 Slow\r\n\r\nabc").unwrap();
        let got = response.body(9, &mut |_| panic!("a body was read"));
        assert!(matches!(got, Err(Error::Status { code: 429, .. })));
    }

    fn client(loopback: Option<SocketAddr>) -> Client {
        Client {
            silence: Duration::from_millis(200),
            loopback,
        }
    }

    fn refusal(client: &Client, to: &str, within: Duration) -> String {
        let deadline = Instant::now() + within;
        match client.get(url(to), "*/*", None, deadline) {
            Ok(_) => panic!("{to} answered"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn a_connection_that_must_not_be_made_is_refused() {
        let minute = Duration::from_secs(60);
        let here: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:2".parse().unwrap();
        for (client, to) in [
            (client(None), "http://127.0.0.1:1/"),
            (client(Some(other)), "http://127.0.0.1:1/"),
            (client(None), "https://127.0.0.1/"),
        ] {
            let text = refusal(&client, to, minute);
            assert!(text.contains("refusing to connect"), "{to}: {text}");
        }
        // HTTPS is refused for where it leads, not as if it were plain HTTP.
        let text = refusal(&client(None), "https://127.0.0.1/", minute);
        assert!(text.contains("loopback"), "{text}");
        // Nothing listens on port 1.
        let text = refusal(&client(Some(here)), "http://127.0.0.1:1/", minute);
        assert!(text.contains("cannot download"), "{text}");
        let text = refusal(&client(Some(here)), "http://127.0.0.1:1/", Duration::ZERO);
        assert!(text.contains("took too long"), "{text}");
    }

    #[test]
    fn a_silent_server_is_given_up_on() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut socket = Timed {
            socket: TcpStream::connect(listener.local_addr().unwrap()).unwrap(),
            silence: Duration::from_millis(50),
            deadline: Instant::now() + Duration::from_secs(60),
        };
        let _held = listener.accept().unwrap();
        socket.write_all(b"GET").unwrap();
        socket.flush().unwrap();
        let error = socket.read(&mut [0]).unwrap_err();
        assert_eq!(error.to_string(), "the server stopped sending");
    }

    #[test]
    fn tls_is_set_up_for_a_name_that_can_have_a_certificate() {
        assert!(tls("registry.example").is_ok());
        assert!(tls("not a name").is_err());
    }

    #[test]
    fn a_damaged_answer_is_bounded() {
        for seed in [
            "HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3;x\r\nabc\r\n0\r\nt: u\r\n\r\n",
        ] {
            crate::fuzz_support::fuzz(seed.as_bytes(), |bytes| {
                let Ok(response) = read(bytes) else { return };
                let mut got = 0;
                let _ = response.body(64, &mut |part| {
                    got += part.len();
                    Ok(())
                });
                assert!(got <= 64, "{bytes:?}");
            });
        }
    }

    #[test]
    fn a_damaged_url_or_redirect_keeps_its_parts_clean() {
        let base = url("https://a:5/b/c?d=/e");
        for seed in ["https://u.example:8443/a/b?c=d#e", "//x/y", "/y?z", "../y"] {
            crate::fuzz_support::fuzz(seed.as_bytes(), |bytes| {
                let Ok(text) = std::str::from_utf8(bytes) else {
                    return;
                };
                for url in [Url::parse(text), base.join(text)].into_iter().flatten() {
                    // Both are written into the request as they stand.
                    for part in [url.authority(), url.path] {
                        assert!(
                            !part.contains(|c: char| c.is_whitespace() || c.is_control()),
                            "{text:?}"
                        );
                    }
                }
            });
        }
    }
}
