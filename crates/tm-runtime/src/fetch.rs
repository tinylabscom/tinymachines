//! Fetching a published file the caller already knows the digest of.
//!
//! TLS only says who served the bytes. The caller decides what they are, by
//! hashing what was written before using it.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::claude::upstream::{Chunked, read_line};

/// How long the server may send or take nothing. It bounds silence, not length.
const SILENCE: Duration = Duration::from_secs(10 * 60);

/// Write the file at `url`, of at most `size` bytes, to `out`. Follows one
/// redirect, which is how release downloads are served.
///
/// # Errors
/// Refuses anything but `https`, a status other than 200, a longer file and a
/// connection that fails. `out` may then hold part of the file.
pub fn download(url: &str, size: u64, out: &mut dyn Write) -> io::Result<()> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Server {
        roots,
        address: None,
    }
    .download(url, size, out)
}

/// [`download`], given up on after `limit` in all: name lookup and connecting,
/// which take no timeout of their own, count too.
///
/// # Errors
/// As [`download`], and `TimedOut` once `limit` has passed. The request is then
/// left behind on its thread until this process ends.
pub fn download_within(url: &str, size: u64, limit: Duration) -> io::Result<Vec<u8>> {
    let url = url.to_owned();
    within(limit, move || {
        let mut out = Vec::new();
        download(&url, size, &mut out).map(|()| out)
    })
}

fn within(
    limit: Duration,
    fetch: impl FnOnce() -> io::Result<Vec<u8>> + Send + 'static,
) -> io::Result<Vec<u8>> {
    let (answer, answered) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // Nobody listens once the limit has passed.
        let _ = answer.send(fetch());
    });
    answered
        .recv_timeout(limit)
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// Whom to believe and where to connect. Tests stand in for both.
struct Server {
    roots: RootCertStore,
    /// Instead of port 443 of the URL's host.
    address: Option<SocketAddr>,
}

impl Server {
    fn download(&self, url: &str, size: u64, out: &mut dyn Write) -> io::Result<()> {
        match self.get(url, size, out)? {
            None => Ok(()),
            Some(next) => match self.get(&next, size, out)? {
                None => Ok(()),
                Some(_) => Err(bad("redirected twice")),
            },
        }
    }
}

fn bad(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.into())
}

/// The host and path of an `https` URL with no port or credentials.
fn split(url: &str) -> io::Result<(&str, &str)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| bad("only https is followed"))?;
    let (host, path) = rest.split_at(rest.find('/').ok_or_else(|| bad("no path"))?);
    if host.contains(['@', ':']) || url.contains(|c: char| c.is_ascii_control() || c == ' ') {
        return Err(bad("malformed URL"));
    }
    Ok((host, path))
}

impl Server {
    /// One request: the redirect's target, or nothing once the file is written.
    fn get(&self, url: &str, size: u64, out: &mut dyn Write) -> io::Result<Option<String>> {
        let (host, path) = split(url)?;
        let config = ClientConfig::builder_with_provider(default_provider().into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
        let tls = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
        let socket = match self.address {
            Some(address) => TcpStream::connect(address)?,
            None => TcpStream::connect((host, 443))?,
        };
        socket.set_read_timeout(Some(SILENCE))?;
        socket.set_write_timeout(Some(SILENCE))?;
        let mut tls = StreamOwned::new(tls, socket);
        write!(
            tls,
            "GET {path} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\
             user-agent: tinymachine\r\n\r\n"
        )?;
        tls.flush()?;
        read_answer(&mut BufReader::new(tls), size, out)
    }
}

fn read_answer(
    reader: &mut impl BufRead,
    size: u64,
    out: &mut dyn Write,
) -> io::Result<Option<String>> {
    let mut line = || {
        read_line(reader)
            .map_err(|error| bad(error.to_string()))?
            .ok_or_else(|| bad("the answer was cut short"))
    };
    let status = String::from_utf8_lossy(&line()?).into_owned();
    let status = status
        .strip_prefix("HTTP/1.1 ")
        .and_then(|s| s.get(..3))
        // It is repeated in errors, which go to a terminal.
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| bad("bad status line"))?
        .to_owned();
    let (mut location, mut length, mut chunked) = (None, None, false);
    loop {
        let header = String::from_utf8_lossy(&line()?).into_owned();
        let Some((key, value)) = header.split_once(':') else {
            if header.is_empty() {
                break;
            }
            return Err(bad("bad header"));
        };
        let value = value.trim();
        match key.to_ascii_lowercase().as_str() {
            "location" => location = Some(value.to_owned()),
            "content-length" => length = value.parse::<u64>().ok(),
            "transfer-encoding" => chunked = value.eq_ignore_ascii_case("chunked"),
            "content-encoding" => return Err(bad("encoded response")),
            _ => {}
        }
    }
    match status.as_str() {
        "301" | "302" | "303" | "307" | "308" => {
            location.map(Some).ok_or_else(|| bad("redirect to nowhere"))
        }
        "200" => {
            // One byte over tells a longer file from one exactly this long.
            let written = if chunked {
                io::copy(&mut Chunked::new(reader).take(size.saturating_add(1)), out)?
            } else {
                let length = length.ok_or_else(|| bad("no content length"))?;
                let written = io::copy(&mut reader.take(length.min(size + 1)), out)?;
                if written < length.min(size + 1) {
                    return Err(bad("the file was cut short"));
                }
                written
            };
            if written > size {
                return Err(bad("the file is longer than published"));
            }
            Ok(None)
        }
        status => Err(bad(format!("the server answered {status}"))),
    }
}

#[cfg(test)]
#[allow(dead_code, clippy::duplicate_mod)] // A part of the connector's stand-in server.
#[path = "../tests/support/tls_upstream.rs"]
mod support;

#[cfg(test)]
mod tests {
    use super::support::{CA, Reply, serve_each};
    use super::*;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    /// What a download of `/file` gives when a server answers with `replies`.
    fn served(replies: &[&'static str], trusted: bool) -> (io::Result<()>, Vec<u8>, Vec<String>) {
        let replies = replies
            .iter()
            .map(|&reply| -> Reply {
                Box::new(move |tls| {
                    tls.write_all(reply.as_bytes()).expect("reply");
                    tls.conn.send_close_notify();
                    tls.flush().expect("flush");
                })
            })
            .collect();
        let (address, seen) = serve_each(replies);
        let mut roots = RootCertStore::empty();
        if trusted {
            roots
                .add(CertificateDer::from_pem_slice(CA).expect("ca"))
                .expect("root");
        }
        let server = Server {
            roots,
            address: Some(address),
        };
        let mut out = Vec::new();
        let result = server.download("https://api.anthropic.com/file", 4, &mut out);
        (result, out, seen.iter().collect())
    }

    const MOVED: &str = "HTTP/1.1 302 Found\r\nLocation: https://api.anthropic.com/there\r\n\r\n";
    const FILE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npack";

    #[test]
    fn a_silent_server_is_given_up_on() {
        let started = std::time::Instant::now();
        let silent = within(Duration::from_millis(50), || {
            std::thread::sleep(Duration::from_secs(60));
            Ok(Vec::new())
        });
        assert_eq!(silent.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(30));
        let prompt = within(Duration::from_secs(60), || Ok(b"pack".to_vec()));
        assert_eq!(prompt.unwrap(), b"pack");
    }

    #[test]
    fn a_download_follows_one_redirect_and_no_more() {
        let (result, out, asked) = served(&[MOVED, FILE], true);
        result.unwrap();
        assert_eq!(out, b"pack");
        assert!(asked[0].starts_with("GET /file HTTP/1.1\r\n"), "{asked:?}");
        assert!(asked[1].starts_with("GET /there HTTP/1.1\r\n"), "{asked:?}");
        assert!(served(&[FILE], true).0.is_ok());
        assert!(served(&[MOVED, MOVED], true).0.is_err());
    }

    #[test]
    fn a_server_that_cannot_prove_its_name_is_sent_nothing() {
        let (result, out, asked) = served(&[FILE], false);
        assert!(result.is_err());
        assert!(out.is_empty() && asked.is_empty());
        assert!(download("http://api.anthropic.com/file", 4, &mut Vec::new()).is_err());
        // Nothing here has a certificate for this machine's own name.
        assert!(download("https://localhost/file", 4, &mut Vec::new()).is_err());
    }

    fn answer(response: &str) -> (io::Result<Option<String>>, Vec<u8>) {
        let mut out = Vec::new();
        let result = read_answer(&mut response.as_bytes(), 4, &mut out);
        (result, out)
    }

    #[test]
    fn a_whole_file_and_a_redirect_are_read() {
        for response in [
            "HTTP/1.1 200 OK\r\nServer: any\r\nContent-Length: 4\r\n\r\npack",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npack\r\n0\r\n\r\n",
        ] {
            let (result, out) = answer(response);
            assert_eq!((result.unwrap(), out.as_slice()), (None, &b"pack"[..]));
        }
        let (result, _) = answer("HTTP/1.1 302 Found\r\nLocation: https://a/B?c=D\r\n\r\n");
        assert_eq!(result.unwrap().unwrap(), "https://a/B?c=D");
    }

    #[test]
    fn what_is_not_the_published_file_is_refused() {
        for response in [
            "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\npack",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\npacks",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npa",
            "HTTP/1.1 200 OK\r\n\r\npack",
            "HTTP/1.1 200 OK\r\nnot a header\r\n\r\npack",
            "HTTP/2 200\r\n\r\npack",
            "HTTP/1.1 \x1bc  reset\r\n\r\npack",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\npack",
            "HTTP/1.1 302 Found\r\n\r\n",
        ] {
            let refused = answer(response).0.unwrap_err().to_string();
            assert!(!refused.contains(char::is_control), "{response:?}");
        }
        for url in ["http://a/b", "https://a", "https://u@a/b", "https://a:1/b"] {
            assert!(split(url).is_err(), "{url}");
        }
    }
}
