//! Downloads public images from OCI registries.

use std::io::Write;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA256};
use serde::Deserialize;

use crate::http::{Client, Response, Url};
use crate::reference::validate_digest;
use crate::{ContentDescriptor, Error, ImageReference, OciManifest};

const SILENCE: Duration = Duration::from_secs(30);
const REQUEST: Duration = Duration::from_secs(60);
/// The slowest a blob may arrive, on top of `REQUEST`.
const MIN_BYTES_PER_SECOND: u64 = 64 * 1024;
const MAX_MANIFEST: u64 = 4 * 1024 * 1024;
const MAX_BLOB: u64 = 2 * 1024 * 1024 * 1024;
/// Docker's own limit.
const MAX_LAYERS: usize = 127;
/// Of all layers together, as downloaded.
const MAX_LAYER_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_TOKEN: u64 = 64 * 1024;
const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json";

/// The image a name led to, for one architecture.
#[derive(Debug, Clone)]
pub struct Resolved {
    /// Digest of the image's own manifest, not of an index listing it.
    pub digest: String,
    /// The image configuration.
    pub config: ContentDescriptor,
    /// The layers, lowest first.
    pub layers: Vec<ContentDescriptor>,
}

/// Downloads from public registries, anonymously and over HTTPS only.
#[derive(Debug)]
pub struct Registry {
    http: Client,
    /// The longest a request may take, apart from what a blob's size adds.
    request: Duration,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// A client for public registries.
    pub fn new() -> Self {
        Self {
            http: Client {
                silence: SILENCE,
                loopback: None,
            },
            request: REQUEST,
        }
    }

    /// Also allows plain HTTP to `address`, and changes nothing else.
    #[cfg(test)]
    pub(crate) fn loopback(address: std::net::SocketAddr) -> Self {
        let mut registry = Self::new();
        registry.http.loopback = Some(address);
        registry
    }

    /// Finds the Linux image for `arch` (`amd64` or `arm64`) that `image`
    /// names.
    ///
    /// # Errors
    /// Refuses content that does not match its digest, and descriptors with a
    /// malformed digest or a size over the limit, and too many layers or bytes
    /// of them.
    pub fn manifest(&self, image: &ImageReference, arch: &str) -> Result<Resolved, Error> {
        let (mut digest, manifest) = match (&image.digest, &image.tag) {
            (Some(digest), _) => self.manifest_at(image, digest, true)?,
            (None, Some(tag)) => self.manifest_at(image, tag, false)?,
            (None, None) => return Err(Error::InvalidReference("no tag or digest".into())),
        };
        let manifest = match manifest {
            OciManifest::Image(manifest) => manifest,
            OciManifest::ImageIndex(index) => {
                let entry = index
                    .manifests
                    .iter()
                    .find(|entry| entry.platform.as_ref().is_some_and(|p| p.is_linux(arch)))
                    .ok_or_else(|| Error::NoPlatform { arch: arch.into() })?;
                checked_digest(&entry.digest)?;
                match self.manifest_at(image, &entry.digest, true)? {
                    (found, OciManifest::Image(manifest)) => {
                        digest = found;
                        manifest
                    }
                    _ => return Err(Error::BadResponse("an index lists another index")),
                }
            }
        };
        if checked_size(&manifest.config)? > MAX_MANIFEST {
            return Err(Error::BadResponse("image configuration too large"));
        }
        if manifest.layers.len() > MAX_LAYERS {
            return Err(Error::BadResponse("more than 127 layers"));
        }
        let mut total = 0;
        for layer in &manifest.layers {
            total += checked_size(layer)?;
        }
        if total > MAX_LAYER_BYTES {
            return Err(Error::BadResponse("over 4 GiB of layers"));
        }
        Ok(Resolved {
            digest,
            config: manifest.config,
            layers: manifest.layers,
        })
    }

    /// Downloads a blob of `image` into `out`.
    ///
    /// # Errors
    /// Fails unless the content has exactly the size and digest `blob` gives.
    /// `out` may then hold bytes that must not be used, though never more than
    /// that size.
    pub fn blob(
        &self,
        image: &ImageReference,
        blob: &ContentDescriptor,
        out: &mut impl Write,
    ) -> Result<(), Error> {
        let size = checked_size(blob)?;
        let mut left = size;
        let mut hash = Context::new(&SHA256);
        self.download(
            image,
            &format!("blobs/{}", blob.digest),
            "*/*",
            size,
            blob_time(self.request, size),
            &mut |bytes| {
                left -= bytes.len() as u64;
                hash.update(bytes);
                out.write_all(bytes)
            },
        )?;
        if left != 0 {
            return Err(Error::BadResponse("blob shorter than declared"));
        }
        expect(&blob.digest, digest(hash)).map(|_| ())
    }

    /// A manifest and its digest, which must be `name` if that is `pinned`.
    fn manifest_at(
        &self,
        image: &ImageReference,
        name: &str,
        pinned: bool,
    ) -> Result<(String, OciManifest), Error> {
        let mut body = Vec::new();
        self.download(
            image,
            &format!("manifests/{name}"),
            MANIFEST_TYPES,
            MAX_MANIFEST,
            self.request,
            &mut |bytes| {
                body.extend_from_slice(bytes);
                Ok(())
            },
        )?;
        let mut found = sha256(&body);
        if pinned {
            found = expect(name, found)?;
        }
        let manifest =
            serde_json::from_slice(&body).map_err(|_| Error::BadResponse("bad manifest"))?;
        Ok((found, manifest))
    }

    /// Gets `path` of the image's repository, with a token if it asks for one.
    // shortcut: every request is challenged again, keep the token when the
    // extra round trips matter.
    fn download(
        &self,
        image: &ImageReference,
        path: &str,
        accept: &str,
        limit: u64,
        time: Duration,
        sink: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
    ) -> Result<(), Error> {
        let local = self
            .http
            .loopback
            .is_some_and(|address| address.to_string() == image.registry);
        let scheme = if local { "http" } else { "https" };
        let url = Url::parse(&format!(
            "{scheme}://{}/v2/{}/{path}",
            image.registry, image.repository
        ))?;
        let deadline = Instant::now() + time;
        let mut response = self.http.get(url.clone(), accept, None, deadline)?;
        // A server redirected to must not choose where this one's token comes from.
        if response.status == 401 && response.url.same_origin(&url) {
            let token = self.token(image, &response, deadline)?;
            response = self.http.get(url, accept, Some(&token), deadline)?;
        }
        response.body(limit, sink)
    }

    /// Asks the token server named in a refusal for an anonymous pull token.
    fn token(
        &self,
        image: &ImageReference,
        refusal: &Response,
        deadline: Instant,
    ) -> Result<String, Error> {
        let challenge = refusal
            .all("www-authenticate")
            .find_map(|value| {
                let (scheme, parameters) = value.split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then_some(parameters)
            })
            .ok_or(Error::BadResponse("no token challenge"))?;
        let realm = parameter(challenge, "realm").ok_or(Error::BadResponse("no token server"))?;
        let mut url = Url::parse(realm)?;
        if let Some(service) = parameter(challenge, "service") {
            url.query("service", service);
        }
        url.query("scope", &format!("repository:{}:pull", image.repository));

        #[derive(Deserialize)]
        struct Answer {
            token: Option<String>,
            access_token: Option<String>,
        }
        let mut body = Vec::new();
        self.http
            .get(url, "application/json", None, deadline)?
            .body(MAX_TOKEN, &mut |bytes| {
                body.extend_from_slice(bytes);
                Ok(())
            })?;
        let answer: Answer =
            serde_json::from_slice(&body).map_err(|_| Error::BadResponse("bad token"))?;
        [answer.token, answer.access_token]
            .into_iter()
            .flatten()
            .find(|token| !token.is_empty())
            // It goes in a header.
            .filter(|token| token.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or(Error::BadResponse("bad token"))
    }
}

/// The value of one parameter of a challenge, such as `realm="…"`.
fn parameter<'a>(mut rest: &'a str, name: &str) -> Option<&'a str> {
    loop {
        let (key, after) = rest.split_once('=')?;
        let (value, after) = match after.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"')?,
            None => after.split_once(',').unwrap_or((after, "")),
        };
        if key
            .trim_matches([' ', '\t', ','])
            .eq_ignore_ascii_case(name)
        {
            return Some(value);
        }
        rest = after;
    }
}

fn checked_digest(digest: &str) -> Result<(), Error> {
    validate_digest(digest).map_err(|_| Error::BadResponse("bad digest"))
}

/// The declared size, once the descriptor is safe to use.
fn checked_size(blob: &ContentDescriptor) -> Result<u64, Error> {
    checked_digest(&blob.digest)?;
    u64::try_from(blob.size)
        .ok()
        .filter(|size| *size <= MAX_BLOB)
        .ok_or(Error::BadResponse("bad blob size"))
}

/// `sha256:<hex>` of `bytes`.
pub(crate) fn sha256(bytes: impl AsRef<[u8]>) -> String {
    let mut hash = Context::new(&SHA256);
    hash.update(bytes.as_ref());
    digest(hash)
}

/// How long a blob of `size` bytes may take.
fn blob_time(request: Duration, size: u64) -> Duration {
    request + Duration::from_secs(size / MIN_BYTES_PER_SECOND)
}

fn digest(hash: Context) -> String {
    let hex: String = hash
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

fn expect(expected: &str, found: String) -> Result<String, Error> {
    if found == expected {
        Ok(found)
    } else {
        Err(Error::WrongDigest {
            expected: expected.into(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Read;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};

    /// A plain HTTP registry on loopback that records the requests it gets.
    pub(crate) struct Server {
        pub(crate) address: SocketAddr,
        pub(crate) requests: Arc<Mutex<Vec<String>>>,
    }

    impl Server {
        /// `answer` is given each request head and writes the raw answer.
        pub(crate) fn start(
            answer: impl Fn(&str, &mut TcpStream) -> std::io::Result<()> + Send + Sync + 'static,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let seen = requests.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let mut stream = stream.unwrap();
                    let mut head = Vec::new();
                    let mut byte = [0];
                    while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
                        head.push(byte[0]);
                    }
                    let head = String::from_utf8(head).unwrap();
                    seen.lock().unwrap().push(head.clone());
                    // The client may hang up on a bad answer.
                    let _ = answer(&head, &mut stream);
                }
            });
            Self { address, requests }
        }

        /// Answers each path with the first text whose key ends it.
        fn answering(answers: Vec<(String, String)>) -> Self {
            Self::start(move |head, stream| {
                let path = head.split(' ').nth(1).unwrap();
                let found = answers.iter().find(|(end, _)| path.ends_with(end.as_str()));
                let answer = found.map_or("HTTP/1.1 404 No\r\n\r\n", |(_, answer)| answer);
                stream.write_all(answer.as_bytes())
            })
        }

        pub(crate) fn registry(&self) -> Registry {
            Registry::loopback(self.address)
        }

        pub(crate) fn image(&self, rest: &str) -> ImageReference {
            ImageReference::parse(&format!("{}/{rest}", self.address)).unwrap()
        }

        fn seen(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    pub(crate) fn ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn redirect(to: &str) -> String {
        format!("HTTP/1.1 307 Go\r\nlocation: {to}\r\n\r\n")
    }

    fn descriptor(content: &str) -> ContentDescriptor {
        ContentDescriptor {
            media_type: "m".into(),
            digest: sha256(content),
            size: content.len() as i64,
        }
    }

    fn manifest(config: &str, layer: &str) -> String {
        let blob = |content: &str| {
            let digest = sha256(content);
            format!(
                r#"{{"mediaType":"m","digest":"{digest}","size":{}}}"#,
                content.len()
            )
        };
        format!(
            r#"{{"config":{},"layers":[{}]}}"#,
            blob(config),
            blob(layer)
        )
    }

    fn index(entries: &[(&str, &str)]) -> String {
        let entries: Vec<String> = entries
            .iter()
            .map(|(arch, digest)| {
                format!(
                    r#"{{"mediaType":"m","digest":"{digest}","size":1,"platform":{{"os":"linux","architecture":"{arch}"}}}}"#
                )
            })
            .collect();
        format!(r#"{{"manifests":[{}]}}"#, entries.join(","))
    }

    /// Downloads one blob declared to be `content`, answered with `answer`.
    fn blob(content: &str, answer: String) -> (Result<(), Error>, Vec<u8>) {
        let server = Server::answering(vec![(String::new(), answer)]);
        let mut out = Vec::new();
        let result = server
            .registry()
            .blob(&server.image("a/b"), &descriptor(content), &mut out);
        (result, out)
    }

    #[test]
    fn picks_the_asked_architecture_from_an_index() {
        let (amd, arm) = (manifest("c1", "l1"), manifest("c2", "l2"));
        let index = index(&[("amd64", &sha256(&amd)), ("arm64", &sha256(&arm))]);
        let server = Server::answering(vec![
            ("/v2/a/b/manifests/latest".into(), ok(&index)),
            (sha256(&index), ok(&index)),
            (sha256(&amd), ok(&amd)),
            (sha256(&arm), ok(&arm)),
        ]);
        for name in ["a/b".to_string(), format!("a/b:gone@{}", sha256(&index))] {
            for (arch, want, layer) in [("amd64", &amd, "l1"), ("arm64", &arm, "l2")] {
                let got = server
                    .registry()
                    .manifest(&server.image(&name), arch)
                    .unwrap();
                assert_eq!(got.digest, sha256(want));
                assert_eq!(got.layers[0].digest, sha256(layer));
            }
            let got = server.registry().manifest(&server.image(&name), "s390x");
            assert!(matches!(got, Err(Error::NoPlatform { .. })), "{got:?}");
        }
        // An image with no index is itself what the name resolves to.
        let alone = server.image(&format!("a/b@{}", sha256(&amd)));
        let got = server.registry().manifest(&alone, "amd64").unwrap();
        assert_eq!(got.digest, sha256(&amd));
        assert!(server.seen().iter().all(|r| !r.contains("authorization")));
    }

    #[test]
    fn answers_a_token_challenge() {
        let image = manifest("c", "l");
        let good = ok(&image);
        for body in [r#"{"token":"T0k"}"#, r#"{"access_token":"T0k","token":""}"#] {
            let good = good.clone();
            let server = Server::start(move |head, stream| {
                let host = head.split("host: ").nth(1).unwrap().lines().next().unwrap();
                let answer = if head.starts_with("GET /token?") {
                    ok(body)
                } else if head.contains("\r\nauthorization: Bearer T0k\r\n") {
                    good.clone()
                } else {
                    format!(
                        "HTTP/1.1 401 No\r\nWWW-Authenticate: Basic realm=\"x\"\r\n\
                         WWW-Authenticate: Bearer realm=\"http://{host}/token?a=1\",\
                         service=\"my, registry\",scope=\"x\"\r\n\r\n"
                    )
                };
                stream.write_all(answer.as_bytes())
            });
            let got = server.registry().manifest(&server.image("a/b"), "arm64");
            assert_eq!(got.unwrap().digest, sha256(&image));
            let seen = server.seen();
            assert_eq!(seen.len(), 3, "{seen:?}");
            assert!(
                seen[1].starts_with(
                    "GET /token?a=1&service=my%2C%20registry&scope=repository%3Aa%2Fb%3Apull "
                ),
                "{}",
                seen[1]
            );
            assert!(!seen[1].contains("authorization"));
        }
    }

    #[test]
    fn a_bad_challenge_or_token_is_refused() {
        let challenge =
            |value: &str| format!("HTTP/1.1 401 No\r\nwww-authenticate: {value}\r\n\r\n");
        let run = |value: String, token: &str| {
            let server = Server::start({
                let token = ok(token);
                move |head, stream| {
                    let host = head.split("host: ").nth(1).unwrap().lines().next().unwrap();
                    let answer = if head.starts_with("GET /token") {
                        token.clone()
                    } else {
                        challenge(&value.replace("HOST", host))
                    };
                    stream.write_all(answer.as_bytes())
                }
            });
            let got = server.registry().manifest(&server.image("a/b"), "arm64");
            (got.map(|_| ()).unwrap_err(), server.seen().len())
        };
        let real = || r#"Bearer realm="http://HOST/token""#.to_string();
        for token in [
            "",
            "{}",
            r#"{"token":""}"#,
            r#"{"token":"a\r\nx: y"}"#,
            r#"{"token":"a b"}"#,
        ] {
            let (error, requests) = run(real(), token);
            assert!(matches!(error, Error::BadResponse(_)), "{token}: {error}");
            assert_eq!(requests, 2);
        }
        // A token that is not accepted is not asked for again.
        let (error, requests) = run(real(), r#"{"token":"a"}"#);
        assert!(matches!(error, Error::Status { code: 401, .. }), "{error}");
        assert_eq!(requests, 3);
        for (value, forbidden) in [
            (r#"Basic realm="x""#, false),
            ("Bearer", false),
            (r#"Bearer realm="http://u@HOST/token""#, false),
            (r#"Bearer realm="http://127.0.0.1:1/token""#, true),
            (r#"Bearer realm="http://1.1.1.1/token""#, true),
            (r#"Bearer realm="https://169.254.169.254/token""#, true),
        ] {
            let (error, requests) = run(value.into(), "");
            assert_eq!(
                matches!(error, Error::Forbidden { .. }),
                forbidden,
                "{value}: {error}"
            );
            assert_eq!(requests, 1, "{value}");
        }
    }

    #[test]
    fn token_is_not_sent_to_the_redirect_host() {
        // `127.1` is another spelling of the server's address: another host.
        let server = Server::start(|head, stream| {
            let port = stream.local_addr()?.port();
            let answer = if head.starts_with("GET /token") {
                ok(r#"{"token":"T0k"}"#)
            } else if head.starts_with("GET /v2/") && !head.contains("T0k") {
                format!(
                    "HTTP/1.1 401 No\r\nwww-authenticate: Bearer \
                     realm=\"http://127.0.0.1:{port}/token\"\r\n\r\n"
                )
            } else if head.starts_with("GET /v2/") {
                redirect("/same")
            } else if head.starts_with("GET /same") {
                redirect(&format!("http://127.1:{port}/other"))
            } else if head.starts_with("GET /other") {
                redirect(&format!("http://127.0.0.1:{port}/back"))
            } else {
                ok("layer")
            };
            stream.write_all(answer.as_bytes())
        });
        let mut out = Vec::new();
        let layer = descriptor("layer");
        server
            .registry()
            .blob(&server.image("a/b"), &layer, &mut out)
            .unwrap();
        assert_eq!(out, b"layer");
        let sent: Vec<(String, bool)> = server
            .seen()
            .iter()
            .map(|head| {
                let path = head.split(' ').nth(1).unwrap();
                (path[..4].to_owned(), head.contains("T0k"))
            })
            .collect();
        let want = [
            ("/v2/", false),
            ("/tok", false),
            ("/v2/", true),
            ("/sam", true),
            ("/oth", false),
            ("/bac", false),
        ];
        assert_eq!(sent, want.map(|(path, token)| (path.to_owned(), token)));
    }

    #[test]
    fn a_challenge_from_a_redirect_host_is_not_answered() {
        let server = Server::start(|head, stream| {
            let port = stream.local_addr()?.port();
            let answer = if head.starts_with("GET /v2/") {
                redirect(&format!("http://127.1:{port}/other"))
            } else {
                "HTTP/1.1 401 No\r\nwww-authenticate: Bearer realm=\"http://127.1/t\"\r\n\r\n"
                    .into()
            };
            stream.write_all(answer.as_bytes())
        });
        let got = server.registry().manifest(&server.image("a/b"), "arm64");
        assert!(
            matches!(got, Err(Error::Status { code: 401, .. })),
            "{got:?}"
        );
        assert_eq!(server.seen().len(), 2);
    }

    #[test]
    fn private_and_loopback_addresses_are_refused() {
        let layer = descriptor("x");
        for host in [
            "127.0.0.1",
            "127.1",
            "10.0.0.1",
            "169.254.169.254",
            "localhost",
        ] {
            let image = ImageReference::parse(&format!("{host}:1/a"))
                .or_else(|_| ImageReference::parse(&format!("{host}/a")));
            let got = Registry::new().blob(&image.unwrap(), &layer, &mut Vec::new());
            assert!(
                matches!(got, Err(Error::Forbidden { .. })),
                "{host}: {got:?}"
            );
        }
        // The loopback exception is for one address over HTTP, and redirects
        // are held to it.
        for to in [
            "http://127.0.0.1:1/",
            "http://1.1.1.1/",
            "http://[::ffff:127.0.0.1]:PORT/",
            "https://127.0.0.1:PORT/",
            "https://[::ffff:127.0.0.1]:PORT/",
            "https://[::ffff:169.254.169.254]/",
            "https://[::1]/",
            "https://2130706433/",
            "//127.0.0.2/",
        ] {
            let server = Server::start(move |_, stream| {
                let port = stream.local_addr()?.port().to_string();
                stream.write_all(redirect(&to.replace("PORT", &port)).as_bytes())
            });
            let got = server
                .registry()
                .blob(&server.image("a"), &layer, &mut Vec::new());
            assert!(matches!(got, Err(Error::Forbidden { .. })), "{to}: {got:?}");
            assert_eq!(server.seen().len(), 1, "{to}");
        }
    }

    #[test]
    fn redirects_are_counted() {
        let (got, _) = blob("x", redirect("/again"));
        assert!(
            matches!(got, Err(Error::BadResponse("too many redirects"))),
            "{got:?}"
        );
        let (got, _) = blob("x", "HTTP/1.1 302 Go\r\n\r\n".into());
        assert!(matches!(got, Err(Error::BadResponse(_))), "{got:?}");
    }

    #[test]
    fn wrong_digest_is_refused() {
        let (got, _) = blob("abc", ok("abd"));
        assert!(matches!(got, Err(Error::WrongDigest { .. })), "{got:?}");

        let (asked, other) = (manifest("c", "l"), manifest("c", "evil"));
        let index = index(&[("arm64", &sha256(&asked))]);
        let server = Server::answering(vec![
            ("/latest".into(), ok(&index)),
            (sha256(&asked), ok(&other)),
        ]);
        for name in ["a/b".to_string(), format!("a/b@{}", sha256(&asked))] {
            let got = server.registry().manifest(&server.image(&name), "arm64");
            assert!(
                matches!(got, Err(Error::WrongDigest { .. })),
                "{name}: {got:?}"
            );
        }
    }

    #[test]
    fn a_digest_or_size_the_registry_made_up_is_not_used() {
        let good = sha256("x");
        let entry = |digest: &str, size: &str| {
            format!(r#"{{"mediaType":"m","digest":"{digest}","size":{size}}}"#)
        };
        let fine = entry(&good, "1");
        let mut bodies = vec![index(&[("arm64", "../../../x")]), index(&[("arm64", "")])];
        for bad in [
            entry("sha256:../x", "1"),
            entry("sha512:00", "1"),
            entry(&good.to_uppercase(), "1"),
            entry(&good, "-1"),
            entry(&good, "2147483649"),
        ] {
            bodies.push(format!(r#"{{"config":{bad},"layers":[]}}"#));
            bodies.push(format!(r#"{{"config":{fine},"layers":[{bad}]}}"#));
        }
        bodies.push(format!(
            r#"{{"config":{},"layers":[]}}"#,
            entry(&good, "4194305")
        ));
        for body in bodies {
            let server = Server::answering(vec![("/latest".into(), ok(&body))]);
            let got = server.registry().manifest(&server.image("a/b"), "arm64");
            assert!(matches!(got, Err(Error::BadResponse(_))), "{body}: {got:?}");
            assert_eq!(server.seen().len(), 1, "{body}");
        }
        let server = Server::answering(vec![]);
        for (digest, size) in [("sha256:/../x", 1), (good.as_str(), -1), (&good, i64::MAX)] {
            let bad = ContentDescriptor {
                digest: digest.into(),
                size,
                ..descriptor("x")
            };
            let got = server
                .registry()
                .blob(&server.image("a"), &bad, &mut Vec::new());
            assert!(matches!(got, Err(Error::BadResponse(_))), "{got:?}");
        }
        assert!(server.seen().is_empty());
    }

    #[test]
    fn layers_are_bounded_before_any_is_downloaded() {
        let digest = sha256("x");
        let run = |count: usize, size: u64| {
            let layer = format!(r#"{{"mediaType":"m","digest":"{digest}","size":{size}}}"#);
            let layers = vec![layer.as_str(); count].join(",");
            let config = format!(r#"{{"mediaType":"m","digest":"{digest}","size":1}}"#);
            let body = format!(r#"{{"config":{config},"layers":[{layers}]}}"#);
            let server = Server::answering(vec![("/latest".into(), ok(&body))]);
            server.registry().manifest(&server.image("a/b"), "arm64")
        };
        assert_eq!(run(127, 1).unwrap().layers.len(), 127);
        run(2, 2 << 30).unwrap();
        for (count, size) in [(128, 1), (3, 2 << 30), (5, 1 << 30)] {
            let got = run(count, size);
            assert!(matches!(got, Err(Error::BadResponse(_))), "{got:?}");
        }
    }

    /// `json` with spaces after it, `len` bytes in all.
    fn padded(json: String, len: usize) -> String {
        let spaces = " ".repeat(len - json.len());
        json + &spaces
    }

    #[test]
    fn the_largest_manifest_config_and_token_are_taken() {
        let digest = sha256("x");
        let layer = format!(r#"{{"mediaType":"m","digest":"{digest}","size":1}}"#);
        let config = |size: u64| {
            let config = format!(r#"{{"mediaType":"m","digest":"{digest}","size":{size}}}"#);
            format!(r#"{{"config":{config},"layers":[{layer}]}}"#)
        };
        let run = |body: String| {
            let server = Server::answering(vec![("/latest".into(), ok(&body))]);
            server.registry().manifest(&server.image("a/b"), "arm64")
        };
        run(padded(config(4 << 20), 4 << 20)).unwrap();
        assert!(run(config((4 << 20) + 1)).is_err());

        let image = ok(&config(1));
        let token = padded(r#"{"token":"T0k"}"#.into(), 64 << 10);
        let server = Server::start(move |head, stream| {
            let host = head.split("host: ").nth(1).unwrap().lines().next().unwrap();
            let answer = if head.starts_with("GET /token") {
                ok(&token)
            } else if head.contains("authorization: Bearer T0k") {
                image.clone()
            } else {
                format!(
                    "HTTP/1.1 401 No\r\nwww-authenticate: Bearer realm=\"http://{host}/token\"\r\n\r\n"
                )
            };
            stream.write_all(answer.as_bytes())
        });
        server
            .registry()
            .manifest(&server.image("a/b"), "arm64")
            .unwrap();
    }

    #[test]
    fn a_blob_gets_a_second_more_for_each_64_kib() {
        let request = Duration::from_secs(60);
        assert_eq!(blob_time(request, 1), request);
        assert_eq!(blob_time(request, 128 << 10), Duration::from_secs(62));
    }

    #[test]
    fn an_index_may_not_lead_to_another() {
        let inner = index(&[]);
        let outer = index(&[("arm64", &sha256(&inner))]);
        let server = Server::answering(vec![
            ("/latest".into(), ok(&outer)),
            (sha256(&inner), ok(&inner)),
        ]);
        let got = server.registry().manifest(&server.image("a/b"), "arm64");
        assert!(matches!(got, Err(Error::BadResponse(_))), "{got:?}");
    }

    #[test]
    fn a_short_or_oversized_body_is_refused() {
        for (answer, most) in [
            (ok("ab"), 2),
            ("HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nab".to_string(), 2),
            ("HTTP/1.1 200 OK\r\n\r\nab".to_string(), 2),
            (ok("abcd"), 0),
            ("HTTP/1.1 200 OK\r\n\r\nabcd".to_string(), 3),
            (
                "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n1\r\nd\r\n0\r\n\r\n"
                    .to_string(),
                3,
            ),
        ] {
            let (got, out) = blob("abc", answer.clone());
            assert!(got.is_err(), "{answer:?}");
            assert!(out.len() <= most, "{answer:?} wrote {out:?}");
        }
        let server = Server::answering(vec![("/latest".into(), ok(&" ".repeat(4 << 20 | 1)))]);
        let got = server.registry().manifest(&server.image("a/b"), "arm64");
        assert!(matches!(got, Err(Error::BadResponse(_))), "{got:?}");
    }

    #[test]
    fn chunked_bodies_are_read() {
        let (got, out) = blob(
            "abcde",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n\
             3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
                .into(),
        );
        got.unwrap();
        assert_eq!(out, b"abcde");
    }

    fn times_out(registry: Registry, server: &Server) {
        let started = Instant::now();
        let got = registry.manifest(&server.image("a/b"), "arm64");
        assert!(
            matches!(&got, Err(Error::Unreachable { error, .. })
                if error.kind() == std::io::ErrorKind::TimedOut),
            "{got:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_stalled_server_times_out() {
        for sent in ["", "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab"] {
            let server = Server::start(move |_, stream| {
                stream.write_all(sent.as_bytes())?;
                stream.read(&mut [0]).map(|_| ())
            });
            let mut registry = server.registry();
            registry.http.silence = Duration::from_millis(100);
            times_out(registry, &server);
        }
    }

    #[test]
    fn a_trickling_server_runs_out_of_time() {
        let server = Server::start(|_, stream| {
            stream.write_all(b"HTTP/1.1 200 OK\r\nx: ")?;
            loop {
                stream.write_all(b"y")?;
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let mut registry = server.registry();
        registry.request = Duration::from_millis(300);
        times_out(registry, &server);
    }

    #[test]
    fn a_damaged_challenge_does_not_panic() {
        let seed = br#"realm="https://a/token",service="r",scope="repository:a:pull""#;
        crate::fuzz_support::fuzz(seed, |bytes| {
            let text = String::from_utf8_lossy(bytes);
            for name in ["realm", "service", "scope"] {
                let value = parameter(&text, name);
                assert!(value.is_none_or(|v| text.contains(v)), "{text:?}");
            }
        });
    }
}
