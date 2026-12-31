// Copied from mvm (crates/mvm-contract/src/oci/reference.rs) at revision 4b76f41246dc and modified.
// Copyright 2025-2026 Ari Lerner. Licensed under Apache-2.0.

//! OCI image reference parsing.
//!
//! `alpine`, `alpine:3.21`, `alpine@sha256:…`, `ghcr.io/foo/bar:v1` and
//! `registry.local:5000/foo/bar:v1@sha256:…`. The first component is a
//! registry only if it has a `.` or `:`, or is `localhost`.

use crate::Error;
use std::fmt;

/// Docker Hub's API host, used when the name has no registry.
const DEFAULT_REGISTRY: &str = "registry-1.docker.io";
/// Docker Hub rewrites single-component repositories like `alpine`
/// to `library/alpine`. We follow the same convention so users can
/// paste references from Docker Hub URLs without modification.
const DOCKER_HUB_LIBRARY_NAMESPACE: &str = "library";
/// Default tag when the reference omits both a tag and a digest.
/// Matches Docker CLI behaviour.
const DEFAULT_TAG: &str = "latest";

/// Structured OCI image reference. Equality and hashing are over
/// the canonical form, not the user-supplied string — `alpine` and
/// `docker.io/library/alpine:latest` are the same image.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageReference {
    /// Registry hostname (`registry-1.docker.io`, `ghcr.io`,
    /// `registry.local:5000`, …). Always lowercase. Never includes
    /// a scheme.
    pub registry: String,
    /// Repository path within the registry (`library/alpine`,
    /// `foo/bar`, …). Lowercase per the OCI spec's repository
    /// constraints.
    pub repository: String,
    /// Tag when present. `None` only when the reference is
    /// digest-pinned and the user did not supply a tag.
    pub tag: Option<String>,
    /// Content digest when present. `Some` is what production
    /// profile requires.
    pub digest: Option<String>,
}

impl fmt::Display for ImageReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

impl ImageReference {
    /// Parses an image name as typed on the command line, such as `alpine:3.21`.
    pub fn parse(s: &str) -> Result<Self, Error> {
        // Deliberately do NOT trim. Docker CLI doesn't, and silently
        // accepting `\talpine` or trailing whitespace turns a
        // pasted-from-docs typo into a working reference — bad for
        // users debugging a real "image not found" message.
        if s.is_empty() {
            return Err(Error::InvalidReference("empty reference".to_string()));
        }
        if s.contains(char::is_whitespace) {
            return Err(Error::InvalidReference(
                "reference contains whitespace".to_string(),
            ));
        }

        // Split off an optional `@<digest>` suffix first. The digest is
        // always the last component; everything before it is the
        // tag-bearing portion.
        let (tag_bearing, digest) = match s.rsplit_once('@') {
            Some((head, digest)) => (head, Some(digest.to_string())),
            None => (s, None),
        };
        if let Some(d) = &digest {
            validate_digest(d)?;
        }

        // Decide whether the first slash-separated component is a
        // registry hostname or a Docker Hub organization. The OCI
        // spec's distinguishing rule: if the component contains a
        // `.`, a `:`, or equals `localhost`, treat it as a registry.
        // Otherwise the whole repository sits on the default
        // registry.
        let (registry, path_after_registry) = match tag_bearing.split_once('/') {
            Some((first, rest))
                if first == "localhost" || first.contains('.') || first.contains(':') =>
            {
                let host = first.to_ascii_lowercase();
                validate_registry(&host)?;
                match host.as_str() {
                    "docker.io" | "index.docker.io" => (DEFAULT_REGISTRY.to_string(), rest),
                    _ => (host, rest),
                }
            }
            _ => (DEFAULT_REGISTRY.to_string(), tag_bearing),
        };

        // Within the registry-less portion, split off an optional
        // `:<tag>` suffix. The tag is delimited by the *last* colon
        // because Docker-Hub-style refs never have colons in the
        // repository path.
        let (repository, tag) = match path_after_registry.rsplit_once(':') {
            Some((repo, tag)) if !tag.is_empty() && !tag.contains('/') => {
                (repo, Some(tag.to_string()))
            }
            _ => (path_after_registry, None),
        };

        if repository.is_empty() {
            return Err(Error::InvalidReference(format!(
                "missing repository in reference: {s:?}"
            )));
        }

        // Docker Hub's `library/` rewrite kicks in only on the
        // default registry and only for single-component repos.
        let repository = if registry == DEFAULT_REGISTRY && !repository.contains('/') {
            format!("{DOCKER_HUB_LIBRARY_NAMESPACE}/{repository}")
        } else {
            repository.to_string()
        }
        .to_ascii_lowercase();

        validate_repository(&repository)?;
        if let Some(tag) = &tag {
            validate_tag(tag)?;
        }

        // If neither a tag nor a digest is supplied, fall back to
        // `latest`. This matches Docker CLI behaviour but is the
        // *least secure* default — production-profile admission
        // rejects it because there is no digest pin.
        let tag = tag.or_else(|| {
            if digest.is_none() {
                Some(DEFAULT_TAG.to_string())
            } else {
                None
            }
        });

        Ok(ImageReference {
            registry,
            repository,
            tag,
            digest,
        })
    }
}

pub(crate) fn validate_digest(d: &str) -> Result<(), Error> {
    // Format: `<algorithm>:<hex>` where `<algorithm>` is sha256 in
    // v1 and `<hex>` is the canonical lowercase hex digest. The OCI
    // spec allows multi-algorithm refs; we narrow on purpose and
    // surface the unsupported case as a distinct error.
    let (alg, hex) = d
        .split_once(':')
        .ok_or_else(|| Error::InvalidReference(format!("missing algorithm prefix: {d:?}")))?;
    match alg {
        "sha256" => {}
        other => {
            return Err(Error::InvalidReference(format!(
                "unsupported digest algorithm: {other:?}"
            )));
        }
    }
    if hex.len() != 64 {
        return Err(Error::InvalidReference(format!(
            "sha256 digest must be 64 hex chars, got {} in {d:?}",
            hex.len()
        )));
    }
    if !hex
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Error::InvalidReference(format!(
            "digest hex must be lowercase ascii: {d:?}"
        )));
    }
    Ok(())
}

/// Refuses anything that could change the URL a registry request is built
/// from: empty, `.` and `..` components, and bytes outside the OCI set.
fn validate_repository(repo: &str) -> Result<(), Error> {
    let ok = repo.split('/').all(|part| {
        part.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && part.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && !part.contains("..")
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
    });
    if !ok {
        return Err(Error::InvalidReference(format!(
            "bad repository name: {repo:?}"
        )));
    }
    Ok(())
}

/// A DNS name or IPv4 address with an optional port.
fn validate_registry(registry: &str) -> Result<(), Error> {
    let (host, port) = match registry.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (registry, None),
    };
    let host_ok = host.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    let port_ok = port
        .is_none_or(|port| port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok());
    if !host_ok || !port_ok {
        return Err(Error::InvalidReference(format!(
            "bad registry host: {registry:?}"
        )));
    }
    Ok(())
}

fn validate_tag(tag: &str) -> Result<(), Error> {
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    if tag.len() > 128
        || !tag.bytes().next().is_some_and(word)
        || !tag.bytes().all(|b| word(b) || b == b'.' || b == b'-')
    {
        return Err(Error::InvalidReference(format!("bad tag: {tag:?}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:abc12345abc12345abc12345abc12345abc12345abc12345abc12345abc12345";

    fn parse(s: &str) -> ImageReference {
        ImageReference::parse(s).unwrap_or_else(|e| panic!("parse failed for {s:?}: {e}"))
    }

    fn refused(s: &str) {
        let got = ImageReference::parse(s);
        assert!(got.is_err(), "{s:?} was accepted: {got:?}");
    }

    #[test]
    fn short_name_is_a_docker_official_image() {
        let r = parse("python:3.12-slim");
        assert_eq!(r.registry, "registry-1.docker.io");
        assert_eq!(r.repository, "library/python");
        assert_eq!(r.tag.as_deref(), Some("3.12-slim"));
        assert_eq!(r.digest, None);
        // Docker's other names for the same registry are the same image.
        assert_eq!(parse("docker.io/library/python:3.12-slim"), r);
        assert_eq!(parse("index.docker.io/python:3.12-slim"), r);
    }

    #[test]
    fn no_tag_means_latest() {
        assert_eq!(parse("alpine").tag.as_deref(), Some("latest"));
    }

    #[test]
    fn digest_reference_is_kept() {
        let r = parse(&format!("alpine@{DIGEST}"));
        assert_eq!(r.digest.as_deref(), Some(DIGEST));
        assert_eq!(r.tag, None, "digest-only names get no default tag");
        let r = parse(&format!("ghcr.io/foo/bar:v1@{DIGEST}"));
        assert_eq!(r.tag.as_deref(), Some("v1"));
        assert_eq!(r.to_string(), format!("ghcr.io/foo/bar:v1@{DIGEST}"));
    }

    #[test]
    fn names_with_traversal_or_spaces_are_refused() {
        for name in [
            "",
            "python :3.12",
            "\talpine",
            "alpine\n",
            "../alpine",
            "a/../b",
            "ghcr.io/../x",
            "ghcr.io/a/..",
            "/alpine",
            "a//b",
            "alpine/",
            "docker.io/",
            "docker.io/:tag",
            "ghcr.io:x/a",
            "ghcr.io:99999/a",
            "ghcr.io:+80/a",
            "u@evil.com/a",
            "evil.com?x/a",
            "a..b.com/x",
            "alpine:",
            "alpine:.x",
            "alpine:a?b",
            "alpine:a/b",
        ] {
            refused(name);
        }
        refused(&format!("alpine:{}", "a".repeat(129)));
    }

    #[test]
    fn other_registries_are_left_alone() {
        for (name, registry, repository) in [
            ("myorg/myapp", "registry-1.docker.io", "myorg/myapp"),
            ("GHCR.IO/Foo/Bar", "ghcr.io", "foo/bar"),
            (
                "registry.local:5000/foo/bar",
                "registry.local:5000",
                "foo/bar",
            ),
            ("localhost/a__b", "localhost", "a__b"),
        ] {
            let r = parse(name);
            assert_eq!(
                (r.registry.as_str(), r.repository.as_str()),
                (registry, repository)
            );
        }
        assert_eq!(
            parse("Alpine:ReleaseCandidate").tag.as_deref(),
            Some("ReleaseCandidate")
        );
    }

    #[test]
    fn only_a_full_lowercase_sha256_digest_is_accepted() {
        for digest in [
            "sha512:abc".to_string(),
            "sha256:abc".to_string(),
            "abc".to_string(),
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "z".repeat(64)),
        ] {
            refused(&format!("alpine@{digest}"));
        }
    }

    #[test]
    fn a_tag_is_at_most_128_bytes() {
        parse(&format!("a:{}", "t".repeat(128)));
        refused(&format!("a:{}", "t".repeat(129)));
    }

    #[test]
    fn a_damaged_name_is_refused_or_stays_in_its_parts() {
        for seed in [
            "alpine",
            "ghcr.io/a/b:v1.2",
            "localhost:5000/a__b/c-d@sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "[::1]:5000/a:latest",
        ] {
            crate::fuzz_support::fuzz(seed.as_bytes(), |bytes| {
                let Ok(text) = std::str::from_utf8(bytes) else {
                    return;
                };
                let Ok(image) = ImageReference::parse(text) else {
                    return;
                };
                // These go into URLs and cache file names.
                let parts = [&image.registry, &image.repository];
                for part in parts.into_iter().chain(&image.tag).chain(&image.digest) {
                    assert!(!part.is_empty(), "{text:?}");
                    assert!(
                        !part.contains(|c: char| c.is_whitespace()
                            || c.is_control()
                            || "?#%\\".contains(c)),
                        "{text:?}"
                    );
                }
                assert!(
                    image
                        .repository
                        .split('/')
                        .all(|p| !["", ".", ".."].contains(&p)),
                    "{text:?}"
                );
            });
        }
    }
}
