// Copied from mvm (crates/mvm-contract/src/oci/manifest_types.rs) at revision 4b76f41246dc and modified.
// Copied from mvm (crates/mvm-contract/src/oci/platform.rs) at revision 4b76f41246dc and modified.
// Copyright 2025-2026 Ari Lerner. Licensed under Apache-2.0.

//! Registry manifest types, and which entry of an index is for this machine.

use serde::Deserialize;

/// What a registry answers for a tag or digest.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "Document")]
pub enum OciManifest {
    /// One image.
    Image(ImageManifest),
    /// A list of images, one per platform.
    ImageIndex(ImageIndexManifest),
}

/// One image: its configuration and its layers.
#[derive(Debug, Clone)]
pub struct ImageManifest {
    /// The image configuration blob.
    pub config: ContentDescriptor,
    /// Layers, lowest first.
    pub layers: Vec<ContentDescriptor>,
}

/// A multi-platform index.
#[derive(Debug, Clone)]
pub struct ImageIndexManifest {
    /// The per-platform manifests.
    pub manifests: Vec<ManifestDescriptor>,
}

/// A blob named by digest.
#[derive(Debug, Clone, Deserialize)]
pub struct ContentDescriptor {
    /// Media type of the content.
    #[serde(rename = "mediaType")]
    pub media_type: String,
    /// `sha256:<hex>` of the content.
    pub digest: String,
    /// Length in bytes, as declared.
    pub size: i64,
}

/// A manifest listed in an index.
#[derive(Debug, Clone, Deserialize)]
pub struct ManifestDescriptor {
    /// Media type of the content.
    #[serde(rename = "mediaType")]
    pub media_type: String,
    /// `sha256:<hex>` of the content.
    pub digest: String,
    /// Absent for entries that are not images.
    pub platform: Option<PlatformDescriptor>,
}

/// The platform a listed manifest is built for.
#[derive(Debug, Clone, Deserialize)]
pub struct PlatformDescriptor {
    /// Operating system, such as `linux`.
    pub os: String,
    /// CPU architecture, such as `amd64` or `arm64`.
    pub architecture: String,
    /// Architecture variant, such as `v8`.
    pub variant: Option<String>,
}

/// Every field that tells the two kinds apart, before one is chosen.
#[derive(Deserialize)]
struct Document {
    #[serde(rename = "mediaType")]
    media_type: Option<String>,
    config: Option<ContentDescriptor>,
    layers: Option<Vec<ContentDescriptor>>,
    manifests: Option<Vec<ManifestDescriptor>>,
}

impl TryFrom<Document> for OciManifest {
    type Error = &'static str;

    fn try_from(document: Document) -> Result<Self, Self::Error> {
        let is_index = match document.media_type.as_deref() {
            Some(
                "application/vnd.oci.image.manifest.v1+json"
                | "application/vnd.docker.distribution.manifest.v2+json",
            ) => false,
            Some(
                "application/vnd.oci.image.index.v1+json"
                | "application/vnd.docker.distribution.manifest.list.v2+json",
            ) => true,
            Some(_) => return Err("unsupported manifest mediaType"),
            None => document.manifests.is_some(),
        };
        match (document.config, document.layers, document.manifests) {
            (Some(config), Some(layers), None) if !is_index => {
                Ok(Self::Image(ImageManifest { config, layers }))
            }
            (None, None, Some(manifests)) if is_index => {
                Ok(Self::ImageIndex(ImageIndexManifest { manifests }))
            }
            _ => Err("manifest fields do not match one manifest kind"),
        }
    }
}

impl PlatformDescriptor {
    /// Whether this entry is a Linux image for `arch` (`amd64` or `arm64`).
    /// An `arm64` request also takes `v8`; an entry with no variant matches.
    pub fn is_linux(&self, arch: &str) -> bool {
        self.os == "linux"
            && self.architecture == arch
            && match self.variant.as_deref() {
                None => true,
                Some(variant) => arch == "arm64" && variant == "v8",
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manifest_is_one_kind_only() {
        const BLOB: &str = r#"{"mediaType":"m","digest":"d","size":1}"#;
        let config = format!(r#""config":{BLOB},"layers":[]"#);
        let manifests = r#""manifests":[]"#;
        let media = |kind: &str| format!(r#""mediaType":"application/vnd.{kind}+json""#);
        let parse = |fields: &[&str]| {
            serde_json::from_str::<OciManifest>(&format!("{{{}}}", fields.join(",")))
        };
        for kind in ["oci.image.manifest.v1", "docker.distribution.manifest.v2"] {
            let got = parse(&[&media(kind), &config]);
            assert!(matches!(got, Ok(OciManifest::Image(_))), "{got:?}");
            assert!(parse(&[&media(kind), manifests]).is_err());
        }
        for kind in ["oci.image.index.v1", "docker.distribution.manifest.list.v2"] {
            let got = parse(&[&media(kind), manifests]);
            assert!(matches!(got, Ok(OciManifest::ImageIndex(_))), "{got:?}");
            assert!(parse(&[&media(kind), &config]).is_err());
        }
        assert!(matches!(parse(&[&config]), Ok(OciManifest::Image(_))));
        assert!(matches!(
            parse(&[manifests]),
            Ok(OciManifest::ImageIndex(_))
        ));
        for extra in [
            config.as_str(),
            r#""layers":[]"#,
            &format!(r#""config":{BLOB}"#),
        ] {
            assert!(parse(&[manifests, extra]).is_err(), "{extra}");
        }
        assert!(parse(&[]).is_err());
        assert!(parse(&[&media("example"), &config]).is_err());
    }

    #[test]
    fn only_a_linux_image_for_the_asked_architecture_matches() {
        for (os, architecture, variant, arch, matches) in [
            ("linux", "amd64", None, "amd64", true),
            ("linux", "arm64", None, "arm64", true),
            ("linux", "arm64", Some("v8"), "arm64", true),
            ("linux", "arm64", Some("v7"), "arm64", false),
            ("linux", "amd64", Some("v8"), "amd64", false),
            ("linux", "arm64", None, "amd64", false),
            ("windows", "amd64", None, "amd64", false),
        ] {
            let platform = PlatformDescriptor {
                os: os.into(),
                architecture: architecture.into(),
                variant: variant.map(Into::into),
            };
            assert_eq!(platform.is_linux(arch), matches, "{platform:?} for {arch}");
        }
    }

    #[test]
    fn a_damaged_manifest_does_not_panic() {
        let layer = r#"{"mediaType":"a/b","digest":"sha256:00","size":1}"#;
        for seed in [
            format!(r#"{{"schemaVersion":2,"config":{layer},"layers":[{layer}]}}"#),
            r#"{"schemaVersion":2,"manifests":[{"mediaType":"a/b","digest":"sha256:00","size":1,"platform":{"os":"linux","architecture":"arm64"}}]}"#.into(),
        ] {
            assert!(serde_json::from_str::<OciManifest>(&seed).is_ok(), "{seed}");
            crate::fuzz_support::fuzz(seed.as_bytes(), |bytes| {
                if let Ok(OciManifest::ImageIndex(index)) = serde_json::from_slice(bytes) {
                    for entry in &index.manifests {
                        let platform = entry.platform.as_ref();
                        let _ = platform.map(|p| p.is_linux("arm64"));
                    }
                }
            });
        }
    }
}
