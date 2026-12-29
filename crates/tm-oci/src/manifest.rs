// Copied from mvm (crates/mvm-contract/src/oci/manifest_types.rs) at revision 4b76f41246dc and modified.
// Copied from mvm (crates/mvm-contract/src/oci/platform.rs) at revision 4b76f41246dc and modified.
// Copyright 2025-2026 Ari Lerner. Licensed under Apache-2.0.

//! Registry manifest types, and which entry of an index is for this machine.

use serde::Deserialize;

/// What a registry answers for a tag or digest.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum OciManifest {
    /// One image.
    Image(ImageManifest),
    /// A list of images, one per platform.
    ImageIndex(ImageIndexManifest),
}

/// One image: its configuration and its layers.
#[derive(Debug, Clone, Deserialize)]
pub struct ImageManifest {
    /// The image configuration blob.
    pub config: ContentDescriptor,
    /// Layers, lowest first.
    pub layers: Vec<ContentDescriptor>,
}

/// A multi-platform index.
#[derive(Debug, Clone, Deserialize)]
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
}
