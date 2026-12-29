//! Only bytes with the expected digest become a boot image.

use tm_vmm::{BootImage, ImageHash};

// A stand-in for SHA-384: only the comparison is under test.
struct StandIn;

impl ImageHash for StandIn {
    fn hash(bytes: &[u8]) -> [u8; 48] {
        let mut out = [0; 48];
        for (index, byte) in bytes.iter().enumerate() {
            out[index % 48] ^= byte.wrapping_add(index as u8);
        }
        out
    }
}

#[test]
#[expect(clippy::disallowed_methods, reason = "the constructor is under test")]
fn only_bytes_with_the_expected_digest_become_an_image() {
    let digest = StandIn::hash(b"kernel");
    let image = BootImage::check::<StandIn>(b"kernel".to_vec(), &digest).expect("matching bytes");
    assert_eq!(&image[..], b"kernel");
    assert_eq!(image.digest(), &digest);
    assert!(
        !format!("{image:?}").contains("107"),
        "bytes in diagnostics"
    );
    for changed in [&b"kernex"[..], b"kerne", b""] {
        assert_eq!(
            BootImage::check::<StandIn>(changed.to_vec(), &digest)
                .expect_err("changed bytes")
                .to_string(),
            "boot image does not match its expected digest"
        );
    }
}
