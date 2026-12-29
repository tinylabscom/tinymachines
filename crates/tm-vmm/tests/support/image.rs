use tm_vmm::{BootImage, ImageHash};

struct StandIn;

impl ImageHash for StandIn {
    fn hash(_: &[u8]) -> [u8; 48] {
        [0; 48]
    }
}

/// An image for tests of what happens after the check, which always passes here.
#[expect(
    clippy::disallowed_methods,
    reason = "test images have no signed digest"
)]
pub fn boot_image(bytes: impl Into<Vec<u8>>) -> BootImage {
    BootImage::check::<StandIn>(bytes.into(), &[0; 48]).expect("stand-in hash")
}
