//! Sealing a builder pins its exact parts and refuses anything it cannot sign.

use std::fs;

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_build::{BuilderSeal, seal_builder};
use tm_package::PackageDigest;

fn seal<'a>(dir: &'a std::path::Path, toolchain: &'a str, publisher: &'a str) -> BuilderSeal<'a> {
    BuilderSeal {
        toolchain,
        architecture: "aarch64",
        publisher,
        kernel: Box::leak(dir.join("kernel").into_boxed_path()),
        payload: Box::leak(dir.join("payload").into_boxed_path()),
        base: Box::leak(dir.join("base").into_boxed_path()),
        lock: Box::leak(dir.join("lock").into_boxed_path()),
    }
}

#[test]
fn the_manifest_pins_each_part_and_the_signature_verifies() {
    let dir = std::env::temp_dir().join(format!("tm-seal-builder-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("directory");
    for (name, bytes) in [
        ("kernel", &b"k"[..]),
        ("payload", b"p"),
        ("base", &[7; 200_000]),
        ("lock", b"l"),
    ] {
        fs::write(dir.join(name), bytes).expect("part");
    }
    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("key");
    let key = pair.to_pkcs8v1().expect("pkcs8");
    let sealed = seal_builder(&seal(&dir, "nix", "builder-1"), key.as_ref()).expect("sealed");
    for (field, bytes) in [("kernel", &b"k"[..]), ("payload", b"p"), ("lock", b"l")] {
        assert!(
            sealed
                .manifest
                .contains(&format!("{field} = '{}'", PackageDigest::of(bytes))),
            "{field}"
        );
    }
    assert!(
        sealed
            .manifest
            .contains(&format!("base = '{}'", PackageDigest::of(&[7; 200_000])))
    );
    assert_eq!(
        sealed.manifest_pin,
        PackageDigest::of(sealed.manifest.as_bytes())
    );
    assert_eq!(sealed.key_id, PackageDigest::of(pair.public_key().as_ref()));
    assert!(tm_keys::verify(
        pair.public_key().as_ref(),
        &[
            b"tinymachines/builder/manifest/v1\0",
            sealed.manifest.as_bytes()
        ]
        .concat(),
        &sealed.signature
    ));

    for (toolchain, publisher) in [("buildroot", "ok"), ("nix", "Bad Name"), ("nix", "")] {
        assert!(seal_builder(&seal(&dir, toolchain, publisher), key.as_ref()).is_err());
    }
    let mut x86 = seal(&dir, "nix", "ok");
    x86.architecture = "x86_64";
    assert!(seal_builder(&x86, key.as_ref()).is_err());
    assert!(seal_builder(&seal(&dir, "nix", "ok"), b"not a key").is_err());
    fs::remove_file(dir.join("lock")).expect("remove");
    assert!(seal_builder(&seal(&dir, "nix", "ok"), key.as_ref()).is_err());
    fs::remove_dir_all(&dir).expect("cleanup");
}
