//! Client-level readiness refusal contracts.
use tm_client::{Client, ReadinessRefusal};

#[test]
fn refuses_unsupported_selection() {
    assert_eq!(
        Client::local().doctor(Some("kvm")).unwrap_err(),
        ReadinessRefusal::UnsupportedBackend
    );
}

#[test]
fn refuses_unavailable_native_readiness() {
    let reason = Client::local().doctor(Some("hvf")).unwrap_err();
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        assert_eq!(reason, ReadinessRefusal::MissingEntitlement);
    } else {
        assert_eq!(reason, ReadinessRefusal::UnsupportedHost);
    }
}

#[test]
fn firecracker_is_native_only_on_linux() {
    let client = Client::local();
    let explicit = client.doctor(Some("firecracker"));
    if cfg!(target_os = "linux") {
        assert_eq!(client.doctor(None), explicit);
        assert!(matches!(
            explicit,
            Ok(tm_client::Readiness::Firecracker(
                tm_client::FirecrackerSandbox::Namespaces
            )) | Err(ReadinessRefusal::FirecrackerUnavailable(_))
        ));
    } else {
        assert_eq!(explicit, Err(ReadinessRefusal::UnsupportedHost));
        assert_eq!(client.doctor(None), client.doctor(Some("hvf")));
    }
}

// Preparing a development fixture through the client still requires valid
// signing material; host readiness cannot substitute for artifact authority.
#[test]
fn cold_fixture_preparation_does_not_inherit_host_readiness() {
    use tm_client::PackageDigest;

    let client = Client::local();
    let pin = PackageDigest::of(b"fixture pin");
    assert!(
        client
            .seal_application(b"fixture app", pin, b"not a signer")
            .is_err()
    );
    assert!(
        client
            .seal_boot_bundle(b"kernel", b"initramfs", pin, b"not a signer")
            .is_err()
    );
    let stable_selection = client.doctor(Some("kvm")).unwrap_err();
    assert_eq!(stable_selection, ReadinessRefusal::UnsupportedBackend);
}
