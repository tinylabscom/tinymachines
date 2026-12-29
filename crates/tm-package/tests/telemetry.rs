//! Verification telemetry records the refusal reason and nothing from the archive.
//! Kept in its own process: tracing caches callsite interest globally.

use std::sync::{Arc, Mutex};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_package::{
    Error, GuestArch, GuestTarget, PackageDigest, TrustEvidence, seal_fixture, verify,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<String>>>);

impl Visit for Log {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let line = format!("{}={value:?}", field.name());
        self.0.lock().unwrap().push(line);
    }
}

impl tracing::Subscriber for Log {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &Attributes<'_>) -> Id {
        span.record(&mut self.clone());
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        event.record(&mut self.clone());
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[test]
fn verification_reports_only_sizes_counts_and_reasons() {
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    let pkcs8 = key.to_pkcs8v1().unwrap();
    let public: String = key
        .public_key()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let archive = seal_fixture(b"secret", PackageDigest::of(b"base"), pkcs8.as_ref()).unwrap();
    let trust = TrustEvidence::parse(
        format!(
            "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = 1\n\
             valid_from = 0\nvalid_until = 1\npublisher = 'fixture'\npublic_key = '{public}'\n\
             revoked_keys = []\nrevoked_manifests = []"
        )
        .as_bytes(),
    )
    .unwrap();
    let log = Log::default();
    tracing::subscriber::with_default(log.clone(), || {
        let target = GuestTarget::fixture(GuestArch::Aarch64);
        assert_eq!(
            verify(&archive, &trust, "fixture", &target, 1, 1).unwrap_err(),
            Error::TrustEvidence
        );
        verify(&archive, &trust, "fixture", &target, 0, 1).unwrap();
    });
    assert_eq!(
        *log.0.lock().unwrap(),
        [
            format!("archive_bytes={}", archive.len()),
            "message=package verification outcome".into(),
            "reason=Some(TrustEvidence)".into(),
            format!("archive_bytes={}", archive.len()),
            "message=package verification outcome".into(),
            "reason=None".into(),
            "members=1".into(),
            "message=package materialization outcome".into(),
            "reason=None".into(),
        ]
    );
}
