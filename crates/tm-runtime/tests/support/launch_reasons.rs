use super::*;

fn name(value: impl serde::Serialize) -> String {
    #[derive(serde::Serialize)]
    struct Named<T> {
        reason: T,
    }
    toml::to_string(&Named { reason: value }).unwrap()
}

#[test]
fn a_receipt_records_the_same_reason_the_caller_is_told() {
    use Refusal as R;
    let mut labels = std::collections::BTreeSet::new();
    for refusal in [
        R::ClockUnavailable,
        R::ApplicationUnavailable,
        R::ApplicationTrustUnavailable,
        R::ApplicationUnverified,
        R::ApplicationDigestMismatch,
        R::BootBundleUnavailable,
        R::BootTrustUnavailable,
        R::BootBundleIncompatible,
        R::BootBundleUnverified,
        R::BootBundleDigestMismatch,
        R::SignerRolesOverlap,
        R::TrustRolledBack,
        R::TrustKeyChanged,
        R::ClockBehind,
    ] {
        assert_eq!(name(refusal), name(refusal.audit_reason()));
        assert!(labels.insert(refusal.label()), "{refusal:?}");
    }
    use ColdFailure as C;
    for failure in [
        C::UnsupportedHost,
        C::UnsupportedRequirements,
        C::ResourceCeiling,
        C::SlotUnavailable,
        C::BackendPreflight,
        C::StartUnconfirmed,
        C::ReadinessFailed,
        C::StopFailed,
        C::DiskBlockRefused,
        C::MailboxUnavailable,
        C::NoWarmVm,
    ] {
        assert_eq!(name(failure), name(failure.audit_reason()));
    }
    // Without evidence of the stop, the receipt must not claim one.
    assert_eq!(
        C::EvidenceUnavailable.audit_reason(),
        Reason::StopUnconfirmed
    );
}
