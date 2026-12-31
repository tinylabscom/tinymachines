//! Workload intent: exact endpoints, selectors and builder identity.

use tm_contract::workload::{
    BuildSource, BuilderKind, Endpoint, InvalidEndpoint, valid_artifact_selector,
};

#[test]
fn endpoints_are_exact_names_with_a_nonzero_port() {
    let endpoint: Endpoint = "API.Example-1.com.:443".parse().unwrap();
    assert_eq!(endpoint.to_string(), "api.example-1.com:443");
    assert_eq!(endpoint, "api.example-1.com:443".parse().unwrap());
    let long_label = format!("{}.com:1", "a".repeat(64));
    let long_name = format!("{}com:1", "a.".repeat(126));
    for refused in [
        "example.com",
        ":443",
        "example.com:",
        "example.com:0",
        "example.com:65536",
        "example.com:+80",
        "example.com:80/",
        "*.example.com:443",
        "https://example.com:443",
        "10.0.0.1:443",
        "0x7f.1:80",
        "[::1]:80",
        "a..com:1",
        "-a.com:1",
        "a-.com:1",
        "a_b.com:1",
        "example.com..:1",
        &long_label,
        &long_name,
    ] {
        assert_eq!(
            refused.parse::<Endpoint>(),
            Err(InvalidEndpoint),
            "{refused}"
        );
    }
    assert_eq!(
        InvalidEndpoint.to_string(),
        "expected an exact DNS name and nonzero port (host:port)"
    );
}

#[test]
fn artifact_selectors_cannot_carry_paths_or_references() {
    for name in ["a", "base-1", &"a".repeat(64)] {
        assert!(valid_artifact_selector(name), "{name}");
    }
    for name in [
        "",
        "1a",
        "-a",
        "A",
        "a/b",
        "a.b",
        "a:b",
        "a_b",
        &"a".repeat(65),
    ] {
        assert!(!valid_artifact_selector(name), "{name}");
    }
}

#[test]
fn only_imported_roots_select_no_managed_builder() {
    assert_eq!(
        BuildSource::Nix(".".into()).managed_builder(),
        Some(BuilderKind::Nix)
    );
    for (builder, name) in [
        (BuilderKind::Nix, "nix"),
        (BuilderKind::BitBake, "bitbake"),
        (BuilderKind::Buildroot, "buildroot"),
    ] {
        let source = BuildSource::Project {
            path: ".".into(),
            builder,
        };
        assert_eq!(source.managed_builder(), Some(builder));
        assert_eq!(builder.as_str(), name);
    }
    assert_eq!(
        BuildSource::YoctoRootfs("rootfs".into()).managed_builder(),
        None
    );
    assert_eq!(BuilderKind::default(), BuilderKind::Nix);
}

#[test]
fn endpoints_admit_the_longest_label_and_name() {
    let label = format!("{}.com:1", "a".repeat(63));
    assert!(label.parse::<Endpoint>().is_ok());
    let name = format!("{}{}:1", "a.".repeat(125), "com");
    assert_eq!(name.len(), 253 + ":1".len());
    assert!(name.parse::<Endpoint>().is_ok());
}
