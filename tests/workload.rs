//! Load and resolve real project layouts using the public host API.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use tm_contract::workload::{BuildSource, Endpoint, PackageVersion, ResourceRequest};
use tm_runtime::config::load;
use tm_runtime::policy::{Ceiling, NamedDefaults, Origin, OwnerGrants, ResourceDefaults, resolve};

type TestResult = Result<(), Box<dyn Error>>;

const MINIMAL: &str = "entrypoint = '/bin/worker'\n[source]\nnix = '.'\n";

struct Project(PathBuf);

impl Project {
    fn new(files: &[(&str, &str)]) -> Result<Self, Box<dyn Error>> {
        static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "tinymachine-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        let project = Self(path);
        for (file, text) in files {
            let path = project.0.join(file);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, text)?;
        }
        Ok(project)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("cleaning {}: {e}", self.0.display());
        }
    }
}

#[test]
fn ordered_pack_selectors_replace_includes_and_refuse_paths() -> TestResult {
    let definition = format!("include = ['fragment.toml']\npacks = ['tools', 'helper']\n{MINIMAL}");
    let project = Project::new(&[
        ("tinymachine.toml", &definition),
        ("fragment.toml", "packs = ['unused']\n"),
    ])?;
    assert_eq!(load(project.path())?.spec().packs, ["tools", "helper"]);
    fs::write(
        project.path().join("tinymachine.toml"),
        definition.replace("helper", "../helper"),
    )?;
    assert!(load(project.path()).is_err());
    Ok(())
}

#[test]
fn minimal_definition_needs_no_policy_or_includes() -> TestResult {
    let project = Project::new(&[("tinymachine.toml", MINIMAL)])?;
    let workload = load(project.path())?;
    assert_eq!(workload.spec().source, BuildSource::Nix(".".into()));
    assert_eq!(workload.spec().entrypoint, "/bin/worker");
    assert!(workload.source_file().ends_with("tinymachine.toml"));
    assert!(
        resolve(
            &workload,
            &OwnerGrants::default(),
            &[],
            &ResourceDefaults::default()
        )?
        .egress_decisions()
        .is_empty()
    );
    Ok(())
}

#[test]
fn composition_names_the_file_or_authority_that_decided_each_value() -> TestResult {
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/composed");
    let workload = load(&project)?;
    assert_eq!(workload.spec().source, BuildSource::Nix("image".into()));
    assert_eq!(workload.spec().entrypoint, "/bin/worker");
    assert!(workload.source_file().ends_with("layers/build.toml"));
    assert!(workload.entrypoint_file().ends_with("tinymachine.toml"));
    let api: Endpoint = "api.example:443".parse()?;
    let denied: Endpoint = "denied.example:443".parse()?;
    let limited: Endpoint = "limited.example:443".parse()?;
    let owner = OwnerGrants {
        egress: workload
            .spec()
            .policy
            .egress
            .iter()
            .cloned()
            .chain(["unrequested.example:443".parse()?])
            .collect(),
    };
    let ceilings = [
        Ceiling {
            authority: "host".into(),
            egress: Some([api.clone(), denied.clone(), limited.clone()].into()),
            max_cpus: Some(4_u16.try_into()?),
            max_memory_mib: Some(256_u32.try_into()?),
            ..Ceiling::default()
        },
        Ceiling {
            authority: "organization".into(),
            deny_egress: [limited.clone()].into(),
            max_cpus: Some(5_u16.try_into()?),
            ..Ceiling::default()
        },
    ];
    let effective = resolve(&workload, &owner, &ceilings, &ResourceDefaults::default())?;
    let decisions = effective.egress_decisions();
    assert_eq!(decisions.len(), 3, "an unrequested grant must not appear");
    assert!(decisions[&api].value);
    assert_eq!(decisions[&api].origin, Origin::OwnerGrant);
    assert!(!decisions[&denied].value);
    assert!(
        matches!(&decisions[&denied].origin, Origin::File(path) if path.ends_with("layers/policy/limits.toml"))
    );
    assert!(!decisions[&limited].value);
    assert_eq!(
        decisions[&limited].origin,
        Origin::Authority("organization".into())
    );
    let cpus = effective.cpus();
    let requested = cpus.requested.as_ref().ok_or("missing CPU request")?;
    assert_eq!(requested.value.get(), 6);
    assert!(matches!(&requested.origin, Origin::File(path) if path == workload.entrypoint_file()));
    let limited_cpus = cpus.effective().ok_or("missing effective CPUs")?;
    assert_eq!(limited_cpus.value.get(), 4);
    assert_eq!(limited_cpus.origin, Origin::Authority("host".into()));
    let memory = effective.memory_mib();
    let requested = memory.requested.as_ref().ok_or("missing memory request")?;
    assert_eq!(requested.value.get(), 512);
    assert!(
        matches!(&requested.origin, Origin::File(path) if path.ends_with("layers/policy/limits.toml"))
    );
    assert_eq!(
        memory
            .effective()
            .ok_or("missing effective memory")?
            .value
            .get(),
        256
    );

    let build = &workload.spec().build;
    assert_eq!(
        build
            .packages
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["curl", "git", "jq"]
    );
    assert_eq!(build.files, ["layers/base.nix", "custom.nix"]);
    assert_eq!(build.packages.get("jq"), Some(&PackageVersion::Latest));
    assert_eq!(
        build.packages.get("git"),
        Some(&PackageVersion::Exact("2.56.1".into()))
    );
    assert_eq!(
        workload.package_origin("git"),
        Some(workload.entrypoint_file())
    );
    assert_eq!(
        workload.package_origin("jq"),
        Some(workload.entrypoint_file())
    );
    assert_eq!(
        workload.build_file_origin("layers/base.nix"),
        Some(workload.source_file())
    );
    Ok(())
}

#[test]
fn block_is_sticky_even_with_a_later_request_and_a_grant() -> TestResult {
    let project = Project::new(&[
        (
            "tinymachine.toml",
            "include = ['blocked.toml']\nentrypoint = '/bin/worker'\n[source]\nnix = '.'\n[permissions]\nblock_network = false\negress = ['api.example:443']\n",
        ),
        ("blocked.toml", "[permissions]\nblock_network = true\n"),
    ])?;
    let workload = load(project.path())?;
    let endpoint = "api.example:443".parse::<Endpoint>()?;
    let effective = resolve(
        &workload,
        &OwnerGrants {
            egress: [endpoint.clone()].into(),
        },
        &[],
        &ResourceDefaults::default(),
    )?;
    assert!(
        matches!(effective.network_block(), Some(Origin::File(path)) if path.ends_with("blocked.toml"))
    );
    assert!(!effective.egress_decisions()[&endpoint].value);
    Ok(())
}

#[test]
fn refuses_unknown_keys_in_project_and_fragments() -> TestResult {
    let project = Project::new(&[("tinymachine.toml", "typo = true\n")])?;
    assert!(
        load(project.path())
            .expect_err("unknown top-level key")
            .to_string()
            .contains("typo")
    );
    let project = Project::new(&[
        ("tinymachine.toml", "include = ['pack.toml']\n"),
        (
            "pack.toml",
            "[permissions]\nowner_grants = ['api.example:443']\n",
        ),
    ])?;
    let error = load(project.path())
        .expect_err("pack must not author grants")
        .to_string();
    assert!(
        error.contains("pack.toml") && error.contains("owner_grants"),
        "{error}"
    );
    Ok(())
}

#[test]
fn refuses_include_cycles() -> TestResult {
    let project = Project::new(&[
        ("tinymachine.toml", "include = ['parts/loop.toml']\n"),
        ("parts/loop.toml", "include = ['../tinymachine.toml']\n"),
    ])?;
    assert!(
        load(project.path())
            .expect_err("cycle is invalid")
            .to_string()
            .contains("include cycle")
    );
    Ok(())
}

#[test]
fn refuses_conflicting_sources_inside_a_file_or_across_includes() -> TestResult {
    let project = Project::new(&[(
        "tinymachine.toml",
        "[source]\nnix = '.'\nyocto_rootfs = 'rootfs'\n",
    )])?;
    assert!(
        load(project.path())
            .expect_err("two source kinds")
            .to_string()
            .contains("exactly one")
    );
    let project = Project::new(&[
        (
            "tinymachine.toml",
            "include = ['image.toml']\n[source]\nnix = '.'\n",
        ),
        ("image.toml", "[source]\nyocto_rootfs = 'rootfs'\n"),
    ])?;
    let error = load(project.path())
        .expect_err("source cannot be replaced")
        .to_string();
    assert!(
        error.contains("conflicting source") && error.contains("image.toml"),
        "{error}"
    );
    Ok(())
}

#[test]
fn refuses_an_ungranted_request_with_its_authored_origin() -> TestResult {
    let project = Project::new(&[
        (
            "tinymachine.toml",
            "include = ['pack.toml']\nentrypoint = '/bin/worker'\n[source]\nnix = '.'\n",
        ),
        ("pack.toml", "[permissions]\negress = ['api.example:443']\n"),
    ])?;
    let workload = load(project.path())?;
    let refusal = resolve(
        &workload,
        &OwnerGrants::default(),
        &[],
        &ResourceDefaults::default(),
    )
    .expect_err("request is not a grant");
    assert_eq!(refusal.endpoint.to_string(), "api.example:443");
    assert!(refusal.requested_by.ends_with("pack.toml"));
    Ok(())
}

#[test]
fn defaults_fall_back_per_value_without_overriding_project_or_ceilings() -> TestResult {
    let project = Project::new(&[("tinymachine.toml", MINIMAL)])?;
    let workload = load(project.path())?;
    let pack = NamedDefaults {
        authority: "pack".into(),
        resources: ResourceRequest {
            cpus: Some(1_u16.try_into()?),
            memory_mib: Some(256_u32.try_into()?),
        },
    };
    let organization = NamedDefaults {
        authority: "org".into(),
        resources: ResourceRequest {
            cpus: Some(2_u16.try_into()?),
            memory_mib: None,
        },
    };
    let team = NamedDefaults {
        authority: "team".into(),
        resources: ResourceRequest {
            cpus: Some(4_u16.try_into()?),
            memory_mib: None,
        },
    };
    let owner = OwnerGrants::default();
    for (defaults, winning_cpu, winning_origin) in [
        (
            ResourceDefaults {
                pack: Some(&pack),
                organization: None,
                team: None,
            },
            1,
            "pack",
        ),
        (
            ResourceDefaults {
                pack: Some(&pack),
                organization: Some(&organization),
                team: None,
            },
            2,
            "org",
        ),
        (
            ResourceDefaults {
                pack: Some(&pack),
                organization: Some(&organization),
                team: Some(&team),
            },
            4,
            "team",
        ),
    ] {
        let result = resolve(&workload, &owner, &[], &defaults)?;
        let cpu = result.cpus().effective().ok_or("missing CPU default")?;
        assert_eq!(cpu.value.get(), winning_cpu);
        assert_eq!(cpu.origin, Origin::Authority(winning_origin.into()));
        let memory = result
            .memory_mib()
            .effective()
            .ok_or("missing memory fallback")?;
        assert_eq!(memory.origin, Origin::Authority("pack".into()));
    }
    let root = format!("include = ['sizing.toml']\n{MINIMAL}");
    let project = Project::new(&[
        ("tinymachine.toml", &root),
        ("sizing.toml", "[resources]\ncpus = 6\n"),
    ])?;
    let workload = load(project.path())?;
    let limits = [Ceiling {
        authority: "org cap".into(),
        max_cpus: Some(3_u16.try_into()?),
        ..Ceiling::default()
    }];
    let defaults = ResourceDefaults {
        pack: Some(&pack),
        organization: Some(&organization),
        team: Some(&team),
    };
    let result = resolve(&workload, &owner, &limits, &defaults)?;
    let requested = result
        .cpus()
        .requested
        .as_ref()
        .ok_or("missing project request")?;
    assert_eq!(requested.value.get(), 6);
    assert!(matches!(&requested.origin, Origin::File(path) if path.ends_with("sizing.toml")));
    let limited = result.cpus().effective().ok_or("missing limited value")?;
    assert_eq!(limited.value.get(), 3);
    assert_eq!(limited.origin, Origin::Authority("org cap".into()));
    Ok(())
}

#[test]
fn authored_inputs_cannot_claim_authority_or_escape_the_project() -> TestResult {
    for (extra, refused_key) in [
        ("organization = 'chosen-by-project'\n", "organization"),
        ("[resources]\nmax_cpus = 4\n", "max_cpus"),
        ("build_files = ['../outside.nix']\n", "build_files"),
    ] {
        let text = if extra.starts_with('[') {
            format!("{MINIMAL}{extra}")
        } else {
            format!("{extra}{MINIMAL}")
        };
        let project = Project::new(&[("tinymachine.toml", &text)])?;
        let refusal = load(project.path())
            .expect_err("author input outside its scope")
            .to_string();
        assert!(refusal.contains(refused_key), "{refusal}");
    }
    Ok(())
}

#[test]
fn identical_package_pins_compose_and_conflicting_pins_name_both_files() -> TestResult {
    let included = "packages = [{ git = '2.56.1' }]\n";
    let root = |version| {
        format!(
            "include = ['packages.toml']\npackages = [\"git\", {{ git = '{version}' }}]\n{MINIMAL}"
        )
    };
    let project = Project::new(&[
        ("tinymachine.toml", &root("2.56.1")),
        ("packages.toml", included),
    ])?;
    let workload = load(project.path())?;
    assert_eq!(
        workload.spec().build.packages.get("git"),
        Some(&PackageVersion::Exact("2.56.1".into()))
    );
    assert!(
        workload
            .package_origin("git")
            .is_some_and(|path| path.ends_with("packages.toml"))
    );

    let project = Project::new(&[
        ("tinymachine.toml", &root("2.55.0")),
        ("packages.toml", included),
    ])?;
    let error = load(project.path())
        .expect_err("differing pins must not override")
        .to_string();
    for text in [
        "tinymachine.toml",
        "packages.toml",
        "git",
        "2.55.0",
        "2.56.1",
    ] {
        assert!(error.contains(text), "{error}");
    }
    Ok(())
}

#[test]
fn refuses_empty_ambiguous_and_wildcard_package_pins() -> TestResult {
    for invalid in ["{}", "{git = '2', jq = '1'}", "{git = '*'}", "{git = ''}"] {
        let text = format!("packages = [{invalid}]\n{MINIMAL}");
        let project = Project::new(&[("tinymachine.toml", &text)])?;
        let error = load(project.path())
            .expect_err("invalid package pin")
            .to_string();
        assert!(error.contains("package pin"), "{error}");
    }
    Ok(())
}

#[test]
fn explicit_definition_uses_its_own_directory_for_includes() -> TestResult {
    let project = Project::new(&[
        ("tinymachine.toml", "not a valid definition"),
        (
            "defs/workload.toml",
            "include = ['inputs.toml']\nentrypoint = '/bin/worker'\n",
        ),
        ("defs/inputs.toml", "[source]\nnix = 'image'\n"),
    ])?;
    let workload = load(&project.path().join("defs/workload.toml"))?;
    assert_eq!(workload.spec().source, BuildSource::Nix("image".into()));
    assert!(workload.source_file().ends_with("defs/inputs.toml"));
    assert!(
        load(project.path()).is_err(),
        "directory must load the canonical filename"
    );
    Ok(())
}

#[test]
fn managed_project_defaults_to_nix_and_imports_do_not_select_a_builder() -> TestResult {
    use tm_contract::workload::BuilderKind;
    for (source, expected) in [
        ("project = '.'", Some(BuilderKind::Nix)),
        ("project = '.'\nbuilder = 'nix'", Some(BuilderKind::Nix)),
        (
            "project = '.'\nbuilder = 'bitbake'",
            Some(BuilderKind::BitBake),
        ),
        (
            "project = '.'\nbuilder = 'yocto'",
            Some(BuilderKind::BitBake),
        ),
        (
            "project = '.'\nbuilder = 'buildroot'",
            Some(BuilderKind::Buildroot),
        ),
        ("yocto_rootfs = 'input.tar'", None),
    ] {
        let text = format!("entrypoint = '/bin/app'\n[source]\n{source}\n");
        let project = Project::new(&[("tinymachine.toml", &text)])?;
        assert_eq!(
            load(project.path())?.spec().source.managed_builder(),
            expected
        );
    }
    for source in [
        "project = '.'\nbuilder = 'other'",
        "yocto_rootfs = 'input.tar'\nbuilder = 'nix'",
        "project = '.'\nnix = '.'",
    ] {
        let text = format!("entrypoint = '/bin/app'\n[source]\n{source}\n");
        let project = Project::new(&[("tinymachine.toml", &text)])?;
        assert!(load(project.path()).is_err(), "must refuse {source}");
    }
    Ok(())
}
