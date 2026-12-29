//! Every direct external dependency has a recorded reason.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn names(table: &toml::Table, found: &mut BTreeSet<String>) {
    for (key, value) in table {
        let Some(value) = value.as_table() else {
            continue;
        };
        if key.ends_with("dependencies") {
            let external = value.keys().filter(|name| !name.starts_with("tm-"));
            found.extend(external.cloned());
        } else {
            names(value, found);
        }
    }
}

#[test]
fn every_external_dependency_has_a_reason() -> Result<(), Box<dyn std::error::Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut manifests = vec![root.join("Cargo.toml")];
    for entry in fs::read_dir(root.join("crates"))? {
        manifests.push(entry?.path().join("Cargo.toml"));
    }
    let mut used = BTreeSet::new();
    for manifest in manifests {
        names(&toml::from_str(&fs::read_to_string(manifest)?)?, &mut used);
    }
    let recorded: BTreeSet<String> = fs::read_to_string(root.join("specs/plans/dependencies.md"))?
        .lines()
        .filter_map(|line| line.strip_prefix("| ")?.split_once(" | "))
        .map(|(name, _)| name.to_owned())
        .filter(|name| name != "Crate")
        .collect();
    assert_eq!(
        used, recorded,
        "Cargo.toml and specs/plans/dependencies.md differ"
    );
    Ok(())
}
