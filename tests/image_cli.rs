//! `machine run IMAGE` from the command line.

use std::process::Command;

/// The name of a registry that cannot exist, so nothing is downloaded.
#[test]
fn a_run_of_an_unreachable_image_says_where_it_looked() {
    let home = std::env::temp_dir().join(format!("tm-image-cli-{}", std::process::id()));
    std::fs::create_dir(&home).unwrap();
    let config = home.join("owner-build.toml");
    std::fs::write(&config, "workload_base = 'base'\n[custom_bases.image]\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
        .env("TINYMACHINES_HOME", &home)
        .current_dir(&home)
        .args(["machine", "run", "no.invalid/a", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&home).unwrap();
    assert!(!output.status.success(), "{output:?}");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("Pulling no.invalid/a for "), "{said}");
    assert!(said.contains("no.invalid"), "{said}");
}
