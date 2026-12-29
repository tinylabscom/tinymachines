// The worker the native tests launch guests in: the `tm-worker` example, copied
// and signed with the hypervisor entitlement.

/// Names the signed copy in a test's entitled child process.
const WORKER: &str = "TM_TEST_WORKER";

fn sign_worker(directory: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    // `target/<profile>/deps/<test>` has its examples in `target/<profile>`.
    let built = std::env::current_exe()?
        .ancestors()
        .nth(2)
        .ok_or("test programs live under the target directory")?
        .join("examples/tm-worker");
    let worker = directory.join("tm-worker");
    fs::copy(&built, &worker).map_err(|error| {
        format!("{}: {error}; `cargo test` builds it", built.display())
    })?;
    let signed = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tm-vmm/examples/hvf.entitlements"
        ))
        .arg(&worker)
        .output()?;
    assert!(signed.status.success(), "{signed:?}");
    Ok(worker)
}

fn test_worker() -> Result<PathBuf, Box<dyn std::error::Error>> {
    Ok(std::env::var_os(WORKER)
        .ok_or("the parent test names the worker")?
        .into())
}
