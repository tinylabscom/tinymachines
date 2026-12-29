/// What a native test needs from its environment. Without it the test does not
/// run, and says so; with `TM_REQUIRE_NATIVE` set it fails instead.
// Some test files use it on one platform only.
#[allow(dead_code)]
pub fn native_input(name: &str) -> Option<std::ffi::OsString> {
    let value = std::env::var_os(name);
    if value.is_none() {
        assert!(
            std::env::var_os("TM_REQUIRE_NATIVE").is_none(),
            "{name} is unset, so this native test cannot run"
        );
        let thread = std::thread::current();
        let test = thread.name().unwrap_or("a native test");
        // Not `eprintln!`: the test harness captures that for a passing test.
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            format!("NOT RUN {test}: {name} is unset\n").as_bytes(),
        );
    }
    value
}
