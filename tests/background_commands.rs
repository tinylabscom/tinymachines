//! Background machine commands are present on every host, whatever its transport.

use std::process::Command;

#[test]
fn call_and_send_refuse_stdin_and_entrypoint_overrides() -> Result<(), Box<dyn std::error::Error>> {
    for command in ["call", "send"] {
        for flag in ["--stdin", "--entrypoint"] {
            let output = Command::new(env!("CARGO_BIN_EXE_tinymachine"))
                .args(["machine", command, "00000000000000000000000000000000", flag])
                .output()?;
            assert!(!output.status.success(), "{output:?}");
            let error = String::from_utf8(output.stderr)?;
            assert!(
                error.contains(&format!("unexpected argument '{flag}'")),
                "{error}"
            );
        }
    }
    Ok(())
}
