//! Explicit native HVF probe; never reports a workload boot.

fn main() -> std::process::ExitCode {
    match tm_vmm::probe_hvf() {
        Ok(()) => {
            println!(
                "HVF probe: native vCPU ran and VM destruction was confirmed; no workload booted"
            );
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}
