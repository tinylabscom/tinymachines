//! Opt-in timing baselines for shipped-in-source operations, not release gates.

#[path = "support/report.rs"]
mod report;

use std::error::Error;
use std::hint::black_box;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use tm_contract::frame;
use tm_runtime::{config, policy};

const BATCHES: usize = 5;
const ITERATIONS: u32 = 400;

fn main() -> Result<(), Box<dyn Error>> {
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/composed");
    let workload = config::load(&project)?;
    let owner = policy::OwnerGrants {
        egress: workload.spec().policy.egress.clone(),
    };
    let mut rows = Vec::new();
    let payload = [0x42; 1024];
    let compressed = frame::encode(&payload)?;

    timing(&mut rows, "frame.encode/1KiB", || {
        frame::encode(black_box(&payload))
    })?;
    timing(&mut rows, "frame.decode/1KiB", || {
        frame::decode(black_box(&compressed))
    })?;
    timing(&mut rows, "frame.content_address/1KiB", || {
        frame::content_address(black_box(&payload))
    })?;
    measure_host(&mut rows, "no-subscriber", &project, &workload, &owner)?;
    for (mode, level) in [
        ("local-info", tracing::Level::INFO),
        ("local-debug", tracing::Level::DEBUG),
    ] {
        tracing::subscriber::with_default(tm_telemetry::local(io::sink, level), || {
            measure_host(&mut rows, mode, &project, &workload, &owner)
        })?;
    }
    println!("\nHost operations, time per call (no VMs; see `just bench-launch`)\n");
    report::table(&["operation", "median", "fastest", "slowest"], &rows);
    println!("\n  Each is a batch average: {BATCHES} batches of {ITERATIONS} calls.");
    Ok(())
}

fn measure_host(
    rows: &mut Vec<Vec<String>>,
    mode: &str,
    project: &Path,
    workload: &config::LoadedWorkload,
    owner: &policy::OwnerGrants,
) -> Result<(), Box<dyn Error>> {
    timing(rows, &format!("config.load/composed/{mode}"), || {
        config::load(black_box(project))
    })?;
    timing(rows, &format!("policy.resolve/composed/{mode}"), || {
        policy::resolve(
            black_box(workload),
            black_box(owner),
            &[],
            &policy::ResourceDefaults::default(),
        )
    })?;
    Ok(())
}

fn timing<T, E>(
    rows: &mut Vec<Vec<String>>,
    label: &str,
    mut run: impl FnMut() -> Result<T, E>,
) -> Result<(), E> {
    let mut samples = [Duration::ZERO; BATCHES];
    for _ in 0..32 {
        black_box(run()?);
    }
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            black_box(run()?);
        }
        *sample = start.elapsed() / ITERATIONS;
    }
    samples.sort_unstable();
    let [fastest, .., slowest] = samples;
    let mut row = vec![label.to_owned()];
    row.extend([samples[BATCHES / 2], fastest, slowest].map(report::human));
    rows.push(row);
    Ok(())
}
