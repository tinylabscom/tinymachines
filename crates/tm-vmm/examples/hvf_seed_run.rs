//! Run the one-time bootstrap seed (see tools/seed) and collect what it wrote.
//!
//! usage: hvf_seed_run KERNEL INITRAMFS BASE NEW_SCRATCH_PATH SCRATCH_BYTES RAM_BYTES NEW_RESULT_FILE
//! The guest writes an 8-byte little-endian length and then that many bytes at
//! the middle of the scratch disk; they are copied to the result file.

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{fs, io::Write, path::Path};
    use tm_vmm::backends::{BuilderBoot, BuilderScratch, builder_seed_run};

    let args: Vec<_> = std::env::args().skip(1).collect();
    let [kernel, payload, base, scratch, bytes, ram, result] = args.as_slice() else {
        return Err("usage: hvf_seed_run KERNEL INITRAMFS BASE NEW_SCRATCH_PATH SCRATCH_BYTES RAM_BYTES NEW_RESULT_FILE".into());
    };
    let (kernel, payload, base) = (fs::read(kernel)?, fs::read(payload)?, fs::read(base)?);
    let capacity: u64 = bytes.parse()?;
    let scratch = BuilderScratch::create(Path::new(scratch), capacity)?;
    let boot = BuilderBoot {
        kernel: &kernel,
        payload: &payload,
        base: &base,
        scratch: Some(&scratch),
    };
    let console = builder_seed_run(boot, ram.parse()?)?;
    // The guest is untrusted: show its console without terminal control codes.
    println!("{}", String::from_utf8_lossy(&console).escape_default());

    let mut sector = [0; 512];
    let first = capacity / 2 / 512;
    scratch.read_sector(first, &mut sector)?;
    let length = u64::from_le_bytes(sector[..8].try_into()?);
    let total = length
        .checked_add(8)
        .filter(|total| *total <= capacity - first * 512)
        .ok_or("the seed's result length does not fit its scratch disk")?;
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(result)?;
    let mut written = 0;
    for index in 0..total.div_ceil(512) {
        scratch.read_sector(first + index, &mut sector)?;
        let (from, to) = (
            if index == 0 { 8 } else { 0 },
            512.min(total - index * 512) as usize,
        );
        out.write_all(&sector[from..to])?;
        written += to - from;
    }
    println!("seed result: {written} bytes");
    Ok(())
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn main() -> Result<(), &'static str> {
    Err("the seed run requires Apple Silicon HVF")
}
