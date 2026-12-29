//! Development smoke probe for a separately verified builder base and boot payload.

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    use std::path::Path;

    fn read(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(limit + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(std::io::Error::other(
                "builder probe input exceeds its limit",
            ));
        }
        Ok(bytes)
    }

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [kernel, payload, disk, scratch @ ..] = args.as_slice() else {
        return Err(
            "usage: hvf_builder_boot_probe VERIFIED_KERNEL VERIFIED_PAYLOAD VERIFIED_DISK [NEW_SCRATCH_PATH]".into(),
        );
    };
    let kernel = read(Path::new(kernel), 256 << 20)?;
    let payload = read(Path::new(payload), 56 << 20)?;
    let disk = read(Path::new(disk), 2 << 30)?;
    match scratch {
        [] => tm_vmm::backends::builder_boot_probe(&kernel, &payload, &disk)?,
        [path] => {
            use tm_vmm::backends::{BuilderBoot, BuilderScratch, builder_scratch_probe};
            let scratch = BuilderScratch::create(Path::new(path), 8 << 20)?;
            builder_scratch_probe(BuilderBoot {
                kernel: &kernel,
                payload: &payload,
                base: &disk,
                scratch: Some(&scratch),
            })?;
            let mut sector = [0; 512];
            scratch.read_sector(0, &mut sector)?;
            if sector != [0x5a; 512] {
                return Err("builder scratch marker did not match".into());
            }
        }
        _ => return Err("expected at most one scratch path".into()),
    }
    println!("builder ABI 2 boot probe: confirmed guest power-off and VM destruction");
    Ok(())
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn main() -> Result<(), &'static str> {
    Err("the builder boot probe requires Apple Silicon HVF")
}
