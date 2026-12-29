//! Run a diagnostic Linux boot with caller-supplied trusted inputs, not an app launch.

use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::path::Path;

fn bounded(path: &Path, max: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("diagnostic boot inputs must be regular files".into());
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err("diagnostic boot input exceeds the probe limit".into());
    }
    Ok(bytes)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let [image, initrd, dtb] = args.as_slice() else {
        return Err("usage: hvf_linux_probe IMAGE INITRAMFS DTB".into());
    };
    tm_vmm::probe_hvf_linux(
        &bounded(Path::new(image), 8 * 1024 * 1024)?,
        &bounded(Path::new(initrd), 24 * 1024 * 1024)?,
        &bounded(Path::new(dtb), 2 * 1024 * 1024)?,
    )?;
    println!(
        "HVF Linux probe: guest requested power-off and VM destruction was confirmed; no application admitted"
    );
    Ok(())
}
