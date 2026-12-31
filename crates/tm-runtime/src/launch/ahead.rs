//! Work that a launch starts early, because it often waits: for the drive to
//! keep its records, or in a FIPS build for entropy.
//!
//! It decides nothing. The launch takes each result, or its refusal, at the point
//! where it would otherwise have done that work, once its attempt is recorded.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::thread::JoinHandle;

use super::effects::{BaseFile, BaseHead};
use super::{LocalBackend, Refusal, WarmStart};
use crate::machine::MachineFile;

/// A machine file's members, none of them verified.
pub(super) struct Machine {
    pub(super) file: MachineFile,
    pub(super) application: Vec<u8>,
    pub(super) base: BaseHead,
}

impl Machine {
    /// `images` also reads and hashes the images that the base's head names.
    fn read(path: &Path, images: bool) -> Result<Self, Refusal> {
        let (file, len) = MachineFile::open(path).map_err(|_| Refusal::ApplicationUnavailable)?;
        let mut file = MachineFile::read(file, len).map_err(|_| Refusal::ApplicationUnverified)?;
        let application = file
            .read_application()
            .map_err(|_| Refusal::ApplicationUnverified)?;
        let base = file
            .base()
            .map_err(|_| Refusal::BootBundleUnverified)
            .and_then(BaseFile::read)
            .map(|(mut base, head)| {
                if images {
                    base.read_ahead(&head);
                }
                (base, head)
            });
        Ok(Self {
            file,
            application,
            base,
        })
    }
}

type Reading = (PathBuf, JoinHandle<Result<Machine, Refusal>>);

#[cfg(target_os = "linux")]
type Vmm = Result<tm_vmm::backends::Firecracker, super::ColdFailure>;

/// What is being read for one launch. The default reads nothing ahead.
#[derive(Default)]
pub struct ReadAhead {
    machine: Mutex<Option<Reading>>,
    /// Whether this launch boots a VM, as far as is known.
    boots: bool,
    certified: OnceLock<()>,
    #[cfg(target_os = "linux")]
    vmm: Mutex<Option<(LocalBackend, JoinHandle<Vmm>)>>,
}

impl ReadAhead {
    /// Start reading `machine`, unless a VM waits: that one already booted the images,
    /// and the rest is quick to read.
    pub fn start(machine: &Path, warm: &WarmStart) -> Self {
        let mut ahead = Self::default();
        if warm.waits() {
            return ahead;
        }
        let path = machine.to_owned();
        let reading = std::thread::spawn({
            let path = path.clone();
            move || Machine::read(&path, true)
        });
        ahead.machine = Mutex::new(Some((path, reading)));
        ahead
    }

    /// Unless this launch uses or requires a VM that waits, also read a separate boot
    /// bundle's images ahead. For Firecracker, check its program's pin too, and then
    /// the sandbox on this host, which runs a trusted no-op and never the program.
    #[must_use]
    pub fn boot(mut self, backend: &LocalBackend, warm: &WarmStart) -> Self {
        self.boots = !warm.waits() && !warm.required();
        #[cfg(target_os = "linux")]
        if self.boots && matches!(backend, LocalBackend::Firecracker { .. }) {
            let backend = backend.clone();
            let checking = std::thread::spawn({
                let backend = backend.clone();
                move || {
                    super::cold::local::read_vmm(&backend)?
                        .probed()
                        .map_err(|_| super::ColdFailure::BackendPreflight)
                }
            });
            self.vmm = Mutex::new(Some((backend, checking)));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = backend;
        self
    }

    /// Wait for [`certified`](Self::certified), to make a new hardware key without
    /// holding up the launch: such hardware does one thing at a time.
    pub fn wait_certified(&self) {
        if cfg!(target_os = "macos") {
            self.certified.wait();
        }
    }

    /// The launch has the certificates it verifies under, or has ended without them.
    pub fn certified(&self) {
        let _ = self.certified.set(());
    }

    pub(super) fn boots(&self) -> bool {
        self.boots
    }

    /// The program and sandbox checked ahead for `backend`, if they were.
    #[cfg(target_os = "linux")]
    pub(super) fn vmm(&self, backend: &LocalBackend) -> Option<Vmm> {
        let (_, checking) = self
            .vmm
            .lock()
            .ok()?
            .take_if(|(checked, _)| checked == backend)?;
        checking.join().ok()
    }

    /// What was read ahead from `path`, or else read it now.
    pub(super) fn finish(&self, path: &Path) -> Result<Machine, Refusal> {
        let reading = self.machine.lock().ok().and_then(|mut held| held.take());
        reading
            .filter(|(read, _)| read == path)
            .and_then(|(_, reading)| reading.join().ok())
            .unwrap_or_else(|| Machine::read(path, false))
    }
}

/// A launch refused early must not leave the sandbox check's files behind.
#[cfg(target_os = "linux")]
impl Drop for ReadAhead {
    fn drop(&mut self) {
        if let Some((_, checking)) = self.vmm.get_mut().ok().and_then(Option::take) {
            let _ = checking.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_machine_it_was_started_for_is_used_and_only_once() {
        let file = std::env::temp_dir().join(format!("tm-ahead-{}", std::process::id()));
        std::fs::write(&file, b"not a machine").expect("write");
        let missing = file.with_extension("missing");
        let finish = |ahead: &ReadAhead, path: &Path| ahead.finish(path).err();

        // A reading of some other file never answers for this one.
        let ahead = ReadAhead::start(&missing, &WarmStart::default());
        assert_eq!(finish(&ahead, &file), Some(Refusal::ApplicationUnverified));

        let ahead = ReadAhead::start(&file, &WarmStart::default());
        assert_eq!(finish(&ahead, &file), Some(Refusal::ApplicationUnverified));
        // The reading is used up, so the file is read again and is gone.
        std::fs::remove_file(&file).expect("remove");
        assert_eq!(finish(&ahead, &file), Some(Refusal::ApplicationUnavailable));
    }

    /// Only a launch that will boot a VM starts this work, and its result, here a
    /// refusal, answers once and only for the backend it is about.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_program_checked_ahead_answers_once_and_only_for_its_own_backend() {
        use super::super::{ColdFailure, FirecrackerSandbox};
        let backend = |pin: &[u8]| LocalBackend::Firecracker {
            program: "/dev/null".into(),
            digest: tm_package::PackageDigest::of(pin),
            sandbox: FirecrackerSandbox::Builtin,
        };
        let (wrong, other) = (backend(b"wrong"), backend(b"other"));
        let ahead = ReadAhead::default().boot(&wrong, &WarmStart::default());
        assert!(ahead.boots());
        assert!(ahead.vmm(&other).is_none());
        let refused = ahead.vmm(&wrong).and_then(Result::err);
        assert_eq!(refused, Some(ColdFailure::BackendPreflight));
        assert!(ahead.vmm(&wrong).is_none());

        let ahead = ReadAhead::default().boot(&wrong, &WarmStart::default().require());
        assert!(!ahead.boots() && ahead.vmm(&wrong).is_none());
    }
}
