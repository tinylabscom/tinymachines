//! One machine kept warm by this process, for `run` to launch from.
//!
//! The host decides nothing about a launch. It lends each caller a waiting VM
//! that has never held an app, and hears when that caller is done with it.

use std::convert::Infallible;
use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use std::{fmt, fs, io, thread};

use tm_runtime::launch::{WARM_JANITOR_ARG, WaitingVm, WarmHost};

use crate::ipc::PrivateEndpoint;
use crate::{Client, ColdRunError, LaunchRequest, LocalRun, PackageDigest};

/// A VM is waiting for the next launch.
#[derive(Clone, Copy, Debug)]
pub struct WarmReady {
    /// The base it was booted from.
    pub base: PackageDigest,
    /// Digest of the saved VM, as the launch's receipt will name it.
    pub snapshot: PackageDigest,
    /// What preparing this one took. The first includes booting and saving it.
    pub prepared: Duration,
}

/// A machine is not, or no longer, kept warm.
#[derive(Debug)]
pub enum WarmError {
    /// Another process already keeps this machine warm.
    AlreadyWarm,
    /// The machine cannot be launched, so its saved VM is gone too.
    Launch(ColdRunError),
    /// This process could not listen for launches.
    Setup(io::Error),
}

impl fmt::Display for WarmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyWarm => f.write_str("this machine is already kept warm"),
            Self::Launch(error) => error.fmt(f),
            Self::Setup(error) => write!(f, "could not keep the machine warm: {error}"),
        }
    }
}

impl std::error::Error for WarmError {}

impl From<io::Error> for WarmError {
    fn from(error: io::Error) -> Self {
        Self::Setup(error)
    }
}

/// Removes the socket, its name, and the log of the attempt that waits, when this
/// process ends, even if it is killed.
struct Janitor(Child, Notes);

/// Where the janitor hears of the attempt that waits. `None` once it may clean up.
#[derive(Clone, Default)]
struct Notes(Arc<Mutex<Option<ChildStdin>>>);

impl Notes {
    /// Tell the janitor `line`; `false` if it may already be cleaning up. One that is
    /// gone removes nothing, so failing to reach it does no harm.
    fn write(&self, line: &str) -> bool {
        self.0.lock().is_ok_and(|mut notes| {
            notes.as_mut().is_some_and(|janitor| {
                let _ = janitor.write_all(format!("{line}\n").as_bytes());
                true
            })
        })
    }
}

impl Janitor {
    /// `program` is the one that runs our workers: no other is started.
    fn hire(
        program: &Path,
        endpoint: &PrivateEndpoint,
        name: &Path,
        evidence: &Path,
    ) -> io::Result<Self> {
        let mut command = tm_runtime::launch::command(program)?;
        command
            .arg(WARM_JANITOR_ARG)
            .args([&endpoint.0, name, evidence])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // An interrupt typed at our terminal must not reach it.
            .process_group(0);
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            command.env("LLVM_PROFILE_FILE", profile);
        }
        let mut child = command.spawn()?;
        let notes = Arc::new(Mutex::new(child.stdin.take()));
        Ok(Self(child, Notes(notes)))
    }
}

impl Drop for Janitor {
    fn drop(&mut self) {
        // It cleans up once this pipe closes, which our death also does.
        drop(self.1.0.lock().map(|mut notes| notes.take()));
        let _ = self.0.wait();
    }
}

/// Point `name` at `socket`, taking over from a host that is gone.
fn publish(name: &Path, socket: &Path) -> Result<(), WarmError> {
    match std::os::unix::fs::symlink(socket, name) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if fs::read_link(name).and_then(UnixStream::connect).is_ok() {
                return Err(WarmError::AlreadyWarm);
            }
            fs::remove_file(name)?;
            Ok(std::os::unix::fs::symlink(socket, name)?)
        }
        result => Ok(result?),
    }
}

/// Answer every launch at once: with the waiting VM, or by hanging up.
/// `next` hears when another VM should be prepared, or why no more will be lent.
fn lend(
    listener: &UnixListener,
    waiting: &Arc<Mutex<Option<WaitingVm>>>,
    next: &mpsc::Sender<io::Result<()>>,
    notes: &Notes,
) {
    for launch in listener.incoming() {
        let mut launch = match launch {
            Ok(launch) => launch,
            Err(error) => {
                let _ = next.send(Err(error));
                return;
            }
        };
        let (waiting, next, notes) = (Arc::clone(waiting), next.clone(), notes.clone());
        thread::spawn(move || {
            // Another host only connects, to see that we are here. It gets no VM.
            if launch.read_exact(&mut [0]).is_err() {
                return;
            }
            let Some(vm) = waiting.lock().ok().and_then(|mut vm| vm.take()) else {
                return;
            };
            // From here the attempt's log may hold evidence.
            if !notes.write("") {
                return;
            }
            let lent = vm.lend(launch).map(|mut lent| {
                lent.wait_ready();
                lent
            });
            let _ = next.send(Ok(()));
            if let Ok(lent) = lent {
                lent.wait_done();
            }
        });
    }
}

impl Client {
    /// Keep a VM waiting for launches of this machine until this process ends.
    ///
    /// `name` is a path in a private directory; [`WarmStart::claim`] finds the
    /// VM through it. `on_ready` runs each time a VM is waiting. Every VM is
    /// lent to one launch, which verifies and admits itself as any other does.
    ///
    /// [`WarmStart::claim`]: crate::WarmStart::claim
    ///
    /// # Errors
    /// Returns when the machine can no longer be launched, for example because
    /// its base was revoked. The saved VM is then gone. The process should exit.
    pub fn keep_warm(
        &self,
        request: &LaunchRequest<'_>,
        owner: &LocalRun<'_>,
        name: &Path,
        mut on_ready: impl FnMut(WarmReady),
    ) -> Result<Infallible, WarmError> {
        let mut started = Instant::now();
        let endpoint = PrivateEndpoint::create()?;
        let janitor = Janitor::hire(owner.worker, &endpoint, name, owner.evidence_root)?;
        let socket: PathBuf = endpoint.socket();
        let listener = UnixListener::bind(&socket)?;
        publish(name, &socket)?;
        let waiting = Arc::new(Mutex::new(None));
        let (next, wanted) = mpsc::channel();
        thread::spawn({
            let (waiting, notes) = (Arc::clone(&waiting), janitor.1.clone());
            move || lend(&listener, &waiting, &next, &notes)
        });
        let host = WarmHost::prepare(request, owner).map_err(WarmError::Launch)?;
        loop {
            let reserving = |attempt: &str| {
                janitor.1.write(attempt);
            };
            let vm = host
                .wait(request, owner, reserving)
                .map_err(WarmError::Launch)?;
            *waiting
                .lock()
                .map_err(|_| io::Error::other("a lending thread failed"))? = Some(vm);
            on_ready(WarmReady {
                base: host.base(),
                snapshot: host.snapshot(),
                prepared: started.elapsed(),
            });
            wanted.recv().map_err(io::Error::other)??;
            started = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_launch_is_hung_up_on_when_no_vm_waits_and_a_dead_listener_is_reported() -> io::Result<()> {
        let endpoint = PrivateEndpoint::create()?;
        let listener = UnixListener::bind(endpoint.socket())?;
        let mut launch = UnixStream::connect(endpoint.socket())?;
        launch.write_all(&[1])?;
        // The first accept finds this launch; the next one fails.
        listener.set_nonblocking(true)?;
        let (next, wanted) = mpsc::channel();
        lend(&listener, &Arc::default(), &next, &Notes::default());
        assert_eq!(launch.read(&mut [0])?, 0);
        assert!(matches!(wanted.recv(), Ok(Err(_))));
        Ok(())
    }

    #[test]
    fn one_live_host_keeps_its_name_and_a_dead_one_loses_it() -> Result<(), WarmError> {
        let endpoint = PrivateEndpoint::create()?;
        let socket = endpoint.socket();
        let name = std::env::temp_dir().join(format!("tm-name-{}", std::process::id()));
        std::os::unix::fs::symlink("/nonexistent", &name)?;
        publish(&name, &socket)?;
        let listener = UnixListener::bind(&socket)?;
        let refused = publish(&name, &socket).expect_err("already warm");
        assert_eq!(refused.to_string(), "this machine is already kept warm");
        drop(listener);
        // A test starting a process at this moment holds a copy of the socket
        // until that process runs, and the host looks alive until then.
        while UnixStream::connect(&socket).is_ok() {
            thread::yield_now();
        }
        publish(&name, &socket)?;
        let gone = publish(Path::new("/nonexistent/name"), &socket).expect_err("no directory");
        assert!(
            gone.to_string()
                .starts_with("could not keep the machine warm")
        );
        Ok(())
    }
}
