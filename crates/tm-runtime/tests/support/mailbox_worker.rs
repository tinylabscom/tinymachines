//! The worker protocol, which is the same on every host, driven without a VM.

use std::fs::File;
use std::sync::mpsc::{Sender, channel};

use tm_vmm::{DiskHash, ProbeError};

use super::*;
use crate::mailbox::owner::scripted::{Guest, echo};

#[cfg(target_os = "linux")]
fn child(program: &str) -> io::Result<NativeChild> {
    std::process::Command::new(program).spawn().map(NativeChild)
}

#[cfg(not(target_os = "linux"))]
fn child(program: &str) -> io::Result<NativeChild> {
    let (stdio, _) = UnixStream::pair()?;
    let program = std::path::Path::new(program);
    NativeChild::spawn(program, c"wire-test", stdio.as_fd(), [None; 2], false)
}

/// A VM that runs nothing: a scripted guest, and a note of how it was stopped.
pub(crate) struct StandIn {
    guest: Guest,
    ready: bool,
    stops: Sender<Stop>,
    /// The stop's scripted result, `None` for a failed one, instead of the usual.
    stops_as: Option<Option<Stopped>>,
}

impl StandIn {
    pub(crate) fn new(ready: bool, stops: Sender<Stop>) -> Self {
        let guest = Guest::new(echo);
        Self {
            guest,
            ready,
            stops,
            stops_as: None,
        }
    }
}

fn failed(_: io::Error) -> ProbeError {
    ProbeError::new("scripted guest failed")
}

impl RunningVm for StandIn {
    fn wait_ready(&mut self) -> Result<(), ProbeError> {
        self.ready.then_some(()).ok_or(ProbeError::new("not ready"))
    }

    fn begin_mailbox(&mut self) -> Result<(), ProbeError> {
        self.guest.begin().map_err(failed)
    }

    fn queue_mailbox_tx(&mut self, bytes: &[u8]) -> Result<usize, ProbeError> {
        self.guest.queue_tx(bytes).map_err(failed)
    }

    fn read_mailbox_rx(&mut self, out: &mut [u8]) -> Result<usize, ProbeError> {
        self.guest.read_rx(out).map_err(failed)
    }

    fn run_mailbox_slice(&mut self) -> Result<MailboxProgress, ProbeError> {
        self.guest.pump().map_err(failed)
    }

    fn vtimer_offset(&mut self) -> Result<Option<u64>, ProbeError> {
        self.guest.vtimer_offset().map_err(failed)
    }

    // Only a VM that is ready can be saved here.
    fn save(&mut self, mut file: &File, hash: DiskHash) -> Result<[u8; 48], ProbeError> {
        if !self.ready {
            return Err(ProbeError::new("scripted save failed"));
        }
        file.write_all(b"saved").map_err(failed)?;
        Ok(hash(b"saved"))
    }

    fn stop(self, mode: Stop) -> Result<Stopped, ProbeError> {
        let _ = self.stops.send(mode);
        if let Some(scripted) = self.stops_as {
            return scripted.ok_or(ProbeError::new("scripted stop failed"));
        }
        Ok(match mode {
            Stop::AcknowledgeReady => Stopped::GuestPoweredOff,
            Stop::Abort => Stopped::HostDestroyed,
        })
    }
}

/// A worker that waits for its app as a restored one does, then serves what
/// `vm` makes of it. `None` is a VM that does not start.
#[cfg(target_os = "linux")]
pub(crate) fn waiting(
    vm: impl FnOnce(&[u8]) -> Option<StandIn> + Send + 'static,
) -> io::Result<Worker> {
    let (wire, mut served) = UnixStream::pair()?;
    std::thread::spawn(move || -> io::Result<()> {
        let app = read_admitted_app(
            &mut served,
            tm_package::PackageDigest::of(b"application").as_bytes(),
        )?;
        match vm(&app) {
            Some(vm) => serve(vm, &served, &served),
            None => Ok(()),
        }
    });
    Ok(Worker {
        owner: Owner::Us(child("/usr/bin/true")?),
        wire,
        synchronized: true,
    })
}

fn wire_peer(program: &str) -> io::Result<(Worker, UnixStream)> {
    let (wire, peer) = UnixStream::pair()?;
    peer.set_read_timeout(Some(Duration::from_secs(1)))?;
    Ok((
        Worker {
            owner: Owner::Us(child(program)?),
            wire,
            synchronized: true,
        },
        peer,
    ))
}

/// A real child for testing the process boundary, without needing a native VM.
#[cfg(target_os = "linux")]
pub(crate) fn waiting_process(marker: &std::path::Path, lose_ack: bool) -> io::Result<Worker> {
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};
    let (mut wire, inherited) = UnixStream::pair()?;
    wire.set_read_timeout(Some(IO_TIMEOUT))?;
    wire.set_write_timeout(Some(IO_TIMEOUT))?;
    let test = concat!(module_path!(), "::restored_child_process")
        .split_once("::")
        .unwrap()
        .1;
    let child = Command::new(std::env::current_exe()?)
        .args(["--exact", test])
        .env_clear()
        .env("TM_TEST_DELIVERY", marker)
        .env("TM_TEST_LOSE_ACK", if lose_ack { "1" } else { "0" })
        .stdin(Stdio::from(OwnedFd::from(inherited)))
        .stdout(Stdio::null())
        .spawn()?;
    let child = NativeChild(child);
    wire.write_all(tm_package::PackageDigest::of(b"application").as_bytes())?;
    read_ack(&mut wire)?;
    Ok(Worker {
        wire,
        owner: Owner::Us(child),
        synchronized: true,
    })
}

#[cfg(target_os = "linux")]
#[test]
fn restored_child_process() -> io::Result<()> {
    let Some(marker) = std::env::var_os("TM_TEST_DELIVERY") else {
        return Ok(());
    };
    let mut wire = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let pinned = read_digest(&mut wire)?;
    wire.write_all(&[0])?; // prepared, not yet dispatched
    let app = read_admitted_app(&mut wire, &pinned)?;
    std::fs::File::create_new(marker)?.write_all(&app)?;
    if std::env::var("TM_TEST_LOSE_ACK").as_deref() == Ok("1") {
        return Ok(()); // app received, but caller cannot know whether it started
    }
    serve(StandIn::new(true, channel().0), &wire, &wire)
}

#[test]
fn a_worker_saves_its_vm_into_a_file_it_is_handed() -> io::Result<()> {
    for saves in [true, false] {
        let (wire, served) = UnixStream::pair()?;
        let serving =
            std::thread::spawn(move || serve(StandIn::new(saves, channel().0), &served, &served));
        let mut worker = Worker {
            owner: Owner::Us(child("/usr/bin/true")?),
            wire,
            synchronized: true,
        };
        read_ack(&mut worker.wire)?;
        let path = std::env::temp_dir().join(format!("tm-save-{}-{saves}", std::process::id()));
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        std::fs::remove_file(&path)?;
        // As a machine's owner asks it.
        let saved =
            RunningVm::save(&mut worker, &file, crate::disk::hash).map_err(io::Error::other);
        if saves {
            assert_eq!(saved?, crate::disk::hash(b"saved"));
            assert_eq!(file.metadata()?.len(), 5);
        } else {
            assert!(saved.is_err());
        }
        // Either way the exchange is whole, and the VM can still be stopped.
        assert_eq!(worker.stop(Stop::Abort)?, Stopped::HostDestroyed);
        serving.join().expect("served")?;
    }
    Ok(())
}

#[test]
fn a_save_takes_one_file_and_only_a_known_answer() -> io::Result<()> {
    assert!((&b""[..]).file().is_err(), "bytes in memory carry no file");
    let (mut sender, mut receiver) = UnixStream::pair()?;
    let file = File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))?;
    send_with_files(&mut sender, &[SAVE], &[file.as_fd(), file.as_fd()])?;
    assert!(receiver.file().is_err(), "two files");

    let (mut worker, mut peer) = wire_peer("/usr/bin/true")?;
    peer.write_all(&[7])?;
    assert_eq!(
        worker.save(&file).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    Ok(())
}

#[test]
fn the_parent_is_told_how_the_guest_is_running() -> io::Result<()> {
    // Before a submission, an unready guest reads as one that closed.
    let mut vm = StandIn::new(true, channel().0);
    vm.guest = Guest::unready();
    let mut output = Vec::new();
    assert_eq!(drive(&mut vm, &mut [PUMP].as_slice(), &mut output)?, None);
    assert_eq!(output, [0, 1]);
    // A wire that fails, rather than ends, is an error.
    let (mut silent, _peer) = UnixStream::pair()?;
    silent.set_nonblocking(true)?;
    let error = drive(&mut vm, &mut silent, &mut Vec::new()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    Ok(())
}

#[test]
fn restored_worker_rejects_other_or_truncated_application() -> io::Result<()> {
    let pin = tm_package::PackageDigest::of(b"application");
    let mut frame = Vec::new();
    write_field(&mut frame, b"replacement")?;
    assert_eq!(
        read_admitted_app(&mut frame.as_slice(), pin.as_bytes())
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    frame.pop();
    assert_eq!(
        read_admitted_app(&mut frame.as_slice(), pin.as_bytes())
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    Ok(())
}

#[test]
fn unexpected_worker_count_cannot_be_followed_by_a_confirmed_stop() -> io::Result<()> {
    let (mut handle, mut peer) = wire_peer("/usr/bin/true")?;
    // Pretend the worker accepted more bytes than the broker sent.
    write_count(&mut peer, 2)?;
    assert_eq!(
        handle.queue_mailbox_tx(b"x").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(read_byte(&mut peer)?, QUEUE_TX);
    assert_eq!(read_field(&mut peer, 1)?, b"x");
    // A later success-looking byte must not be used as a stop result.
    peer.write_all(&[0])?;
    assert_eq!(
        handle.stop(Stop::Abort).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(matches!(
        read_byte(&mut peer).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
    ));
    Ok(())
}

#[test]
fn worker_wire_distinguishes_peer_power_state_and_protocol_loss() -> io::Result<()> {
    let (mut handle, mut peer) = wire_peer("/usr/bin/true")?;
    for (tag, expected) in [
        (1, MailboxProgress::PeerClosed),
        (2, MailboxProgress::GuestPoweredOff),
    ] {
        peer.write_all(&[tag])?;
        assert_eq!(handle.run_mailbox_slice()?, expected);
        assert_eq!(read_byte(&mut peer)?, PUMP);
    }
    peer.write_all(&[255])?;
    assert_eq!(
        handle.run_mailbox_slice().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(read_byte(&mut peer)?, PUMP);

    let (mut handle, mut peer) = wire_peer("/usr/bin/true")?;
    peer.write_all(&[255])?;
    assert_eq!(
        handle.wait_ready().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(read_byte(&mut peer)?, WAIT_READY);
    Ok(())
}

#[test]
fn unavailable_diagnostic_clock_does_not_poison_teardown() -> io::Result<()> {
    let (mut worker, mut peer) = wire_peer("/usr/bin/true")?;
    peer.write_all(&[0])?;
    assert_eq!(worker.vtimer_offset()?, None);
    assert_eq!(read_byte(&mut peer)?, TIMER_OFFSET);
    peer.write_all(&[0])?;
    assert_eq!(worker.stop(Stop::Abort)?, Stopped::HostDestroyed);
    assert_eq!([read_byte(&mut peer)?, read_byte(&mut peer)?], [STOP, 0]);
    Ok(())
}

#[test]
fn worker_teardown_requires_both_a_native_result_and_a_clean_exit() -> io::Result<()> {
    for (tag, program, expected) in [
        (1, "/usr/bin/true", Some(Stopped::GuestPoweredOff)),
        (2, "/usr/bin/true", Some(Stopped::DiskRefused)),
        (255, "/usr/bin/true", None),
        (0, "/usr/bin/false", None),
    ] {
        let (handle, mut peer) = wire_peer(program)?;
        peer.write_all(&[tag])?;
        let stopped = handle.stop(Stop::Abort);
        assert_eq!([read_byte(&mut peer)?, read_byte(&mut peer)?], [STOP, 0]);
        if let Some(expected) = expected {
            assert_eq!(stopped?, expected);
        } else {
            assert_eq!(stopped.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }
    Ok(())
}

#[test]
fn an_unrecognized_clock_tag_is_not_read_as_an_offset() -> io::Result<()> {
    let (mut worker, mut peer) = wire_peer("/usr/bin/true")?;
    peer.write_all(&[2])?;
    assert_eq!(
        worker.vtimer_offset().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    Ok(())
}

#[test]
fn a_worker_that_does_not_exit_never_confirms_teardown() -> io::Result<()> {
    let hung = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/hung-worker.sh");
    let (handle, mut peer) = wire_peer(hung)?;
    peer.write_all(&[0])?;
    let stopped = handle.stop(Stop::Abort);
    assert_eq!(stopped.unwrap_err().kind(), io::ErrorKind::TimedOut);
    Ok(())
}

#[test]
fn a_borrowed_worker_is_not_lent_again_and_must_close_after_its_last_answer() -> io::Result<()> {
    let borrowed = || -> io::Result<_> {
        let (wire, worker) = UnixStream::pair()?;
        let (host, heard) = UnixStream::pair()?;
        Ok((Worker::borrowed(wire, host), worker, heard))
    };
    let (handle, _worker, _host) = borrowed()?;
    let (borrower, _launch) = UnixStream::pair()?;
    assert!(handle.lend(borrower, b"again").is_err());

    for extra in [&[][..], &[0]] {
        let (handle, mut worker, _host) = borrowed()?;
        worker.write_all(&[0])?;
        worker.write_all(extra)?;
        worker.shutdown(std::net::Shutdown::Write)?;
        let stopped = handle.stop(Stop::Abort);
        assert_eq!(stopped.is_ok(), extra.is_empty(), "{stopped:?}");
    }
    Ok(())
}

#[test]
fn a_worker_serves_every_request_and_stops_as_it_is_told() -> io::Result<()> {
    let ask = |requests: &[u8]| {
        let (stops, stopped) = channel();
        let mut answers = Vec::new();
        let served = serve(StandIn::new(true, stops), requests, &mut answers);
        let mode = stopped.recv().expect("the VM is always stopped");
        (served.is_ok(), answers, mode)
    };
    let mut offset = vec![0, 1];
    offset.extend_from_slice(&1_u64.to_be_bytes());
    offset.push(1);
    // The clock, then an acknowledged stop.
    let clean = Stop::AcknowledgeReady;
    assert_eq!(ask(&[TIMER_OFFSET, STOP, 1]), (true, offset, clean));
    let used = [WAIT_READY, BEGIN, PUMP, READ_RX, 0, 0, 0, 9, STOP, 0];
    let answers = vec![0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(ask(&used), (true, answers, Stop::Abort));
    // An owner that goes away hears nothing about a stop it did not ask for.
    assert_eq!(ask(&[]), (true, vec![0], Stop::Abort));
    for bad in [&[255][..], &[STOP, 2], &[QUEUE_TX, 0, 0, 0xff, 0xff]] {
        assert_eq!(ask(bad), (false, vec![0], Stop::Abort), "{bad:?}");
    }
    Ok(())
}

#[test]
fn every_stop_result_reaches_the_owner_from_its_worker() -> io::Result<()> {
    for expected in [
        Some(Stopped::HostDestroyed),
        Some(Stopped::GuestPoweredOff),
        Some(Stopped::DiskRefused),
        Some(Stopped::FinishUnconfirmed),
        Some(Stopped::ExitUnconfirmed),
        Some(Stopped::ExitFailed),
        None,
    ] {
        let (stops, _) = channel();
        let mut vm = StandIn::new(true, stops);
        vm.stops_as = Some(expected);
        let mut answers = Vec::new();
        let served = serve(vm, &[STOP, 0][..], &mut answers);
        assert_eq!(served.is_ok(), expected.is_some());

        let (handle, mut peer) = wire_peer("/usr/bin/true")?;
        // The first byte says the worker is up.
        peer.write_all(&answers[1..])?;
        match (handle.stop(Stop::Abort), expected) {
            (Ok(stopped), Some(expected)) => assert_eq!(stopped, expected),
            (Err(error), None) => assert!(error.to_string().contains("could not confirm")),
            (stopped, expected) => panic!("{stopped:?} for {expected:?}"),
        }
    }
    Ok(())
}

#[test]
fn a_guest_that_is_not_ready_can_still_be_stopped() -> io::Result<()> {
    let (stops, _) = channel();
    let (wire, worker) = UnixStream::pair()?;
    let (host, _launch) = UnixStream::pair()?;
    std::thread::spawn(move || serve(StandIn::new(false, stops), &worker, &worker));
    let mut handle = Worker::borrowed(wire, host);
    read_ack(&mut handle.wire)?;
    assert!(handle.wait_ready().is_err());
    assert_eq!(handle.vtimer_offset()?, Some(1));
    assert_eq!(handle.stop(Stop::Abort)?, Stopped::HostDestroyed);
    Ok(())
}
