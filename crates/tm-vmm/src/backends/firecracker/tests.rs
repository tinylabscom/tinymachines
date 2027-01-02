//! Real Unix streams and an owned child, not a VM or a confinement witness.
//! The child stands in for Firecracker's CONNECT listener and the guest peers.

use super::*;
use crate::backends::MailboxProgress;
use crate::{BootImage, ImageHash};
use std::os::unix::net::UnixListener;

const CHILD: &str = "TM_VMM_MAILBOX_STAND_IN";
const APP: &[u8] = b"test application";
const DIGEST: [u8; 48] = [7; 48];

struct TestHash;

impl ImageHash for TestHash {
    fn hash(_: &[u8]) -> [u8; 48] {
        DIGEST
    }
}

#[expect(clippy::disallowed_methods, reason = "stand-in does not boot an image")]
pub(super) fn boot_image(bytes: impl Into<Vec<u8>>) -> BootImage {
    BootImage::check::<TestHash>(bytes.into(), &DIGEST).expect("test image")
}

fn scenario(name: &str, drive: impl FnOnce(FirecrackerVm<'_>)) {
    let state = StateDir::for_boot(&std::env::temp_dir()).expect("private state directory");
    let root = state.path.clone();
    let child = Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", "backends::firecracker::tests::guest"])
        .current_dir(&root)
        .env(CHILD, name)
        .spawn()
        .expect("start stand-in");
    drive(FirecrackerVm {
        kept: None,
        carried: false,
        process: Process {
            launcher: child,
            guardian: None,
            namespace_init: None,
            payload: None,
            supervisor: None,
        },
        app: App::new(BootProtocol::Mailbox, APP, &DIGEST, false).expect("app"),
        phase: Phase::Boot(
            Box::new(state),
            if name == "unverified-child" {
                ApplicationGate::Verify
            } else {
                ApplicationGate::StandIn
            },
        ),
    });
    assert!(!root.exists());
}

#[test]
fn mailbox_transport_is_bounded_and_confirms_idle_stop() {
    scenario("echo", |mut vm| {
        assert!(vm.begin_mailbox().is_err());
        vm.wait_ready().expect("TMREADY2");
        assert!(vm.queue_mailbox_tx(b"early").is_err());
        vm.begin_mailbox().expect("begin");
        assert!(vm.begin_mailbox().is_err());
        let mut sent = 0;
        let request = [9; CHUNK * 3];
        let mut reply = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while reply.len() < request.len() {
            assert!(Instant::now() < deadline);
            let n = vm.queue_mailbox_tx(&request[sent..]).expect("partial TX");
            assert!(n <= CHUNK);
            sent += n;
            assert_eq!(
                vm.run_mailbox_slice().expect("pump"),
                MailboxProgress::Running
            );
            let mut chunk = [0; 43];
            let mut fetched = 0;
            loop {
                let n = vm.read_mailbox_rx(&mut chunk).expect("drain");
                if n == 0 {
                    break;
                }
                fetched += n;
                reply.extend_from_slice(&chunk[..n]);
            }
            assert!(fetched <= CHUNK);
        }
        assert_eq!(reply.as_slice(), request.as_slice());
        assert_eq!(
            vm.stop(Stop::AcknowledgeReady).expect("stop"),
            Stopped::GuestPoweredOff
        );
    });
}

#[test]
fn idle_stop_can_acknowledge_but_abort_never_does() {
    for (stop, expected) in [
        (Stop::AcknowledgeReady, Stopped::GuestPoweredOff),
        (Stop::Abort, Stopped::HostDestroyed),
    ] {
        scenario("idle", |mut vm| {
            vm.wait_ready().expect("TMREADY2");
            assert_eq!(vm.stop(stop).expect("stop"), expected);
        });
    }
}

#[test]
fn a_stalled_reader_exerts_backpressure_without_blocking_the_owner() {
    scenario("stall", |mut vm| {
        vm.wait_ready().expect("ready");
        vm.begin_mailbox().expect("begin");
        let deadline = Instant::now() + Duration::from_secs(2);
        while vm.queue_mailbox_tx(&[1; CHUNK]).expect("write") != 0 {
            assert!(Instant::now() < deadline, "stalled guest never filled TX");
        }
        assert_eq!(
            vm.run_mailbox_slice().expect("pump"),
            MailboxProgress::Running
        );
        assert_eq!(
            vm.stop(Stop::Abort).expect("destroy"),
            Stopped::HostDestroyed
        );
    });
}

#[test]
fn clean_stop_requires_only_the_pid1_marker_then_successful_exit() {
    for (name, expected) in [
        ("wrong-marker", Stopped::FinishUnconfirmed),
        ("carrier-marker", Stopped::FinishUnconfirmed),
        ("no-marker", Stopped::FinishUnconfirmed),
        ("extra-marker", Stopped::FinishUnconfirmed),
        ("nonzero-exit", Stopped::ExitFailed),
        ("hang", Stopped::ExitUnconfirmed),
        ("active", Stopped::FinishUnconfirmed),
    ] {
        scenario(name, |mut vm| {
            vm.wait_ready().expect("ready");
            vm.begin_mailbox().expect("begin");
            if name == "active" {
                assert_eq!(vm.queue_mailbox_tx(b"partial").expect("write"), 7);
            }
            assert_eq!(
                vm.stop(Stop::AcknowledgeReady).expect("stop"),
                expected,
                "{name}"
            );
        });
    }
}

#[test]
fn peer_close_is_not_a_poweroff_and_last_bytes_are_drainable() {
    scenario("peer-closed", |mut vm| {
        vm.wait_ready().expect("ready");
        vm.begin_mailbox().expect("begin");
        let deadline = Instant::now() + STOP_TIMEOUT;
        let mut output = Vec::new();
        loop {
            assert!(Instant::now() < deadline);
            let progress = vm.run_mailbox_slice().expect("pump");
            let mut byte = [0];
            if vm.read_mailbox_rx(&mut byte).expect("read") == 1 {
                output.push(byte[0]);
            }
            if progress == MailboxProgress::PeerClosed {
                break;
            }
            assert_eq!(progress, MailboxProgress::Running);
        }
        assert_eq!(output.as_slice(), b"last");
        assert_eq!(
            vm.stop(Stop::AcknowledgeReady).expect("stop"),
            Stopped::FinishUnconfirmed
        );
    });
}

#[test]
fn the_backend_trait_reaches_the_same_mailbox() {
    fn drive(vm: &mut impl RunningVm) {
        assert!(vm.queue_mailbox_tx(b"early").is_err());
        vm.begin_mailbox().expect("begin");
        let request = [9; CHUNK * 3];
        let (mut sent, mut received) = (0, 0);
        let deadline = Instant::now() + STOP_TIMEOUT;
        while received < request.len() {
            assert!(Instant::now() < deadline);
            sent += vm.queue_mailbox_tx(&request[sent..]).expect("send");
            assert_eq!(
                vm.run_mailbox_slice().expect("pump"),
                MailboxProgress::Running
            );
            let mut chunk = [0; CHUNK];
            let n = vm.read_mailbox_rx(&mut chunk).expect("receive");
            assert!(chunk[..n].iter().all(|byte| *byte == 9));
            received += n;
        }
        assert_eq!(received, request.len());
    }
    scenario("echo", |mut vm| {
        vm.wait_ready().expect("ready");
        drive(&mut vm);
        assert_eq!(
            vm.stop(Stop::AcknowledgeReady).expect("stop"),
            Stopped::GuestPoweredOff
        );
    });
}

#[test]
fn a_closed_mailbox_refuses_further_requests_for_good() {
    scenario("peer-closed", |mut vm| {
        vm.wait_ready().expect("ready");
        vm.begin_mailbox().expect("begin");
        let deadline = Instant::now() + STOP_TIMEOUT;
        let mut chunk = [0; CHUNK];
        while vm.run_mailbox_slice().expect("pump") != MailboxProgress::PeerClosed {
            assert!(Instant::now() < deadline);
            vm.read_mailbox_rx(&mut chunk).expect("drain");
        }
        let refusal = vm.queue_mailbox_tx(b"late").expect_err("closed peer");
        assert!(refusal.to_string().contains("guest mailbox write failed"));
        assert!(vm.run_mailbox_slice().is_err());
        assert!(vm.read_mailbox_rx(&mut chunk).is_err());
        assert_eq!(
            vm.stop(Stop::AcknowledgeReady).expect("stop"),
            Stopped::FinishUnconfirmed
        );
    });
}

#[test]
fn a_socket_path_the_kernel_would_truncate_is_refused() {
    let deadline = Instant::now() + STOP_TIMEOUT;
    for path in ["s".repeat(108), "nul\0suffix".into()] {
        let error = dial(Path::new(&path), 4050, deadline).expect_err("bad path");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

#[test]
fn cold_ready_or_premature_finish_cannot_start_a_mailbox() {
    for name in [
        "no-finish-port",
        "no-boot-port",
        "cold-ready",
        "early-marker",
    ] {
        scenario(name, |mut vm| {
            assert!(vm.wait_ready().is_err());
            assert!(vm.begin_mailbox().is_err());
            assert_eq!(
                vm.stop(Stop::AcknowledgeReady).expect("stop"),
                Stopped::FinishUnconfirmed
            );
        });
    }
}

#[test]
fn a_stalled_connect_reply_uses_the_remaining_boot_budget() {
    let state = StateDir::create(&std::env::temp_dir()).expect("state");
    let path = state.path.join("v.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let (done, wait) = std::sync::mpsc::channel::<()>();
    thread::scope(|scope| {
        scope.spawn(move || {
            let mut peer = request(&listener, 4050);
            peer.write_all(b"OK ").expect("partial header");
            let _ = wait.recv_timeout(Duration::from_secs(3));
        });
        let start = Instant::now();
        assert!(dial(&path, 4050, start + Duration::from_millis(200)).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(done);
    });
}

#[test]
fn application_gate_refusal_closes_both_channels_without_sending_any_bytes() {
    scenario("unverified-child", |mut vm| {
        assert!(vm.wait_ready().is_err());
        assert!(vm.wait_ready().is_err());
        // The child exits successfully only after observing EOF on both streams.
        assert!(
            vm.process
                .wait_until(Instant::now() + STOP_TIMEOUT)
                .is_some_and(|s| s.success())
        );
        assert_eq!(
            vm.stop(Stop::AcknowledgeReady).expect("stop"),
            Stopped::FinishUnconfirmed
        );
    });
}

#[test]
fn a_restored_guest_gets_the_app_only_after_it_confirms_a_fresh_seed() {
    scenario("restored", |mut vm| {
        vm.app.restored = true;
        vm.wait_ready().expect("ready");
        assert_eq!(
            vm.stop(Stop::AcknowledgeReady).expect("stop"),
            Stopped::GuestPoweredOff
        );
    });
    scenario("unseeded", |mut vm| {
        vm.app.restored = true;
        assert!(vm.wait_ready().is_err());
        assert!(
            vm.process
                .wait_until(Instant::now() + STOP_TIMEOUT)
                .is_some_and(|status| status.success())
        );
    });
}

pub(super) fn request(listener: &UnixListener, port: u32) -> UnixStream {
    let (mut stream, _) = listener.accept().expect("host connection");
    let expected = format!("CONNECT {port}\n");
    let mut request = vec![0; expected.len()];
    stream.read_exact(&mut request).expect("CONNECT command");
    assert_eq!(request, expected.as_bytes());
    stream
}

pub(super) fn accept(listener: &UnixListener, port: u32) -> UnixStream {
    let mut stream = request(listener, port);
    stream.write_all(b"OK 1073741824\n").expect("local port");
    stream
}

#[test]
fn connect_reply_is_bounded_and_does_not_consume_guest_bytes() {
    for (reply, valid) in [
        (&b"OK 4294967295\nX"[..], true),
        (b"OK 9\nX", true),
        (b"OK \n", false),
        (b"OK +1\n", false),
        (b"OK 4294967296\n", false),
        (b"OK 4050\r\n", false),
        (b"OK 4050", false),
        (b"OK 00000000001\n", false),
        (b"NO 4050\n", false),
    ] {
        let state = StateDir::create(&std::env::temp_dir()).expect("state");
        let path = state.path.join("v.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        thread::scope(|scope| {
            scope.spawn(|| request(&listener, 4050).write_all(reply).expect("reply"));
            let result = dial(&path, 4050, Instant::now() + STOP_TIMEOUT);
            assert_eq!(result.is_ok(), valid, "{reply:?}");
            if let Ok(mut stream) = result {
                let mut byte = [0];
                stream.read_exact(&mut byte).expect("first guest byte");
                assert_eq!(byte, *b"X");
            }
        });
    }
}

#[test]
fn guest() {
    let Ok(name) = std::env::var(CHILD) else {
        return;
    };
    let listener = UnixListener::bind("sockets/v.sock").expect("FC listener");
    if name == "no-finish-port" {
        drop(request(&listener, 4051));
        return;
    }
    let mut finish = accept(&listener, 4051);
    if name == "no-boot-port" {
        return;
    }
    let mut data = accept(&listener, 4050);
    if name == "unverified-child" {
        assert_eq!(data.read(&mut [0]).expect("no boot bytes"), 0);
        assert_eq!(finish.read(&mut [0]).expect("no acknowledgement"), 0);
        return;
    }
    if matches!(name.as_str(), "restored" | "unseeded") {
        let mut seed = [0; 64];
        data.read_exact(&mut seed).expect("seed");
        assert_eq!(&seed[..8], b"TMSEED01");
        assert_ne!(seed[8..56], [0; 48]);
        assert_ne!(seed[56..], [0; 8]);
        if name == "unseeded" {
            data.write_all(b"TMREADY2").expect("not a confirmation");
            assert_eq!(data.read(&mut [0]).expect("no app"), 0);
            return;
        }
        data.write_all(b"TMSEEDED").expect("confirmation");
    }
    let mut boot = [0; 60];
    data.read_exact(&mut boot).expect("boot header");
    assert_eq!(&boot[..8], b"TMBOOT02");
    assert_eq!(&boot[8..12], &(APP.len() as u32).to_be_bytes());
    assert_eq!(&boot[12..], &DIGEST);
    let mut app = [0; APP.len()];
    data.read_exact(&mut app).expect("app");
    assert_eq!(app.as_slice(), APP);
    // Keep FC's listener fd open: the host must have unlinked the entry.
    assert!(UnixStream::connect("sockets/v.sock").is_err());
    assert!(UnixStream::connect("v.sock_4050").is_err());
    assert!(UnixStream::connect("v.sock_4051").is_err());
    if name == "early-marker" {
        finish.write_all(&[FINISHED]).expect("early finish");
    }
    if name == "cold-ready" {
        data.write_all(b"TMREADY1").expect("wrong ready");
        return;
    }
    for part in b"TMREADY2".chunks(3) {
        data.write_all(part).expect("partial readiness");
    }
    if name == "early-marker" {
        return;
    }
    let mut ack = [0];
    data.read_exact(&mut ack).expect("mailbox acknowledgement");
    assert_eq!(ack, [MAILBOX_ACK]);
    if name == "peer-closed" {
        data.write_all(b"last").expect("response before close");
        return;
    }
    if name == "stall" {
        thread::sleep(Duration::from_secs(10));
    }
    if name == "echo" {
        let mut request = [0; CHUNK * 3];
        data.read_exact(&mut request).expect("request");
        data.write_all(&request).expect("echo");
    }
    if name == "active" {
        let mut partial = Vec::new();
        data.read_to_end(&mut partial)
            .expect("partial frame then EOF");
        assert_eq!(partial.as_slice(), b"partial");
        return; // The relay failed; no finish witness.
    }
    if name == "carrier-marker" {
        data.write_all(&[FINISHED]).expect("trailing carrier byte");
    }
    assert_eq!(data.read(&mut ack).expect("host stopped carrier"), 0);
    drop(data);
    match name.as_str() {
        "no-marker" | "carrier-marker" => return,
        "wrong-marker" => finish.write_all(&[0xad]).expect("wrong finish"),
        "extra-marker" => finish.write_all(&[FINISHED, 0]).expect("extra finish"),
        _ => finish.write_all(&[FINISHED]).expect("finish"),
    }
    assert_eq!(finish.read(&mut ack).expect("host closed finish"), 0);
    drop(finish);
    if name == "nonzero-exit" {
        std::process::exit(1);
    }
    if name == "hang" {
        thread::sleep(Duration::from_secs(10));
    }
}
