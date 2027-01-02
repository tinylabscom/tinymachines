//! Readiness only says the guest holds its app. This runs it.

use std::error::Error;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use std::num::NonZeroU64;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use std::time::{Duration, Instant};

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use tm_contract::mailbox::{
    Body, Call, Correlation, Envelope, Epoch, Message, MessageId, Reply, WorkloadId,
};
use tm_contract::mailbox_carrier::{Decoder, encode};
use tm_vmm::{MailboxProgress, RunningVm};

/// Run a ready guest's plain program on empty input: true if it exits with 0.
pub fn run_app(vm: &mut impl RunningVm) -> Result<bool, Box<dyn Error>> {
    vm.begin_mailbox()?;
    Ok(submit(vm, 1, b"")?.1 == 0)
}

/// Give a mailbox guest one plain run, and return what it printed and its status.
pub fn submit(
    vm: &mut impl RunningVm,
    sequence: u64,
    body: &[u8],
) -> Result<(String, i32), Box<dyn Error>> {
    // Tag 25, then the correlation: any, but for the sequence number.
    let message = [&[25][..], &[1; 16], &sequence.to_be_bytes(), &[2; 16], body].concat();
    let frame = encode(&message)?;
    let (mut sent, mut frames, mut printed) = (0, Decoder::new(), Vec::new());
    let mut buffer = [0; 4096];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while std::time::Instant::now() < deadline {
        if sent < frame.len() {
            sent += vm.queue_mailbox_tx(&frame[sent..])?;
        }
        let progress = vm.run_mailbox_slice()?;
        loop {
            let read = vm.read_mailbox_rx(&mut buffer)?;
            if read == 0 {
                break;
            }
            let mut input = &buffer[..read];
            while !input.is_empty() {
                // Tag 7 is what it printed; tag 6 ends the run with its status.
                if let Some(message) = frames.push(&mut input)? {
                    match message[0] {
                        7 => printed.extend_from_slice(&message[49..]),
                        6 => {
                            let status = i32::from_be_bytes(message[41..].try_into()?);
                            return Ok((String::from_utf8(printed)?, status));
                        }
                        _ => {}
                    }
                }
            }
        }
        if progress != MailboxProgress::Running {
            return Err("the guest ended before its program did".into());
        }
    }
    Err("the guest did not answer".into())
}

/// Ask the fixture app for a response; require a correlated reply and a successful exit.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn call_app(vm: &mut impl RunningVm, body: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let correlation = Correlation {
        workload: WorkloadId([0; 16]),
        epoch: Epoch(NonZeroU64::MIN),
        message: MessageId([1; 16]),
    };
    let request = Envelope {
        correlation,
        message: Message::Call(Call(Body::from_slice(body)?)),
    };
    let frame = encode(&request.encode()?)?;
    vm.begin_mailbox()?;
    let (mut sent, mut frames, mut reply) = (0, Decoder::new(), None);
    let mut buffer = [0; 4096];
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if sent < frame.len() {
            sent += vm.queue_mailbox_tx(&frame[sent..])?;
        }
        let progress = vm.run_mailbox_slice()?;
        loop {
            let read = vm.read_mailbox_rx(&mut buffer)?;
            if read == 0 {
                break;
            }
            let mut input = &buffer[..read];
            while !input.is_empty() {
                if let Some(wire) = frames.push(&mut input)? {
                    let response = Envelope::decode(&wire)?;
                    if response.correlation != correlation {
                        return Err("fixture reply had another correlation".into());
                    }
                    match response.message {
                        Message::Reply(Reply(body)) if reply.is_none() => {
                            reply = Some(body.as_bytes().to_vec());
                        }
                        Message::Exited { status: 0 } => {
                            return reply.ok_or_else(|| "fixture exited without replying".into());
                        }
                        Message::Exited { .. } | Message::Reply(_) => {
                            return Err("fixture failed or replied twice".into());
                        }
                        _ => (),
                    }
                }
            }
        }
        if progress != MailboxProgress::Running || Instant::now() >= deadline {
            return Err("fixture did not complete its mailbox call".into());
        }
    }
}

/// The `sandbox-setup` example built beside this test.
#[cfg(target_os = "linux")]
pub fn setup_program() -> std::io::Result<std::path::PathBuf> {
    let this = std::env::current_exe()?;
    let built = this
        .ancestors()
        .nth(2)
        .ok_or(std::io::ErrorKind::NotFound)?;
    Ok(built.join("examples/sandbox-setup"))
}
