//! One invocation through the existing local mailbox owner and transport.

use std::{fmt, io};

use crate::{
    CallResult, Client, ColdRun, ColdRunError, LaunchRequest, LocalRun, OutputSource, Signer,
};

/// Invocation and VM lifecycle outcomes are separate: a reply cannot prove teardown.
#[derive(Debug)]
pub struct TransientMailboxRun {
    /// Typed invocation outcome, with the program's exit status once it exited.
    pub invocation: CallResult,
    /// Confirmed stop of the resident VM and its evidence metadata.
    pub stopped: ColdRun,
}

/// A one-invocation mailbox operation did not complete.
#[derive(Debug)]
pub enum TransientMailboxError {
    /// Launch refused or teardown could not be confirmed.
    Launch(ColdRunError),
    /// Could not prepare private local IPC or an invocation worker.
    Setup(io::Error),
    /// The exchange was incomplete, but independent teardown was confirmed.
    Exchange {
        /// Source of the incomplete call.
        source: io::Error,
        /// Confirmed stop of the VM.
        stopped: Box<ColdRun>,
    },
}

impl fmt::Display for TransientMailboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Launch(error) => error.fmt(f),
            Self::Setup(error) => error.fmt(f),
            Self::Exchange { source, stopped } => {
                write!(
                    f,
                    "mailbox call incomplete; VM stop confirmed for {}: {source}",
                    stopped.attempt_id
                )
            }
        }
    }
}

impl std::error::Error for TransientMailboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Launch(error) => Some(error),
            Self::Setup(error) | Self::Exchange { source: error, .. } => Some(error),
        }
    }
}

impl Client {
    /// Boot the signed machine, give its program `input` as standard
    /// input, and wait for it to exit and for confirmed stop. `signer` makes the
    /// key that signs the input and, if need be, the stop, and is the only one the
    /// machine accepts. It runs beside the launch, as a new key is slow to store,
    /// and returns before any input is sent, even when the launch is refused.
    ///
    /// The program knows nothing about the mailbox: it neither acknowledges nor
    /// replies. `on_output` receives its inspected output as it arrives, and a
    /// slow one slows the program, as a pipe would. An error from it ends the run.
    ///
    /// # Errors
    /// Refuses invalid setup, a missing key, failed admission, an incomplete exchange or unconfirmed stop.
    /// A workload that declares a typed reply takes calls, not this.
    pub fn run(
        &self,
        request: &LaunchRequest<'_>,
        owner: &LocalRun<'_>,
        signer: impl FnOnce() -> io::Result<Signer> + Send,
        input: &[u8],
        on_output: &mut (dyn FnMut(OutputSource, &str) -> io::Result<()> + Send),
    ) -> Result<TransientMailboxRun, TransientMailboxError> {
        #[cfg(unix)]
        return unix::run(self, request, owner, signer, input, on_output);
        #[cfg(not(unix))]
        {
            let _ = (request, owner, signer, input, on_output);
            Err(TransientMailboxError::Launch(
                ColdRunError::UnsupportedLocalTransport,
            ))
        }
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use crate::PackageDigest;
    use crate::ipc::{PrivateEndpoint, host_owner};
    use crate::{LocalBrokerOptions, LocalEndpoint, MAX_BODY_LEN, SubmissionLimit};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock, mpsc};
    use std::thread;

    /// Lets the call make its key once the launch ends, however it ends.
    struct Ended<'a>(&'a crate::ReadAhead);

    impl Drop for Ended<'_> {
        fn drop(&mut self) {
            self.0.certified();
        }
    }

    pub(super) fn run(
        client: &Client,
        request: &LaunchRequest<'_>,
        owner: &LocalRun<'_>,
        signer: impl FnOnce() -> io::Result<Signer> + Send,
        input: &[u8],
        on_output: &mut (dyn FnMut(OutputSource, &str) -> io::Result<()> + Send),
    ) -> Result<TransientMailboxRun, TransientMailboxError> {
        use TransientMailboxError::{Exchange, Launch, Setup};
        if input.len() > MAX_BODY_LEN {
            return Err(Setup(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mailbox input exceeds its byte limit",
            )));
        }
        // The first delivery failure, kept for the caller.
        let sink = Mutex::new((on_output, None));
        let deliver = |source, text: &str| {
            let Ok(mut sink) = sink.lock() else {
                return false;
            };
            let (on_output, failed) = &mut *sink;
            if failed.is_none() {
                *failed = on_output(source, text).err();
            }
            failed.is_none()
        };
        let dir = PrivateEndpoint::create().map_err(Setup)?;
        let socket = dir.socket();
        // Nobody is accepted until the key exists.
        let key = OnceLock::<Vec<u8>>::new();
        let senders = |presented: &PackageDigest| host_owner(key.get()?.clone())(presented);
        let application = owner.trust.expected_application;
        let abandon = AtomicBool::new(false);
        let (ready, listening) = mpsc::channel::<(String, PackageDigest)>();
        let call = |listening: mpsc::Receiver<(String, PackageDigest)>| {
            owner.ahead.wait_certified();
            let signer = signer().inspect_err(|_| abandon.store(true, Ordering::Release))?;
            let _ = key.set(signer.public_key().to_vec());
            let Ok((run_id, host)) = listening.recv() else {
                return Err(io::Error::other("mailbox owner closed before listening"));
            };
            let endpoint = LocalEndpoint {
                socket: &socket,
                signer: &signer,
                host,
                run_id: &run_id,
                application,
            };
            let exchange = tm_runtime::mailbox::run_local(&endpoint, input);
            let unfinished = exchange
                .as_ref()
                .map_or(true, |result| result.exit_status().is_none());
            if unfinished {
                // Do not retry: delivery may already have occurred.
                let asked = client.stop_mailbox(&endpoint);
                // A Stop that cannot be sent would leave the owner serving.
                if asked.is_err() {
                    abandon.store(true, Ordering::Release);
                }
            }
            exchange
        };
        let (exchange, stopped) = thread::scope(|scope| {
            let calling = thread::Builder::new()
                .spawn_scoped(scope, || call(listening))
                .map_err(Setup)?;
            let ended = Ended(&owner.ahead);
            // The launch stays on this thread: its processor already runs fast.
            let notify = move |run_id: &str, host| {
                let _ = ready.send((run_id.to_owned(), host));
                Ok(())
            };
            let stopped = client.serve_mailbox(
                request,
                owner,
                &socket,
                LocalBrokerOptions::new(SubmissionLimit::ONE)
                    .senders(Some(&senders))
                    .on_listening(Some(&notify))
                    .on_output(Some(&deliver))
                    .abandon(Some(&abandon)),
            );
            // A launch that never listened must not leave the call waiting.
            drop(notify);
            drop(ended);
            let exchange = calling
                .join()
                .map_err(|_| Setup(io::Error::other("mailbox call ended without a result")))?;
            Ok((exchange, stopped.map_err(Launch)))
        })?;
        // A reader that went away explains whatever followed from ending the run.
        let failed = sink.lock().ok().and_then(|mut sink| sink.1.take());
        let stopped = stopped?;
        match failed.map_or(exchange, Err) {
            Ok(invocation) => Ok(TransientMailboxRun {
                invocation,
                stopped,
            }),
            Err(source) => Err(Exchange {
                source,
                stopped: Box::new(stopped),
            }),
        }
    }
}
