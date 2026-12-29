//! Mailbox runs that outlive the caller, each owned by one host process.
//!
//! A run directory records the launch attempt ID, its name, its private socket,
//! how to sign for it and the workload's inspected output. The owner holds a lock
//! on it for as long as it lives, so a run that ended without recording a result
//! is never mistaken for a confirmed stop.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tm_audit::valid_attempt_id;

use crate::ipc::{PrivateEndpoint, host_senders, random_hex};
use crate::names;
use crate::{
    Client, ColdRun, ColdRunError, LaunchRequest, LocalBrokerOptions, LocalEndpoint, LocalRun,
    OutputSource, PackageDigest, SenderList, Signer, SubmissionLimit,
};

pub(crate) const RECORD: &str = "run.json";
pub(crate) const RESULT: &str = "result.json";
pub(crate) const LOCK: &str = "lock";
const OUTPUT: &str = "output.log";

/// What the host knows about a run's lifecycle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RunState {
    /// The owner process is alive.
    Running,
    /// The VM stop was confirmed and its receipt committed.
    Stopped,
    /// The owner reported a failure; read the receipt for what was observed.
    Failed {
        /// Host failure, free of guest bytes.
        error: String,
    },
    /// The owner ended without a result. Do not infer that the VM stopped.
    Lost,
}

impl RunState {
    /// How a report names this state.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Failed { .. } => "failed",
            Self::Lost => "lost: VM stop not confirmed",
        }
    }
}

/// A run's reference and current state.
#[derive(Clone, Debug, Serialize)]
pub struct RunSummary {
    /// Launch attempt ID, also the reference for evidence readback.
    pub run_id: String,
    /// What the machine is called; runs from before names have none.
    pub name: Option<String>,
    /// Admitted application archive.
    pub application: PackageDigest,
    /// Seconds since the Unix epoch when the run began serving.
    pub started_unix_secs: u64,
    /// Where the launch receipt is committed once the run ends.
    pub execution_receipt: PathBuf,
    /// Lifecycle state.
    #[serde(flatten)]
    pub state: RunState,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    application: PackageDigest,
    started_unix_secs: u64,
    socket: PathBuf,
    evidence: PathBuf,
    /// Absent in a run started by a version that did not sign messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing: Option<Signing>,
}

/// The keys a run's messages name.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signing {
    host: PackageDigest,
    owner: PackageDigest,
}

/// One inspected chunk of the workload's output.
#[derive(Debug, Serialize, Deserialize)]
pub struct LogChunk {
    /// `stdout` or `stderr`.
    pub source: String,
    /// Host-inspected text.
    pub text: String,
}

/// A run found in the host's run directory.
pub struct RunHandle {
    run_id: String,
    dir: PathBuf,
    record: Record,
}

impl RunHandle {
    /// The launch attempt ID, whichever way the run was referred to.
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    fn signing(&self) -> io::Result<Signing> {
        self.record.signing.ok_or_else(|| {
            io::Error::other(format!(
                "run {} was started by an earlier version of tinymachine; start the machine \
                 again, after ending that process if it is still running",
                self.run_id
            ))
        })
    }

    /// Where to send this run messages signed by `signer`.
    ///
    /// # Errors
    /// Refuses a run that has ended or cannot take signed messages.
    pub fn endpoint<'a>(&'a self, signer: &'a Signer) -> io::Result<LocalEndpoint<'a>> {
        let state = self.state()?;
        if state != RunState::Running {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("run {} is not running ({})", self.run_id, state.name()),
            ));
        }
        Ok(LocalEndpoint {
            socket: &self.record.socket,
            signer,
            host: self.signing()?.host,
            run_id: &self.run_id,
            application: self.record.application,
        })
    }

    /// Current lifecycle state, without needing a grant.
    ///
    /// # Errors
    /// Refuses unreadable or malformed run records.
    pub fn summary(&self) -> io::Result<RunSummary> {
        Ok(RunSummary {
            run_id: self.run_id.clone(),
            name: names::of(&self.dir)?,
            application: self.record.application,
            started_unix_secs: self.record.started_unix_secs,
            execution_receipt: self
                .record
                .evidence
                .join(&self.run_id)
                .join("audit/execution.receipt"),
            state: self.state()?,
        })
    }

    fn state(&self) -> io::Result<RunState> {
        if let Some(state) = self.result()? {
            return Ok(state);
        }
        if names::owned(&File::open(self.dir.join(LOCK))?)? {
            return Ok(RunState::Running);
        }
        // The owner records its result before releasing the lock.
        Ok(self.result()?.unwrap_or_else(|| {
            // The dead owner could not remove its own socket.
            let _ = fs::remove_file(&self.record.socket);
            if let Some(dir) = self.record.socket.parent() {
                let _ = fs::remove_dir(dir);
            }
            RunState::Lost
        }))
    }

    fn result(&self) -> io::Result<Option<RunState>> {
        match fs::read(self.dir.join(RESULT)) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn observer(&self, signer: &Signer, listed: &SenderList) -> io::Result<()> {
        let key_id = PackageDigest::of(signer.public_key());
        if key_id == self.signing()?.owner || listed.verify(&key_id).is_some() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "that key may not observe this run",
            ))
        }
    }

    /// Hand each chunk of the workload's inspected output so far to `each`,
    /// in the order the host saw it. The log has no size limit, so it is read
    /// one chunk at a time and never held whole.
    ///
    /// # Errors
    /// Refuses a key that may not observe this run, and stops at the
    /// first error from `each`.
    pub fn logs(
        &self,
        signer: &Signer,
        listed: &SenderList,
        mut each: impl FnMut(LogChunk) -> io::Result<()>,
    ) -> io::Result<()> {
        use std::io::BufRead;

        self.observer(signer, listed)?;
        let mut log = io::BufReader::new(File::open(self.dir.join(OUTPUT))?);
        let mut line = Vec::new();
        loop {
            line.clear();
            log.read_until(b'\n', &mut line)?;
            // A chunk still being written has no newline yet.
            if !line.ends_with(b"\n") {
                return Ok(());
            }
            each(serde_json::from_slice(&line)?)?;
        }
    }

    /// Block until the owner is gone, then report its terminal state.
    ///
    /// # Errors
    /// Refuses a key that may not observe this run.
    pub fn wait(&self, signer: &Signer, listed: &SenderList) -> io::Result<RunSummary> {
        self.observer(signer, listed)?;
        while self.state()? == RunState::Running {
            thread::sleep(Duration::from_millis(20));
        }
        self.summary()
    }
}

/// A managed run did not end with a confirmed stop.
#[derive(Debug)]
pub enum ManagedRunError {
    /// Launch refused, or teardown could not be confirmed.
    Launch(ColdRunError),
    /// The host could not record or serve the run.
    Setup(io::Error),
}

impl std::fmt::Display for ManagedRunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Launch(error) => error.fmt(f),
            Self::Setup(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ManagedRunError {}

/// An unpublished run directory; publication renames it out of reach.
struct Staging(PathBuf);

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_file(path: &Path, contents: &[u8]) -> io::Result<File> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    Ok(file)
}

/// Publish a record whole, so readers never see part of one.
fn publish(dir: &Path, name: &str, value: &impl Serialize) -> io::Result<()> {
    let pending = dir.join(format!("{name}.pending"));
    create_file(&pending, &serde_json::to_vec(value)?)?.sync_all()?;
    fs::rename(pending, dir.join(name))?;
    tm_audit::sync_directory(dir)
}

impl Client {
    /// Own one mailbox run in this process until an authorized stop.
    ///
    /// The run has no submission count, idle, lifetime or invocation deadline.
    /// `runs` is the host's private run directory. The run is called `name`, or a
    /// generated name no recorded run has had. It accepts messages signed by the
    /// key `owner_key` is the public half of, and by whoever `senders.toml` in
    /// `senders` lists when the message arrives, who may not stop it. `on_started` receives the run ID
    /// and name once the run is discoverable and serving. The caller detaches
    /// this process from any terminal that the run must outlive.
    ///
    /// # Errors
    /// Refuses a name that is malformed or a running machine's, failed
    /// admission, unavailable serving or unconfirmed teardown.
    #[expect(
        clippy::too_many_arguments,
        reason = "each is an independent input of one run"
    )]
    pub fn serve_run(
        &self,
        request: &LaunchRequest<'_>,
        owner: &LocalRun<'_>,
        owner_key: &[u8],
        senders: &Path,
        runs: &Path,
        name: Option<&str>,
        on_started: &(dyn Fn(&str, &str) + Sync),
    ) -> Result<ColdRun, ManagedRunError> {
        use ManagedRunError::{Launch, Setup};
        let endpoint_dir = PrivateEndpoint::create().map_err(Setup)?;
        let socket = endpoint_dir.socket();
        let unpublished = format!(".starting-{}", random_hex::<16>().map_err(Setup)?);
        let staging = Staging(runs.join(unpublished));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&staging.0)
            .map_err(Setup)?;
        let owner_id = PackageDigest::of(owner_key);
        let lock = create_file(&staging.0.join(LOCK), b"").map_err(Setup)?;
        lock.try_lock()
            .map_err(|error| Setup(io::Error::other(error.to_string())))?;
        // Claimed before the VM boots, so a taken name costs no launch.
        let name = names::claim(runs, &staging.0, name, names::generate).map_err(Setup)?;
        let output = Mutex::new((
            create_file(&staging.0.join(OUTPUT), b"").map_err(Setup)?,
            None,
        ));
        let log = |source: OutputSource, text: &str| {
            let chunk = LogChunk {
                source: match source {
                    OutputSource::Stdout => "stdout",
                    OutputSource::Stderr => "stderr",
                }
                .into(),
                text: text.into(),
            };
            if let Ok(mut output) = output.lock()
                && output.1.is_none()
            {
                output.1 = serde_json::to_vec(&chunk)
                    .map_err(io::Error::from)
                    .and_then(|mut line| {
                        line.push(b'\n');
                        output.0.write_all(&line)
                    })
                    .err();
            }
            // A log that cannot be written is reported when the run ends.
            true
        };
        let evidence = std::path::absolute(owner.evidence_root).map_err(Setup)?;
        let senders = host_senders(owner_key.to_vec(), senders, &evidence, owner.evidence_key);
        let published = OnceLock::new();
        let announce = |run_id: &str, host| -> io::Result<()> {
            let record = Record {
                application: owner.trust.expected_application,
                started_unix_secs: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_secs()),
                socket: socket.clone(),
                evidence: evidence.clone(),
                signing: Some(Signing {
                    host,
                    owner: owner_id,
                }),
            };
            publish(&staging.0, RECORD, &record)?;
            let dir = runs.join(run_id);
            {
                let _claims = names::lock(runs)?;
                fs::rename(&staging.0, &dir)?;
            }
            let _ = published.set(dir);
            on_started(run_id, &name);
            Ok(())
        };
        let served = self.serve_mailbox(
            request,
            owner,
            &socket,
            LocalBrokerOptions::new(SubmissionLimit::ONE)
                .senders(Some(&senders))
                .on_listening(Some(&announce))
                .on_output(Some(&log))
                .until_stopped(true),
        );
        let Some(dir) = published.get() else {
            return served.map_err(Launch);
        };
        let log_error = output.lock().ok().and_then(|mut output| output.1.take());
        let state = match (&served, log_error) {
            (Err(error), _) => RunState::Failed {
                error: error.to_string(),
            },
            (Ok(_), Some(error)) => RunState::Failed {
                error: format!("VM stop confirmed, but output was not recorded: {error}"),
            },
            (Ok(_), None) => RunState::Stopped,
        };
        publish(dir, RESULT, &state).map_err(Setup)?;
        drop(lock);
        served.map_err(Launch)
    }

    /// Find one run by its run ID or name. A name means the running machine
    /// that has it, else the last one that did.
    ///
    /// # Errors
    /// Refuses a malformed or unknown reference and unreadable records.
    pub fn open_run(&self, runs: &Path, reference: &str) -> io::Result<RunHandle> {
        let unknown = || io::Error::new(io::ErrorKind::NotFound, format!("no run {reference}"));
        let (run_id, dir) = if valid_attempt_id(reference) {
            (reference.to_owned(), runs.join(reference))
        } else if names::valid(reference) {
            names::latest(runs, reference)?.ok_or_else(unknown)?
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a machine is referred to by a run ID or a name",
            ));
        };
        let record = fs::read(dir.join(RECORD)).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                unknown()
            } else {
                error
            }
        })?;
        Ok(RunHandle {
            run_id,
            record: serde_json::from_slice(&record)?,
            dir,
        })
    }

    /// Every recorded run, oldest first.
    ///
    /// # Errors
    /// Refuses an unreadable run directory or record.
    pub fn list_runs(&self, runs: &Path) -> io::Result<Vec<RunSummary>> {
        let entries = match fs::read_dir(runs) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            entries => entries?,
        };
        let mut found = Vec::new();
        for entry in entries {
            let name = entry?.file_name();
            if let Some(run_id) = name.to_str().filter(|name| valid_attempt_id(name)) {
                found.push(self.open_run(runs, run_id)?.summary()?);
            }
        }
        found.sort_by(|a, b| {
            (a.started_unix_secs, &a.run_id).cmp(&(b.started_unix_secs, &b.run_id))
        });
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_stream_a_log_far_larger_than_one_chunk_and_skip_a_partial_tail() {
        let root = std::env::temp_dir().join(format!("tm-logs-{}", std::process::id()));
        let id = "a".repeat(32);
        let dir = root.join(&id);
        fs::create_dir_all(&dir).expect("run directory");
        let signer = |_| Signer::load(&tm_keys::generate().expect("key")).expect("signer");
        let [observe, other] = std::array::from_fn(signer);
        fs::write(
            dir.join(RECORD),
            format!(
                r#"{{"application":"{0}","started_unix_secs":1,"socket":"/s","evidence":"/e","signing":{{"host":"{0}","owner":"{1}"}}}}"#,
                "0".repeat(96),
                PackageDigest::of(observe.public_key())
            ),
        )
        .expect("record");
        let mut log = Vec::new();
        for n in 0..20_000 {
            serde_json::to_writer(
                &mut log,
                &LogChunk {
                    source: "stdout".into(),
                    text: format!("line {n}\n"),
                },
            )
            .expect("chunk");
            log.push(b'\n');
        }
        log.extend_from_slice(br#"{"source":"stdout","te"#);
        fs::write(dir.join(OUTPUT), &log).expect("log");

        let handle = Client::local().open_run(&root, &id).expect("open");
        let mut seen = 0;
        handle
            .logs(&observe, &SenderList::default(), |chunk| {
                assert_eq!(chunk.text, format!("line {seen}\n"));
                seen += 1;
                Ok(())
            })
            .expect("logs");
        assert_eq!(seen, 20_000);
        assert!(
            handle
                .logs(&other, &SenderList::default(), |_| Ok(()))
                .is_err()
        );
        let mut taken = 0;
        let stopped = handle.logs(&observe, &SenderList::default(), |_| {
            taken += 1;
            Err(io::Error::other("viewer gone"))
        });
        assert!(stopped.is_err() && taken == 1);
        fs::remove_dir_all(&root).expect("cleanup");
    }
}
