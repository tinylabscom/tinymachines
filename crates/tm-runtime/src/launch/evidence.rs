//! The runtime owns audit events, not audit storage or receipt encoding.

use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};

use tm_audit::{AuditJournal, Error, Event, ExecutionReceipt, Scope, audit};
use tm_package::PackageDigest;

use crate::mailbox::dispatch;

/// The name of an attempt that is not open yet, and the key made to sign its
/// evidence. The key is empty if a file holds the evidence key, which certifies nothing.
pub(crate) type Certified = (String, Vec<u8>);

/// Do the slow part of opening an attempt in advance. Records and grants nothing.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn certify(key: &[u8]) -> Result<Certified, Error> {
    let id = new_id()?;
    let certified = tm_audit::certify_attempt(key, &id)?.unwrap_or_default();
    Ok((id, certified))
}

/// Certify the attempts of a launch and of its first message, and leave their empty files
/// on the drive under `root`: a hard disk takes longer to store a new file than all else a
/// warm launch waits for. `reserving` hears both names, with a space between them, before
/// there is anything to remove.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn reserve(
    root: &Path,
    key: &[u8],
    reserving: impl FnOnce(&str),
) -> Result<[Certified; 2], Error> {
    let both = [certify(key)?, certify(key)?];
    let [launch, message] = [0, 1].map(|at: usize| root.join(&both[at].0));
    reserving(&format!("{} {}", both[0].0, both[1].0));
    tm_audit::private_dir_builder().create(&launch)?;
    tm_audit::reserve_log(&launch)?;
    tm_audit::private_dir_builder().create(&message)?;
    dispatch::reserve_input(&message)?;
    tm_audit::reserve_log(&message)?;
    Ok(both)
}

/// Make the attempt's folder, or say that it is there already, as [`reserve`] leaves it.
/// Were it anything else, the attempt's first commit would refuse it.
fn already_reserved(dir: &Path) -> Result<bool, Error> {
    match tm_audit::private_dir_builder().create(dir) {
        Ok(()) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(true),
        Err(error) => Err(error.into()),
    }
}

/// What was made ahead for the attempt after a launch's own, its first message.
#[derive(Default)]
pub(crate) enum NextKey {
    #[default]
    None,
    /// A key being certified while the launch's VM starts.
    Certifying(JoinHandle<Option<Certified>>),
    Reserved(Reserved),
}

/// What a warm host reserved in this folder of evidence. Removed if it is not taken.
pub(crate) struct Reserved(pub(crate) PathBuf, pub(crate) Certified);

impl Drop for Reserved {
    fn drop(&mut self) {
        // Its name is gone once it is taken.
        if !self.1.0.is_empty() {
            dispatch::remove_reserved(&self.0.join(&self.1.0));
        }
    }
}

impl NextKey {
    /// Start only where hardware may hold the evidence key: it is slow to sign with.
    pub(crate) fn start(key: &[u8]) -> Self {
        if !cfg!(target_os = "macos") {
            return Self::default();
        }
        let key = key.to_vec();
        let certifying = move || certify(&key).ok();
        thread::Builder::new()
            .spawn(certifying)
            .map_or(Self::None, Self::Certifying)
    }

    /// The key, once. Without one, opening the attempt certifies its own.
    pub(crate) fn take(&mut self) -> Option<Certified> {
        match std::mem::replace(self, Self::None) {
            Self::None => None,
            Self::Certifying(key) => key.join().ok().flatten(),
            Self::Reserved(mut reserved) => Some(std::mem::take(&mut reserved.1)),
        }
    }
}

fn new_id() -> Result<String, Error> {
    let mut random = [0; 16];
    // A name, not a key. The signing module's generator is slow to start, and the
    // folder with this name can be on its way to the drive meanwhile.
    fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    Ok(format!("{:032x}", u128::from_be_bytes(random)))
}

pub(crate) struct Attempt {
    journal: AuditJournal,
    id: String,
    pub(crate) scope: Scope,
}

impl Attempt {
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    pub(crate) fn reauthorize_mailbox(
        root: &Path,
        id: &str,
        key: &[u8],
        scope: Scope,
        epoch: u64,
    ) -> Result<(Self, tm_audit::MailboxRequest), Error> {
        let (journal, request) =
            AuditJournal::reauthorize_mailbox(&root.join(id), id, key, scope, epoch)?;
        Ok((
            Self {
                journal,
                id: id.to_owned(),
                scope,
            },
            request,
        ))
    }

    /// Open a launch attempt, using up the key `certified` for it, if any.
    pub(crate) fn create(
        root: &Path,
        key: &[u8],
        scope: Scope,
        certified: Option<Certified>,
    ) -> Result<Self, Error> {
        Self::open(root, key, scope, certified, |_, _| Ok(()))
    }

    pub(crate) fn with_scope(root: &Path, key: &[u8], scope: Scope) -> Result<Self, Error> {
        Self::create(root, key, scope, None)
    }

    /// Stage private, already-synced input before the journal commits the parent directory.
    pub(crate) fn with_staged_input(
        root: &Path,
        key: &[u8],
        scope: Scope,
        certified: Option<Certified>,
        stage: impl FnOnce(&Path, &str) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        Self::open(root, key, scope, certified, stage)
    }

    fn open(
        root: &Path,
        key: &[u8],
        scope: Scope,
        certified: Option<Certified>,
        stage: impl FnOnce(&Path, &str) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        // One that another evidence key made is no use here, and not a failure.
        let usable = certified.filter(|(id, certified)| {
            certified.is_empty()
                || tm_keys::Signer::load(key)
                    .and_then(|signer| signer.adopt(id.as_bytes(), certified))
                    .is_ok()
        });
        let (id, certified) = match usable {
            Some((id, certified)) => (id, Some(certified)),
            None => (new_id()?, None),
        };
        let meta = fs::symlink_metadata(root)?;
        if !meta.is_dir() {
            return Err(Error::Format);
        }
        #[cfg(unix)]
        if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0 {
            return Err(Error::Format);
        }
        let dir = root.join(&id);
        let reserved = already_reserved(&dir)?;
        stage(&dir, &id)?;
        // Its first commit makes this folder and the input's link durable too.
        let certificate = match &certified {
            Some(bytes) if !bytes.is_empty() => Some(bytes.as_slice()),
            _ => None,
        };
        let journal = AuditJournal::create_certified(&dir, &id, key, certificate, reserved)?;
        Ok(Self { journal, id, scope })
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn signer(&self) -> PackageDigest {
        self.journal.signer_fingerprint()
    }

    pub(crate) fn record(&mut self, event: Event) -> Result<(), Error> {
        tm_telemetry::timed!("audit.record", || audit!(self.journal, event, self.scope))
    }

    /// Stage an observation. It becomes durable with the next `record`, which is
    /// the one that grants authority or that the guest waits on.
    pub(crate) fn observe(&mut self, event: Event) -> Result<(), Error> {
        self.journal.observe(event, self.scope)
    }

    pub(crate) fn commit_mailbox(
        &mut self,
        request: tm_audit::MailboxRequest,
        sender: Option<tm_audit::Sender>,
    ) -> Result<(), Error> {
        self.journal.commit_mailbox(request, sender, self.scope)
    }

    pub(crate) fn finish_mailbox(
        self,
        observations: &[tm_audit::MailboxEvent],
        outcome: tm_audit::MailboxOutcome,
    ) -> Result<ExecutionReceipt, Error> {
        self.journal
            .finish_mailbox(self.scope, observations, outcome)
    }

    pub(crate) fn finish(self) -> Result<ExecutionReceipt, Error> {
        tm_telemetry::timed!("audit.seal", || self.journal.finish())
    }
}
