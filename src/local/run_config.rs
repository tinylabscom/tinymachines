//! Where the settings for launching a signed file come from. Each one is taken from
//! the first that names it: a flag, the configuration file, the environment, or what
//! this machine already trusts.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use tm_client::{
    Client, FirecrackerSandbox, LaunchRequest, LaunchTrust, LocalBackend, LocalPolicy, LocalRun,
    ModelGrant, PackageDigest, ReadAhead, SOFTWARE_MEMORY_MIB, TrustSource, WarmStart, local,
    read_bounded,
};

use crate::error::Error;

const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// The launch settings one source names. A flag `--max-vcpus` is
/// `TINYMACHINES_MAX_VCPUS` in the environment.
#[derive(Clone, Debug, Default, PartialEq, clap::Args, Deserialize, Serialize)]
#[command(next_help_heading = "Launch settings for a .tinymachine file")]
pub(crate) struct Settings {
    /// Run only the application with this digest [default: any its publisher signed]
    #[arg(long, value_name = "SHA-384")]
    pub(super) expected_application: Option<PackageDigest>,
    /// Run only on the base with this digest [default: any its publisher signed]
    #[arg(long, value_name = "SHA-384")]
    pub(super) expected_boot_bundle: Option<PackageDigest>,
    /// Who may sign the application [default: this machine]
    #[arg(long, value_name = "FILE,PUBLISHER,GENERATION")]
    pub(super) app_trust: Option<Publisher>,
    /// Who may sign the base [default: as in owner-build.toml]
    #[arg(long, value_name = "FILE,PUBLISHER,GENERATION")]
    pub(super) boot_trust: Option<Publisher>,
    /// Who may sign each pack in the file, in its order; repeat, or separate with `;`
    /// [default: as in owner-build.toml]
    #[arg(long, value_name = "FILE,PUBLISHER,GENERATION", value_delimiter = ';')]
    pub(super) pack_trust: Option<Vec<Publisher>>,
    /// The base, for an application sealed without one
    #[arg(long, value_name = "FILE")]
    pub(super) boot_bundle: Option<PathBuf>,
    /// The most virtual CPUs it may ask for [default: 1]
    #[arg(long, value_name = "COUNT")]
    pub(super) max_vcpus: Option<u16>,
    /// The most memory it may ask for, in MiB [default: what it asks for]
    #[arg(long, value_name = "MIB")]
    pub(super) max_memory_mib: Option<u32>,
    /// Where receipts go and the key that signs them [default: this machine's]
    #[arg(long, value_name = "DIRECTORY,KEY")]
    pub(super) evidence: Option<EvidenceStore>,
    /// Allow model turns with the key in this private file [default: none]
    #[arg(long, value_name = "FILE")]
    pub(crate) model_credential: Option<PathBuf>,
    /// The Firecracker to run and its digest [default: as in owner-build.toml]
    #[arg(long, value_name = "PROGRAM,SHA-384[,SANDBOX]")]
    pub(super) firecracker: Option<Firecracker>,
}

/// One signer the operator accepts. Its parts only mean something together, so a
/// source names all of them or none.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Publisher {
    pub(super) trust: PathBuf,
    pub(super) publisher: String,
    pub(super) minimum_generation: u64,
}

impl FromStr for Publisher {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut parts = text.rsplitn(3, ',');
        let (generation, publisher, trust) = (parts.next(), parts.next(), parts.next());
        generation
            .and_then(|generation| generation.parse().ok())
            .zip(publisher.zip(trust))
            .map(|(minimum_generation, (publisher, trust))| Self {
                trust: trust.into(),
                publisher: publisher.into(),
                minimum_generation,
            })
            .ok_or("expected FILE,PUBLISHER,GENERATION")
    }
}

impl Publisher {
    pub(crate) fn source(&self) -> TrustSource<'_> {
        TrustSource {
            snapshot: &self.trust,
            publisher: &self.publisher,
            minimum_generation: self.minimum_generation,
        }
    }
}

impl From<tm_client::OperatorTrust> for Publisher {
    fn from(trust: tm_client::OperatorTrust) -> Self {
        Self {
            trust: trust.snapshot,
            publisher: trust.publisher,
            minimum_generation: trust.minimum_generation,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub(super) struct EvidenceStore {
    root: PathBuf,
    key: PathBuf,
}

impl FromStr for EvidenceStore {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (root, key) = text.rsplit_once(',').ok_or("expected DIRECTORY,KEY")?;
        Ok(Self {
            root: root.into(),
            key: key.into(),
        })
    }
}

/// Selects the Linux backend and pins the exact executable to run.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Firecracker {
    program: PathBuf,
    sha384: PackageDigest,
    #[serde(default)]
    sandbox: FirecrackerSandbox,
}

impl FromStr for Firecracker {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let sandbox = |name| {
            [FirecrackerSandbox::Namespaces, FirecrackerSandbox::Builtin]
                .into_iter()
                .find(|sandbox| sandbox.as_str() == name)
        };
        let (pinned, sandbox) = text
            .rsplit_once(',')
            .and_then(|(pinned, name)| Some((pinned, sandbox(name)?)))
            .unwrap_or((text, FirecrackerSandbox::default()));
        pinned
            .rsplit_once(',')
            .and_then(|(program, sha384)| {
                Some(Self {
                    program: program.into(),
                    sha384: sha384.parse().ok()?,
                    sandbox,
                })
            })
            .ok_or("expected PROGRAM,SHA-384 or PROGRAM,SHA-384,SANDBOX")
    }
}

/// Resolve the operator's selection relative to the file that pins it.
/// Never search PATH or select an unpinned executable based on the host OS.
pub(crate) fn backend(selection: Option<&Firecracker>, root: &Path) -> LocalBackend {
    selection.map_or(LocalBackend::Hvf, |pinned| LocalBackend::Firecracker {
        program: root.join(&pinned.program),
        digest: pinned.sha384,
        sandbox: pinned.sandbox,
    })
}

/// The `[firecracker]` pin in `owner-build.toml`. The rest of that file is the
/// builder's to check.
pub(crate) fn owner_firecracker(config: &[u8]) -> Result<Option<Firecracker>, Error> {
    #[derive(Deserialize)]
    struct Owner {
        firecracker: Option<Firecracker>,
    }
    let owner: Owner = toml::from_str(std::str::from_utf8(config)?)
        .map_err(|_| "invalid [firecracker] in the build configuration")?;
    Ok(owner.firecracker)
}

/// The keys of a `--config` file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunConfig {
    expected_application: Option<PackageDigest>,
    expected_boot_bundle: Option<PackageDigest>,
    app_trust: Option<PathBuf>,
    app_publisher: Option<String>,
    app_minimum_generation: Option<u64>,
    boot_bundle: Option<PathBuf>,
    boot_trust: Option<PathBuf>,
    boot_publisher: Option<String>,
    boot_minimum_generation: Option<u64>,
    packs: Option<Vec<Publisher>>,
    max_vcpus: Option<u16>,
    max_memory_mib: Option<u32>,
    evidence: Option<PathBuf>,
    evidence_key: Option<PathBuf>,
    model_credential: Option<PathBuf>,
    firecracker: Option<Firecracker>,
}

impl RunConfig {
    fn settings(self) -> Result<Settings, Error> {
        let publisher = |role, trust, publisher, generation| match (trust, publisher, generation) {
            (None, None, None) => Ok(None),
            (Some(trust), Some(publisher), Some(minimum_generation)) => Ok(Some(Publisher {
                trust,
                publisher,
                minimum_generation,
            })),
            _ => Err(format!(
                "invalid run configuration: name all of {role}_trust, {role}_publisher and \
                 {role}_minimum_generation, or none"
            )),
        };
        Ok(Settings {
            expected_application: self.expected_application,
            expected_boot_bundle: self.expected_boot_bundle,
            app_trust: publisher(
                "app",
                self.app_trust,
                self.app_publisher,
                self.app_minimum_generation,
            )?,
            boot_trust: publisher(
                "boot",
                self.boot_trust,
                self.boot_publisher,
                self.boot_minimum_generation,
            )?,
            pack_trust: self.packs,
            boot_bundle: self.boot_bundle,
            max_vcpus: self.max_vcpus,
            max_memory_mib: self.max_memory_mib,
            evidence: match (self.evidence, self.evidence_key) {
                (None, None) => None,
                (Some(root), Some(key)) => Some(EvidenceStore { root, key }),
                _ => {
                    return Err(
                        "invalid run configuration: name both evidence and evidence_key, or neither"
                            .into(),
                    );
                }
            },
            model_credential: self.model_credential,
            firecracker: self.firecracker,
        })
    }
}

/// What a configuration file names, with its paths resolved, and that file's digest.
pub(crate) struct Config {
    settings: Settings,
    digest: PackageDigest,
}

impl Config {
    /// `raw` is the file's text, and `root` the directory its paths are relative to.
    pub(super) fn new(settings: Settings, raw: &[u8], root: &Path) -> Result<Self, Error> {
        Ok(Self {
            settings: settings.rooted(&std::path::absolute(root)?),
            digest: PackageDigest::of(raw),
        })
    }

    /// Read the file `--config` names.
    pub(crate) fn load(path: &Path) -> Result<Self, Error> {
        let raw =
            read_bounded(path, MAX_CONFIG_BYTES).map_err(|_| "run configuration unavailable")?;
        let config: RunConfig = std::str::from_utf8(&raw)
            .ok()
            .and_then(|text| toml::from_str(text).ok())
            .ok_or("invalid run configuration")?;
        let path = std::path::absolute(path)?;
        let root = path.parent().ok_or("run configuration has no parent")?;
        Self::new(config.settings()?, &raw, root)
    }
}

/// Every setting for launching one file, and the digest its receipt records.
pub(crate) struct Resolved {
    pub(crate) settings: Settings,
    policy: PackageDigest,
}

impl Settings {
    /// Each setting named here, or else in `other`.
    fn or(self, other: Self) -> Self {
        Self {
            expected_application: self.expected_application.or(other.expected_application),
            expected_boot_bundle: self.expected_boot_bundle.or(other.expected_boot_bundle),
            app_trust: self.app_trust.or(other.app_trust),
            boot_trust: self.boot_trust.or(other.boot_trust),
            pack_trust: self.pack_trust.or(other.pack_trust),
            boot_bundle: self.boot_bundle.or(other.boot_bundle),
            max_vcpus: self.max_vcpus.or(other.max_vcpus),
            max_memory_mib: self.max_memory_mib.or(other.max_memory_mib),
            evidence: self.evidence.or(other.evidence),
            model_credential: self.model_credential.or(other.model_credential),
            firecracker: self.firecracker.or(other.firecracker),
        }
    }

    /// Resolve every path against `root`. An empty one names nothing, so it stays empty
    /// and is refused where it is used.
    fn rooted(mut self, root: &Path) -> Self {
        let publishers = [&mut self.app_trust, &mut self.boot_trust]
            .into_iter()
            .flatten()
            .chain(self.pack_trust.iter_mut().flatten())
            .map(|publisher| &mut publisher.trust);
        let evidence = self
            .evidence
            .iter_mut()
            .flat_map(|store| [&mut store.root, &mut store.key]);
        for path in publishers
            .chain(evidence)
            .chain(&mut self.boot_bundle)
            .chain(&mut self.model_credential)
            .chain(self.firecracker.as_mut().map(|pin| &mut pin.program))
        {
            if !path.as_os_str().is_empty() {
                *path = root.join(&*path);
            }
        }
        self
    }

    /// Read the settings `lookup` has, as the flags they are named after.
    fn from_environment(lookup: impl Fn(&str) -> Option<OsString>) -> Result<Self, Error> {
        /// The variables' values, as a command line.
        #[derive(clap::Parser)]
        #[command(no_binary_name = true)]
        struct Environment {
            #[command(flatten)]
            settings: Settings,
        }
        use clap::{CommandFactory as _, Parser as _};
        let flags: Vec<OsString> = Environment::command()
            .get_arguments()
            .filter_map(|flag| {
                let flag = flag.get_long()?;
                let name = flag.to_uppercase().replace('-', "_");
                let value = lookup(&format!("TINYMACHINES_{name}"))?;
                let mut flag = OsString::from(format!("--{flag}="));
                flag.push(&value);
                (!value.is_empty()).then_some(flag)
            })
            .collect();
        let named = Environment::try_parse_from(flags).map_err(|error| {
            format!("a TINYMACHINES_ environment variable was refused: {error}")
        })?;
        Ok(named.settings)
    }

    /// Settle what launches `application`: these flags, then `config`, then the
    /// environment, then this machine's own trust.
    ///
    /// This grants nothing. A file that fails here is left for the launch to refuse,
    /// which records that it did.
    pub(crate) fn resolve(
        self,
        application: &Path,
        config: Option<Config>,
    ) -> Result<Resolved, Error> {
        let _resolution = tracing::debug_span!("launch.resolve_config").entered();
        let here = std::env::current_dir()?;
        let environment = Self::from_environment(|name| std::env::var_os(name))?;
        let (named, digest) = config
            .map(|config| (config.settings, config.digest))
            .unzip();
        let mut settings = self
            .rooted(&here)
            .or(named.clone().unwrap_or_default())
            .or(environment.rooted(&here));
        settings.fill(application)?;
        // The file's own digest, unless something it does not say was used.
        let policy = match digest {
            Some(digest) if named.as_ref() == Some(&settings) => digest,
            _ => PackageDigest::of(&serde_json::to_vec(&settings)?),
        };
        Ok(Resolved { settings, policy })
    }

    /// Take what no source named from this machine's own trust and from the file.
    fn fill(&mut self, application: &Path) -> Result<(), Error> {
        self.max_vcpus.get_or_insert(1);
        let app = match &self.app_trust {
            Some(app) => app,
            None => self.app_trust.insert(Publisher {
                trust: local::developer_trust()?,
                publisher: local::DEVELOPER.into(),
                minimum_generation: 1,
            }),
        };
        let verified = Client::local()
            .verify_publisher(application, app.source())
            .map(|(_, verified)| verified)
            .ok();
        // No file has the digest of all zeros, so one that did not verify cannot launch
        // even if another takes its place.
        self.expected_application.get_or_insert_with(|| {
            verified
                .as_ref()
                .map_or_else(PackageDigest::default, |verified| verified.digest())
        });
        self.max_memory_mib.get_or_insert_with(|| {
            verified
                .as_ref()
                .and_then(|verified| verified.manifest().memory_mib)
                .map_or(SOFTWARE_MEMORY_MIB, std::num::NonZeroU32::get)
        });
        let packed = verified
            .as_ref()
            .is_some_and(|verified| verified.pack_evidence().len() > 0);
        #[cfg(unix)]
        if (self.boot_trust.is_none()
            || (packed && self.pack_trust.is_none())
            || (cfg!(target_os = "linux") && self.firecracker.is_none()))
            && let Some(config) = local::installed_profile("owner-build.toml")?
        {
            let (base, packs) = tm_client::launch_trust(&config, verified.as_ref())?;
            self.boot_trust.get_or_insert_with(|| base.into());
            if packed {
                self.pack_trust
                    .get_or_insert_with(|| packs.into_iter().map(Into::into).collect());
            }
            if self.firecracker.is_none() {
                let mut pinned = owner_firecracker(&read_bounded(&config, MAX_CONFIG_BYTES)?)?;
                if let (Some(pinned), Some(root)) = (&mut pinned, config.parent()) {
                    pinned.program = root.join(&pinned.program);
                }
                self.firecracker = pinned;
            }
        }
        Ok(())
    }
}

impl Resolved {
    /// The signers of the application and of each of its packs, in order.
    pub(crate) fn publishers(&self) -> Result<(TrustSource<'_>, Vec<TrustSource<'_>>), Error> {
        let app = self.settings.app_trust.as_ref();
        let packs = self.settings.pack_trust.iter().flatten();
        Ok((
            app.ok_or("no application publisher")?.source(),
            packs.map(Publisher::source).collect(),
        ))
    }

    /// Lend these settings to a launch of `application`.
    pub(crate) fn launch<T>(
        &self,
        application: &Path,
        warm: WarmStart,
        ahead: ReadAhead,
        run: impl FnOnce(LaunchRequest<'_>, LocalRun<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let Settings {
            expected_application: Some(expected_application),
            max_vcpus: Some(max_vcpus),
            max_memory_mib: Some(max_memory_mib),
            ..
        } = &self.settings
        else {
            return Err("incomplete launch settings".into());
        };
        let settings = &self.settings;
        let base = settings.boot_trust.as_ref().ok_or(
            "this machine trusts no base: there is no owner-build.toml to name one; \
             pass --boot-trust, or name boot_trust in the --config file",
        )?;
        let (app, packs) = self.publishers()?;
        let (evidence_root, evidence_key) = match &settings.evidence {
            Some(store) => (
                store.root.clone(),
                read_bounded(&store.key, tm_client::MAX_KEY_BYTES)
                    .map_err(|_| "evidence signer unavailable")?,
            ),
            None => {
                let evidence = local::Evidence::open()?;
                (evidence.root, evidence.key)
            }
        };
        let model = settings
            .model_credential
            .as_deref()
            .map(ModelGrant::anthropic)
            .transpose()?;
        run(
            LaunchRequest {
                application,
                boot_bundle: settings.boot_bundle.as_deref(),
            },
            LocalRun {
                trust: LaunchTrust {
                    packs: &packs,
                    expected_application: *expected_application,
                    expected_boot_bundle: settings.expected_boot_bundle,
                    application: app,
                    boot_bundle: base.source(),
                },
                policy: LocalPolicy {
                    digest: self.policy,
                    max_vcpus: *max_vcpus,
                    max_memory_mib: *max_memory_mib,
                    backend: backend(settings.firecracker.as_ref(), Path::new("")),
                },
                evidence_root: &evidence_root,
                evidence_key: &evidence_key,
                worker: &std::env::current_exe()?,
                model: model.as_ref(),
                warm,
                ahead,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tm_client::FirecrackerSandbox::{Builtin, Namespaces};

    #[test]
    fn firecracker_sandbox_is_an_explicit_operator_choice() {
        let pin = PackageDigest::of(b"firecracker");
        let config = format!("program = 'bin/firecracker'\nsha384 = '{pin}'");
        let root = Path::new("/operator");
        for (name, sandbox) in [
            (None, Namespaces),
            (Some("namespaces"), Namespaces),
            (Some("builtin"), Builtin),
        ] {
            let field = name.map_or_else(String::new, |name| format!("\nsandbox = '{name}'"));
            let parsed: Firecracker = toml::from_str(&format!("{config}{field}")).unwrap();
            assert_eq!(parsed.sandbox.as_str(), name.unwrap_or("namespaces"));
            let field = name.map_or_else(String::new, |name| format!(",{name}"));
            assert_eq!(
                format!("bin/firecracker,{pin}{field}").parse(),
                Ok(parsed.clone())
            );
            assert_eq!(
                backend(Some(&parsed), root),
                LocalBackend::Firecracker {
                    program: root.join("bin/firecracker"),
                    digest: pin,
                    sandbox,
                }
            );
        }
        // Removed providers are refused like any unknown one.
        for unknown in ["auto", "bubblewrap"] {
            let field = format!("{config}\nsandbox = '{unknown}'");
            assert!(toml::from_str::<Firecracker>(&field).is_err());
            let flag = format!("bin/firecracker,{pin},{unknown}");
            assert!(flag.parse::<Firecracker>().is_err());
        }
    }

    #[test]
    fn example_run_config_parses() {
        let pin = "0".repeat(96);
        let text = include_str!("../../examples/config/run.toml")
            .replace("<SHA-384 of the application that `build` reports>", &pin);
        let settings = toml::from_str::<RunConfig>(&text)
            .unwrap()
            .settings()
            .unwrap();
        assert!(settings.evidence.is_some() && settings.app_trust.is_some());
    }

    #[test]
    fn a_flag_wins_over_the_file_and_the_file_over_the_environment() {
        let flags = Settings {
            max_vcpus: Some(1),
            ..Settings::default()
        };
        let file: RunConfig = toml::from_str("max_vcpus = 2\nmax_memory_mib = 2").unwrap();
        let environment = Settings::from_environment(|name| {
            let value = match name {
                "TINYMACHINES_MAX_VCPUS" | "TINYMACHINES_MAX_MEMORY_MIB" => "3",
                "TINYMACHINES_APP_TRUST" => "a,b.toml,them,3",
                "TINYMACHINES_EVIDENCE" => "a,b,key.der",
                "TINYMACHINES_PACK_TRUST" => "one.toml,one,1;two.toml,two,2",
                // As for the other variables, empty is the same as unset.
                "TINYMACHINES_BOOT_BUNDLE" => "",
                _ => return None,
            };
            Some(value.into())
        })
        .unwrap();
        let named = flags.or(file.settings().unwrap()).or(environment);
        assert_eq!((named.max_vcpus, named.max_memory_mib), (Some(1), Some(2)));
        assert_eq!(named.boot_bundle, None);
        let app = named.app_trust.unwrap();
        assert_eq!(app.trust, Path::new("a,b.toml"));
        assert_eq!(
            (app.publisher.as_str(), app.minimum_generation),
            ("them", 3)
        );
        let evidence = named.evidence.unwrap();
        assert_eq!(evidence.root, Path::new("a,b"));
        assert_eq!(evidence.key, Path::new("key.der"));
        let packs = named.pack_trust.unwrap();
        assert_eq!(packs.len(), 2);
        assert_eq!(packs[1].publisher, "two");
    }

    #[test]
    fn a_bad_environment_variable_is_refused_by_name() {
        for (variable, value, flag) in [
            ("TINYMACHINES_MAX_VCPUS", "many", "--max-vcpus"),
            ("TINYMACHINES_BOOT_TRUST", "file,1", "--boot-trust"),
            ("TINYMACHINES_EVIDENCE", "directory", "--evidence"),
        ] {
            let error = Settings::from_environment(|name| (name == variable).then(|| value.into()))
                .unwrap_err()
                .to_string();
            assert!(error.contains(flag), "{error}");
        }
    }

    #[test]
    fn a_signer_or_an_evidence_store_is_named_whole() {
        for partial in [
            "app_trust = 'app.toml'",
            "boot_publisher = 'them'\nboot_minimum_generation = 1",
            "evidence = 'evidence'",
        ] {
            let config: RunConfig = toml::from_str(partial).unwrap();
            assert!(config.settings().is_err(), "{partial}");
        }
    }

    #[test]
    fn every_path_is_relative_to_what_names_it() {
        let config: RunConfig = toml::from_str(&format!(
            "app_trust = 'a'\napp_publisher = 'p'\napp_minimum_generation = 1\n\
             boot_bundle = 'b'\nevidence = 'c'\nevidence_key = 'd'\nmodel_credential = '/e'\n\
             packs = [{{ trust = 'f', publisher = 'p', minimum_generation = 1 }}]\n\
             firecracker = {{ program = 'g', sha384 = '{}' }}",
            PackageDigest::default()
        ))
        .unwrap();
        let named = config.settings().unwrap().rooted(Path::new("/operator"));
        let evidence = named.evidence.unwrap();
        assert_eq!(
            [
                named.app_trust.unwrap().trust,
                named.boot_bundle.unwrap(),
                evidence.root,
                evidence.key,
                named.model_credential.unwrap(),
                named.pack_trust.unwrap().remove(0).trust,
                named.firecracker.unwrap().program,
            ],
            [
                "/operator/a",
                "/operator/b",
                "/operator/c",
                "/operator/d",
                "/e",
                "/operator/f",
                "/operator/g"
            ]
            .map(PathBuf::from)
        );
    }
}
