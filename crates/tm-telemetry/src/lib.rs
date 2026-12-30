//! Local host traces. Installing a subscriber is the executable's responsibility.

use std::io::{self, IsTerminal};
use std::sync::atomic::{AtomicU64, Ordering};

use tracing::{Level, Subscriber};
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::{self, MakeWriter, format::FmtSpan};
use tracing_subscriber::layer::{Layer, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;

#[cfg(feature = "otlp")]
mod otlp;

const OTLP_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";

/// Time a fallible operation once, recording only its phase, duration and outcome.
///
/// The result is unchanged and no collector is required. This does not commit audit evidence.
#[macro_export]
macro_rules! timed {
    ($phase:literal, $operation:expr $(,)?) => {
        $crate::timed_result($phase, $operation)
    };
}

/// Emit timing for one fallible diagnostic phase without inspecting its value or error.
///
/// # Errors
/// Propagates the operation's error unchanged.
pub fn timed_result<T, E>(
    phase: &'static str,
    operation: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let timing = Timing::start(phase);
    let result = operation();
    timing.finish(&result);
    result
}

/// Time an operation whose call must remain visible to its caller.
pub struct Timing {
    _entered: Option<tracing::span::EnteredSpan>,
    started: Option<std::time::Instant>,
}

impl Timing {
    /// Enter a diagnostic span before beginning the operation.
    pub fn start(phase: &'static str) -> Self {
        let span = tracing::debug_span!("timed_operation", phase);
        if span.is_disabled() {
            Self {
                _entered: None,
                started: None,
            }
        } else {
            Self {
                _entered: Some(span.entered()),
                started: Some(std::time::Instant::now()),
            }
        }
    }

    /// Record duration and outcome without changing the operation's result.
    pub fn finish<T, E>(self, result: &Result<T, E>) {
        if let Some(started) = self.started {
            let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            tracing::debug!(elapsed_us, ok = result.is_ok(), "operation timing");
        }
    }
}

/// Build a local subscriber that reports completed spans with elapsed timings.
/// Pass `Level::INFO` for operation summaries or `Level::DEBUG` for phase details.
/// The caller owns the writer and installation; no collector or worker is started.
pub fn local(
    writer: impl for<'a> MakeWriter<'a> + Send + Sync + 'static,
    level: Level,
) -> impl Subscriber + Send + Sync {
    let targets = Targets::new().with_default(level);
    tracing_subscriber::registry().with(local_layer(writer, targets, false))
}

fn local_layer<S: Subscriber + for<'a> LookupSpan<'a>>(
    writer: impl for<'a> MakeWriter<'a> + Send + Sync + 'static,
    targets: Targets,
    color: bool,
) -> impl Layer<S> + Send + Sync {
    fmt::layer()
        .with_writer(writer)
        .with_ansi(color)
        .with_target(false)
        .with_span_events(FmtSpan::CLOSE)
        .with_filter(targets)
}

/// Telemetry owned by the executable until its final operation span closes.
#[must_use = "call finish to flush a configured export"]
pub struct Session {
    #[cfg(feature = "otlp")]
    remote: Option<otlp::Export>,
}

impl Session {
    /// Attempt to export buffered spans at the executable boundary.
    /// Export failures are diagnostic and do not change the operation result.
    pub fn finish(self) {
        #[cfg(feature = "otlp")]
        if let Some(remote) = self.remote {
            remote.finish();
        }
    }
}

/// Install tracing only when explicitly requested. `RUST_LOG` enables local
/// traces on standard error, in color when that is a terminal and `NO_COLOR` is
/// unset or empty.
/// An OTLP endpoint enables remote export independently in an OTLP build.
///
/// # Errors
/// Returns an error if a global subscriber is already installed.
pub fn init() -> Result<Session, tracing::subscriber::SetGlobalDefaultError> {
    let local = std::env::var_os("RUST_LOG").map(|filter| {
        let targets = if filter.is_empty() {
            Targets::new()
        } else if let Some(targets) = filter
            .to_str()
            .and_then(|text| text.parse::<Targets>().ok())
        {
            targets
        } else {
            eprintln!("invalid RUST_LOG filter; using info");
            Targets::new()
        };
        let targets = if targets.default_level().is_none() {
            targets.with_default(LevelFilter::INFO)
        } else {
            targets
        };
        let color = io::stderr().is_terminal()
            && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty());
        local_layer(io::stderr, targets, color)
    });
    let local_enabled = local.is_some();
    let subscriber = tracing_subscriber::registry().with(local);
    let endpoint = std::env::var_os(OTLP_ENDPOINT).filter(|value| !value.is_empty());
    #[cfg(feature = "otlp")]
    if let Some(endpoint) = endpoint.as_deref() {
        if let Some(remote) = otlp::Export::new(endpoint) {
            tracing::subscriber::set_global_default(subscriber.with(remote.layer()))?;
            return Ok(Session {
                remote: Some(remote),
            });
        }
        eprintln!("telemetry: invalid OTLP endpoint; continuing without remote export");
    }
    #[cfg(not(feature = "otlp"))]
    if endpoint.is_some() {
        eprintln!("telemetry: OTLP export needs an otlp-enabled build");
    }
    if local_enabled {
        tracing::subscriber::set_global_default(subscriber)?;
    }
    Ok(Session {
        #[cfg(feature = "otlp")]
        remote: None,
    })
}

/// Allocate a process-local correlation ID for a top-level host operation.
pub fn next_operation_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}
