//! HVF diagnostics fail explicitly on hosts without the native backend.

use crate::ProbeError;

pub(crate) fn probe() -> Result<(), ProbeError> {
    Err(ProbeError::new("native HVF requires Apple Silicon macOS"))
}

pub(crate) fn linux_probe(_: &[u8], _: &[u8], _: &[u8]) -> Result<(), ProbeError> {
    probe()
}
