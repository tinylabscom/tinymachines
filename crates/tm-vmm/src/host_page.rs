//! The host's memory page size: 4 KiB on x86_64, 16 KiB on Apple Silicon and a
//! Raspberry Pi 5. Anything that maps or measures host memory asks here.
//!
//! Disk blocks, guest pages and device registers have fixed sizes of their own.
//! They must not follow the host, or signed machines would stop being portable.

#[expect(
    unsafe_code,
    clippy::disallowed_methods,
    reason = "the one place that asks the host for its page size"
)]
pub(crate) fn host_page_size() -> Option<usize> {
    // SAFETY: a constant selector; sysconf borrows no memory.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size)
        .ok()
        .filter(|size| size.is_power_of_two())
}

#[cfg(test)]
#[test]
fn is_a_whole_number_of_4_kib_pages() {
    let size = host_page_size().expect("page size");
    #[cfg(target_os = "macos")]
    assert_eq!(size, 16384);
    assert!(size.is_multiple_of(4096));
}
