use super::*;

#[test]
fn validates_literal_count_and_utf8_byte_lengths_without_echoing_values() {
    let limit = "é".repeat(128);
    let too_long = format!("{limit}x");
    let policy = OutputInspector::new(&[limit.as_str(); 32]).unwrap();
    assert_eq!(
        policy.inspect_text(limit.as_bytes()).unwrap().as_str(),
        MASK
    );
    assert_eq!(
        OutputInspector::new(&["test"; 33]).unwrap_err(),
        InspectionError::TooManyLiterals,
    );
    for invalid in ["", too_long.as_str()] {
        assert_eq!(
            OutputInspector::new(&[invalid]).unwrap_err(),
            InspectionError::InvalidLiteralLength,
        );
    }
}

#[test]
fn literal_matching_is_exact_and_masks_all_overlaps_but_not_adjacency() {
    let policy = OutputInspector::new(&["aba", "bab", "é🔑", "KEY"]).unwrap();
    assert_eq!(
        policy
            .inspect_text("abababa é🔑KEY Key É🔑 e\u{301}🔑".as_bytes())
            .unwrap()
            .as_str(),
        "[REDACTED] [REDACTED][REDACTED] Key É🔑 e\u{301}🔑",
    );
}

#[test]
fn a_later_overlap_extends_a_mask_already_released() {
    let policy = OutputInspector::new(&["!#!", "#!?"]).unwrap();
    let mut stream = policy.stream();
    assert_eq!(stream.push(b"!#!").unwrap().as_str(), MASK);
    assert_eq!(stream.push(b"?\n").unwrap().as_str(), "\n");
    assert!(stream.finish().unwrap().as_str().is_empty());
}

#[test]
fn streams_release_safe_prefixes_without_sharing_match_or_utf8_state() {
    let policy = OutputInspector::new(&["SECURITY"]).unwrap();
    let mut stdout = policy.stream();
    let mut stderr = policy.stream();
    assert_eq!(stdout.push(b"stdout\nSECU").unwrap().as_str(), "stdout\n");
    assert_eq!(stderr.push(b"RITY\n").unwrap().as_str(), "RITY\n");
    assert_eq!(
        stdout.push(b"RITY\n\xf0\x9f").unwrap().as_str(),
        "[REDACTED]\n"
    );
    assert_eq!(stderr.push(b"stderr\n").unwrap().as_str(), "stderr\n");
    assert_eq!(stdout.push(b"\x94\x91").unwrap().as_str(), "🔑");
    assert!(stdout.finish().unwrap().as_str().is_empty());
    assert!(stderr.finish().unwrap().as_str().is_empty());
}

#[test]
fn all_byte_splits_preserve_literal_overlaps_and_split_code_points() {
    let policy = OutputInspector::new(&["é🔑ab", "aba", "bab"]).unwrap();
    let text = "start é🔑abab fin";
    let expected = "start [REDACTED] fin";
    let bytes = text.as_bytes();
    for split in 0..=bytes.len() {
        let mut stream = policy.stream();
        let mut output = stream.push(&bytes[..split]).unwrap().into_string();
        output.push_str(stream.push(&bytes[split..]).unwrap().as_str());
        output.push_str(stream.finish().unwrap().as_str());
        assert_eq!(output, expected, "split at byte {split}");
    }
    let mut stream = policy.stream();
    let mut output = String::new();
    for byte in bytes {
        output.push_str(stream.push(std::slice::from_ref(byte)).unwrap().as_str());
    }
    output.push_str(stream.finish().unwrap().as_str());
    assert_eq!(output, expected);
}

#[test]
fn retains_only_bounded_suffix_even_at_literal_and_utf8_limits() {
    let prefix = "a".repeat(255);
    let literal = format!("{prefix}z");
    let policy = OutputInspector::new(&[&literal]).unwrap();
    let mut stream = policy.stream();
    assert!(stream.push(prefix.as_bytes()).unwrap().as_str().is_empty());
    assert_eq!(stream.pending.len(), 255);
    assert_eq!(stream.push(b"z").unwrap().as_str(), MASK);
    assert!(stream.push(b"\xf0\x9f\x94").unwrap().as_str().is_empty());
    assert_eq!(stream.pending.len(), 3);
    assert_eq!(stream.push(b"\x91").unwrap().as_str(), "🔑");
    assert!(stream.finish().unwrap().as_str().is_empty());

    let mut stream = policy.stream();
    let huge = "b".repeat(BLOCK_BYTES * 6);
    assert_eq!(stream.push(huge.as_bytes()).unwrap().as_str(), huge);
    assert!(stream.pending.is_empty());
}

#[test]
fn a_match_can_cross_internal_processing_blocks() {
    let policy = OutputInspector::new(&["é🔑secret"]).unwrap();
    let prefix = " ".repeat(BLOCK_BYTES - 1);
    let input = format!("{prefix}é🔑secret\n");
    assert_eq!(
        policy.inspect_text(input.as_bytes()).unwrap().into_string(),
        format!("{prefix}[REDACTED]\n"),
    );
}

#[test]
fn invalid_or_truncated_utf8_never_yields_affected_output() {
    let policy = OutputInspector::new(&["secret"]).unwrap();
    let mut malformed = vec![b' '; BLOCK_BYTES + 10];
    malformed.push(0xff);
    let mut stream = policy.stream();
    assert_eq!(
        stream.push(&malformed).unwrap_err(),
        InspectionError::InvalidUtf8
    );
    assert_eq!(
        stream.push(b"safe\n").unwrap_err(),
        InspectionError::InvalidUtf8
    );
    assert_eq!(stream.finish().unwrap_err(), InspectionError::InvalidUtf8);

    let mut stream = policy.stream();
    assert_eq!(
        stream.push(b"safe\nsecr\xf0\x9f").unwrap().as_str(),
        "safe\n"
    );
    assert_eq!(stream.finish().unwrap_err(), InspectionError::InvalidUtf8);
    assert_eq!(
        policy.inspect_text(b"safe\n\xf0\x9f").unwrap_err(),
        InspectionError::InvalidUtf8,
    );
}

#[test]
fn diagnostics_do_not_echo_config_pending_output_or_successful_values() {
    let policy = OutputInspector::new(&["host-secret"]).unwrap();
    let mut stream = policy.stream();
    let output = stream.push(b"guest-value\nhost-secr").unwrap();
    let failure = stream.push(b"bad-guest-value \xff").unwrap_err();
    let trace = format!("{policy:?} {stream:?} {output:?} {failure:?} {failure}");
    for raw in ["host-secret", "guest-value", "host-secr", "bad-guest-value"] {
        assert!(!trace.contains(raw));
    }
}
