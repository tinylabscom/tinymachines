//! The shared attempt-ID grammar, independent of access or filesystem state.

use tm_audit::valid_attempt_id;

#[test]
fn every_ascii_byte_is_checked_at_every_position() {
    for position in 0..32 {
        for byte in 0..=127 {
            let mut id = [b'0'; 32];
            id[position] = byte;
            assert_eq!(
                valid_attempt_id(std::str::from_utf8(&id).unwrap()),
                b"0123456789abcdef".contains(&byte),
                "position {position}, byte {byte}"
            );
        }
    }
}

#[test]
fn wrong_lengths_and_non_ascii_ids_are_refused() {
    assert!(valid_attempt_id("0123456789abcdef0123456789abcdef"));
    for length in [0, 1, 31, 33, 64] {
        assert!(!valid_attempt_id(&"0".repeat(length)), "length {length}");
    }
    for text in ["é", "Ａ", "٠", "💡"] {
        let id = format!("{}{text}", "0".repeat(32 - text.len()));
        assert_eq!(id.len(), 32);
        assert!(!valid_attempt_id(&id));
    }
}
