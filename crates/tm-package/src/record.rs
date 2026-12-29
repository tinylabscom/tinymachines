//! What the guest runs in place of a program: a path, arguments and environment.

use crate::Error;

/// How the guest tells a record from a program.
pub const RECORD_MAGIC: &[u8; 8] = b"TMRUN01\0";

/// What the guest's parser accepts, the same as for an image launch record.
const MAX_BYTES: usize = 64 * 1024;
const MAX_STRINGS: usize = 256;

/// Encode `argv`, whose first entry is the program, and `env`, in the layout of
/// an image launch record with zero IDs and `/` as the directory.
///
/// # Errors
/// Refuses an empty `argv`, a NUL inside a string, and more strings or bytes
/// than the guest reads.
pub fn encode(argv: &[&[u8]], env: &[&[u8]]) -> Result<Vec<u8>, Error> {
    if argv.is_empty() {
        return Err(Error::Format);
    }
    let count = |strings: &[&[u8]]| match u16::try_from(strings.len()) {
        Ok(count) if strings.len() <= MAX_STRINGS => Ok(count.to_be_bytes()),
        _ => Err(Error::Limit),
    };
    let mut record = [
        &RECORD_MAGIC[..],
        &[0; 8],
        &count(argv)?,
        &count(env)?,
        b"/\0",
    ]
    .concat();
    for string in argv.iter().chain(env) {
        if string.contains(&0) {
            return Err(Error::Format);
        }
        if record.len() + string.len() + 1 > MAX_BYTES {
            return Err(Error::Limit);
        }
        record.extend_from_slice(string);
        record.push(0);
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_is_exact() {
        let record = encode(&[b"/software/p/bin/x", b"", b"a b", b"\xff"], &[b"K=v"]).unwrap();
        assert_eq!(
            record,
            b"TMRUN01\0\0\0\0\0\0\0\0\0\x00\x04\x00\x01/\0/software/p/bin/x\0\0a b\0\xff\0K=v\0"
        );
    }

    #[test]
    fn unusable_records_are_refused() {
        let program = b"/software/p/bin/x".as_slice();
        let many = vec![b"".as_slice(); MAX_STRINGS + 1];
        // Header and directory 22, the program and its NUL 18, one more NUL.
        let long = vec![b'a'; MAX_BYTES - 22 - 18 - 1];
        assert_eq!(encode(&[], &[]), Err(Error::Format));
        assert_eq!(encode(&[program, b"a\0b"], &[]), Err(Error::Format));
        assert_eq!(encode(&[program], &[b"K=\0"]), Err(Error::Format));
        assert_eq!(encode(&many, &[]), Err(Error::Limit));
        assert_eq!(encode(&[program], &many), Err(Error::Limit));
        assert!(encode(&many[1..], &[]).is_ok());
        assert_eq!(
            encode(&[program, &long], &[]).map(|r| r.len()),
            Ok(MAX_BYTES)
        );
        assert_eq!(encode(&[program, &long, b""], &[]), Err(Error::Limit));
    }
}
