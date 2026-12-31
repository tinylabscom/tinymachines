//! What the guest runs in place of a program: a path, arguments and environment.

use crate::Error;

/// How the guest tells a record from a program.
pub const RECORD_MAGIC: &[u8; 8] = b"TMRUN01\0";

/// Linux's limits on what a program is started with: one string with its NUL,
/// and the program's name plus every string and its pointer (a quarter of the
/// guest's 8 MiB stack).
const MAX_STRING: usize = 128 * 1024;
const MAX_TOTAL: usize = 2 * 1024 * 1024;

/// Encode `argv`, whose first entry is the program, and `env`, in the layout of
/// an image launch record with zero IDs and `/` as the directory.
///
/// # Errors
/// Refuses an empty `argv`, a NUL inside a string, and more than Linux passes to
/// a program or the counts hold.
pub fn encode(argv: &[&[u8]], env: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let [program, ..] = argv else {
        return Err(Error::Format);
    };
    let count = |strings: &[&[u8]]| {
        u16::try_from(strings.len())
            .map(u16::to_be_bytes)
            .map_err(|_| Error::ArgumentsTooLong)
    };
    let mut record = [
        &RECORD_MAGIC[..],
        &[0; 8],
        &count(argv)?,
        &count(env)?,
        b"/\0",
    ]
    .concat();
    let mut total = program.len() + 1;
    for string in argv.iter().chain(env) {
        if string.contains(&0) {
            return Err(Error::Format);
        }
        total += string.len() + 1 + 8;
        if string.len() >= MAX_STRING || total > MAX_TOTAL {
            return Err(Error::ArgumentsTooLong);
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
        assert_eq!(encode(&[], &[]), Err(Error::Format));
        assert_eq!(encode(&[program, b"a\0b"], &[]), Err(Error::Format));
        assert_eq!(encode(&[program], &[b"K=\0"]), Err(Error::Format));

        // What Linux passes to a program, and no other limit.
        assert_eq!((MAX_STRING, MAX_TOTAL), (131_072, 2_097_152));
        let wide = vec![b'a'; MAX_STRING];
        assert!(encode(&[program, &wide[1..]], &[]).is_ok());
        assert_eq!(encode(&[program, &wide], &[]), Err(Error::ArgumentsTooLong));
        assert!(encode(&vec![b"".as_slice(); 1000], &[b"K=v".as_slice(); 1000]).is_ok());
        let many = vec![b"".as_slice(); usize::from(u16::MAX) + 1];
        assert_eq!(encode(&many, &[]), Err(Error::ArgumentsTooLong));
        assert_eq!(encode(&[program], &many), Err(Error::ArgumentsTooLong));

        // The program's name, then each string with its NUL and pointer.
        let mut argv = vec![program];
        let mut used = program.len() + 1 + program.len() + 1 + 8;
        while used + MAX_STRING + 8 <= MAX_TOTAL {
            argv.push(&wide[1..]);
            used += MAX_STRING + 8;
        }
        let last = &wide[..MAX_TOTAL - used - 1 - 8];
        argv.push(last);
        assert!(encode(&argv, &[]).is_ok());
        *argv.last_mut().unwrap() = &wide[..last.len() + 1];
        assert_eq!(encode(&argv, &[]), Err(Error::ArgumentsTooLong));
    }
}
