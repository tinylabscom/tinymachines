//! A zlib stream of any length and the digest of its compressed bytes, in fixed memory.

use std::io::{self, BufRead, BufReader, Read, Write};

use aws_lc_rs::digest::{Context, SHA384};
use miniz_oxide::deflate::core::{
    CompressorOxide, TDEFLFlush, TDEFLStatus, compress_to_output, create_comp_flags_from_zip_params,
};
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZFlush, MZStatus};

use crate::merkle::{self, Hash};

/// Compresses what is added and writes it to `out`.
pub(crate) struct Deflate<W> {
    out: W,
    state: CompressorOxide,
    digest: Context,
}

impl<W: Write> Deflate<W> {
    pub(crate) fn new(out: W) -> Self {
        Self {
            out,
            // Zlib format at the fastest level, as `tm_contract::frame` uses.
            state: CompressorOxide::new(create_comp_flags_from_zip_params(1, 15, 0)),
            digest: Context::new(&SHA384),
        }
    }

    pub(crate) fn add(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.compress(bytes, TDEFLFlush::None, TDEFLStatus::Okay)
    }

    pub(crate) fn finish(mut self) -> io::Result<Hash> {
        self.compress(&[], TDEFLFlush::Finish, TDEFLStatus::Done)?;
        Ok(merkle::sha384_bytes(self.digest.finish()))
    }

    fn compress(
        &mut self,
        bytes: &[u8],
        flush: TDEFLFlush,
        expected: TDEFLStatus,
    ) -> io::Result<()> {
        let mut written = Ok(());
        let (status, read) = compress_to_output(&mut self.state, bytes, flush, |part| {
            self.digest.update(part);
            written = self.out.write_all(part);
            written.is_ok()
        });
        written?;
        if status != expected || read != bytes.len() {
            return Err(io::Error::other("compression failed"));
        }
        Ok(())
    }
}

/// Reads what a zlib stream holds. Its end is only reported once the checksum matched.
pub(crate) struct Inflate<R> {
    source: BufReader<R>,
    state: Box<InflateState>,
    digest: Context,
    done: bool,
}

impl<R: Read> Inflate<R> {
    pub(crate) fn new(source: BufReader<R>) -> Self {
        Self {
            source,
            state: InflateState::new_boxed(DataFormat::Zlib),
            digest: Context::new(&SHA384),
            done: false,
        }
    }

    /// The digest of the compressed bytes, or `None` unless both the stream and its
    /// source end here.
    pub(crate) fn finish(mut self) -> io::Result<Option<Hash>> {
        let more = self.read(&mut [0])? != 0 || !self.source.fill_buf()?.is_empty();
        Ok((!more).then(|| merkle::sha384_bytes(self.digest.finish())))
    }
}

impl<R: Read> Read for Inflate<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while !self.done && !out.is_empty() {
            let input = self.source.fill_buf()?;
            let ended = input.is_empty();
            let result = inflate(&mut self.state, input, out, MZFlush::None);
            self.digest.update(&input[..result.bytes_consumed]);
            self.source.consume(result.bytes_consumed);
            self.done = result.status == Ok(MZStatus::StreamEnd);
            let moved = result.bytes_consumed + result.bytes_written > 0;
            if !self.done && (result.status.is_err() || !moved) {
                return Err(if ended {
                    io::ErrorKind::UnexpectedEof.into()
                } else {
                    io::ErrorKind::InvalidData.into()
                });
            }
            if result.bytes_written > 0 {
                return Ok(result.bytes_written);
            }
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compressed(parts: &[&[u8]]) -> (Vec<u8>, Hash) {
        let mut out = Vec::new();
        let mut deflate = Deflate::new(&mut out);
        for part in parts {
            deflate.add(part).unwrap();
        }
        let digest = deflate.finish().unwrap();
        (out, digest)
    }

    /// Hands out one byte at a time.
    struct Slow<'a>(&'a [u8]);

    impl Read for Slow<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let size = out.len().min(1);
            self.0.read(&mut out[..size])
        }
    }

    #[test]
    fn what_goes_in_comes_out_with_the_same_digest() {
        // Longer than the window, and not repeating within it.
        let long: Vec<u8> = (0u32..60_000).flat_map(|n| (n * n).to_be_bytes()).collect();
        for parts in [&[][..], &[&b"one"[..], b"", b"two"], &[&long, b"end"]] {
            let (bytes, digest) = compressed(parts);
            assert_eq!(digest, crate::wire::sha384(&bytes));
            for slow in [false, true] {
                let source: Box<dyn Read> = if slow {
                    Box::new(Slow(&bytes))
                } else {
                    Box::new(&bytes[..])
                };
                let mut inflate = Inflate::new(BufReader::new(source));
                let mut out = Vec::new();
                inflate.read_to_end(&mut out).unwrap();
                assert!(out == parts.concat());
                assert_eq!(inflate.finish().unwrap(), Some(digest));
            }
        }
    }

    #[test]
    fn a_cut_damaged_or_continued_stream_has_no_end() {
        let (bytes, _) = compressed(&[b"the same words, the same words"]);
        let read = |bytes: &[u8]| {
            let mut inflate = Inflate::new(BufReader::new(bytes));
            io::copy(&mut inflate, &mut io::sink())?;
            inflate.finish()
        };
        assert!(read(&bytes).unwrap().is_some());
        for end in 0..bytes.len() {
            let error = read(&bytes[..end]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{end}");
        }
        let mut damaged = bytes.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert_eq!(
            read(&damaged).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(read(&[&bytes[..], &[0]].concat()).unwrap(), None);
        // What was not read to its end is not vouched for either.
        let unread = Inflate::new(BufReader::new(&bytes[..]));
        assert_eq!(unread.finish().unwrap(), None);
    }

    #[test]
    fn a_failed_write_is_an_error() {
        let full: &mut [u8] = &mut [];
        let mut deflate = Deflate::new(full);
        deflate.add(b"held back until the end").unwrap();
        assert!(deflate.finish().is_err());
    }
}
