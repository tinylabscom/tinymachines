//! Points a program at the dynamic loader on its own pack's disk.

/// Offset and size of the fields used here, in a 64-bit ELF header.
const HEADER: usize = 64;
const SEGMENT: usize = 56;
const LOAD: u32 = 1;
const INTERP: u32 = 3;
const NOTE: u32 = 4;
const READ: u32 = 4;

/// A program header, as far as it matters here.
struct Segment {
    at: usize,
    kind: u32,
    offset: u64,
    address: u64,
    file_len: u64,
    memory_len: u64,
    align: u64,
}

/// The loader a little-endian 64-bit ELF program names, or `None` if `file` is
/// anything else, such as a script or a library.
pub(super) fn interpreter(file: &[u8]) -> Option<&[u8]> {
    let named = segments(file)?
        .into_iter()
        .find(|segment| segment.kind == INTERP)?;
    let start = usize::try_from(named.offset).ok()?;
    let len = usize::try_from(named.file_len).ok()?;
    file.get(start..)?.get(..len)?.strip_suffix(b"\0")
}

/// Make the program `file` name `loader` instead.
///
/// The name is longer than the one it replaces, so it goes at the end of the
/// file, in a segment of its own: both the kernel and musl read it, and musl
/// reads it from memory. That segment takes the place of a note, which nothing
/// reads when a program starts, in the table of segments. Outside that table no
/// other byte moves.
pub(super) fn set_interpreter(file: &mut Vec<u8>, loader: &str) -> Result<(), &'static str> {
    let segments = segments(file).ok_or("not a 64-bit little-endian ELF program")?;
    let named = find(&segments, INTERP).ok_or("it names no loader")?;
    let last_load = segments
        .iter()
        .rposition(|segment| segment.kind == LOAD)
        .ok_or("it loads nothing")?;
    let note = find(&segments, NOTE).ok_or("it has no note to replace")?;
    let (mut end, mut align) = (0, 1);
    for segment in segments.iter().filter(|segment| segment.kind == LOAD) {
        let after = segment.address.checked_add(segment.memory_len);
        end = end.max(after.ok_or("a segment ends past the address space")?);
        align = align.max(segment.align);
    }
    if !align.is_power_of_two() {
        return Err("a segment has a bad alignment");
    }
    let offset = file.len() as u64;
    // Linux maps whole pages, so the address and offset agree within one.
    let address = end
        .checked_next_multiple_of(align)
        .and_then(|page| page.checked_add(offset % align))
        .ok_or("no address is left for the name")?;
    let len = loader.len() as u64 + 1;
    // Loaded segments must stay in order of address, so the new one goes after
    // the last: a note before that, as Go links one, moves there first.
    let last = segments[last_load].at;
    let spare = note.at.max(last);
    let (named, note) = (named.at, note.at);
    file.extend_from_slice(loader.as_bytes());
    file.push(0);
    for (at, kind, align) in [(named, INTERP, 1), (spare, LOAD, align)] {
        if kind == LOAD && note < last {
            file[note..last + SEGMENT].rotate_left(SEGMENT);
        }
        let mut header = Vec::with_capacity(SEGMENT);
        header.extend(kind.to_le_bytes());
        header.extend(READ.to_le_bytes());
        for field in [offset, address, address, len, len, align] {
            header.extend(field.to_le_bytes());
        }
        file[at..at + SEGMENT].copy_from_slice(&header);
    }
    Ok(())
}

fn find(segments: &[Segment], kind: u32) -> Option<&Segment> {
    segments.iter().find(|segment| segment.kind == kind)
}

fn segments(file: &[u8]) -> Option<Vec<Segment>> {
    // 64-bit, little-endian.
    if file.len() < HEADER || !file.starts_with(b"\x7fELF\x02\x01") {
        return None;
    }
    let short = |at: usize| u16::from_le_bytes([file[at], file[at + 1]]);
    if usize::from(short(54)) != SEGMENT {
        return None;
    }
    let start = usize::try_from(long(file, 32)?).ok()?;
    (0..usize::from(short(56)))
        .map(|index| {
            let at = start.checked_add(index * SEGMENT)?;
            let header = file.get(at..)?.get(..SEGMENT)?;
            Some(Segment {
                at,
                kind: u32::from_le_bytes(header[..4].try_into().ok()?),
                offset: long(header, 8)?,
                address: long(header, 16)?,
                file_len: long(header, 32)?,
                memory_len: long(header, 40)?,
                align: long(header, 48)?,
            })
        })
        .collect()
}

fn long(bytes: &[u8], at: usize) -> Option<u64> {
    let field = bytes.get(at..)?.get(..8)?;
    Some(u64::from_le_bytes(field.try_into().ok()?))
}
