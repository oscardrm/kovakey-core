//! Just enough of the ZIP format to read one entry of a `.1pux` file (ADR 0057): the central
//! directory, stored and deflated entries. No ZIP64, no encryption, nothing is written to disk.

use miniz_oxide::inflate::decompress_slice_iter_to_slice;
use zeroize::Zeroizing;

use super::MAX_IMPORT_BYTES;
use crate::error::{Error, Result};

const LOCAL_SIG: u32 = 0x0403_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const END_SIG: u32 = 0x0605_4b50;
const END_LEN: usize = 22;
const MAX_COMMENT: usize = u16::MAX as usize;

/// Whether `bytes` start like a ZIP file.
pub(super) fn is_zip(bytes: &[u8]) -> bool {
    u32_at(bytes, 0).is_ok_and(|sig| sig == LOCAL_SIG)
}

fn slice(bytes: &[u8], at: usize, len: usize) -> Result<&[u8]> {
    at.checked_add(len)
        .and_then(|end| bytes.get(at..end))
        .ok_or(Error::Corrupted)
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16> {
    let raw = slice(bytes, at, 2)?;
    raw.try_into()
        .map(u16::from_le_bytes)
        .map_err(|_| Error::Corrupted)
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    let raw = slice(bytes, at, 4)?;
    raw.try_into()
        .map(u32::from_le_bytes)
        .map_err(|_| Error::Corrupted)
}

fn size_at(bytes: &[u8], at: usize) -> Result<usize> {
    usize::try_from(u32_at(bytes, at)?).map_err(|_| Error::Corrupted)
}

/// Offset of the end-of-central-directory record, searched backwards past an optional comment.
fn end_record(bytes: &[u8]) -> Result<usize> {
    let last = bytes.len().checked_sub(END_LEN).ok_or(Error::Corrupted)?;
    (last.saturating_sub(MAX_COMMENT)..=last)
        .rev()
        .find(|&at| u32_at(bytes, at).is_ok_and(|sig| sig == END_SIG))
        .ok_or(Error::Corrupted)
}

/// Contents of the entry called `name`, wiped on drop.
///
/// A missing or damaged entry is [`Error::Corrupted`], an encrypted or unknown compression is
/// [`Error::UnsupportedVersion`] and one that would inflate past [`MAX_IMPORT_BYTES`] is
/// [`Error::InvalidInput`].
pub(super) fn entry(bytes: &[u8], name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let end = end_record(bytes)?;
    let count = u16_at(bytes, end + 10)?;
    let mut at = size_at(bytes, end + 16)?;
    for _ in 0..count {
        if u32_at(bytes, at)? != CENTRAL_SIG {
            return Err(Error::Corrupted);
        }
        let name_len = usize::from(u16_at(bytes, at + 28)?);
        if slice(bytes, at + 46, name_len)? == name.as_bytes() {
            return read(bytes, at);
        }
        let extra = usize::from(u16_at(bytes, at + 30)?);
        let comment = usize::from(u16_at(bytes, at + 32)?);
        at += 46 + name_len + extra + comment;
    }
    Err(Error::Corrupted)
}

/// Read the entry described by the central directory record at `at`. Sizes come from there: the
/// local header may leave them empty.
fn read(bytes: &[u8], at: usize) -> Result<Zeroizing<Vec<u8>>> {
    let encrypted = u16_at(bytes, at + 8)? & 1 != 0;
    let method = u16_at(bytes, at + 10)?;
    let packed = size_at(bytes, at + 20)?;
    let size = size_at(bytes, at + 24)?;
    let local = size_at(bytes, at + 42)?;
    if encrypted {
        return Err(Error::UnsupportedVersion);
    }
    if size > MAX_IMPORT_BYTES {
        return Err(Error::InvalidInput);
    }
    if u32_at(bytes, local)? != LOCAL_SIG {
        return Err(Error::Corrupted);
    }
    let skip = usize::from(u16_at(bytes, local + 26)?) + usize::from(u16_at(bytes, local + 28)?);
    let data = slice(bytes, local + 30 + skip, packed)?;
    // Sized once: a growing buffer would leave unwiped copies of the secrets behind.
    let mut out = Zeroizing::new(vec![0; size]);
    let written = match method {
        0 if packed == size => {
            out.copy_from_slice(data);
            size
        }
        8 => decompress_slice_iter_to_slice(&mut out, core::iter::once(data), false, false)
            .map_err(|_| Error::Corrupted)?,
        0 => return Err(Error::Corrupted),
        _ => return Err(Error::UnsupportedVersion),
    };
    if written != size {
        return Err(Error::Corrupted);
    }
    Ok(out)
}
