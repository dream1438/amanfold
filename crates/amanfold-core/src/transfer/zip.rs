//! Just enough ZIP to read exports: stored and deflated entries, found
//! through the central directory. Every offset is checked, sizes are capped
//! (no decompression bombs) and checksums are verified, so a truncated
//! download is an error instead of a damaged password.

use zeroize::Zeroizing;

use crate::{Error, Result};

/// Largest unpacked entry.
pub(super) const MAX_ENTRY_BYTES: usize = 64 * 1024 * 1024;

const DAMAGED: Error = Error::Import("damaged");

pub(super) struct Entry {
    pub(super) name: String,
    encrypted: bool,
    method: u16,
    crc: u32,
    packed: usize,
    size: usize,
    offset: usize,
}

pub(super) struct Archive<'a> {
    data: &'a [u8],
    entries: Vec<Entry>,
}

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    let s = b.get(at..).and_then(|s| s.get(..2)).ok_or(DAMAGED)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    let s = b.get(at..).and_then(|s| s.get(..4)).ok_or(DAMAGED)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn crc32(data: &[u8]) -> u32 {
    let table: [u32; 256] = core::array::from_fn(|i| {
        (0..8).fold(i as u32, |c, _| {
            if c & 1 == 1 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            }
        })
    });
    !data.iter().fold(!0u32, |c, b| {
        table[((c ^ u32::from(*b)) & 0xFF) as usize] ^ (c >> 8)
    })
}

impl<'a> Archive<'a> {
    pub(super) fn open(data: &'a [u8]) -> Result<Self> {
        // End record: 22 bytes plus a comment of up to 64 KiB.
        let from = data.len().saturating_sub(22 + 65_535);
        let end = data[from..]
            .windows(4)
            .rposition(|w| w == b"PK\x05\x06")
            .ok_or(DAMAGED)?
            + from;
        let count = u16_at(data, end + 10)?;
        let mut at = u32_at(data, end + 16)? as usize;
        let mut entries = Vec::new();
        for _ in 0..count {
            let h = data.get(at..).ok_or(DAMAGED)?;
            if !h.starts_with(b"PK\x01\x02") {
                return Err(DAMAGED);
            }
            let name_len = usize::from(u16_at(h, 28)?);
            let skip = usize::from(u16_at(h, 30)?) + usize::from(u16_at(h, 32)?);
            let name = h.get(46..46 + name_len).ok_or(DAMAGED)?;
            entries.push(Entry {
                name: String::from_utf8_lossy(name).into_owned(),
                encrypted: u16_at(h, 8)? & 1 == 1,
                method: u16_at(h, 10)?,
                crc: u32_at(h, 16)?,
                packed: u32_at(h, 20)? as usize,
                size: u32_at(h, 24)? as usize,
                offset: u32_at(h, 42)? as usize,
            });
            at += 46 + name_len + skip;
        }
        Ok(Self { data, entries })
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter()
    }

    pub(super) fn find(&self, f: impl Fn(&str) -> bool) -> Option<&Entry> {
        self.entries.iter().find(|e| f(&e.name))
    }

    pub(super) fn read(&self, e: &Entry) -> Result<Zeroizing<Vec<u8>>> {
        if e.encrypted {
            return Err(Error::Import("encrypted"));
        }
        if e.size > MAX_ENTRY_BYTES {
            return Err(Error::Import("too_large"));
        }
        let h = self.data.get(e.offset..).ok_or(DAMAGED)?;
        if !h.starts_with(b"PK\x03\x04") {
            return Err(DAMAGED);
        }
        let start = 30 + usize::from(u16_at(h, 26)?) + usize::from(u16_at(h, 28)?);
        let packed = h
            .get(start..)
            .and_then(|b| b.get(..e.packed))
            .ok_or(DAMAGED)?;
        let out = Zeroizing::new(match e.method {
            0 => packed.to_vec(),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(packed, e.size)
                .map_err(|_| DAMAGED)?,
            _ => return Err(DAMAGED),
        });
        if out.len() != e.size || crc32(&out) != e.crc {
            return Err(DAMAGED);
        }
        Ok(out)
    }
}
