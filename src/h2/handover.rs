//! Container format for handing a live, idle HTTP/2 connection to another
//! process (seamless binary upgrade); see [`H2Conn::export_state`].
//!
//! Format version 1. All integers are little endian.
//!
//! ```text
//! magic    4 bytes  b"H2HO"
//! version  u8       1
//! records  until the end of the blob, each:
//!   tag    u16      field id; bit 15 set = critical
//!   len    u32      value length
//!   value  len bytes
//! ```
//!
//! Compatibility rules:
//! * A different `version` is a format break and is rejected outright.
//! * Within version 1, new fields may be added. An importer skips a tag it does
//!   not know unless the tag's critical bit is set, in which case the blob is
//!   rejected (the field changes wire behaviour, so ignoring it is unsafe).
//! * A known tag that appears twice, a missing required tag, a value of the
//!   wrong length or out of range, and a record running past the end are all
//!   rejected. The blob is capped at [`MAX_BLOB`] bytes and every value is a
//!   borrowed slice of the input, so a corrupt length can never allocate.
//!
//! [`H2Conn::export_state`]: super::H2Conn::export_state

// The export/import entry points are wired in by the session layer's upgrade
// handover; until then only the tests reach this module.
#![cfg_attr(not(test), allow(dead_code))]

use std::collections::BTreeMap;

use crate::error::{Error, Result};

pub(super) const MAGIC: &[u8; 4] = b"H2HO";
pub(super) const VERSION: u8 = 1;
/// Upper bound on an accepted blob. Two HPACK tables bounded at 64 KiB each
/// (plus per-entry framing) and a few scalars fit with a wide margin.
pub(super) const MAX_BLOB: usize = 1 << 20;
/// Tag bit marking a field an importer must understand.
pub(super) const CRITICAL: u16 = 0x8000;

/// The error every malformed blob maps to.
pub(super) fn bad(why: &str) -> Error {
    Error::Upgrade(format!("h2 handover state: {why}"))
}

/// Serializes the record stream.
pub(super) struct Writer {
    out: Vec<u8>,
}

impl Writer {
    pub(super) fn new() -> Writer {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        Writer { out }
    }

    pub(super) fn bytes(&mut self, tag: u16, value: &[u8]) -> Result<()> {
        let len = u32::try_from(value.len()).map_err(|_| bad("field too large"))?;
        self.out.extend_from_slice(&tag.to_le_bytes());
        self.out.extend_from_slice(&len.to_le_bytes());
        self.out.extend_from_slice(value);
        Ok(())
    }

    pub(super) fn u32(&mut self, tag: u16, v: u32) -> Result<()> {
        self.bytes(tag, &v.to_le_bytes())
    }

    pub(super) fn u64(&mut self, tag: u16, v: u64) -> Result<()> {
        self.bytes(tag, &v.to_le_bytes())
    }

    pub(super) fn i64(&mut self, tag: u16, v: i64) -> Result<()> {
        self.bytes(tag, &v.to_le_bytes())
    }

    pub(super) fn finish(self) -> Result<Vec<u8>> {
        if self.out.len() > MAX_BLOB {
            return Err(bad("state exceeds the blob size cap"));
        }
        Ok(self.out)
    }
}

/// The parsed records of a blob, keyed by tag.
pub(super) struct Fields<'a> {
    map: BTreeMap<u16, &'a [u8]>,
}

impl<'a> Fields<'a> {
    /// Check the header and split `blob` into records. `known` lists every tag
    /// this build understands (used for the critical-bit rule).
    pub(super) fn parse(blob: &'a [u8], known: &[u16]) -> Result<Fields<'a>> {
        if blob.len() > MAX_BLOB {
            return Err(bad("blob exceeds the size cap"));
        }
        let Some(rest) = blob.strip_prefix(MAGIC.as_slice()) else {
            return Err(bad("bad magic"));
        };
        let Some((&version, mut rest)) = rest.split_first() else {
            return Err(bad("truncated header"));
        };
        if version != VERSION {
            return Err(Error::Upgrade(format!(
                "h2 handover state: unsupported format version {version} (expected {VERSION})"
            )));
        }
        let mut map = BTreeMap::new();
        while !rest.is_empty() {
            if rest.len() < 6 {
                return Err(bad("truncated record header"));
            }
            let tag = u16::from_le_bytes([rest[0], rest[1]]);
            let len = u32::from_le_bytes([rest[2], rest[3], rest[4], rest[5]]);
            rest = &rest[6..];
            let len = usize::try_from(len).map_err(|_| bad("record length"))?;
            if len > rest.len() {
                return Err(bad("record runs past the end"));
            }
            let (value, tail) = rest.split_at(len);
            rest = tail;
            if known.contains(&tag) {
                if map.insert(tag, value).is_some() {
                    return Err(bad("duplicate field"));
                }
            } else if tag & CRITICAL != 0 {
                return Err(Error::Upgrade(format!(
                    "h2 handover state: unknown critical field {tag:#06x}"
                )));
            }
            // Unknown non-critical field: skipped.
        }
        Ok(Fields { map })
    }

    pub(super) fn bytes(&self, tag: u16) -> Result<&'a [u8]> {
        self.map
            .get(&tag)
            .copied()
            .ok_or_else(|| Error::Upgrade(format!("h2 handover state: missing field {tag:#06x}")))
    }

    fn fixed<const N: usize>(&self, tag: u16) -> Result<[u8; N]> {
        self.bytes(tag)?
            .try_into()
            .map_err(|_| bad("field has the wrong length"))
    }

    pub(super) fn u32(&self, tag: u16) -> Result<u32> {
        self.fixed(tag).map(u32::from_le_bytes)
    }

    pub(super) fn u64(&self, tag: u16) -> Result<u64> {
        self.fixed(tag).map(u64::from_le_bytes)
    }

    pub(super) fn i64(&self, tag: u16) -> Result<i64> {
        self.fixed(tag).map(i64::from_le_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(1, 7).unwrap();
        w.bytes(2, b"abc").unwrap();
        w.finish().unwrap()
    }

    #[test]
    fn round_trip_and_skip_unknown() {
        let mut blob = sample();
        // An unknown, non-critical field from a newer exporter is skipped.
        blob.extend_from_slice(&0x0042u16.to_le_bytes());
        blob.extend_from_slice(&2u32.to_le_bytes());
        blob.extend_from_slice(b"zz");
        let f = Fields::parse(&blob, &[1, 2]).unwrap();
        assert_eq!(f.u32(1).unwrap(), 7);
        assert_eq!(f.bytes(2).unwrap(), b"abc");
        assert!(f.u64(1).is_err(), "wrong width");
        assert!(f.bytes(3).is_err(), "missing");
    }

    #[test]
    fn rejects_malformed() {
        let blob = sample();
        for n in 0..blob.len() {
            // Every strict prefix is either a short header or a cut record,
            // except the boundary right after a whole record.
            let r = Fields::parse(&blob[..n], &[1, 2]);
            let boundary = n == 5 || n == 5 + 6 + 4;
            assert_eq!(r.is_ok(), boundary, "prefix {n}");
        }
        let mut v = blob.clone();
        v[4] = 2;
        assert!(Fields::parse(&v, &[1, 2]).is_err(), "version");
        let mut m = blob.clone();
        m[0] ^= 1;
        assert!(Fields::parse(&m, &[1, 2]).is_err(), "magic");
        let mut crit = blob.clone();
        crit.extend_from_slice(&(CRITICAL | 0x42).to_le_bytes());
        crit.extend_from_slice(&0u32.to_le_bytes());
        assert!(Fields::parse(&crit, &[1, 2]).is_err(), "unknown critical");
        let mut dup = blob.clone();
        dup.extend_from_slice(&1u16.to_le_bytes());
        dup.extend_from_slice(&4u32.to_le_bytes());
        dup.extend_from_slice(&9u32.to_le_bytes());
        assert!(Fields::parse(&dup, &[1, 2]).is_err(), "duplicate");
        let mut huge = blob.clone();
        huge.extend_from_slice(&9u16.to_le_bytes());
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(Fields::parse(&huge, &[1, 2]).is_err(), "length past end");
        assert!(Fields::parse(&vec![0u8; MAX_BLOB + 1], &[]).is_err(), "cap");
    }
}
