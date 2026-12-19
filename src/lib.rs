//! Clean-room LZO1X-999 (level-9) encoder producing standard LZO1X streams.
//!
//! This crate implements a `#![no_std]` (with `alloc`), zero-dependency, safe-Rust
//! encoder implementing the LZO1X-999 parse: literal runs and back-reference matches
//! across all five LZO1X token shapes, terminated by the standard `11 00 00` end
//! marker.
//!
//! # Workspace & Memory Model
//!
//! Match finding uses a fixed-size cyclic window (`448 KiB` of hash and link tables,
//! independent of input length). Construct an [`Encoder`] once and reuse it across
//! multiple streams to avoid reallocating the match-finder tables between calls:
//!
//! ```
//! use lzo1x_999::Encoder;
//!
//! let mut encoder = Encoder::try_new()?;
//! let mut out = Vec::new();
//!
//! encoder.encode_into(b"ABCDABCDABCDABCDABCD", &mut out)?;
//! assert!(out.ends_with(&[0x11, 0x00, 0x00]));
//!
//! out.clear();
//! encoder.encode_into(b"hello hello hello hello", &mut out)?;
//! assert!(out.ends_with(&[0x11, 0x00, 0x00]));
//! # Ok::<(), lzo1x_999::Error>(())
//! ```
//!
//! One-shot convenience functions ([`encode_lzo1x_999`], [`try_encode_lzo1x_999`],
//! [`encode_lzo1x_999_into`], and their `_traced` variants) are also provided.
//!
//! # Stream Grammar
//!
//! Encoded streams consist of literal runs and five match shapes:
//!
//! - **Pair match**: length `2`, distance `1..=0x400`, following `1..=3` trailing
//!   literals after a previous match.
//! - **After-run match**: length `3`, distance `0x801..=0xC00`, immediately after a
//!   literal run of 4 or more bytes.
//! - **Short match**: length `3..=8`, distance `1..=0x800`.
//! - **Mid match**: length `>= 3`, distance `1..=0x4000`.
//! - **Far match**: length `>= 3`, distance `0x4001..=0xBFFF`.
//! - **End marker**: the 3-byte sequence `[0x11, 0x00, 0x00]`.
//!
//! # Parse Overview
//!
//! - **Match finder**: Positions are indexed incrementally into a fixed-size cyclic
//!   window with `2^14` 3-byte hash buckets and a `2^16` 2-byte prefix table.
//!   Searches walk nearest-first up to 4096 entries and distance `0xBFFF`, retaining
//!   strictly longer candidates up to length 2048. A 2-byte candidate tracks the
//!   nearest earlier occurrence of the first two bytes.
//! - **Shortening**: A longest candidate `(L, D)` is shortened to `(L - 1, D1)` when
//!   `4 <= L <= 9`, `D > 0x800`, and `D1 <= 0x800`; a far length-10 match is shortened
//!   to a length-8 match within `0x800`; a far match of length `10..=34` is shortened
//!   to `(L - 1, D1)` when `D1 <= 0x4000`.
//! - **Admissibility**: A 2-byte match requires `1..=3` literals since the previous
//!   match; a 3-byte match costing 3 bytes is skipped after 4 or more literals (or
//!   before the first match).
//! - **Lookahead**: Candidates are scored by `2 * length - 4 * cost`. A match at `p`
//!   is deferred when `p + 1` (or `p + 2` if the match at `p` costs at least 3 bytes)
//!   yields a match at least as long with an equal or higher net score after counting
//!   skipped literals. Deferring past two positions emits a 2-byte match at the
//!   current distance when admissible.
//!
//! # Examples
//!
//! ```
//! use lzo1x_999::{encode_lzo1x_999, encode_lzo1x_999_traced, Trace};
//!
//! let input = b"ABCDABCDABCDABCDABCD";
//! let encoded = encode_lzo1x_999(input);
//! assert!(encoded.len() < input.len());
//! assert!(encoded.ends_with(&[0x11, 0x00, 0x00]));
//!
//! let (encoded2, trace) = encode_lzo1x_999_traced(input);
//! assert_eq!(encoded, encoded2);
//! assert!(trace.contains(Trace::SHAPE_MID) || trace.contains(Trace::SHAPE_SHORT));
//! ```
//!
//! Fallible encoding with checked allocations:
//!
//! ```
//! use lzo1x_999::{try_encode_lzo1x_999, encode_lzo1x_999_into};
//!
//! let input = b"hello hello hello hello";
//! let stream = try_encode_lzo1x_999(input)?;
//!
//! let mut buf = Vec::new();
//! let _trace = encode_lzo1x_999_into(input, &mut buf)?;
//! assert_eq!(stream, buf);
//! # Ok::<(), lzo1x_999::Error>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod finder;
mod writer;

use alloc::vec::Vec;
use core::fmt;

use finder::{Candidate, CyclicFinder};
use writer::{try_extend, Writer};

/// Maximum back-reference distance supported by the LZO1X-999 encoder (`0xBFFF`).
pub const MAX_DISTANCE: usize = 0xBFFF;

/// Maximum match length emitted in a single LZO1X-999 token (`2048`).
pub const MAX_MATCH_LEN: usize = 2048;

/// Errors returned by fallible encoding functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Memory allocation failed while sizing internal match-finder tables or the
    /// output buffer.
    Alloc,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Alloc => f.write_str("lzo1x-999 memory allocation failed"),
        }
    }
}

impl core::error::Error for Error {}

/// Literals accumulated since the previous match (or since stream start).
#[derive(Clone, Copy)]
struct Lits {
    count: usize,
    after_match: bool,
}

impl Lits {
    fn plus(self, i: usize) -> Self {
        Self {
            count: self.count + i,
            after_match: self.after_match,
        }
    }

    /// Returns whether a run of 4+ literals (or stream start) precedes.
    fn long(self) -> bool {
        !self.after_match || self.count >= 4
    }

    /// Marginal cost of one more literal, in half-bytes.
    fn next_cost(self) -> isize {
        match self.count {
            3 => 4,
            18 => 3,
            _ => 2,
        }
    }
}

fn ext_bytes(x: usize, lim: usize) -> usize {
    if x <= lim {
        0
    } else {
        1 + (x - lim - 1) / 255
    }
}

/// Byte cost of a match token, or `None` when the shape is inadmissible here.
fn match_cost(l: usize, d: usize, lits: Lits) -> Option<usize> {
    if l == 2 {
        return (lits.after_match && (1..=3).contains(&lits.count) && d <= 0x400).then_some(2);
    }
    if l == 3 && lits.long() && d > 0x800 && d <= 0xC00 {
        return Some(2);
    }
    if l <= 8 && d <= 0x800 {
        return Some(2);
    }
    if d <= 0x4000 {
        Some(3 + ext_bytes(l - 2, 31))
    } else {
        Some(3 + ext_bytes(l - 2, 7))
    }
}

struct Choice {
    len: usize,
    dist: usize,
    cost: usize,
    /// Shortening rule applied, as a [`Trace`] bit (`0` for none).
    cut: u32,
}

fn exact(c: &[Candidate], len: usize) -> Option<usize> {
    c.iter()
        .find(|x| usize::from(x.len) == len)
        .map(|x| usize::from(x.dist))
}

/// Best admissible match at a position given its candidate list `c`.
fn best(c: &[Candidate], lits: Lits) -> Option<Choice> {
    let last = *c.last()?;
    let mut l = usize::from(last.len);
    let mut d = usize::from(last.dist);
    let mut cut = 0;
    if (4..=9).contains(&l) && d > 0x800 {
        if let Some(d1) = exact(c, l - 1).filter(|&x| x <= 0x800) {
            l -= 1;
            d = d1;
            cut = Trace::CUT_TO_SHORT;
        }
    } else if l == 10 && d > 0x4000 && exact(c, 8).is_some_and(|x| x <= 0x800) {
        d = exact(c, 8).unwrap_or(d);
        l = 8;
        cut = Trace::CUT_FAR_TO_SHORT;
    } else if (10..=34).contains(&l) && d > 0x4000 {
        if let Some(d1) = exact(c, l - 1).filter(|&x| x <= 0x4000) {
            l -= 1;
            d = d1;
            cut = Trace::CUT_FAR_TO_MID;
        }
    }
    let cost = match_cost(l, d, lits)?;
    if l == 3 && cost == 3 && lits.long() {
        return None;
    }
    Some(Choice {
        len: l,
        dist: d,
        cost,
        cut,
    })
}

fn score(len: usize, cost: usize) -> isize {
    2 * len as isize - 4 * cost as isize
}

/// Cached candidates: position, list, and whether the walk hit its entry limit.
struct Slot {
    pos: usize,
    candidates: Vec<Candidate>,
    limited: bool,
}

impl Slot {
    fn new() -> Self {
        Self {
            pos: usize::MAX,
            candidates: Vec::new(),
            limited: false,
        }
    }

    fn reset(&mut self) {
        self.pos = usize::MAX;
        self.candidates.clear();
        self.limited = false;
    }
}

/// Bitset reporting which parse rules and stream shapes were exercised during one
/// encoding pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Trace(pub u32);

impl Trace {
    /// A match deferred by one literal for a better one at the next position.
    pub const DEFER_ONE: u32 = 1 << 0;
    /// A match deferred past two positions.
    pub const DEFER_TWO: u32 = 1 << 1;
    /// A two-position deferral written as a 2-byte match.
    pub const DEFER_TWO_AS_PAIR: u32 = 1 << 2;
    /// A taken match cut by one byte to fit the short shape.
    pub const CUT_TO_SHORT: u32 = 1 << 3;
    /// A taken far match of length 10 cut to a short-shape length 8.
    pub const CUT_FAR_TO_SHORT: u32 = 1 << 4;
    /// A taken far match cut by one byte to fit the mid shape.
    pub const CUT_FAR_TO_MID: u32 = 1 << 5;
    /// A search at a taken position stopped at the 4096-entry limit.
    pub const CHAIN_LIMIT: u32 = 1 << 6;
    /// A deferral weighed the 4th literal after a match (tail becomes a run).
    pub const COST_RUN_START: u32 = 1 << 7;
    /// A deferral weighed the 19th literal of a run (length byte).
    pub const COST_RUN_LENGTH: u32 = 1 << 8;
    /// A match of the maximum length (`2048`).
    pub const MAX_LENGTH: u32 = 1 << 9;
    /// A 2-byte pair match (`length == 2`, `distance <= 0x400`) was emitted.
    pub const SHAPE_PAIR: u32 = 1 << 10;
    /// A 3-byte after-run match (`distance` in `0x801..=0xC00`) was emitted.
    pub const SHAPE_AFTER_RUN: u32 = 1 << 11;
    /// A short match (`length` in `3..=8`, `distance <= 0x800`) was emitted.
    pub const SHAPE_SHORT: u32 = 1 << 12;
    /// A mid-distance match (`distance <= 0x4000`) was emitted.
    pub const SHAPE_MID: u32 = 1 << 13;
    /// A far-distance match (`distance` in `0x4001..=0xBFFF`) was emitted.
    pub const SHAPE_FAR: u32 = 1 << 14;
    /// A literal run of 19 or more bytes after the start (extended length byte).
    pub const LONG_RUN: u32 = 1 << 15;

    const NAMES: [&'static str; 16] = [
        "defer-one",
        "defer-two",
        "defer-two-as-pair",
        "cut-to-short",
        "cut-far-to-short",
        "cut-far-to-mid",
        "chain-limit",
        "cost-run-start",
        "cost-run-length",
        "max-length",
        "shape-pair",
        "shape-after-run",
        "shape-short",
        "shape-mid",
        "shape-far",
        "long-run",
    ];

    /// Return the raw bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Return `true` if all bits in `mask` are set.
    #[inline]
    pub const fn contains(self, mask: u32) -> bool {
        (self.0 & mask) == mask
    }

    /// Return `true` if no trace flags are set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Iterate over the human-readable names of the rules and shapes set in this trace.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        (0..Self::NAMES.len())
            .filter(move |b| self.0 & (1 << b) != 0)
            .map(|b| Self::NAMES[b])
    }
}

/// Reusable LZO1X-999 encoder workspace.
///
/// Owns a fixed-size cyclic match finder (`448 KiB` of hash and link tables) and
/// candidate scratch buffers. Reusing a single `Encoder` across multiple independent
/// streams avoids reallocating or clearing the match-finder tables on every call.
///
/// Each encode call resets logical match-finder state so independent streams never
/// share compression history.
pub struct Encoder {
    finder: CyclicFinder,
    cache: [Slot; 3],
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder").finish_non_exhaustive()
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder {
    /// Allocate a new reusable LZO1X-999 encoder workspace.
    ///
    /// # Panics
    ///
    /// Panics if memory allocation fails. Use [`Encoder::try_new`] for fallible
    /// allocation handling.
    pub fn new() -> Self {
        Self::try_new().expect("lzo1x-999 memory allocation failed")
    }

    /// Fallibly allocate a new reusable LZO1X-999 encoder workspace.
    ///
    /// Returns [`Error::Alloc`] if allocating the fixed-size match-finder tables fails.
    pub fn try_new() -> Result<Self, Error> {
        Ok(Self {
            finder: CyclicFinder::try_new()?,
            cache: [Slot::new(), Slot::new(), Slot::new()],
        })
    }

    /// Encode `input` as one standard LZO1X stream, end marker included.
    ///
    /// # Panics
    ///
    /// Panics if output allocation fails. Use [`Encoder::try_encode`] or
    /// [`Encoder::encode_into`] for fallible allocation handling.
    pub fn encode(&mut self, input: &[u8]) -> Vec<u8> {
        self.try_encode(input)
            .expect("lzo1x-999 memory allocation failed")
    }

    /// Encode `input` as one standard LZO1X stream and return both the encoded bytes
    /// and a [`Trace`] of the parse rules and token shapes exercised.
    ///
    /// # Panics
    ///
    /// Panics if output allocation fails. Use [`Encoder::try_encode_traced`] or
    /// [`Encoder::encode_traced_into`] for fallible allocation handling.
    pub fn encode_traced(&mut self, input: &[u8]) -> (Vec<u8>, Trace) {
        self.try_encode_traced(input)
            .expect("lzo1x-999 memory allocation failed")
    }

    /// Fallibly encode `input` as one standard LZO1X stream, end marker included.
    ///
    /// Returns [`Error::Alloc`] if output or scratch allocation fails.
    pub fn try_encode(&mut self, input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.encode_into(input, &mut out)?;
        Ok(out)
    }

    /// Fallibly encode `input` as one standard LZO1X stream and return both the
    /// encoded bytes and a [`Trace`] of the parse rules and token shapes exercised.
    ///
    /// Returns [`Error::Alloc`] if output or scratch allocation fails.
    pub fn try_encode_traced(&mut self, input: &[u8]) -> Result<(Vec<u8>, Trace), Error> {
        let mut out = Vec::new();
        let trace = self.encode_traced_into(input, &mut out)?;
        Ok((out, trace))
    }

    /// Fallibly encode `input` as one standard LZO1X stream, appending the output
    /// (including the `11 00 00` end marker) to `out`.
    ///
    /// If allocation fails, `out` is truncated back to its original length and
    /// [`Error::Alloc`] is returned.
    pub fn encode_into(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        self.encode_traced_into(input, out).map(|_| ())
    }

    /// Fallibly encode `input` as one standard LZO1X stream, appending the output
    /// (including the `11 00 00` end marker) to `out`.
    ///
    /// Equivalent to [`Encoder::encode_into`]. If allocation fails, `out` is
    /// truncated back to its original length and [`Error::Alloc`] is returned.
    pub fn try_encode_into(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        self.encode_into(input, out)
    }

    /// Fallibly encode `input` as one standard LZO1X stream, appending the output
    /// (including the `11 00 00` end marker) to `out` and returning its [`Trace`].
    ///
    /// If allocation fails, `out` is truncated back to its original length and
    /// [`Error::Alloc`] is returned.
    pub fn encode_traced_into(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<Trace, Error> {
        let orig_len = out.len();
        match self.encode_into_inner(input, out) {
            Ok(trace) => Ok(trace),
            Err(err) => {
                out.truncate(orig_len);
                self.reset_state();
                Err(err)
            }
        }
    }

    fn reset_state(&mut self) {
        self.finder.begin_stream();
        for slot in &mut self.cache {
            slot.reset();
        }
    }

    fn encode_into_inner(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<Trace, Error> {
        let n = data.len();
        if n <= 3 {
            return encode_tiny_into(data, out);
        }

        out.try_reserve(16).map_err(|_| Error::Alloc)?;
        let _ = out.try_reserve(n / 2);

        self.reset_state();

        let mut t = 0u32;
        let mut w = Writer::new(out);
        let finder = &mut self.finder;
        let cache = &mut self.cache;

        let mut get = |p: usize, cache: &mut [Slot; 3]| -> Result<usize, Error> {
            let idx = p % 3;
            if cache[idx].pos != p {
                cache[idx].pos = usize::MAX;
                let limited = finder.candidates(data, p, &mut cache[idx].candidates)?;
                cache[idx].pos = p;
                cache[idx].limited = limited;
            }
            Ok(idx)
        };

        let mut lit_start = 0;
        let mut lits = Lits {
            count: 1,
            after_match: false,
        };
        let mut p = 1;
        while p < n {
            let s0 = get(p, cache)?;
            let Some(a) = best(&cache[s0].candidates, lits) else {
                p += 1;
                lits = lits.plus(1);
                continue;
            };
            let limited = cache[s0].limited;
            let sa = score(a.len, a.cost);
            let mut take = (a.len, a.dist);
            let mut lc = 0isize;
            for i in 1..=2usize {
                if i == 2 && a.cost < 3 {
                    break;
                }
                let c = lits.plus(i - 1).next_cost();
                lc += c;
                if p + i >= n {
                    break;
                }
                let si = get(p + i, cache)?;
                if let Some(b) = best(&cache[si].candidates, lits.plus(i)) {
                    let sb = score(i + b.len, b.cost) - 2 * lc;
                    if b.len >= a.len && sb >= sa {
                        let tail = lits.after_match && (1..=3).contains(&lits.count);
                        take = if i == 2 && tail && a.dist <= 0x400 {
                            t |= Trace::DEFER_TWO_AS_PAIR;
                            (2, a.dist)
                        } else {
                            (0, i)
                        };
                        t |= if i == 1 {
                            Trace::DEFER_ONE
                        } else {
                            Trace::DEFER_TWO
                        };
                        for j in 0..i {
                            t |= match lits.plus(j).next_cost() {
                                4 => Trace::COST_RUN_START,
                                3 => Trace::COST_RUN_LENGTH,
                                _ => 0,
                            };
                        }
                        break;
                    }
                }
            }
            if take.0 == 0 {
                // A deferral skips every position it looked past.
                let skip = take.1;
                p += skip;
                lits = lits.plus(skip);
                continue;
            }
            if take.0 == a.len {
                t |= a.cut;
                if limited {
                    t |= Trace::CHAIN_LIMIT;
                }
                if a.len == MAX_MATCH_LEN {
                    t |= Trace::MAX_LENGTH;
                }
            }
            if p - lit_start >= 19 && lit_start > 0 {
                t |= Trace::LONG_RUN;
            }
            w.literals(&data[lit_start..p])?;
            t |= w.matched(take.0, take.1)?;
            p += take.0;
            lit_start = p;
            lits = Lits {
                count: 0,
                after_match: true,
            };
        }
        if n - lit_start >= 19 && lit_start > 0 {
            t |= Trace::LONG_RUN;
        }
        w.literals(&data[lit_start..n])?;
        try_extend(w.out, &[0x11, 0, 0])?;
        Ok(Trace(t))
    }
}

/// Fast path for inputs of 0..=3 bytes, where no LZO1X match is admissible.
fn encode_tiny_into(data: &[u8], out: &mut Vec<u8>) -> Result<Trace, Error> {
    let mut w = Writer::new(out);
    w.literals(data)?;
    try_extend(w.out, &[0x11, 0, 0])?;
    Ok(Trace(0))
}

/// Encode `data` as one standard LZO1X stream, end marker included, using the
/// LZO1X-999 (level-9) parse.
///
/// For batch encoding, prefer [`Encoder`] to reuse the match-finder workspace
/// across calls.
///
/// # Panics
///
/// Panics if memory allocation fails. Use [`try_encode_lzo1x_999`] or
/// [`encode_lzo1x_999_into`] for fallible allocation handling.
pub fn encode_lzo1x_999(data: &[u8]) -> Vec<u8> {
    encode_lzo1x_999_traced(data).0
}

/// Encode `data` as one standard LZO1X stream and return both the encoded bytes
/// and a [`Trace`] of the parse rules and token shapes exercised.
///
/// # Panics
///
/// Panics if memory allocation fails. Use [`try_encode_lzo1x_999_traced`] or
/// [`encode_lzo1x_999_into`] for fallible allocation handling.
pub fn encode_lzo1x_999_traced(data: &[u8]) -> (Vec<u8>, Trace) {
    try_encode_lzo1x_999_traced(data).expect("lzo1x-999 memory allocation failed")
}

/// Fallibly encode `data` as one standard LZO1X stream, end marker included,
/// using the LZO1X-999 (level-9) parse.
///
/// Returns [`Error::Alloc`] if any internal table or output allocation fails.
pub fn try_encode_lzo1x_999(data: &[u8]) -> Result<Vec<u8>, Error> {
    try_encode_lzo1x_999_traced(data).map(|(out, _)| out)
}

/// Fallibly encode `data` as one standard LZO1X stream and return both the encoded
/// bytes and a [`Trace`] of the parse rules and token shapes exercised.
///
/// Returns [`Error::Alloc`] if any internal table or output allocation fails.
pub fn try_encode_lzo1x_999_traced(data: &[u8]) -> Result<(Vec<u8>, Trace), Error> {
    let mut out = Vec::new();
    let trace = encode_lzo1x_999_into(data, &mut out)?;
    Ok((out, trace))
}

/// Fallibly encode `data` as one standard LZO1X stream, appending the output
/// (including the `11 00 00` end marker) to `out`.
///
/// If allocation fails, `out` is truncated back to its original length and
/// [`Error::Alloc`] is returned.
pub fn encode_lzo1x_999_into(data: &[u8], out: &mut Vec<u8>) -> Result<Trace, Error> {
    if data.len() <= 3 {
        let orig_len = out.len();
        return match encode_tiny_into(data, out) {
            Ok(trace) => Ok(trace),
            Err(err) => {
                out.truncate(orig_len);
                Err(err)
            }
        };
    }
    let mut encoder = Encoder::try_new()?;
    encoder.encode_traced_into(data, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn empty_and_single_byte_inputs() {
        assert_eq!(encode_lzo1x_999(&[]), [0x11, 0, 0]);
        assert_eq!(encode_lzo1x_999(&[7]), [0x12, 7, 0x11, 0, 0]);
        assert_eq!(encode_lzo1x_999(&[7, 8]), [0x13, 7, 8, 0x11, 0, 0]);
        assert_eq!(encode_lzo1x_999(&[7, 8, 9]), [0x14, 7, 8, 9, 0x11, 0, 0]);
    }

    #[test]
    fn encode_into_preserves_prefix() {
        let mut buf = vec![0xAA, 0xBB];
        let trace = encode_lzo1x_999_into(b"XYZXYZXYZ", &mut buf).unwrap();
        assert_eq!(&buf[..2], &[0xAA, 0xBB]);
        assert_eq!(&buf[2..], encode_lzo1x_999(b"XYZXYZXYZ").as_slice());
        assert!(!trace.is_empty());
    }

    #[test]
    fn encoder_debug_and_default() {
        let mut enc = Encoder::default();
        assert!(!alloc::format!("{enc:?}").is_empty());
        assert_eq!(
            enc.encode(b"ABCDABCDABCD"),
            encode_lzo1x_999(b"ABCDABCDABCD")
        );
    }

    #[test]
    fn trace_helpers_work() {
        let empty = Trace::default();
        assert!(empty.is_empty());
        assert_eq!(empty.bits(), 0);
        assert_eq!(empty.names().count(), 0);

        let t = Trace(Trace::SHAPE_SHORT | Trace::DEFER_ONE);
        assert!(!t.is_empty());
        assert!(t.contains(Trace::SHAPE_SHORT));
        assert!(t.contains(Trace::SHAPE_SHORT | Trace::DEFER_ONE));
        assert!(!t.contains(Trace::SHAPE_FAR));
        let names: Vec<&str> = t.names().collect();
        assert_eq!(names, vec!["defer-one", "shape-short"]);
    }

    #[test]
    fn error_display_is_non_empty() {
        assert!(!Error::Alloc.to_string().is_empty());
    }
}
