//! Clean-room LZO1X-999 (level-9) encoder producing standard LZO1X streams.
//!
//! This crate implements a `#![no_std]` (with `alloc`), zero-dependency, safe-Rust
//! encoder reproducing the LZO1X-999 parse: literal runs and back-reference matches
//! across all five LZO1X token shapes, terminated by the standard `11 00 00` end
//! marker.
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
//! - **Match finder**: Every position is indexed into `2^14` hash buckets by its first
//!   three bytes. Searches walk nearest-first up to 4096 entries and distance `0xBFFF`,
//!   retaining strictly longer candidates up to length 2048. A 2-byte candidate tracks
//!   the nearest earlier occurrence of the first two bytes.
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

use alloc::vec::Vec;
use core::fmt;

/// Maximum back-reference distance supported by the LZO1X-999 encoder (`0xBFFF`).
pub const MAX_DISTANCE: usize = 0xBFFF;

/// Maximum match length emitted in a single LZO1X-999 token (`2048`).
pub const MAX_MATCH_LEN: usize = 2048;

const CHAIN: usize = 4096;
const NONE: usize = usize::MAX;
const HASH_BITS: u32 = 14;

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

fn alloc_filled(len: usize, val: usize) -> Result<Vec<usize>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| Error::Alloc)?;
    v.resize(len, val);
    Ok(v)
}

struct Finder<'a> {
    data: &'a [u8],
    /// Nearest earlier position with the same first three bytes.
    prev3: Vec<usize>,
    /// Nearest earlier position with the same first two bytes.
    prev2: Vec<usize>,
}

/// Hash bucket of the three bytes starting at `p`.
fn hash3(d: &[u8], p: usize) -> usize {
    let v = ((u32::from(d[p]) << 5 ^ u32::from(d[p + 1])) << 5) ^ u32::from(d[p + 2]);
    ((v.wrapping_mul(0x9F5F) >> 5) & ((1 << HASH_BITS) - 1)) as usize
}

impl<'a> Finder<'a> {
    fn try_new(data: &'a [u8]) -> Result<Self, Error> {
        let n = data.len();
        let mut prev3 = alloc_filled(n, NONE)?;
        let mut prev2 = alloc_filled(n, NONE)?;
        let mut head2 = alloc_filled(1 << 16, NONE)?;
        let mut head3 = alloc_filled(1 << HASH_BITS, NONE)?;
        for p in 0..n {
            if p + 2 <= n {
                let k2 = (usize::from(data[p]) << 8) | usize::from(data[p + 1]);
                prev2[p] = head2[k2];
                head2[k2] = p;
            }
            if p + 3 <= n {
                let h = hash3(data, p);
                prev3[p] = head3[h];
                head3[h] = p;
            }
        }
        Ok(Self { data, prev3, prev2 })
    }

    /// Populate `out` with `(length, distance)` candidates at `p` with strictly
    /// increasing lengths and distances, plus a leading 2-byte entry when the nearest
    /// 2-byte match is nearer than every longer one.
    ///
    /// Returns whether the hash chain walk stopped at the entry limit.
    fn candidates(&self, p: usize, out: &mut Vec<(usize, usize)>) -> Result<bool, Error> {
        out.clear();
        let d = self.data;
        let n = d.len();
        if p + 2 > n {
            return Ok(false);
        }
        let lim = (n - p).min(MAX_MATCH_LEN);
        let mut best = 1;
        let q2 = self.prev2[p];
        if q2 != NONE && p - q2 <= MAX_DISTANCE {
            out.try_reserve(1).map_err(|_| Error::Alloc)?;
            out.push((2, p - q2));
            best = 2;
        }
        if p + 3 > n {
            return Ok(false);
        }
        let mut c = self.prev3[p];
        let mut steps = 0;
        while c != NONE && p - c <= MAX_DISTANCE && steps < CHAIN {
            let cu = c;
            if d[cu..cu + 3] != d[p..p + 3] {
                c = self.prev3[cu];
                steps += 1;
                continue;
            }
            let mut l = 3;
            while l < lim && d[cu + l] == d[p + l] {
                l += 1;
            }
            if l > best {
                let dist = p - cu;
                if best == 2 && out.len() == 1 && out[0].1 > dist {
                    out.clear();
                }
                out.try_reserve(1).map_err(|_| Error::Alloc)?;
                out.push((l, dist));
                best = l;
                if l == lim {
                    return Ok(false);
                }
            }
            c = self.prev3[cu];
            steps += 1;
        }
        Ok(steps == CHAIN && c != NONE && p - c <= MAX_DISTANCE)
    }
}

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

fn exact(c: &[(usize, usize)], len: usize) -> Option<usize> {
    c.iter().find(|x| x.0 == len).map(|x| x.1)
}

/// Best admissible match at a position given its candidate list `c`.
fn best(c: &[(usize, usize)], lits: Lits) -> Option<Choice> {
    let &(mut l, mut d) = c.last()?;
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

fn try_push(o: &mut Vec<u8>, byte: u8) -> Result<(), Error> {
    o.try_reserve(1).map_err(|_| Error::Alloc)?;
    o.push(byte);
    Ok(())
}

fn try_extend(o: &mut Vec<u8>, slice: &[u8]) -> Result<(), Error> {
    o.try_reserve(slice.len()).map_err(|_| Error::Alloc)?;
    o.extend_from_slice(slice);
    Ok(())
}

fn try_push_ext(o: &mut Vec<u8>, mut n: usize) -> Result<(), Error> {
    let zeros = if n > 255 { (n - 1) / 255 } else { 0 };
    o.try_reserve(zeros.saturating_add(1))
        .map_err(|_| Error::Alloc)?;
    while n > 255 {
        o.push(0);
        n -= 255;
    }
    o.push(n as u8);
    Ok(())
}

/// Stream writer for literal runs and the five LZO1X match shapes.
struct Writer<'a> {
    out: &'a mut Vec<u8>,
    /// Index of the byte whose low two bits take the next `1..=3` trailing literals.
    low: Option<usize>,
    /// `0`: a literal run may start; `1`: after a run of 4+; `2`: after `1..=3` trailing literals.
    state: u8,
    first: bool,
}

impl Writer<'_> {
    fn literals(&mut self, lits: &[u8]) -> Result<(), Error> {
        let k = lits.len();
        if k == 0 {
            if !self.first {
                self.state = 0;
            }
            return Ok(());
        }
        if self.first && k <= 238 {
            try_push(self.out, (k + 0x11) as u8)?;
            self.state = if k < 4 { 2 } else { 1 };
        } else if let (Some(i), true) = (self.low, k <= 3) {
            self.out[i] |= k as u8;
            self.state = 2;
        } else if k <= 18 {
            try_push(self.out, (k - 3) as u8)?;
            self.state = 1;
        } else {
            try_push(self.out, 0)?;
            try_push_ext(self.out, k - 18)?;
            self.state = 1;
        }
        try_extend(self.out, lits)?;
        self.first = false;
        Ok(())
    }

    /// Write one match and return its shape as a [`Trace`] bit.
    fn matched(&mut self, l: usize, d: usize) -> Result<u32, Error> {
        self.first = false;
        let o = &mut *self.out;
        let shape;
        if l == 2 {
            shape = Trace::SHAPE_PAIR;
            let d = d - 1;
            self.low = Some(o.len());
            try_extend(o, &[((d & 3) << 2) as u8, (d >> 2) as u8])?;
        } else if l == 3 && self.state == 1 && d > 0x800 && d <= 0xC00 {
            shape = Trace::SHAPE_AFTER_RUN;
            let d = d - 0x801;
            self.low = Some(o.len());
            try_extend(o, &[((d & 3) << 2) as u8, (d >> 2) as u8])?;
        } else if l <= 8 && d <= 0x800 {
            shape = Trace::SHAPE_SHORT;
            let d = d - 1;
            self.low = Some(o.len());
            try_extend(
                o,
                &[(((l - 1) << 5) | ((d & 7) << 2)) as u8, (d >> 3) as u8],
            )?;
        } else if d <= 0x4000 {
            shape = Trace::SHAPE_MID;
            let d = d - 1;
            let x = l - 2;
            if x <= 31 {
                try_push(o, 0x20 | x as u8)?;
            } else {
                try_push(o, 0x20)?;
                try_push_ext(o, x - 31)?;
            }
            self.low = Some(o.len());
            try_extend(o, &[((d & 63) << 2) as u8, (d >> 6) as u8])?;
        } else {
            shape = Trace::SHAPE_FAR;
            let d = d - 0x4000;
            let x = l - 2;
            let hi = (((d >> 14) & 1) << 3) as u8;
            if x <= 7 {
                try_push(o, 0x10 | hi | x as u8)?;
            } else {
                try_push(o, 0x10 | hi)?;
                try_push_ext(o, x - 7)?;
            }
            self.low = Some(o.len());
            try_extend(o, &[((d & 63) << 2) as u8, ((d >> 6) & 0xFF) as u8])?;
        }
        self.state = 0;
        Ok(shape)
    }
}

/// Cached candidates: position, list, and whether the walk hit its entry limit.
type Slot = (usize, Vec<(usize, usize)>, bool);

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

/// Encode `data` as one standard LZO1X stream, end marker included, using the
/// LZO1X-999 (level-9) parse.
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
    let orig_len = out.len();
    match encode_lzo1x_999_into_inner(data, out) {
        Ok(trace) => Ok(trace),
        Err(err) => {
            out.truncate(orig_len);
            Err(err)
        }
    }
}

fn encode_lzo1x_999_into_inner(data: &[u8], out: &mut Vec<u8>) -> Result<Trace, Error> {
    let n = data.len();
    out.try_reserve(16).map_err(|_| Error::Alloc)?;
    let _ = out.try_reserve(n / 2);

    let mut t = 0u32;
    let mut w = Writer {
        out,
        low: None,
        state: 0,
        first: true,
    };
    let f = Finder::try_new(data)?;
    // Candidates for p, p + 1, p + 2 (with the walk's limit flag), cached by position.
    let mut cache: [Slot; 3] = [
        (usize::MAX, Vec::new(), false),
        (usize::MAX, Vec::new(), false),
        (usize::MAX, Vec::new(), false),
    ];
    let get = |p: usize, cache: &mut [Slot; 3]| -> Result<usize, Error> {
        let slot = p % 3;
        if cache[slot].0 != p {
            cache[slot].0 = p;
            let mut v = core::mem::take(&mut cache[slot].1);
            let res = f.candidates(p, &mut v);
            cache[slot].1 = v;
            cache[slot].2 = res?;
        }
        Ok(slot)
    };

    let mut lit_start = 0;
    let mut lits = Lits {
        count: 1,
        after_match: false,
    };
    let mut p = 1;
    while p < n {
        let s0 = get(p, &mut cache)?;
        let Some(a) = best(&cache[s0].1, lits) else {
            p += 1;
            lits = lits.plus(1);
            continue;
        };
        let limited = cache[s0].2;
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
            let si = get(p + i, &mut cache)?;
            if let Some(b) = best(&cache[si].1, lits.plus(i)) {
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
