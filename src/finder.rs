use alloc::vec::Vec;

use crate::{Error, MAX_DISTANCE, MAX_MATCH_LEN};

const CHAIN: usize = 4096;
const HASH_BITS: u32 = 14;
const HASH3_SIZE: usize = 1 << HASH_BITS;
const HASH2_SIZE: usize = 1 << 16;
const WINDOW_BITS: u32 = 16;
const WINDOW_SIZE: usize = 1 << WINDOW_BITS;
const WINDOW_MASK: usize = WINDOW_SIZE - 1;

/// Upper bound on encoded cursor values before rebasing `head2` / `head3`.
const EPOCH_LIMIT: u32 = u32::MAX - MAX_DISTANCE as u32 - 64;

/// A candidate match at a given input position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) len: u16,
    pub(crate) dist: u16,
}

fn alloc_zeroed_u32(len: usize) -> Result<Vec<u32>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| Error::Alloc)?;
    v.resize(len, 0);
    Ok(v)
}

fn alloc_zeroed_u16(len: usize) -> Result<Vec<u16>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| Error::Alloc)?;
    v.resize(len, 0);
    Ok(v)
}

/// Hash bucket of the three bytes starting at `p`.
#[inline]
fn hash3(d: &[u8], p: usize) -> usize {
    let v = ((u32::from(d[p]) << 5 ^ u32::from(d[p + 1])) << 5) ^ u32::from(d[p + 2]);
    ((v.wrapping_mul(0x9F5F) >> 5) & ((1 << HASH_BITS) - 1)) as usize
}

/// Length of the longest common prefix of `a` and `b`.
#[inline]
fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    let n = a.len().min(b.len());
    let mut i = 0;
    while i + 8 <= n {
        let xa = u64::from_ne_bytes(a[i..i + 8].try_into().unwrap());
        let xb = u64::from_ne_bytes(b[i..i + 8].try_into().unwrap());
        let diff = xa ^ xb;
        if diff != 0 {
            #[cfg(target_endian = "little")]
            let eq_bytes = (diff.trailing_zeros() / 8) as usize;
            #[cfg(target_endian = "big")]
            let eq_bytes = (diff.leading_zeros() / 8) as usize;
            return i + eq_bytes;
        }
        i += 8;
    }
    while i < n && a[i] == b[i] {
        i += 1;
    }
    i
}

/// Fixed-size O(1)-memory incremental cyclic match finder.
///
/// Total table storage is constant regardless of input length:
/// - `head2`: 65,536 × `u32` (256 KiB)
/// - `head3`: 16,384 × `u32` (64 KiB)
/// - `prev3`: 65,536 × `u16` (128 KiB)
///
/// Total: 448 KiB.
pub(crate) struct CyclicFinder {
    /// Most recent cursor (`base + (p - origin)`) for each 2-byte prefix.
    /// Entries `< base` are stale (empty or from earlier streams).
    head2: Vec<u32>,
    /// Most recent cursor (`base + (p - origin)`) for each 3-byte hash bucket.
    /// Entries `< base` are stale (empty or from earlier streams).
    head3: Vec<u32>,
    /// Cyclic backward distance (`1..=MAX_DISTANCE`) to the previous position in
    /// the same 3-byte hash bucket, or `0` if none is within `MAX_DISTANCE`.
    prev3: Vec<u16>,
    /// Cursor value representing input position `origin` of the current stream.
    /// Always `>= 1`.
    base: u32,
    /// Input byte offset corresponding to `base` (0 unless rebased in a >4 GiB stream).
    origin: usize,
    /// Number of input positions `[0..inserted)` inserted in the current stream.
    inserted: usize,
}

impl CyclicFinder {
    pub(crate) fn try_new() -> Result<Self, Error> {
        let head2 = alloc_zeroed_u32(HASH2_SIZE)?;
        let head3 = alloc_zeroed_u32(HASH3_SIZE)?;
        let prev3 = alloc_zeroed_u16(WINDOW_SIZE)?;
        Ok(Self {
            head2,
            head3,
            prev3,
            base: 1,
            origin: 0,
            inserted: 0,
        })
    }

    /// Reset logical stream state without clearing tables unless the `u32` epoch
    /// is about to overflow.
    pub(crate) fn begin_stream(&mut self) {
        let used = self.inserted.saturating_sub(self.origin);
        if used > 0 {
            match u32::try_from(used)
                .ok()
                .and_then(|u| self.base.checked_add(u))
            {
                Some(next_base) if next_base < EPOCH_LIMIT => {
                    self.base = next_base;
                }
                _ => {
                    self.head2.fill(0);
                    self.head3.fill(0);
                    self.base = 1;
                }
            }
        }
        self.origin = 0;
        self.inserted = 0;
    }

    #[inline]
    fn cursor(&self, p: usize) -> u32 {
        self.base + (p - self.origin) as u32
    }

    /// Shift live cursor values down so `p - MAX_DISTANCE` (clamped at 0) maps to 1.
    #[cold]
    fn rebase(&mut self, p: usize) {
        let keep_from = p.saturating_sub(MAX_DISTANCE);
        let keep_cursor = self.base + (keep_from - self.origin) as u32;
        let shift = keep_cursor - 1;
        for entry in &mut self.head2 {
            *entry = entry.saturating_sub(shift);
        }
        for entry in &mut self.head3 {
            *entry = entry.saturating_sub(shift);
        }
        self.base = 1;
        self.origin = keep_from;
    }

    #[inline]
    fn ensure_cursor_room(&mut self, p: usize) {
        if p - self.origin >= (EPOCH_LIMIT - self.base) as usize {
            self.rebase(p);
        }
    }

    #[inline]
    fn insert_one(&mut self, d: &[u8], p: usize) {
        self.ensure_cursor_room(p);
        let cur = self.cursor(p);
        let n = d.len();
        if p + 2 <= n {
            let k2 = (usize::from(d[p]) << 8) | usize::from(d[p + 1]);
            self.head2[k2] = cur;
        }
        if p + 3 <= n {
            let h = hash3(d, p);
            let prev = self.head3[h];
            let link = if prev >= self.base {
                let dist = cur - prev;
                if dist <= MAX_DISTANCE as u32 {
                    dist as u16
                } else {
                    0
                }
            } else {
                0
            };
            self.prev3[p & WINDOW_MASK] = link;
            self.head3[h] = cur;
        }
    }

    #[inline]
    fn advance_to(&mut self, d: &[u8], target: usize) {
        while self.inserted < target {
            let p = self.inserted;
            self.insert_one(d, p);
            self.inserted = p + 1;
        }
    }

    /// Populate `out` with [`Candidate`] matches at `p` with strictly increasing
    /// lengths and distances, plus a leading 2-byte entry when a 2-byte match exists
    /// within [`MAX_DISTANCE`].
    ///
    /// Positions must be queried in non-decreasing order (`p >= self.inserted`).
    ///
    /// Returns whether the hash chain walk stopped at the entry limit.
    pub(crate) fn candidates(
        &mut self,
        d: &[u8],
        p: usize,
        out: &mut Vec<Candidate>,
    ) -> Result<bool, Error> {
        debug_assert!(p >= self.inserted);
        self.advance_to(d, p);
        self.ensure_cursor_room(p);

        out.clear();
        let n = d.len();
        if p + 2 > n {
            self.inserted = p + 1;
            return Ok(false);
        }

        let cur = self.cursor(p);
        let lim = (n - p).min(MAX_MATCH_LEN);
        let mut best = 1usize;

        // Nearest earlier 2-byte match (at most as far as any 3+ byte match).
        // Reserve before mutating `head2[k2]` so an `Error::Alloc` never leaves
        // a cursor at `>= base + (inserted - origin)` in the table.
        let k2 = (usize::from(d[p]) << 8) | usize::from(d[p + 1]);
        let q2 = self.head2[k2];
        if q2 >= self.base {
            let dist2 = (cur - q2) as usize;
            if dist2 <= MAX_DISTANCE {
                out.try_reserve(1).map_err(|_| Error::Alloc)?;
                out.push(Candidate {
                    len: 2,
                    dist: dist2 as u16,
                });
                best = 2;
            }
        }
        self.head2[k2] = cur;

        if p + 3 > n {
            self.inserted = p + 1;
            return Ok(false);
        }

        let h = hash3(d, p);
        let head = self.head3[h];
        let mut dist = if head >= self.base {
            let delta = (cur - head) as usize;
            if delta <= MAX_DISTANCE {
                delta
            } else {
                usize::MAX
            }
        } else {
            usize::MAX
        };

        // Safe to update `prev3[p & WINDOW_MASK]` before walking: every live
        // predecessor `cu` satisfies `0 < p - cu <= MAX_DISTANCE < WINDOW_SIZE`,
        // so `cu & WINDOW_MASK != p & WINDOW_MASK`.
        self.prev3[p & WINDOW_MASK] = if dist <= MAX_DISTANCE { dist as u16 } else { 0 };
        self.head3[h] = cur;
        self.inserted = p + 1;

        if dist > MAX_DISTANCE {
            return Ok(false);
        }

        let p_slice = &d[p..p + lim];
        let p0 = p_slice[0];
        let p1 = p_slice[1];
        let p2 = p_slice[2];
        let mut steps = 0usize;

        while dist <= MAX_DISTANCE && steps < CHAIN {
            let cu = p - dist;
            if best >= 3 {
                // Early-out: to strictly beat `best`, the byte at offset `best` must match.
                if d[cu + best] == p_slice[best]
                    && d[cu] == p0
                    && d[cu + 1] == p1
                    && d[cu + 2] == p2
                {
                    let l = 3 + common_prefix_len(&d[cu + 3..cu + lim], &p_slice[3..]);
                    if l > best {
                        out.try_reserve(1).map_err(|_| Error::Alloc)?;
                        out.push(Candidate {
                            len: l as u16,
                            dist: dist as u16,
                        });
                        best = l;
                        if l == lim {
                            return Ok(false);
                        }
                    }
                }
            } else if d[cu] == p0 && d[cu + 1] == p1 && d[cu + 2] == p2 {
                // Any 3+ byte match strictly beats `best` (which is 1 or 2), and
                // its distance is `>=` the nearest 2-byte match recorded above.
                let l = 3 + common_prefix_len(&d[cu + 3..cu + lim], &p_slice[3..]);
                out.try_reserve(1).map_err(|_| Error::Alloc)?;
                out.push(Candidate {
                    len: l as u16,
                    dist: dist as u16,
                });
                best = l;
                if l == lim {
                    return Ok(false);
                }
            }

            let step = usize::from(self.prev3[cu & WINDOW_MASK]);
            steps += 1;
            if step == 0 {
                return Ok(false);
            }
            dist += step;
        }

        Ok(steps == CHAIN && dist <= MAX_DISTANCE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn epoch_rebase_preserves_live_matches() {
        // Force `base` close to `EPOCH_LIMIT` so `ensure_cursor_room` triggers
        // `rebase()` mid-stream, and verify the output matches a fresh encoder.
        let mut data = vec![0u8; 2048];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 31 + 7) % 13) as u8;
        }
        let mut enc_fresh = crate::Encoder::new();
        let expected = enc_fresh.encode_traced(&data);

        let mut enc_rebase = crate::Encoder::new();
        enc_rebase.finder.base = EPOCH_LIMIT - 256;
        let actual = enc_rebase.encode_traced(&data);
        assert_eq!(actual, expected);
    }
}
