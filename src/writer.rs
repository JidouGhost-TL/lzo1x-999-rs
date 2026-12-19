use alloc::vec::Vec;

use crate::{Error, Trace};

#[inline]
pub(crate) fn try_push(o: &mut Vec<u8>, byte: u8) -> Result<(), Error> {
    o.try_reserve(1).map_err(|_| Error::Alloc)?;
    o.push(byte);
    Ok(())
}

#[inline]
pub(crate) fn try_extend(o: &mut Vec<u8>, slice: &[u8]) -> Result<(), Error> {
    o.try_reserve(slice.len()).map_err(|_| Error::Alloc)?;
    o.extend_from_slice(slice);
    Ok(())
}

#[inline]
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
pub(crate) struct Writer<'a> {
    pub(crate) out: &'a mut Vec<u8>,
    /// Index of the byte whose low two bits take the next `1..=3` trailing literals.
    low: Option<usize>,
    /// `0`: a literal run may start; `1`: after a run of 4+; `2`: after `1..=3` trailing literals.
    state: u8,
    first: bool,
}

impl<'a> Writer<'a> {
    #[inline]
    pub(crate) fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            out,
            low: None,
            state: 0,
            first: true,
        }
    }

    pub(crate) fn literals(&mut self, lits: &[u8]) -> Result<(), Error> {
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
    pub(crate) fn matched(&mut self, l: usize, d: usize) -> Result<u32, Error> {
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
