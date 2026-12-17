//! PCMPESTRI, PCMPESTRM, PCMPISTRI and PCMPISTRM (Intel SDM Vol. 2B,
//! section 4.1, "Imm8 control byte operation for PCMPESTRI / PCMPESTRM /
//! PCMPISTRI / PCMPISTRM").

/// Bits 1:0 of the control byte: the element type.
#[derive(Clone, Copy)]
enum Format {
    UnsignedBytes,
    UnsignedWords,
    SignedBytes,
    SignedWords,
}

impl Format {
    fn new(imm8: u8) -> Self {
        match imm8 & 3 {
            0 => Self::UnsignedBytes,
            1 => Self::UnsignedWords,
            2 => Self::SignedBytes,
            _ => Self::SignedWords,
        }
    }

    /// Elements in an XMM register.
    fn count(self) -> usize {
        match self {
            Self::UnsignedBytes | Self::SignedBytes => 16,
            Self::UnsignedWords | Self::SignedWords => 8,
        }
    }

    /// Element `i` of `v`, extended so that `<` orders it correctly.
    fn element(self, v: u128, i: usize) -> i32 {
        match self {
            Self::UnsignedBytes => i32::from((v >> (8 * i)) as u8),
            Self::SignedBytes => i32::from((v >> (8 * i)) as i8),
            Self::UnsignedWords => i32::from((v >> (16 * i)) as u16),
            Self::SignedWords => i32::from((v >> (16 * i)) as i16),
        }
    }
}

/// Bits 3:2 of the control byte: how element comparisons combine.
#[derive(Clone, Copy)]
enum Aggregation {
    EqualAny,
    Ranges,
    EqualEach,
    EqualOrdered,
}

/// Where each string ends.
#[derive(Clone, Copy)]
pub(crate) enum Lengths {
    /// PCMPESTRx: EAX/RAX and EDX/RDX, as signed values.
    Explicit(i64, i64),
    /// PCMPISTRx: the first zero element.
    Implicit,
}

/// The result of a string compare, before it becomes an index or a mask.
pub(crate) struct Compare {
    /// One bit per element.
    pub bits: u32,
    pub elements: usize,
    pub carry: bool,
    pub zero: bool,
    pub sign: bool,
    pub overflow: bool,
}

/// Compares `a` (the set, ranges or substring) against `b` as `imm8` says.
pub(crate) fn compare(a: u128, b: u128, lengths: Lengths, imm8: u8) -> Compare {
    let format = Format::new(imm8);
    let n = format.count();
    let length = |v: u128, explicit: Option<i64>| match explicit {
        Some(len) => len.unsigned_abs().min(n as u64) as usize,
        None => (0..n).find(|&i| format.element(v, i) == 0).unwrap_or(n),
    };
    let (la, lb) = match lengths {
        Lengths::Explicit(la, lb) => (length(a, Some(la)), length(b, Some(lb))),
        Lengths::Implicit => (length(a, None), length(b, None)),
    };
    let aggregation = match imm8 >> 2 & 3 {
        0 => Aggregation::EqualAny,
        1 => Aggregation::Ranges,
        2 => Aggregation::EqualEach,
        _ => Aggregation::EqualOrdered,
    };
    let ea = |i| format.element(a, i);
    let eb = |j| format.element(b, j);
    // Each comparison, with the overrides for elements past the end of a
    // string (SDM Table 4-7).
    let cmp = |i: usize, j: usize, raw: bool| match (i < la, j < lb) {
        (true, true) => raw,
        (false, false) => matches!(
            aggregation,
            Aggregation::EqualEach | Aggregation::EqualOrdered
        ),
        (false, true) => matches!(aggregation, Aggregation::EqualOrdered),
        (true, false) => false,
    };
    let int_res1: u32 = (0..n)
        .filter(|&j| match aggregation {
            Aggregation::EqualAny => (0..n).any(|i| cmp(i, j, ea(i) == eb(j))),
            Aggregation::Ranges => (0..n)
                .step_by(2)
                .any(|i| cmp(i, j, eb(j) >= ea(i)) && cmp(i + 1, j, eb(j) <= ea(i + 1))),
            Aggregation::EqualEach => cmp(j, j, ea(j) == eb(j)),
            Aggregation::EqualOrdered => (0..n - j).all(|k| cmp(k, j + k, ea(k) == eb(j + k))),
        })
        .fold(0, |bits, j| bits | 1 << j);
    let all = (1u32 << n) - 1;
    let valid_b = (1u32 << lb) - 1;
    let int_res2 = match imm8 >> 4 & 3 {
        0 | 2 => int_res1,
        1 => !int_res1 & all,
        _ => int_res1 ^ valid_b,
    };
    Compare {
        bits: int_res2,
        elements: n,
        carry: int_res2 != 0,
        zero: lb < n,
        sign: la < n,
        overflow: int_res2 & 1 != 0,
    }
}

impl Compare {
    /// PCMPxSTRI's ECX: the lowest set bit, or the highest if `imm8` bit 6
    /// is set; the element count if none is.
    pub(crate) fn index(&self, imm8: u8) -> u32 {
        if self.bits == 0 {
            self.elements as u32
        } else if imm8 & 0x40 != 0 {
            31 - self.bits.leading_zeros()
        } else {
            self.bits.trailing_zeros()
        }
    }

    /// PCMPxSTRM's XMM0: the bits, or with `imm8` bit 6 one all-ones or
    /// all-zeros element per bit.
    pub(crate) fn mask(&self, imm8: u8) -> u128 {
        if imm8 & 0x40 == 0 {
            return u128::from(self.bits);
        }
        let size = 16 / self.elements;
        let ones = u128::MAX >> (128 - 8 * size);
        (0..self.elements)
            .filter(|i| self.bits >> i & 1 != 0)
            .fold(0, |m, i| m | ones << (8 * size * i))
    }
}
