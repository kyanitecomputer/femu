//! Pure SIMD helpers for SHA-NI and 128/256-bit AVX/AVX2 integer operations.

fn dwords(v: u128) -> [u32; 4] {
    [
        v as u32,
        (v >> 32) as u32,
        (v >> 64) as u32,
        (v >> 96) as u32,
    ]
}

fn from_dwords(w: [u32; 4]) -> u128 {
    u128::from(w[0])
        | (u128::from(w[1]) << 32)
        | (u128::from(w[2]) << 64)
        | (u128::from(w[3]) << 96)
}

/// `SHA1RNDS4 xmm1, xmm2/m128, imm8` (Intel SDM Vol. 2B).
pub(crate) fn sha1rnds4(src1: u128, src2: u128, imm8: u8) -> u128 {
    let s1 = dwords(src1);
    let s2 = dwords(src2);
    let (mut a, mut b, mut c, mut d) = (s1[3], s1[2], s1[1], s1[0]);
    let w = [s2[3], s2[2], s2[1], s2[0]];
    let func = imm8 & 3;
    let (k, f): (u32, fn(u32, u32, u32) -> u32) = match func {
        0 => (0x5a82_7999, |b, c, d| (b & c) ^ (!b & d)),
        1 => (0x6ed9_eba1, |b, c, d| b ^ c ^ d),
        2 => (0x8f1b_bcdc, |b, c, d| (b & c) ^ (b & d) ^ (c & d)),
        _ => (0xca62_c1d6, |b, c, d| b ^ c ^ d),
    };
    let mut e = 0u32;
    for (round, &wi) in w.iter().enumerate() {
        let next_a = f(b, c, d)
            .wrapping_add(a.rotate_left(5))
            .wrapping_add(wi)
            .wrapping_add(if round == 0 { 0 } else { e })
            .wrapping_add(k);
        let next_b = a;
        let next_c = b.rotate_left(30);
        let next_d = c;
        e = d;
        (a, b, c, d) = (next_a, next_b, next_c, next_d);
    }
    from_dwords([d, c, b, a])
}

/// `SHA1NEXTE xmm1, xmm2/m128`.
pub(crate) fn sha1nexte(src1: u128, src2: u128) -> u128 {
    let s1 = dwords(src1);
    let mut s2 = dwords(src2);
    s2[3] = s2[3].wrapping_add(s1[3].rotate_left(30));
    from_dwords(s2)
}

/// `SHA1MSG1 xmm1, xmm2/m128`.
pub(crate) fn sha1msg1(src1: u128, src2: u128) -> u128 {
    let s1 = dwords(src1);
    let s2 = dwords(src2);
    let (w0, w1, w2, w3) = (s1[3], s1[2], s1[1], s1[0]);
    let (w4, w5) = (s2[3], s2[2]);
    from_dwords([w5 ^ w3, w4 ^ w2, w3 ^ w1, w2 ^ w0])
}

/// `SHA1MSG2 xmm1, xmm2/m128`.
pub(crate) fn sha1msg2(src1: u128, src2: u128) -> u128 {
    let s1 = dwords(src1);
    let s2 = dwords(src2);
    let (w13, w14, w15) = (s2[2], s2[1], s2[0]);
    let w16 = (s1[3] ^ w13).rotate_left(1);
    let w17 = (s1[2] ^ w14).rotate_left(1);
    let w18 = (s1[1] ^ w15).rotate_left(1);
    let w19 = (s1[0] ^ w16).rotate_left(1);
    from_dwords([w19, w18, w17, w16])
}

/// `SHA256RNDS2 xmm1, xmm2/m128, xmm0`.
pub(crate) fn sha256rnds2(src1: u128, src2: u128, xmm0: u128) -> u128 {
    let s1 = dwords(src1);
    let s2 = dwords(src2);
    let wk = [xmm0 as u32, (xmm0 >> 32) as u32];
    let (mut a, mut b, mut e, mut f) = (s2[3], s2[2], s2[1], s2[0]);
    let (mut c, mut d, mut g, mut h) = (s1[3], s1[2], s1[1], s1[0]);
    for wki in wk {
        let ch = (e & f) ^ (!e & g);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let t1 = ch.wrapping_add(s1).wrapping_add(wki).wrapping_add(h);
        let next_a = t1.wrapping_add(maj).wrapping_add(s0);
        let next_e = t1.wrapping_add(d);
        (a, b, c, d, e, f, g, h) = (next_a, a, b, c, next_e, e, f, g);
    }
    from_dwords([f, e, b, a])
}

/// `SHA256MSG1 xmm1, xmm2/m128`.
pub(crate) fn sha256msg1(src1: u128, src2: u128) -> u128 {
    let sigma0 = |x: u32| x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
    let s1 = dwords(src1);
    let w4 = src2 as u32;
    from_dwords([
        s1[0].wrapping_add(sigma0(s1[1])),
        s1[1].wrapping_add(sigma0(s1[2])),
        s1[2].wrapping_add(sigma0(s1[3])),
        s1[3].wrapping_add(sigma0(w4)),
    ])
}

/// `SHA256MSG2 xmm1, xmm2/m128`.
pub(crate) fn sha256msg2(src1: u128, src2: u128) -> u128 {
    let sigma1 = |x: u32| x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10);
    let s1 = dwords(src1);
    let s2 = dwords(src2);
    let w16 = s1[0].wrapping_add(sigma1(s2[2]));
    let w17 = s1[1].wrapping_add(sigma1(s2[3]));
    let w18 = s1[2].wrapping_add(sigma1(w16));
    let w19 = s1[3].wrapping_add(sigma1(w17));
    from_dwords([w16, w17, w18, w19])
}

pub(crate) fn padd_b(a: u128, b: u128) -> u128 {
    let (ab, bb) = (a.to_le_bytes(), b.to_le_bytes());
    u128::from_le_bytes(core::array::from_fn(|i| ab[i].wrapping_add(bb[i])))
}

pub(crate) fn padd_w(a: u128, b: u128) -> u128 {
    let mut out = [0u8; 16];
    let (ab, bb) = (a.to_le_bytes(), b.to_le_bytes());
    for i in (0..16).step_by(2) {
        let x = u16::from_le_bytes([ab[i], ab[i + 1]]);
        let y = u16::from_le_bytes([bb[i], bb[i + 1]]);
        out[i..i + 2].copy_from_slice(&x.wrapping_add(y).to_le_bytes());
    }
    u128::from_le_bytes(out)
}

pub(crate) fn padd_d(a: u128, b: u128) -> u128 {
    let (ad, bd) = (dwords(a), dwords(b));
    from_dwords(core::array::from_fn(|i| ad[i].wrapping_add(bd[i])))
}

pub(crate) fn padd_q(a: u128, b: u128) -> u128 {
    let lo = (a as u64).wrapping_add(b as u64);
    let hi = ((a >> 64) as u64).wrapping_add((b >> 64) as u64);
    u128::from(lo) | (u128::from(hi) << 64)
}

pub(crate) fn psub_b(a: u128, b: u128) -> u128 {
    let (ab, bb) = (a.to_le_bytes(), b.to_le_bytes());
    u128::from_le_bytes(core::array::from_fn(|i| ab[i].wrapping_sub(bb[i])))
}

pub(crate) fn psub_w(a: u128, b: u128) -> u128 {
    let mut out = [0u8; 16];
    let (ab, bb) = (a.to_le_bytes(), b.to_le_bytes());
    for i in (0..16).step_by(2) {
        let x = u16::from_le_bytes([ab[i], ab[i + 1]]);
        let y = u16::from_le_bytes([bb[i], bb[i + 1]]);
        out[i..i + 2].copy_from_slice(&x.wrapping_sub(y).to_le_bytes());
    }
    u128::from_le_bytes(out)
}

pub(crate) fn psub_d(a: u128, b: u128) -> u128 {
    let (ad, bd) = (dwords(a), dwords(b));
    from_dwords(core::array::from_fn(|i| ad[i].wrapping_sub(bd[i])))
}

pub(crate) fn psub_q(a: u128, b: u128) -> u128 {
    let lo = (a as u64).wrapping_sub(b as u64);
    let hi = ((a >> 64) as u64).wrapping_sub((b >> 64) as u64);
    u128::from(lo) | (u128::from(hi) << 64)
}

pub(crate) fn pmuludq(a: u128, b: u128) -> u128 {
    let (ad, bd) = (dwords(a), dwords(b));
    let lo = u64::from(ad[0]) * u64::from(bd[0]);
    let hi = u64::from(ad[2]) * u64::from(bd[2]);
    u128::from(lo) | (u128::from(hi) << 64)
}

pub(crate) fn pmulld(a: u128, b: u128) -> u128 {
    let (ad, bd) = (dwords(a), dwords(b));
    from_dwords(core::array::from_fn(|i| ad[i].wrapping_mul(bd[i])))
}

pub(crate) fn pshufb(a: u128, ctrl: u128) -> u128 {
    let ab = a.to_le_bytes();
    let cb = ctrl.to_le_bytes();
    u128::from_le_bytes(core::array::from_fn(|i| {
        if cb[i] & 0x80 != 0 {
            0
        } else {
            ab[(cb[i] & 0x0f) as usize]
        }
    }))
}

pub(crate) fn pshufd(a: u128, imm8: u8) -> u128 {
    let ad = dwords(a);
    from_dwords(core::array::from_fn(|i| {
        ad[((imm8 >> (i * 2)) & 3) as usize]
    }))
}

pub(crate) fn palignr(a: u128, b: u128, imm8: u8) -> u128 {
    let mut cat = [0u8; 32];
    cat[..16].copy_from_slice(&b.to_le_bytes());
    cat[16..].copy_from_slice(&a.to_le_bytes());
    let shift = usize::from(imm8);
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = cat.get(shift + i).copied().unwrap_or(0);
    }
    u128::from_le_bytes(out)
}

pub(crate) fn pshift_w(a: u128, count: u64, kind: u8) -> u128 {
    let mut out = [0u8; 16];
    let ab = a.to_le_bytes();
    for i in (0..16).step_by(2) {
        let x = u16::from_le_bytes([ab[i], ab[i + 1]]);
        let y = match kind {
            0 => {
                if count >= 16 {
                    0
                } else {
                    x << count
                }
            }
            1 => {
                if count >= 16 {
                    0
                } else {
                    x >> count
                }
            }
            _ => ((x as i16) >> count.min(15)) as u16,
        };
        out[i..i + 2].copy_from_slice(&y.to_le_bytes());
    }
    u128::from_le_bytes(out)
}

pub(crate) fn pshift_d(a: u128, count: u64, kind: u8) -> u128 {
    let ad = dwords(a);
    from_dwords(core::array::from_fn(|i| match kind {
        0 => {
            if count >= 32 {
                0
            } else {
                ad[i] << count
            }
        }
        1 => {
            if count >= 32 {
                0
            } else {
                ad[i] >> count
            }
        }
        _ => ((ad[i] as i32) >> count.min(31)) as u32,
    }))
}

pub(crate) fn pshift_q(a: u128, count: u64, left: bool) -> u128 {
    let shift = |x: u64| {
        if count >= 64 {
            0
        } else if left {
            x << count
        } else {
            x >> count
        }
    };
    u128::from(shift(a as u64)) | (u128::from(shift((a >> 64) as u64)) << 64)
}

pub(crate) fn pshift_dq(a: u128, bytes: u8, left: bool) -> u128 {
    let n = u32::from(bytes.min(16)) * 8;
    if n >= 128 {
        0
    } else if left {
        a << n
    } else {
        a >> n
    }
}

pub(crate) fn punpck_b(a: u128, b: u128, high: bool) -> u128 {
    let (ab, bb) = (a.to_le_bytes(), b.to_le_bytes());
    let off = if high { 8 } else { 0 };
    u128::from_le_bytes(core::array::from_fn(|i| {
        if i % 2 == 0 {
            ab[off + i / 2]
        } else {
            bb[off + i / 2]
        }
    }))
}

pub(crate) fn punpck_w(a: u128, b: u128, high: bool) -> u128 {
    let (ab, bb) = (a.to_le_bytes(), b.to_le_bytes());
    let off = if high { 8 } else { 0 };
    let mut out = [0u8; 16];
    for i in 0..4 {
        out[i * 4..i * 4 + 2].copy_from_slice(&ab[off + i * 2..off + i * 2 + 2]);
        out[i * 4 + 2..i * 4 + 4].copy_from_slice(&bb[off + i * 2..off + i * 2 + 2]);
    }
    u128::from_le_bytes(out)
}

pub(crate) fn punpck_d(a: u128, b: u128, high: bool) -> u128 {
    let (ad, bd) = (dwords(a), dwords(b));
    let off = if high { 2 } else { 0 };
    from_dwords([ad[off], bd[off], ad[off + 1], bd[off + 1]])
}

pub(crate) fn punpck_q(a: u128, b: u128, high: bool) -> u128 {
    let (x, y) = if high {
        ((a >> 64) as u64, (b >> 64) as u64)
    } else {
        (a as u64, b as u64)
    };
    u128::from(x) | (u128::from(y) << 64)
}

pub(crate) fn pcmpeq_b(a: u128, b: u128) -> u128 {
    let (ab, bb) = (a.to_le_bytes(), b.to_le_bytes());
    u128::from_le_bytes(core::array::from_fn(
        |i| if ab[i] == bb[i] { 0xff } else { 0 },
    ))
}

pub(crate) fn pcmpeq_w(a: u128, b: u128) -> u128 {
    let mut out = [0u8; 16];
    let (ab, bb) = (a.to_le_bytes(), b.to_le_bytes());
    for i in (0..16).step_by(2) {
        if ab[i..i + 2] == bb[i..i + 2] {
            out[i] = 0xff;
            out[i + 1] = 0xff;
        }
    }
    u128::from_le_bytes(out)
}

pub(crate) fn pcmpeq_d(a: u128, b: u128) -> u128 {
    let (ad, bd) = (dwords(a), dwords(b));
    from_dwords(core::array::from_fn(|i| {
        if ad[i] == bd[i] { u32::MAX } else { 0 }
    }))
}

pub(crate) fn pcmpeq_q(a: u128, b: u128) -> u128 {
    let lo = if (a as u64) == (b as u64) {
        u64::MAX
    } else {
        0
    };
    let hi = if ((a >> 64) as u64) == ((b >> 64) as u64) {
        u64::MAX
    } else {
        0
    };
    u128::from(lo) | (u128::from(hi) << 64)
}

pub(crate) fn pcmpgt_b(a: u128, b: u128) -> u128 {
    let (ab, bb) = (a.to_le_bytes(), b.to_le_bytes());
    u128::from_le_bytes(core::array::from_fn(|i| {
        if (ab[i] as i8) > (bb[i] as i8) {
            0xff
        } else {
            0
        }
    }))
}

pub(crate) fn pcmpgt_w(a: u128, b: u128) -> u128 {
    let mut out = [0u8; 16];
    let (ab, bb) = (a.to_le_bytes(), b.to_le_bytes());
    for i in (0..16).step_by(2) {
        let x = i16::from_le_bytes([ab[i], ab[i + 1]]);
        let y = i16::from_le_bytes([bb[i], bb[i + 1]]);
        if x > y {
            out[i] = 0xff;
            out[i + 1] = 0xff;
        }
    }
    u128::from_le_bytes(out)
}

pub(crate) fn pcmpgt_d(a: u128, b: u128) -> u128 {
    let (ad, bd) = (dwords(a), dwords(b));
    from_dwords(core::array::from_fn(|i| {
        if (ad[i] as i32) > (bd[i] as i32) {
            u32::MAX
        } else {
            0
        }
    }))
}

pub(crate) fn pmovmskb(v: u128) -> u32 {
    let mut mask = 0u32;
    for (i, &b) in v.to_le_bytes().iter().enumerate() {
        if b & 0x80 != 0 {
            mask |= 1 << i;
        }
    }
    mask
}

/// Round `v` according to x86 rounding control (`0`=nearest-even, `1`=floor, `2`=ceil, `3`=trunc).
pub(crate) fn round_f32_mode(v: f32, rc: u8) -> f32 {
    match rc & 3 {
        0 => v.round_ties_even(),
        1 => v.floor(),
        2 => v.ceil(),
        _ => v.trunc(),
    }
}

/// Round `v` according to x86 rounding control (`0`=nearest-even, `1`=floor, `2`=ceil, `3`=trunc).
pub(crate) fn round_f64_mode(v: f64, rc: u8) -> f64 {
    match rc & 3 {
        0 => v.round_ties_even(),
        1 => v.floor(),
        2 => v.ceil(),
        _ => v.trunc(),
    }
}

/// Convert `f64` to signed `i32` with x86 masked-invalid integer indefinite (`i32::MIN`).
pub(crate) fn f64_to_i32_x86(v: f64, rc: u8) -> i32 {
    let r = round_f64_mode(v, rc);
    if !r.is_finite() || r < f64::from(i32::MIN) || r > f64::from(i32::MAX) {
        i32::MIN
    } else {
        r as i32
    }
}

/// Convert `f64` to signed `i64` with x86 masked-invalid integer indefinite (`i64::MIN`).
pub(crate) fn f64_to_i64_x86(v: f64, rc: u8) -> i64 {
    let r = round_f64_mode(v, rc);
    // 2^63 is exact in IEEE-754 f64; i64::MAX is 2^63 - 1, so valid values are strictly < 2^63.
    const TWO_63: f64 = 9_223_372_036_854_775_808.0;
    if !r.is_finite() || !(-TWO_63..TWO_63).contains(&r) {
        i64::MIN
    } else {
        r as i64
    }
}

/// Convert `f32` to signed `i32` with x86 masked-invalid integer indefinite (`i32::MIN`).
pub(crate) fn f32_to_i32_x86(v: f32, rc: u8) -> i32 {
    f64_to_i32_x86(f64::from(round_f32_mode(v, rc)), 3)
}

/// Convert `f32` to signed `i64` with x86 masked-invalid integer indefinite (`i64::MIN`).
pub(crate) fn f32_to_i64_x86(v: f32, rc: u8) -> i64 {
    f64_to_i64_x86(f64::from(round_f32_mode(v, rc)), 3)
}

/// `PALIGNR mm1, mm2/m64, imm8` (64-bit MMX form).
pub(crate) fn palignr_64(dst: u64, src: u64, imm8: u8) -> u64 {
    let shift = usize::from(imm8);
    if shift >= 16 {
        return 0;
    }
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&src.to_le_bytes());
    buf[8..].copy_from_slice(&dst.to_le_bytes());
    let mut out = [0u8; 8];
    for (i, slot) in out.iter_mut().enumerate() {
        if let Some(&b) = buf.get(shift + i) {
            *slot = b;
        }
    }
    u64::from_le_bytes(out)
}

/// Lane-wise equality or signed greater-than compare on 128-bit XMM values.
pub(crate) fn packed_cmp_128(a: u128, b: u128, lane_bytes: usize, greater: bool) -> u128 {
    let ab = a.to_le_bytes();
    let bb = b.to_le_bytes();
    let mut out = [0u8; 16];
    for off in (0..16).step_by(lane_bytes) {
        let hit = match lane_bytes {
            1 => {
                let x = ab[off] as i8;
                let y = bb[off] as i8;
                if greater { x > y } else { x == y }
            }
            2 => {
                let x = i16::from_le_bytes([ab[off], ab[off + 1]]);
                let y = i16::from_le_bytes([bb[off], bb[off + 1]]);
                if greater { x > y } else { x == y }
            }
            4 => {
                let x = i32::from_le_bytes(ab[off..off + 4].try_into().unwrap());
                let y = i32::from_le_bytes(bb[off..off + 4].try_into().unwrap());
                if greater { x > y } else { x == y }
            }
            8 => {
                let x = i64::from_le_bytes(ab[off..off + 8].try_into().unwrap());
                let y = i64::from_le_bytes(bb[off..off + 8].try_into().unwrap());
                if greater { x > y } else { x == y }
            }
            _ => unreachable!(),
        };
        if hit {
            out[off..off + lane_bytes].fill(0xff);
        }
    }
    u128::from_le_bytes(out)
}

/// Lane-wise equality or signed greater-than compare on 64-bit MMX values.
pub(crate) fn packed_cmp_64(a: u64, b: u64, lane_bytes: usize, greater: bool) -> u64 {
    packed_cmp_128(u128::from(a), u128::from(b), lane_bytes, greater) as u64
}

/// Lane `i` of `v`, `size` bytes wide, zero-extended.
fn lane(v: u128, size: usize, i: usize) -> u64 {
    (v >> (i * size * 8)) as u64 & (u64::MAX >> (64 - size * 8))
}

/// Lane `i` of `v`, `size` bytes wide, sign-extended.
fn signed_lane(v: u128, size: usize, i: usize) -> i64 {
    let shift = 64 - size * 8;
    ((lane(v, size, i) << shift) as i64) >> shift
}

/// Packs `lanes` of `size` bytes into a vector, lane 0 lowest.
fn from_lanes(size: usize, lanes: impl IntoIterator<Item = u64>) -> u128 {
    let mask = u128::from(u64::MAX >> (64 - size * 8));
    lanes
        .into_iter()
        .enumerate()
        .fold(0, |v, (i, x)| v | (u128::from(x) & mask) << (i * size * 8))
}

/// Applies `f` to each pair of `size`-byte lanes of the `bytes`-wide operands.
fn map2(a: u128, b: u128, size: usize, bytes: usize, f: impl Fn(u128, u128, usize) -> u64) -> u128 {
    from_lanes(size, (0..bytes / size).map(|i| f(a, b, i)))
}

fn saturate(v: i64, size: usize, signed: bool) -> u64 {
    let bits = size * 8;
    let (lo, hi) = if signed {
        (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1)
    } else {
        (0, (1i64 << bits) - 1)
    };
    v.clamp(lo, hi) as u64
}

/// `PABSB`/`PABSW`/`PABSD`.
pub(crate) fn pabs(v: u128, size: usize, bytes: usize) -> u128 {
    map2(v, 0, size, bytes, |v, _, i| {
        signed_lane(v, size, i).unsigned_abs()
    })
}

/// `PSIGNB`/`PSIGNW`/`PSIGND`: `a` negated, zeroed or kept by the sign of `b`.
pub(crate) fn psign(a: u128, b: u128, size: usize, bytes: usize) -> u128 {
    map2(a, b, size, bytes, |a, b, i| {
        let x = signed_lane(a, size, i);
        match signed_lane(b, size, i).signum() {
            -1 => x.wrapping_neg() as u64,
            0 => 0,
            _ => x as u64,
        }
    })
}

/// `PHADDW`/`PHADDD`/`PHADDSW`/`PHSUBW`/`PHSUBD`/`PHSUBSW`: adjacent lane
/// pairs of `a`, then of `b`.
pub(crate) fn phadd(a: u128, b: u128, size: usize, bytes: usize, sub: bool, sat: bool) -> u128 {
    let half = bytes / size / 2;
    from_lanes(
        size,
        (0..2 * half).map(|i| {
            let (v, j) = if i < half {
                (a, 2 * i)
            } else {
                (b, 2 * (i - half))
            };
            let (x, y) = (signed_lane(v, size, j), signed_lane(v, size, j + 1));
            let r = if sub { x - y } else { x + y };
            if sat {
                saturate(r, size, true)
            } else {
                r as u64
            }
        }),
    )
}

/// `PMADDUBSW`: unsigned bytes of `a` times signed bytes of `b`, adjacent
/// products added with signed saturation.
pub(crate) fn pmaddubsw(a: u128, b: u128, bytes: usize) -> u128 {
    map2(a, b, 2, bytes, |a, b, i| {
        let p = |j| lane(a, 1, j) as i64 * signed_lane(b, 1, j);
        saturate(p(2 * i) + p(2 * i + 1), 2, true)
    })
}

/// `PMULHRSW`: rounded high half of the signed 16-bit products, scaled by 2.
pub(crate) fn pmulhrsw(a: u128, b: u128, bytes: usize) -> u128 {
    map2(a, b, 2, bytes, |a, b, i| {
        ((((signed_lane(a, 2, i) * signed_lane(b, 2, i)) >> 14) + 1) >> 1) as u64
    })
}

/// `PSHUFB` on `bytes`-wide operands: an index wraps at the operand width.
pub(crate) fn pshufb_n(a: u128, ctrl: u128, bytes: usize) -> u128 {
    map2(a, ctrl, 1, bytes, |a, ctrl, i| {
        let c = lane(ctrl, 1, i);
        if c & 0x80 != 0 {
            0
        } else {
            lane(a, 1, c as usize & (bytes - 1))
        }
    })
}

/// `PUNPCKL*`/`PUNPCKH*` on `bytes`-wide operands: lanes of the low or high
/// half of `a` and `b`, interleaved.
pub(crate) fn punpck(a: u128, b: u128, size: usize, bytes: usize, high: bool) -> u128 {
    let first = if high { bytes / size / 2 } else { 0 };
    map2(a, b, size, bytes, |a, b, i| {
        lane(if i % 2 == 0 { a } else { b }, size, first + i / 2)
    })
}

/// `PMINSB` through `PMAXUD`.
pub(crate) fn pminmax(a: u128, b: u128, size: usize, signed: bool, max: bool) -> u128 {
    map2(a, b, size, 16, |a, b, i| {
        let pick_a = if signed {
            (signed_lane(a, size, i) > signed_lane(b, size, i)) == max
        } else {
            (lane(a, size, i) > lane(b, size, i)) == max
        };
        lane(if pick_a { a } else { b }, size, i)
    })
}

/// `PMOVSX*`/`PMOVZX*`: the low lanes of `v` widened from `from` to `to` bytes.
pub(crate) fn pmovx(v: u128, from: usize, to: usize, signed: bool) -> u128 {
    from_lanes(
        to,
        (0..16 / to).map(|i| {
            if signed {
                signed_lane(v, from, i) as u64
            } else {
                lane(v, from, i)
            }
        }),
    )
}

/// `PACKUSDW`: signed dwords of `a` then `b`, unsigned-saturated to words.
pub(crate) fn packusdw(a: u128, b: u128) -> u128 {
    from_lanes(
        2,
        (0..8).map(|i| {
            let v = if i < 4 { a } else { b };
            saturate(signed_lane(v, 4, i % 4), 2, false)
        }),
    )
}

/// `PMULDQ`: signed products of dwords 0 and 2.
pub(crate) fn pmuldq(a: u128, b: u128) -> u128 {
    from_lanes(
        8,
        [0, 2].map(|i| (signed_lane(a, 4, i) * signed_lane(b, 4, i)) as u64),
    )
}

/// `PHMINPOSUW`: the smallest unsigned word and its index.
pub(crate) fn phminposuw(v: u128) -> u128 {
    let (index, min) = (0..8)
        .map(|i| (i, lane(v, 2, i)))
        .min_by_key(|&(i, w)| (w, i))
        .unwrap();
    u128::from(min) | (index as u128) << 16
}

/// `MPSADBW`: eight sums of absolute differences between a sliding 4-byte
/// window of `a` and a fixed 4-byte block of `b`, selected by `imm8`.
pub(crate) fn mpsadbw(a: u128, b: u128, imm8: u8) -> u128 {
    let a_off = usize::from(imm8 >> 2 & 1) * 4;
    let b_off = usize::from(imm8 & 3) * 4;
    from_lanes(
        2,
        (0..8).map(|i| {
            (0..4)
                .map(|j| lane(a, 1, a_off + i + j).abs_diff(lane(b, 1, b_off + j)))
                .sum()
        }),
    )
}

/// Lanes of `b` where `select(i)`, of `a` elsewhere.
pub(crate) fn blend(a: u128, b: u128, size: usize, select: impl Fn(usize) -> bool) -> u128 {
    map2(a, b, size, 16, |a, b, i| {
        lane(if select(i) { b } else { a }, size, i)
    })
}

/// Whether the top bit of lane `i` of `mask` is set (BLENDV's selector).
pub(crate) fn lane_sign(mask: u128, size: usize, i: usize) -> bool {
    signed_lane(mask, size, i) < 0
}

/// The x86 "QNaN floating-point indefinite" an invalid operation returns.
const F32_INDEFINITE: u32 = 0xffc0_0000;
const F64_INDEFINITE: u64 = 0xfff8_0000_0000_0000;

/// An SSE single-precision operation: a NaN operand propagates quieted, the
/// first one first; an invalid operation gives the default NaN.
pub(crate) fn sse_f32(a: u32, b: u32, op: impl Fn(f32, f32) -> f32) -> u32 {
    let (x, y) = (f32::from_bits(a), f32::from_bits(b));
    if x.is_nan() {
        a | 0x0040_0000
    } else if y.is_nan() {
        b | 0x0040_0000
    } else {
        let r = op(x, y);
        if r.is_nan() {
            F32_INDEFINITE
        } else {
            r.to_bits()
        }
    }
}

/// The double-precision counterpart of [`sse_f32`].
pub(crate) fn sse_f64(a: u64, b: u64, op: impl Fn(f64, f64) -> f64) -> u64 {
    let (x, y) = (f64::from_bits(a), f64::from_bits(b));
    if x.is_nan() {
        a | 0x0008_0000_0000_0000
    } else if y.is_nan() {
        b | 0x0008_0000_0000_0000
    } else {
        let r = op(x, y);
        if r.is_nan() {
            F64_INDEFINITE
        } else {
            r.to_bits()
        }
    }
}

/// Single-precision lanes of `v`, as bits.
pub(crate) fn f32_lanes(v: u128) -> [u32; 4] {
    dwords(v)
}

pub(crate) fn from_f32_lanes(lanes: [u32; 4]) -> u128 {
    from_dwords(lanes)
}

/// Double-precision lanes of `v`, as bits.
pub(crate) fn f64_lanes(v: u128) -> [u64; 2] {
    [v as u64, (v >> 64) as u64]
}

pub(crate) fn from_f64_lanes(lanes: [u64; 2]) -> u128 {
    u128::from(lanes[0]) | u128::from(lanes[1]) << 64
}

/// `ROUNDPS`/`ROUNDSS` on one lane: a NaN comes back quieted.
pub(crate) fn round_f32_bits(v: u32, rc: u8) -> u32 {
    let x = f32::from_bits(v);
    if x.is_nan() {
        v | 0x0040_0000
    } else {
        round_f32_mode(x, rc).to_bits()
    }
}

/// `ROUNDPD`/`ROUNDSD` on one lane: a NaN comes back quieted.
pub(crate) fn round_f64_bits(v: u64, rc: u8) -> u64 {
    let x = f64::from_bits(v);
    if x.is_nan() {
        v | 0x0008_0000_0000_0000
    } else {
        round_f64_mode(x, rc).to_bits()
    }
}

/// `EXTRQ`: `len` bits (0 means 64) of the low quadword from bit `index`,
/// zero-extended. AMD leaves bits 127:64 undefined; Zen clears them.
pub(crate) fn extrq(v: u128, len: u8, index: u8) -> u128 {
    let len = match len & 63 {
        0 => 64,
        n => u32::from(n),
    };
    let field = (v as u64) >> (index & 63);
    u128::from(if len == 64 {
        field
    } else {
        field & ((1 << len) - 1)
    })
}

/// `INSERTQ`: the low `len` bits (0 means 64) of `src` into the low
/// quadword of `dst` at bit `index`. Bits 127:64 as for [`extrq`].
pub(crate) fn insertq(dst: u128, src: u128, len: u8, index: u8) -> u128 {
    let len = match len & 63 {
        0 => 64,
        n => u32::from(n),
    };
    let mask = if len == 64 {
        u64::MAX
    } else {
        (1u64 << len) - 1
    } << (index & 63);
    u128::from((dst as u64 & !mask) | ((src as u64) << (index & 63) & mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_ni_matches_nist_abc_vector() {
        // Padded 64-byte SHA-1 block for "abc" (big-endian dwords).
        let mut block = [0u8; 64];
        block[..3].copy_from_slice(b"abc");
        block[3] = 0x80;
        block[63] = 24;
        let load = |off: usize| -> u128 {
            let w0 = u32::from_be_bytes(block[off..off + 4].try_into().unwrap());
            let w1 = u32::from_be_bytes(block[off + 4..off + 8].try_into().unwrap());
            let w2 = u32::from_be_bytes(block[off + 8..off + 12].try_into().unwrap());
            let w3 = u32::from_be_bytes(block[off + 12..off + 16].try_into().unwrap());
            from_dwords([w3, w2, w1, w0])
        };

        let abcd0 = from_dwords([0x1032_5476, 0x98ba_dcfe, 0xefcd_ab89, 0x6745_2301]);
        let e0_init = from_dwords([0, 0, 0, 0xc3d2_e1f0]);

        let mut msg = [load(0), load(16), load(32), load(48)];
        let mut abcd = abcd0;
        let mut e0 = padd_d(e0_init, msg[0]);

        for round4 in 0..20 {
            let prev_abcd = abcd;
            abcd = sha1rnds4(abcd, e0, (round4 / 5) as u8);
            if round4 < 19 {
                let next_msg = if round4 + 1 < 4 {
                    msg[round4 + 1]
                } else {
                    let i = (round4 + 1) % 4;
                    let m = sha1msg1(msg[i], msg[(i + 1) % 4]);
                    let m = m ^ msg[(i + 2) % 4];
                    let m = sha1msg2(m, msg[(i + 3) % 4]);
                    msg[i] = m;
                    m
                };
                e0 = sha1nexte(prev_abcd, next_msg);
            } else {
                e0 = sha1nexte(prev_abcd, e0_init);
            }
        }
        abcd = padd_d(abcd, abcd0);
        let [d, c, b, a] = dwords(abcd);
        let e = dwords(e0)[3];
        assert_eq!(
            [a, b, c, d, e],
            [
                0xa999_3e36,
                0x4706_816a,
                0xba3e_2571,
                0x7850_c26c,
                0x9cd0_d89d,
            ]
        );
    }

    #[test]
    fn sha256_ni_matches_nist_abc_vector() {
        const K: [u32; 64] = [
            0x428a_2f98,
            0x7137_4491,
            0xb5c0_fbcf,
            0xe9b5_dba5,
            0x3956_c25b,
            0x59f1_11f1,
            0x923f_82a4,
            0xab1c_5ed5,
            0xd807_aa98,
            0x1283_5b01,
            0x2431_85be,
            0x550c_7dc3,
            0x72be_5d74,
            0x80de_b1fe,
            0x9bdc_06a7,
            0xc19b_f174,
            0xe49b_69c1,
            0xefbe_4786,
            0x0fc1_9dc6,
            0x240c_a1cc,
            0x2de9_2c6f,
            0x4a74_84aa,
            0x5cb0_a9dc,
            0x76f9_88da,
            0x983e_5152,
            0xa831_c66d,
            0xb003_27c8,
            0xbf59_7fc7,
            0xc6e0_0bf3,
            0xd5a7_9147,
            0x06ca_6351,
            0x1429_2967,
            0x27b7_0a85,
            0x2e1b_2138,
            0x4d2c_6dfc,
            0x5338_0d13,
            0x650a_7354,
            0x766a_0abb,
            0x81c2_c92e,
            0x9272_2c85,
            0xa2bf_e8a1,
            0xa81a_664b,
            0xc24b_8b70,
            0xc76c_51a3,
            0xd192_e819,
            0xd699_0624,
            0xf40e_3585,
            0x106a_a070,
            0x19a4_c116,
            0x1e37_6c08,
            0x2748_774c,
            0x34b0_bcb5,
            0x391c_0cb3,
            0x4ed8_aa4a,
            0x5b9c_ca4f,
            0x682e_6ff3,
            0x748f_82ee,
            0x78a5_636f,
            0x84c8_7814,
            0x8cc7_0208,
            0x90be_fffa,
            0xa450_6ceb,
            0xbef9_a3f7,
            0xc671_78f2,
        ];
        let mut block = [0u8; 64];
        block[..3].copy_from_slice(b"abc");
        block[3] = 0x80;
        block[63] = 24;
        let load = |off: usize| -> u128 {
            from_dwords(core::array::from_fn(|i| {
                u32::from_be_bytes(block[off + i * 4..off + i * 4 + 4].try_into().unwrap())
            }))
        };
        let state0_init = from_dwords([0x9b05_688c, 0x510e_527f, 0xbb67_ae85, 0x6a09_e667]); // [F,E,B,A]
        let state1_init = from_dwords([0x5be0_cd19, 0x1f83_d9ab, 0xa54f_f53a, 0x3c6e_f372]); // [H,G,D,C]
        let mut state0 = state0_init;
        let mut state1 = state1_init;
        let mut msg = [load(0), load(16), load(32), load(48)];

        for r4 in 0..16 {
            let cur = if r4 < 4 {
                msg[r4]
            } else {
                let i = r4 % 4;
                let mut m = sha256msg1(msg[i], msg[(i + 1) % 4]);
                m = padd_d(m, palignr(msg[(i + 3) % 4], msg[(i + 2) % 4], 4));
                m = sha256msg2(m, msg[(i + 3) % 4]);
                msg[i] = m;
                m
            };
            let kv = from_dwords([K[r4 * 4], K[r4 * 4 + 1], K[r4 * 4 + 2], K[r4 * 4 + 3]]);
            let wk = padd_d(cur, kv);
            state1 = sha256rnds2(state1, state0, wk);
            state0 = sha256rnds2(state0, state1, pshufd(wk, 0x0e));
        }
        state0 = padd_d(state0, state0_init);
        state1 = padd_d(state1, state1_init);
        let [f, e, b, a] = dwords(state0);
        let [h, g, d, c] = dwords(state1);
        assert_eq!(
            [a, b, c, d, e, f, g, h],
            [
                0xba78_16bf,
                0x8f01_cfea,
                0x4141_40de,
                0x5dae_2223,
                0xb003_61a3,
                0x9617_7a9c,
                0xb410_ff61,
                0xf200_15ad,
            ]
        );
    }
}
