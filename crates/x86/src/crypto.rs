//! AES-NI rounds, carry-less multiplication and CRC32C (FIPS 197, Intel SDM
//! Vol. 2 AESENC through AESKEYGENASSIST, PCLMULQDQ and CRC32).
//!
//! The AES state is the 16 bytes of an XMM register in FIPS 197 column-major
//! order: byte `4 * column + row`.

/// Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1.
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        b >>= 1;
    }
    product
}

/// The S-box: the multiplicative inverse followed by the affine map.
const SBOX: [u8; 256] = {
    let mut sbox = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        // x^254 is the inverse of x, and 0 maps to 0.
        let mut inverse = 1u8;
        let mut i = 0;
        while i < 254 {
            inverse = gf_mul(inverse, x as u8);
            i += 1;
        }
        let b = if x == 0 { 0 } else { inverse };
        sbox[x] =
            b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63;
        x += 1;
    }
    sbox
};

const INV_SBOX: [u8; 256] = {
    let mut inv = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        inv[SBOX[x] as usize] = x as u8;
        x += 1;
    }
    inv
};

fn sub_bytes(state: [u8; 16], sbox: &[u8; 256]) -> [u8; 16] {
    state.map(|b| sbox[usize::from(b)])
}

/// Row `r` rotates left by `r` columns; the inverse rotates right.
fn shift_rows(state: [u8; 16], inverse: bool) -> [u8; 16] {
    core::array::from_fn(|i| {
        let (column, row) = (i / 4, i % 4);
        let from = if inverse {
            (column + 4 - row) % 4
        } else {
            (column + row) % 4
        };
        state[4 * from + row]
    })
}

fn mix_columns(state: [u8; 16], inverse: bool) -> [u8; 16] {
    let m: [u8; 4] = if inverse {
        [14, 11, 13, 9]
    } else {
        [2, 3, 1, 1]
    };
    core::array::from_fn(|i| {
        let (column, row) = (i / 4, i % 4);
        (0..4).fold(0, |acc, k| {
            acc ^ gf_mul(state[4 * column + k], m[(k + 4 - row) % 4])
        })
    })
}

fn xor(state: [u8; 16], key: u128) -> u128 {
    u128::from_le_bytes(state) ^ key
}

/// `AESENC`: one encryption round of `state` with `key`.
pub(crate) fn aesenc(state: u128, key: u128) -> u128 {
    let s = shift_rows(sub_bytes(state.to_le_bytes(), &SBOX), false);
    xor(mix_columns(s, false), key)
}

/// `AESENCLAST`: the final encryption round, without MixColumns.
pub(crate) fn aesenclast(state: u128, key: u128) -> u128 {
    xor(
        shift_rows(sub_bytes(state.to_le_bytes(), &SBOX), false),
        key,
    )
}

/// `AESDEC`: one round of the equivalent inverse cipher.
pub(crate) fn aesdec(state: u128, key: u128) -> u128 {
    let s = sub_bytes(shift_rows(state.to_le_bytes(), true), &INV_SBOX);
    xor(mix_columns(s, true), key)
}

/// `AESDECLAST`: the final decryption round, without InvMixColumns.
pub(crate) fn aesdeclast(state: u128, key: u128) -> u128 {
    xor(
        sub_bytes(shift_rows(state.to_le_bytes(), true), &INV_SBOX),
        key,
    )
}

/// `AESIMC`: InvMixColumns, turning an encryption round key into a
/// decryption one.
pub(crate) fn aesimc(key: u128) -> u128 {
    u128::from_le_bytes(mix_columns(key.to_le_bytes(), true))
}

/// `AESKEYGENASSIST`: SubWord and RotWord of dwords 1 and 3, with `rcon`
/// added to the rotated words.
pub(crate) fn aeskeygenassist(src: u128, rcon: u8) -> u128 {
    let sub_word = |w: u32| u32::from_le_bytes(w.to_le_bytes().map(|b| SBOX[usize::from(b)]));
    let x1 = sub_word((src >> 32) as u32);
    let x3 = sub_word((src >> 96) as u32);
    let rot = |w: u32| w.rotate_right(8) ^ u32::from(rcon);
    u128::from(x1) | u128::from(rot(x1)) << 32 | u128::from(x3) << 64 | u128::from(rot(x3)) << 96
}

/// `PCLMULQDQ`: the carry-less product of a quadword of `a` and one of `b`,
/// chosen by bits 0 and 4 of `imm8`.
pub(crate) fn pclmulqdq(a: u128, b: u128, imm8: u8) -> u128 {
    let x = (a >> (64 * u32::from(imm8 & 1))) as u64;
    let y = u128::from((b >> (64 * u32::from(imm8 >> 4 & 1))) as u64);
    (0..64)
        .filter(|bit| x >> bit & 1 != 0)
        .fold(0, |acc, bit| acc ^ y << bit)
}

/// `CRC32`: CRC-32C (Castagnoli, reflected polynomial 0x82f63b78) of
/// `bytes`, continuing from `crc` without pre- or post-inversion.
pub(crate) fn crc32c(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0x82f6_3b78 } else { 0 };
        }
    }
    crc
}
