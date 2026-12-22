//! How bytes and counts are written as leanVM memory cells.

use primitives::field::{F192, g_pow};

/// A count as the program carries it, `g^n`.
pub fn count(n: usize) -> F192 {
    F192::from(g_pow(n))
}

pub fn cell(bytes: &[u8; 16]) -> F192 {
    let v = u128::from_le_bytes(*bytes);
    F192::new(v as u64, (v >> 64) as u64, 0)
}

/// Up to eight bytes, little-endian, in a cell's low limb.
pub fn limb(bytes: &[u8]) -> F192 {
    let mut b = [0; 8];
    b[..bytes.len()].copy_from_slice(bytes);
    F192::new(u64::from_le_bytes(b), 0, 0)
}

pub fn halves(word: &[u8; 32]) -> [F192; 2] {
    [
        cell(word[..16].try_into().unwrap()),
        cell(word[16..].try_into().unwrap()),
    ]
}
