//! The hints `verify_lean_sphincs` (guest/sphincs.py) reads for one signature.
//!
//! Taken from leanVM's aggregation crate, where they are private, with only the claim's encoding rewritten:
//! https://github.com/leanEthereum/leanVM/blob/9c35d83/crates/aggregation/src/hints.rs
//! Copyright (c) 2026 leanEthereum, MIT or Apache-2.0. See guest/LICENSE-leanVM.

use crate::cells::{cell, count, limb as low_limb};
use lean_sphincs::internals::*;
use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature};
use primitives::field::F192;

pub type SubHints = Vec<(&'static str, Vec<F192>)>;

/// The first cell of a key's stream that is hinted: the two values before it are read from slots.
pub const GRID0: usize = 5;
/// The top layer's leaf windows: first bit and width.
const SP_TOP_WINDOWS: [(u32, u32); 3] = [(0, 7), (7, 7), (14, 6)];

fn pack_16_bytes(bytes: &[u8]) -> F192 {
    cell(bytes[..16].try_into().unwrap())
}

/// The claim: the seed's five 32-bit words, the root's last four bytes and its first two limbs, the message's limbs.
fn claim_hint(pk: &LeanSphincsPublicKey, message: &lean_sphincs::Message) -> Vec<F192> {
    let root = pk_root(pk);
    let words = pk_seed(pk).chunks(4).map(low_limb);
    let root = [
        low_limb(&root[16..]),
        low_limb(&root[..8]),
        low_limb(&root[8..16]),
    ];
    words
        .chain(root)
        .chain(message.chunks(8).map(low_limb))
        .collect()
}

/// The digits of a WOTS+C codeword as the guest dispatches on them, `group` at a time, each group's index in base
/// `base`, most significant first, in the exponent.
fn digit_hints(codeword: &[u8], group: usize, base: usize) -> Vec<F192> {
    let index = |digits: &[u8]| {
        digits
            .iter()
            .fold(0, |index, &d| index * base + usize::from(d))
    };
    codeword
        .chunks(group)
        .map(|digits| count(index(digits)))
        .collect()
}

/// A 20-byte value as a slot: two cells holding its bytes, zero past them. The guest reads a randomizer as one too.
fn value_slot(value: &[u8; N]) -> [F192; 2] {
    [pack_16_bytes(value), low_limb(&value[16..])]
}

/// Slots, in order: a key's chain starts (one `wots_chain` entry; a chain at the top digit's start is its end), or a
/// path's siblings from the leaf's level up.
fn value_slots(values: &[[u8; N]]) -> Vec<F192> {
    values.iter().flat_map(value_slot).collect()
}

/// `BE32(v)` where an address's `w3` sits in its cell 2: its first two bytes at bits 48 to 64, its last two at 64 to
/// 80.
fn index_word(v: u64) -> F192 {
    let b = (v as u32).to_be_bytes().map(u64::from);
    F192::new(b[0] << 48 | b[1] << 56, b[2] | b[3] << 8, 0)
}

/// `BE32(v)` where a hash's cell 1 holds a tree's last four bytes: bits 8 to 40 of its high limb, as a low limb.
fn tree_word(v: u64) -> F192 {
    let b = (v as u32).to_be_bytes().map(u64::from);
    F192::new(b[0] << 8 | b[1] << 16 | b[2] << 24 | b[3] << 32, 0, 0)
}

/// A key's stream as the guest hints it, the padded input `P | ADRSc | values` 16 bytes a cell: its cells from
/// [`GRID0`] to the one before its last, the bytes the first two values take zero (block 0 reads them from slots); then
/// its edge: the last cell's low limb, and the bytes of its high limb before the padding.
fn key_stream(values: &[u8]) -> (Vec<F192>, [F192; 2]) {
    let mut input = [&[0; PREFIX_LEN][..], values].concat();
    let end = input.len();
    input[PREFIX_LEN..PREFIX_LEN + 2 * N].fill(0);
    input.resize(end.next_multiple_of(16), 0);
    let last = (end - 1) / 16;
    assert!(
        end - 16 * last > 8,
        "the last value ends in its cell's high limb"
    );
    let grid = (GRID0..last)
        .map(|k| pack_16_bytes(&input[16 * k..]))
        .collect();
    (
        grid,
        [
            low_limb(&input[16 * last..16 * last + 8]),
            low_limb(&input[16 * last + 8..end]),
        ],
    )
}

/// The hints, and whether the signature verifies: every layer's encoding a codeword, and
/// the top layer reaching `PK.root`.
pub fn hints(
    pk: &LeanSphincsPublicKey,
    sig: &LeanSphincsSignature,
    message: &lean_sphincs::Message,
) -> (SubHints, bool) {
    let (seed, r) = (pk_seed(pk), sig_randomizer(sig));
    let d = message_digest(r, seed, pk_root(pk), message);
    let (idx, leaves) = digest_fields(&d);
    let (l0, l1, top) = (idx % 32, (idx >> 5) % 32, idx >> 10);
    let junk = vec![
        low_limb(&d[27..31]),
        count(d[31].into()),
        count((d[21] & 63).into()),
        count((d[22] >> 1).into()),
        count((d[26] >> 5).into()),
    ];
    let mut index = vec![F192::new(l0, 0, 0), F192::new(l1, 0, 0)];
    let mut windows = vec![count(l0 as usize), count(l1 as usize)];
    for (lo, n) in SP_TOP_WINDOWS {
        let v = top & (((1 << n) - 1) << lo);
        let kp = (v as u32).to_be_bytes().map(u64::from);
        index.extend([
            tree_word(v << 5),
            tree_word(v),
            F192::new(kp[1] << 56, 0, 0),
            F192::new(kp[2] | kp[3] << 8, 0, 0),
        ]);
        windows.push(count((v >> lo) as usize));
    }
    let top_q = SP_TOP_WINDOWS[1..].iter().flat_map(|&(lo, n)| {
        let v = top & (((1 << n) - 1) << lo);
        (1..=lo).map(move |z| index_word(v >> z))
    });
    let half = 1 << (FORS_HEIGHT / 2);
    let key = OtsKey::of_index(0, idx);
    let roots = fors_roots(seed, &key, &leaves, sig_fors(sig));
    let (roots_grid, roots_edge) = key_stream(roots.as_flattened());
    let layers = sig_layers(sig);
    let mut streams = Vec::new();
    let (mut signed, mut valid) = (fors_pk(seed, &key, &roots), true);
    for (layer, layer_sig) in layers.iter().enumerate() {
        let key = OtsKey::of_index(layer, idx);
        let enc = encoding(seed, &key, &signed, layer_sig.counter());
        valid &= codeword(&enc).is_some();
        let x = digits(&enc);
        let ends = chain_ends(seed, &key, &x, layer_sig.wots());
        let path = sig_path(sig, layer);
        signed = tree_fold(seed, &key, wots_pk(seed, &key, &ends), path);
        streams.push((x, key_stream(ends.as_flattened()), path));
    }
    let edges = [roots_edge]
        .into_iter()
        .chain(streams.iter().map(|(_, (_, edge), _)| *edge))
        .flatten()
        .collect();
    let mut hints: SubHints = vec![
        ("sp_claim", claim_hint(pk, message)),
        ("sp_rand", value_slot(r).to_vec()),
        ("sp_junk", junk),
        ("sp_edges", edges),
        ("sp_index", index),
        ("sp_index_windows", windows),
        (
            "sp_fors_windows",
            leaves
                .iter()
                .flat_map(|&s| [count(s % half), count(s / half)])
                .collect(),
        ),
        ("sp_roots", roots_grid),
    ];
    for (&s, tree) in leaves.iter().zip(sig_fors(sig)) {
        let high = (s / half * half) as u64;
        hints.push(("sp_fors", value_slot(tree.secret()).to_vec()));
        hints.push(("sp_fors_sibs", value_slots(tree.path())));
        hints.push((
            "sp_fors_q",
            (0..=FORS_HEIGHT / 2)
                .map(|z| index_word(high >> z))
                .collect(),
        ));
    }
    for ((x, (grid, _), path), layer_sig) in streams.into_iter().zip(layers) {
        hints.push(("sp_sibs", value_slots(path)));
        let counter = layer_sig.counter().to_be_bytes().map(|b| count(b.into()));
        hints.push(("sp_ctr", counter.to_vec()));
        hints.push(("sp_stream", grid));
        hints.push(("sp_digits", digit_hints(&x, 1, CHAIN_LEN)));
        hints.push(("wots_chain", value_slots(layer_sig.wots())));
    }
    hints.push(("sp_top_q", top_q.collect()));
    (hints, valid && signed == *pk_root(pk))
}
