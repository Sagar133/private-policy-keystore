//! Builds the leanVM program from guest/*.py.

use crate::cells::{cell, halves};
use isa::Program;
use lean_sphincs::internals as sp;
use primitives::field::F192;
use std::collections::BTreeMap;

const SPHINCS: &str = include_str!("../guest/sphincs.py");
const KEYSTORE: &str = include_str!("../guest/keystore.py");

/// The most signers a policy can have. Raising it only makes the program longer.
pub const MAX_SIGNERS: usize = 16;
pub const STATEMENT_TAG: &[u8; 16] = b"PPKS statement 1";
pub const POLICY_TAG: &[u8; 16] = b"PPKS sphincs k/n";
pub const MESSAGE_TAG: &[u8; 16] = b"PPKS message v1.";
pub const SIGNER_TAG: &[u8; 8] = b"PPKS-key";
pub const EMPTY_TRIE: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

fn literal(v: F192) -> String {
    // A literal spells the three 64-bit limbs, low first. Every constant here has a zero top limb.
    assert_eq!(v.c2, 0);
    (u128::from(v.c0) | u128::from(v.c1) << 64).to_string()
}

/// For each byte that can start an RLP item in a trie node: the item's length, where its content starts, and the
/// content's length. Zero, which no check accepts, for the rest.
fn rlp_tables() -> [String; 3] {
    let row = |n: usize| match n {
        0..=0x7f => (Some(1), Some(0), Some(1)),
        0x80 => (Some(1), None, None),
        0x81..=0xb7 => (Some(n - 0x7f), Some(1), Some(n - 0x80)),
        0xc0..=0xf7 => (Some(n - 0xbf), None, None),
        _ => (None, None, None),
    };
    let list = |pick: fn((Option<usize>, Option<usize>, Option<usize>)) -> Option<usize>| {
        let items = (0..256).map(|n| pick(row(n)).map_or("0".into(), |k| format!("GEN ** {k}")));
        format!("[{}]", items.collect::<Vec<_>>().join(", "))
    };
    [list(|r| r.0), list(|r| r.1), list(|r| r.2)]
}

fn placeholders(store: &[u8; 20]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut set = |name: &str, value: String| {
        map.insert(format!("{name}_PLACEHOLDER"), value);
    };
    let [item, shift, content] = rlp_tables();
    set("RLP_ITEM", item);
    set("RLP_SHIFT", shift);
    set("RLP_CONTENT", content);
    let (path, empty) = (halves(&keccak256::hash(store)), halves(&EMPTY_TRIE));
    let after = |values: usize| (sp::PREFIX_LEN + values * sp::N - 1) / 16;
    let of_type = |t: u8| F192::new(0, u64::from(t) << 40, 0);
    let frame0 = u64::from(u32::from_le_bytes(sp::FRAME[..4].try_into().unwrap())) << 32;
    for (name, value) in [
        ("STATEMENT_TAG", cell(STATEMENT_TAG)),
        ("POLICY_TAG", cell(POLICY_TAG)),
        ("MESSAGE_TAG", cell(MESSAGE_TAG)),
        (
            "SIGNER_TAG",
            F192::new(0, u64::from_le_bytes(*SIGNER_TAG), 0),
        ),
        ("STORE_PATH_0", path[0]),
        ("STORE_PATH_1", path[1]),
        ("EMPTY_TRIE_0", empty[0]),
        ("EMPTY_TRIE_1", empty[1]),
        ("Y_TOWER", F192::new(0, 1, 0)),
        ("SP_FRAME0", F192::new(frame0, 0, 0)),
        ("SP_FRAME", cell(sp::FRAME[4..].try_into().unwrap())),
        ("SP_PK_TYPE", of_type(sp::ADRS_WOTS_PK)),
        ("SP_TREE_TYPE", of_type(sp::ADRS_TREE)),
        ("SP_FORS_TYPE", of_type(sp::ADRS_FORS_TREE)),
        ("SP_ROOTS_TYPE", of_type(sp::ADRS_FORS_ROOTS)),
        ("SP_ENC_TYPE", of_type(sp::ADRS_ENCODING)),
    ] {
        set(name, literal(value));
    }
    for (name, value) in [
        ("MAX_SIGNERS", MAX_SIGNERS),
        ("KECCAK_STATE", isa::STATE_CELLS),
        ("GRID0", crate::sphincs::GRID0),
        ("CLAIM_HINT", 13),
        ("SP_TARGET_SUM", sp::TARGET_SUM),
        ("SP_V", sp::V),
        ("SP_CHAIN_STEPS", sp::CHAIN_LEN - 1),
        ("SP_FORS_TREES", sp::FORS_TREES),
        ("SP_FORS_HEIGHT", sp::FORS_HEIGHT),
        ("SP_LAST", after(sp::V)),
        (
            "SP_WOTS_BLOCKS",
            keccak256::permutations(sp::PREFIX_LEN + sp::V * sp::N),
        ),
        ("SP_ROOTS_LAST", after(sp::FORS_TREES)),
    ] {
        set(name, value.to_string());
    }
    map
}

/// The program for a store at `store`. The address is a constant of the program, as in the draft.
pub fn program(store: &[u8; 20]) -> Program {
    // One file for the compiler: both files' constants, then both files' functions.
    let split = |s: &'static str| {
        let at = [s.find("\n@inline"), s.find("\ndef ")]
            .into_iter()
            .flatten()
            .min()
            .expect("a function");
        s.split_at(at + 1)
    };
    let ((c1, f1), (c2, f2)) = (split(SPHINCS), split(KEYSTORE));
    let source = format!("from snark_lib import *\n{c1}\n{c2}\n{f1}\n\n{f2}");
    let parsed = zkdsl_compiler::parse_with_replacements(&source, &placeholders(store));
    let compiled = zkdsl_compiler::compile(
        &parsed.unwrap_or_else(|e| panic!("the guest does not parse: {e}")),
    );
    if let Ok(path) = std::env::var("KEYSTORE_DISASM") {
        let mut ranges = compiled.fn_ranges.clone().into_iter().collect::<Vec<_>>();
        ranges.sort_by_key(|(_, entry, _)| *entry);
        let mut text = String::new();
        for (name, entry, len) in ranges {
            text += &format!("# fn {entry}..{} {name}\n", entry + len);
        }
        std::fs::write(path, text + &zkdsl_compiler::disassemble(&compiled.prog))
            .expect("write the disassembly");
    }
    Program::from(compiled)
}
