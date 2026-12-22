//! Turns a case into what the program reads. This side is not trusted: if it is wrong, the program must refuse. So for
//! a bad case it does the best it can and leaves the refusal to the program. It gives up only when the case does not
//! have the shape of an input at all, or carries proof nodes that nothing reads.

use crate::case::{Bytes, Case, PublicInputs};
use crate::cells::{cell, count, halves};
use crate::guest::{EMPTY_TRIE, MAX_SIGNERS, STATEMENT_TAG};
use crate::policy::{self, Policy};
use primitives::field::F192;

const NODE_BYTES: usize = 544;
const BLOCK: usize = keccak256::RATE;

/// The program's hint streams: a name and its entries, in the order they are read.
#[derive(Default)]
pub struct Hints(pub Vec<(String, Vec<Vec<F192>>)>);

impl Hints {
    pub fn push(&mut self, name: &str, entry: Vec<F192>) {
        match self.0.iter_mut().find(|(n, _)| n == name) {
            Some((_, entries)) => entries.push(entry),
            None => self.0.push((name.into(), vec![entry])),
        }
    }

    /// Entry `i` of a stream, for a test to change.
    pub fn entry_mut(&mut self, name: &str, i: usize) -> Option<&mut Vec<F192>> {
        self.0.iter_mut().find(|(n, _)| n == name)?.1.get_mut(i)
    }
}

fn flag(b: bool) -> F192 {
    if b { F192::ONE } else { F192::ZERO }
}

/// The 224 bytes the statement hashes: a tag, two flag bytes, then the six words, zero where NULL.
fn statement_words(p: &PublicInputs) -> [[u8; 32]; 6] {
    let or_zero = |w: Option<crate::case::Word>| w.map_or([0; 32], |w| w.0);
    [
        p.sender_commitment.0,
        p.sighash.0,
        p.root.0,
        or_zero(p.sender_policy_hash),
        or_zero(p.policy_key_public),
        or_zero(p.policy_hash_public),
    ]
}

/// The hash a proof is for. `None` for inputs that have no statement: a public key without a public hash, or the reverse.
pub fn statement(p: &PublicInputs) -> Option<[u8; 32]> {
    let key = p.policy_key_public.is_some();
    if key != p.policy_hash_public.is_some() {
        return None;
    }
    let mut flags = [0; 16];
    flags[0] = p.sender_policy_hash.is_none().into();
    flags[1] = key.into();
    Some(keccak256::hash(
        &[
            &STATEMENT_TAG[..],
            &flags,
            statement_words(p).as_flattened(),
        ]
        .concat(),
    ))
}

pub fn build(store: &[u8; 20], case: &Case) -> Result<Hints, String> {
    let (p, w) = (&case.public_inputs, &case.witness);
    let mut h = Hints::default();
    let cells = |words: &[[u8; 32]]| words.iter().flat_map(halves).collect::<Vec<_>>();
    let is_update = p.sender_policy_hash.is_none();
    h.push("statement", cells(&statement_words(p)));
    h.push(
        "flags",
        vec![flag(is_update), flag(p.policy_key_public.is_some())],
    );
    h.push(
        "private",
        cells(&[w.policy_key.0, w.secret.0, w.salt.0, w.policy_hash.0]),
    );
    let [lo, hi] = halves(&w.policy_hash.0);
    h.push(
        "unset",
        match (lo == F192::ZERO, hi == F192::ZERO) {
            (true, true) => vec![F192::ONE, F192::ZERO, F192::ZERO],
            (true, false) => vec![F192::ZERO, F192::ZERO, hi.inv()],
            _ => vec![F192::ZERO, lo.inv(), F192::ZERO],
        },
    );

    let policy = Policy::parse(&w.policy.0)?;
    let signed = policy::signatures(&w.signature.0)?;
    h.push(
        "policy_counts",
        [
            policy.spend.into(),
            policy.update.into(),
            policy.signers.len(),
            signed.len(),
        ]
        .map(count)
        .to_vec(),
    );
    for i in 0..MAX_SIGNERS {
        let entry = policy.signers.get(i).copied().unwrap_or([0; 48]);
        h.push(
            "policy_signer",
            entry
                .chunks(16)
                .map(|c| cell(c.try_into().unwrap()))
                .collect(),
        );
    }
    let message = policy::message(&p.sighash.0, is_update);
    let mut after = 0;
    for (i, signature) in &signed {
        if *i >= policy.signers.len() {
            return Err("a signature names a signer the policy does not have".into());
        }
        // Out of order, this is a negative power, which the program's range check refuses.
        h.push("signer_gap", vec![count(*i) * count(after).inv()]);
        after = i + 1;
        for (name, entry) in crate::sphincs::hints(&policy.key(*i), signature, &message).0 {
            h.push(name, entry);
        }
    }

    if p.policy_key_public.is_none() {
        branch(&mut h, store, case)?;
    } else if !w.account_proof.is_empty() || !w.storage_proof.is_empty() {
        return Err("a branch is given but the policy key is public".into());
    }
    Ok(h)
}

fn digits(path: &[u8; 32]) -> Vec<u8> {
    path.iter().flat_map(|b| [b >> 4, b & 15]).collect()
}

fn branch(h: &mut Hints, store: &[u8; 20], case: &Case) -> Result<(), String> {
    let w = &case.witness;
    let path = keccak256::hash(store);
    h.push("path", path.iter().map(|&b| count(b.into())).collect());
    let account = walk(h, &w.account_proof, &digits(&path))?;
    // The storage root sits 66 bytes before an account's end.
    let root = account
        .as_deref()
        .and_then(|a| a.get(a.len().checked_sub(65)?..)?.get(..32));
    let empty = root == Some(&EMPTY_TRIE[..]);
    h.push("storage_empty", vec![flag(empty)]);
    if empty {
        return if w.storage_proof.is_empty() {
            Ok(())
        } else {
            Err("unused storage proof nodes".into())
        };
    }
    let slot = keccak256::hash(&[w.policy_key.0, [0; 32]].concat());
    let path = keccak256::hash(&slot);
    h.push("path", path.iter().map(|&b| count(b.into())).collect());
    walk(h, &w.storage_proof, &digits(&path)).map(|_| ())
}

/// One RLP item: its whole length and its content, for the short forms and the one-byte long string.
fn item(b: &[u8]) -> Option<(usize, &[u8])> {
    let first = usize::from(*b.first()?);
    let (at, len) = match first {
        0..=0x7f => (0, 1),
        0x80..=0xb7 => (1, first - 0x80),
        0xb8 => (2, usize::from(*b.get(1)?)),
        0xc0..=0xf7 => (1, first - 0xc0),
        _ => return None,
    };
    Some((at + len, b.get(at..at + len)?))
}

fn items(node: &[u8]) -> Option<Vec<(usize, &[u8])>> {
    let mut at = match *node.first()? {
        0xc0..=0xf7 => 1,
        0xf8 => 2,
        0xf9 => 3,
        _ => return None,
    };
    let mut out = Vec::new();
    while at < node.len() {
        let (len, content) = item(&node[at..])?;
        out.push((at, content));
        at += len;
    }
    Some(out)
}

/// Hints the nodes from the root towards `path`. Returns the value found, if one is.
fn walk(h: &mut Hints, proof: &[Bytes], path: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut pos = 0;
    let mut used = 0;
    let mut found = None;
    for Bytes(node) in proof {
        if node.len() >= NODE_BYTES {
            return Err("a proof node is longer than a trie node can be".into());
        }
        used += 1;
        let blocks = node.len() / BLOCK + 1;
        let mut bytes = node.clone();
        bytes.push(1);
        bytes.resize(NODE_BYTES, 0);
        bytes[blocks * BLOCK - 1] |= 0x80;
        h.push("node", bytes.iter().map(|&b| count(b.into())).collect());
        h.push("node_blocks", vec![count(blocks)]);
        let parts = items(node).unwrap_or_default();
        h.push("node_kind", vec![flag(parts.len() == 17)]);
        if parts.len() == 17 {
            let Some(&next) = path.get(pos) else { break };
            pos += 1;
            if parts[usize::from(next)].1.len() != 32 {
                break;
            }
            continue;
        }
        // A leaf or an extension. Without two items there is nothing to follow and the program will refuse.
        let (own, rest) = match parts.as_slice() {
            [(_, own), (_, rest)] if !own.is_empty() => (*own, *rest),
            _ => {
                h.push("node_match", vec![F192::ONE]);
                break;
            }
        };
        let odd = usize::from(own[0] >> 4 & 1);
        let run: Vec<u8> = own
            .iter()
            .flat_map(|b| [b >> 4, b & 15])
            .skip(2 - odd)
            .collect();
        let differs = run
            .iter()
            .zip(&path[pos.min(path.len())..])
            .position(|(a, b)| a != b);
        h.push("node_match", vec![flag(differs.is_none())]);
        if let Some(t) = differs {
            let place = if odd == 1 && t == 0 {
                (0, 2)
            } else {
                (1 + (t - odd) / 2, 1 + (t - odd) % 2)
            };
            h.push(
                "node_differs",
                vec![count(place.0), F192::new(place.1 as u64, 0, 0)],
            );
            break;
        }
        if own[0] >> 5 & 1 == 1 {
            found = Some(rest.to_vec());
            break;
        }
        pos += run.len();
    }
    h.push("walk_nodes", vec![count(used)]);
    if used < proof.len() {
        Err("unused proof nodes".into())
    } else {
        Ok(found)
    }
}
