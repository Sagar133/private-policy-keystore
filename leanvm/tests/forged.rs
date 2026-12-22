//! Attacks on the program. Each test makes its own state tree, starts from a case the program accepts, and breaks one
//! thing. The program must refuse whatever the prover then claims. Trees here can hold nodes that no real state has.

use keystore_leanvm::Keystore;
use keystore_leanvm::case::{Bytes, Case, Fixed};
use keystore_leanvm::cells::{cell, count};
use keystore_leanvm::witness::Hints;
use primitives::field::F192;
use serde::Deserialize;
use serde_json::Value;
use std::sync::OnceLock;

type Word = [u8; 32];

fn keccak(parts: &[&[u8]]) -> Word {
    keccak256::hash(&parts.concat())
}

fn setup() -> &'static (Keystore, Case) {
    static ALL: OnceLock<(Keystore, Case)> = OnceLock::new();
    ALL.get_or_init(|| {
        let file: Value = serde_json::from_str(include_str!("../../vectors/leanvm.json")).unwrap();
        let vectors = file["vectors"].as_array().unwrap();
        let base = vectors
            .iter()
            .find(|v| v["name"] == "spend_after_rotation")
            .unwrap();
        (
            Keystore::new(Fixed::<20>::deserialize(&file["policyStore"]).unwrap().0),
            Case::deserialize(base).unwrap(),
        )
    })
}

fn string(b: &[u8]) -> Vec<u8> {
    match b {
        [x] if *x < 0x80 => vec![*x],
        _ if b.len() < 56 => [&[0x80 + b.len() as u8], b].concat(),
        _ => [&[0xb8, b.len() as u8], b].concat(),
    }
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let body = items.concat();
    match body.len() {
        n @ 0..56 => [&[0xc0 + n as u8], &body[..]].concat(),
        n @ 56..256 => [&[0xf8, n as u8], &body[..]].concat(),
        n => [&[0xf9, (n >> 8) as u8, n as u8], &body[..]].concat(),
    }
}

fn digits(path: &Word) -> Vec<u8> {
    path.iter().flat_map(|b| [b >> 4, b & 15]).collect()
}

/// A run of digits as a short node stores it.
fn packed(run: &[u8], leaf: bool) -> Vec<u8> {
    let odd = run.len() % 2 == 1;
    let mut d = vec![2 * u8::from(leaf) + u8::from(odd)];
    if !odd {
        d.push(0);
    }
    d.extend(run);
    d.chunks(2).map(|c| c[0] << 4 | c[1]).collect()
}

/// Changes a node before its parent hashes it. Nodes are numbered from the leaf, 0, to the root.
type Edit<'a> = &'a dyn Fn(usize, Vec<Vec<u8>>) -> Vec<u8>;
const HONEST: Edit = &|_, items| list(&items);

/// Which nodes lead to the leaf. Between them they have leaves and extensions with odd and even runs.
const SHAPES: [&[usize]; 5] = [&[], &[0], &[1], &[2], &[0, 3]];

/// A tree with one real leaf: for each number in `shape`, an extension of that many digits (none for 0), then a branch.
fn tree(path: &Word, value: &[u8], shape: &[usize], edit: Edit) -> (Word, Vec<Bytes>) {
    let d = digits(path);
    let mut at = d.len();
    let mut below = Vec::new();
    let mut nodes = Vec::new();
    let starts: Vec<usize> = shape
        .iter()
        .scan(0, |s, n| {
            let from = *s;
            *s += n + 1;
            Some(from)
        })
        .collect();
    let depth: usize = shape.iter().map(|n| n + 1).sum();
    let mut add = |items: Vec<Vec<u8>>, below: &mut Vec<u8>| {
        let node = edit(nodes.len(), items);
        *below = keccak(&[&node]).to_vec();
        nodes.push(Bytes(node));
    };
    add(
        vec![string(&packed(&d[depth..at], true)), string(value)],
        &mut below,
    );
    for (from, n) in starts.iter().zip(shape).rev() {
        at = from + n;
        let mut items = vec![vec![0x80]; 17];
        items[usize::from(d[at])] = string(&below);
        items[usize::from(d[at] ^ 1)] = string(&[7; 32]);
        add(items, &mut below);
        if *n > 0 {
            add(
                vec![string(&packed(&d[*from..at], false)), string(&below)],
                &mut below,
            );
        }
    }
    nodes.reverse();
    (below.try_into().unwrap(), nodes)
}

fn account(storage_root: &Word) -> Vec<Vec<u8>> {
    vec![
        string(&[1]),
        string(&[]),
        string(storage_root),
        string(&[9; 32]),
    ]
}

fn slot_path(key: &Word) -> Word {
    keccak(&[&keccak(&[key, &[0; 32]])])
}

fn store_path() -> Word {
    keccak(&[&setup().0.store])
}

/// Points a case at a policy key and what the store is said to hold for it.
fn claim(c: &mut Case, key: Word, policy_hash: Word) {
    c.witness.policy_key = Fixed(key);
    c.witness.policy_hash = Fixed(policy_hash);
    c.public_inputs.sender_policy_hash = Some(Fixed(keccak(&[&c.witness.salt.0, &key])));
}

fn commitment(c: &Case) -> Word {
    keccak(&[&c.witness.secret.0, &keccak(&[&c.witness.policy.0])])
}

fn put(c: &mut Case, account_value: &[u8], storage: Vec<Bytes>) {
    let (root, nodes) = tree(&store_path(), account_value, &[0], HONEST);
    c.public_inputs.root = Fixed(root);
    c.witness.account_proof = nodes;
    c.witness.storage_proof = storage;
}

/// The policy is stored under some key, in a tree of this shape.
fn stored(shape: &[usize], edit: Edit) -> Case {
    let mut c = setup().1.clone();
    let (key, value) = ([5; 32], commitment(&c));
    claim(&mut c, key, value);
    let (root, nodes) = tree(&slot_path(&key), &string(&value), shape, edit);
    put(&mut c, &list(&account(&root)), nodes);
    c
}

/// A replaced default policy: the store holds something else for its key, and the case claims it was never set. The secret
/// is chosen so that `wanted` holds of the entry's path.
fn replaced(shape: &[usize], wanted: impl Fn(&Word) -> bool) -> Case {
    let mut c = setup().1.clone();
    let key = (0u64..).find_map(|i| {
        c.witness.secret = Fixed(keccak(&[&i.to_le_bytes()]));
        Some(commitment(&c)).filter(|key| wanted(&slot_path(key)))
    });
    let key = key.unwrap();
    claim(&mut c, key, [0; 32]);
    let (root, nodes) = tree(&slot_path(&key), &string(&[3; 32]), shape, HONEST);
    put(&mut c, &list(&account(&root)), nodes);
    c
}

fn accepts(c: &Case, what: &str) {
    let got = setup().0.check(c);
    assert!(got.is_ok(), "refused a good case: {what}: {got:?}");
}

/// Refused with the hints as built and changed by `lie`. The case must reach the program.
fn refuses_with(c: &Case, what: &str, lie: impl Fn(&mut Hints)) {
    let mut h = setup()
        .0
        .hints(c)
        .unwrap_or_else(|e| panic!("{what}: never reached the program: {e}"));
    lie(&mut h);
    assert!(
        setup().0.check_hints(&c.public_inputs, &h).is_err(),
        "accepted: {what}"
    );
}

fn set(h: &mut Hints, stream: &str, i: usize, to: Vec<F192>) {
    match h.entry_mut(stream, i) {
        Some(e) => *e = to,
        None => h.push(stream, to),
    }
}

/// Refused, and refused too under every claim about what the storage tree's last node is.
fn refuses(c: &Case, what: &str) {
    refuses_with(c, what, |_| ());
    let last = c.witness.account_proof.len() + c.witness.storage_proof.len() - 1;
    for kind in [F192::ZERO, F192::ONE] {
        for same in [F192::ZERO, F192::ONE] {
            refuses_with(c, what, |h| {
                set(h, "node_kind", last, vec![kind]);
                let short =
                    h.0.iter()
                        .find(|(n, _)| n == "node_match")
                        .map_or(0, |(_, e)| e.len());
                set(h, "node_match", short.saturating_sub(1), vec![same]);
                h.push("node_differs", vec![count(1), F192::ONE]);
            });
        }
    }
}

/// Runs independent attempts side by side.
fn each<T: Sync>(all: &[T], f: impl Fn(&T) + Sync) {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().div_ceil(2));
    std::thread::scope(|s| {
        for part in all.chunks(all.len().div_ceil(threads)) {
            s.spawn(|| part.iter().for_each(&f));
        }
    });
}

fn flipped(w: Word, at: usize) -> Word {
    let mut w = w;
    w[at] ^= 1;
    w
}

#[test]
fn good_trees_are_accepted() {
    for shape in SHAPES {
        accepts(&stored(shape, HONEST), &format!("{shape:?}"));
        // The same trees, where the leaf is for a key that differs in one digit, so that this one is absent.
        for at in [63, 40, 9, 8] {
            let mut c = replaced(shape, |_| true);
            let mut near = slot_path(&c.witness.policy_key.0);
            near[at / 2] ^= if at % 2 == 0 { 0x10 } else { 1 };
            let (root, nodes) = tree(&near, &string(&[3; 32]), shape, HONEST);
            put(&mut c, &list(&account(&root)), nodes);
            accepts(&c, &format!("{shape:?}, absent at digit {at}"));
        }
    }
}

/// Each word is two cells. A change in either half alone is noticed.
#[test]
fn each_half_of_each_word_counts() {
    let good = stored(&[1], HONEST);
    for at in [0, 31] {
        let mut c = good.clone();
        c.public_inputs.root = Fixed(flipped(c.public_inputs.root.0, at));
        refuses(&c, "root");
        let mut c = good.clone();
        c.public_inputs.sender_policy_hash = c
            .public_inputs
            .sender_policy_hash
            .map(|w| Fixed(flipped(w.0, at)));
        refuses(&c, "sender_policy_hash");
        // The store holds a value that is only half right.
        let mut c = good.clone();
        let near = flipped(c.witness.policy_hash.0, at);
        let (root, nodes) = tree(&slot_path(&[5; 32]), &string(&near), &[1], HONEST);
        put(&mut c, &list(&account(&root)), nodes);
        refuses(&c, "stored value");

        // The escape hatch: the public pair, and a stored commitment that is only half this policy's.
        let mut open = good.clone();
        (open.witness.account_proof, open.witness.storage_proof) = (vec![], vec![]);
        let (key, hash) = (open.witness.policy_key.0, open.witness.policy_hash.0);
        (
            open.public_inputs.policy_key_public,
            open.public_inputs.policy_hash_public,
        ) = (Some(Fixed(key)), Some(Fixed(hash)));
        accepts(&open, "hatch");
        let mut c = open.clone();
        c.public_inputs.policy_key_public = Some(Fixed(flipped(key, at)));
        refuses_with(&c, "policy_key_public", |_| ());
        let mut c = open.clone();
        c.public_inputs.policy_hash_public = Some(Fixed(flipped(hash, at)));
        refuses_with(&c, "policy_hash_public", |_| ());
        c.witness.policy_hash = Fixed(flipped(hash, at));
        refuses_with(&c, "policy_hash of another policy", |_| ());
        // Claiming "never set" while a value is stored, by lying about `unset`.
        let mut c = open.clone();
        let default = commitment(&c);
        let mut half = [0; 32];
        half[at] = 1;
        claim(&mut c, default, half);
        c.public_inputs.policy_key_public = Some(Fixed(default));
        c.public_inputs.policy_hash_public = Some(Fixed(half));
        refuses_with(&c, "half a policy_hash", |_| ());
        for z in [F192::ZERO, F192::ONE] {
            refuses_with(&c, "unset", |h| set(h, "unset", 0, vec![F192::ONE, z, z]));
        }
    }
}

/// The path must be the one the store's address or the policy key gives, in both halves.
#[test]
fn another_path_is_refused() {
    let good = stored(&[1], HONEST);
    for at in [0, 31] {
        let hint = |path: Word| path.iter().map(|&b| count(b.into())).collect::<Vec<_>>();
        let near = flipped(slot_path(&[5; 32]), at);
        let mut c = good.clone();
        let (root, nodes) = tree(&near, &string(&c.witness.policy_hash.0), &[1], HONEST);
        put(&mut c, &list(&account(&root)), nodes);
        refuses(&c, "entry of another key");
        refuses_with(&c, "entry of another key, claimed path", |h| {
            set(h, "path", 1, hint(near));
            h.0.retain(|(n, _)| n != "node_match" && n != "node_differs");
            for _ in 0..4 {
                h.push("node_match", vec![F192::ONE]);
            }
        });
    }
}

/// Every digit of every short node is compared, and a claimed difference must be one.
#[test]
fn every_digit_counts() {
    for shape in SHAPES {
        let depth: usize = shape.iter().map(|n| n + 1).sum();
        for at in 0..64 {
            let mut c = stored(shape, HONEST);
            let mut near = slot_path(&[5; 32]);
            near[at / 2] ^= if at % 2 == 0 { 0x20 } else { 2 };
            let (root, nodes) = tree(&near, &string(&c.witness.policy_hash.0), shape, HONEST);
            put(&mut c, &list(&account(&root)), nodes);
            // In a branch, the wrong digit leads nowhere and the rest of the proof is unused, which the host refuses.
            if setup().0.hints(&c).is_ok() {
                refuses(&c, &format!("{shape:?}: digit {at} differs"));
            } else {
                assert!(at < depth, "{shape:?}: digit {at}");
            }
        }
        let c = replaced(shape, |_| true);
        let kinds = &setup()
            .0
            .hints(&c)
            .unwrap()
            .0
            .iter()
            .find(|(n, _)| n == "node_kind")
            .unwrap()
            .1
            .clone();
        let shorts: Vec<usize> = (0..kinds.len())
            .filter(|&i| kinds[i][0] == F192::ZERO)
            .collect();
        let accounts = c.witness.account_proof.len();
        let lies: Vec<_> = (0..shorts.len())
            .flat_map(|i| (0..36).flat_map(move |j| [(i, j, 1), (i, j, 2)]))
            .collect();
        each(&lies, |&(i, j, half)| {
            refuses_with(
                &c,
                &format!("{shape:?}: short node {i} differs at {j}.{half}"),
                |h| {
                    set(h, "node_match", i, vec![F192::ZERO]);
                    h.push("node_differs", vec![count(j), F192::new(half, 0, 0)]);
                    // The walk would end at this node.
                    let node = shorts[i];
                    let (walk, nodes) = if node < accounts {
                        (0, node + 1)
                    } else {
                        (1, node - accounts + 1)
                    };
                    set(h, "walk_nodes", walk, vec![count(nodes)]);
                },
            );
        });
    }
}

/// The byte table holds small powers of the generator further on, so a byte like 1 has other places in it. Written so, it
/// would have the same hash and other digits.
#[test]
fn a_byte_has_one_form() {
    let tail = |p: &Word| {
        p[2..]
            .iter()
            .position(|b| [1, 2, 4, 8].contains(b))
            .map(|i| i + 2)
    };
    let c = replaced(&[1], |p| tail(p).is_some());
    let at = tail(&slot_path(&c.witness.policy_key.0)).unwrap();
    let value = slot_path(&c.witness.policy_key.0)[at];
    let forms: Vec<usize> = (256..1600).collect();
    let last = c.witness.account_proof.len() + c.witness.storage_proof.len() - 1;
    let leaf = &c.witness.storage_proof.last().unwrap().0;
    let place = (0..leaf.len())
        .find(|&i| leaf[i..].starts_with(&slot_path(&c.witness.policy_key.0)[at..]))
        .unwrap();
    assert_eq!(leaf[place], value);
    each(&forms, |&form| {
        for half in 1..3u64 {
            // In the leaf, and in the path. The leaf holds the path from its second byte on, one digit byte before it.
            for in_leaf in [true, false] {
                refuses_with(&c, &format!("byte {value} as {form}"), |h| {
                    if in_leaf {
                        h.entry_mut("node", last).unwrap()[place] = count(form);
                    } else {
                        h.entry_mut("path", 1).unwrap()[at] = count(form);
                    }
                    let shorts = h.0.iter().find(|(n, _)| n == "node_match").unwrap().1.len();
                    set(h, "node_match", shorts - 1, vec![F192::ZERO]);
                    h.push("node_differs", vec![count(at), F192::new(half, 0, 0)]);
                });
            }
        }
    });
}

/// Leaves, extensions and branches that a real tree cannot hold.
#[test]
fn malformed_nodes_are_refused() {
    let value = string(&commitment(&setup().1));
    for shape in SHAPES {
        let leaf = |what: &str, make: &dyn Fn(Vec<Vec<u8>>) -> Vec<u8>| {
            let c = stored(shape, &|i, items| {
                if i == 0 { make(items) } else { list(&items) }
            });
            refuses(&c, &format!("{shape:?}: leaf: {what}"));
        };
        leaf("a third item", &|mut n| {
            n.push(vec![1]);
            list(&n)
        });
        leaf("a missing item", &|n| list(&n[..1]));
        for extra in [
            1, 2, 27, 28, 29, 60, 61, 62, 63, 64, 65, 66, 67, 68, 134, 135, 136, 137,
        ] {
            leaf("bytes after the list", &|n| {
                [list(&n), vec![0; extra]].concat()
            });
            leaf("ones after the list", &|n| {
                [list(&n), vec![1; extra]].concat()
            });
        }
        for wrong in [1u8, 2, 255, 254] {
            leaf("a wrong list length", &|n| {
                let mut b = list(&n);
                b[1] = b[1].wrapping_add(wrong);
                b
            });
        }
        for other in 0..16u8 {
            // The leaf's own first digit, its flag, set to each other value, and the unused digit of an even run.
            let edit = |mask: u8, to: u8| {
                move |n: Vec<Vec<u8>>| {
                    let mut n = n;
                    n[0][1] = n[0][1] & !mask | to;
                    list(&n)
                }
            };
            let odd = shape.iter().map(|n| n + 1).sum::<usize>() % 2 == 1;
            if other != 2 + u8::from(odd) {
                leaf("another flag", &edit(0xf0, other << 4));
            }
            if !odd && other != 0 {
                leaf("an unused digit that is not zero", &edit(0x0f, other));
            }
        }
        leaf("a run that is a byte short", &|mut n| {
            n[0].pop();
            n[0][0] -= 1;
            list(&n)
        });
        leaf("a run that is a byte long", &|mut n| {
            n[0].push(0);
            n[0][0] += 1;
            list(&n)
        });
        leaf("a value that is a list", &|mut n| {
            n[1] = list(std::slice::from_ref(&value));
            list(&n)
        });
        leaf("a stored list", &|mut n| {
            n[1][1] = 0xe0;
            list(&n)
        });
        leaf("a value with no inner string", &|mut n| {
            n[1] = value.clone();
            list(&n)
        });
        leaf("a value with bytes after it", &|mut n| {
            n[1] = string(&[&value[..], &[0]].concat());
            list(&n)
        });
        leaf("a word of 33 bytes", &|mut n| {
            n[1] = string(&string(&[&[0], &value[1..]].concat()));
            list(&n)
        });
        leaf("a value in the long form", &|mut n| {
            n[1] = [&[0xb8, 33], &value[..]].concat();
            list(&n)
        });
        if shape.is_empty() {
            continue;
        }
        let branch = |what: &str, make: &dyn Fn(Vec<Vec<u8>>, usize) -> Vec<u8>| {
            let at = usize::from(
                digits(&slot_path(&[5; 32]))[shape.iter().map(|n| n + 1).sum::<usize>() - 1],
            );
            let c = stored(shape, &|i, items| {
                if i == 1 {
                    make(items, at)
                } else {
                    list(&items)
                }
            });
            // The host may stop at a branch it cannot read. Then say that the walk goes on.
            let keystore = &setup().0;
            if keystore.hints(&c).is_ok() {
                refuses(&c, &format!("{shape:?}: branch: {what}"));
                return;
            }
            let mut h = keystore.hints(&stored(shape, HONEST)).unwrap();
            let honest = stored(shape, HONEST);
            for (i, node) in c
                .witness
                .account_proof
                .iter()
                .chain(&c.witness.storage_proof)
                .enumerate()
            {
                let old = honest
                    .witness
                    .account_proof
                    .iter()
                    .chain(&honest.witness.storage_proof)
                    .nth(i)
                    .unwrap();
                if old != node {
                    let blocks = node.0.len() / keccak256::RATE + 1;
                    let mut b = node.0.clone();
                    b.push(1);
                    b.resize(544, 0);
                    b[blocks * keccak256::RATE - 1] |= 0x80;
                    set(
                        &mut h,
                        "node",
                        i,
                        b.iter().map(|&b| count(b.into())).collect(),
                    );
                    set(&mut h, "node_blocks", i, vec![count(blocks)]);
                }
            }
            let w = keystore.hints(&honest).unwrap();
            let words = |c: &Case| {
                [
                    c.public_inputs.sender_commitment,
                    c.public_inputs.sighash,
                    c.public_inputs.root,
                    c.public_inputs.sender_policy_hash.unwrap(),
                ]
                .iter()
                .flat_map(|w| keystore_leanvm::cells::halves(&w.0))
                .collect::<Vec<_>>()
            };
            assert_eq!(w.0[0].1[0][..8], words(&honest)[..]);
            h.entry_mut("statement", 0).unwrap()[..8].copy_from_slice(&words(&c));
            assert!(
                keystore.check_hints(&c.public_inputs, &h).is_err(),
                "accepted: {shape:?}: branch: {what}"
            );
        };
        branch("an eighteenth item", &|mut n, _| {
            n.push(vec![0x80]);
            list(&n)
        });
        branch("a missing item", &|n, _| list(&n[..16]));
        branch("bytes after the list", &|n, _| {
            [list(&n), vec![1; 3]].concat()
        });
        branch("a child with a byte after its hash", &|mut n, at| {
            n[at][0] += 1;
            n[at].push(0);
            list(&n)
        });
        branch("a child that is a list", &|mut n, at| {
            n[at][0] = 0xe0;
            list(&n)
        });
        branch("a child that is short", &|mut n, at| {
            n[at][0] -= 1;
            list(&n)
        });
        if shape == [1] || shape == [2] {
            let top = 2;
            for (what, run) in [
                ("an empty extension", vec![0x00]),
                ("an unused digit", vec![0x01]),
            ] {
                let c = stored(shape, &|i, mut n| {
                    if i == top {
                        n[0] = string(&run);
                    }
                    list(&n)
                });
                if setup().0.hints(&c).is_ok() {
                    refuses(&c, what);
                }
            }
        }
    }
}

#[test]
fn malformed_accounts_are_refused() {
    let good = stored(&[1], HONEST);
    let root = {
        let a = &good.witness.account_proof.last().unwrap().0;
        a[a.len() - 65..][..32].try_into().unwrap()
    };
    let fields = account(&root);
    let try_with = |what: &str, value: Vec<u8>| {
        let mut c = good.clone();
        put(&mut c, &value, good.witness.storage_proof.clone());
        match setup().0.hints(&c) {
            Ok(h) => assert!(
                setup().0.check_hints(&c.public_inputs, &h).is_err(),
                "accepted: {what}"
            ),
            Err(e) => panic!("{what}: never reached the program: {e}"),
        }
    };
    let mut c = good.clone();
    put(&mut c, &list(&fields), good.witness.storage_proof.clone());
    accepts(&c, "the account as it is");
    let with = |i: usize, v: Vec<u8>| {
        let mut f = fields.clone();
        f[i] = v;
        f
    };
    try_with("three fields", list(&fields[1..]));
    try_with(
        "five fields",
        list(&[vec![vec![1]], fields.clone()].concat()),
    );
    try_with(
        "a storage root of another length",
        list(&with(2, [&[0xa1], &fields[2][1..]].concat())),
    );
    try_with(
        "a storage root that is a list",
        list(&with(2, [&[0xe0], &fields[2][1..]].concat())),
    );
    try_with(
        "a code hash that is a list",
        list(&with(3, [&[0xe0], &fields[3][1..]].concat())),
    );
    try_with(
        "a code hash of another length",
        list(&with(3, [&[0x9f], &fields[3][1..]].concat())),
    );
    let mut short = list(&fields);
    short[1] -= 1;
    try_with("a list that ends early", short);
    let mut other = list(&fields);
    other[0] = 0xb8;
    try_with("a string in place of the list", other);

    // A storage root that is only half the empty tree's.
    let empty = keccak(&[&[0x80]]);
    for at in [0, 31] {
        let mut c = replaced(&[], |_| true);
        put(&mut c, &list(&account(&flipped(empty, at))), vec![]);
        refuses_with(&c, "half an empty tree", |_| ());
        refuses_with(&c, "half an empty tree, called empty", |h| {
            set(h, "storage_empty", 0, vec![F192::ONE])
        });
        put(&mut c, &list(&account(&empty)), vec![]);
        accepts(&c, "an empty tree");
    }
}

/// A policy with a zero threshold approves nothing, not everything.
#[test]
fn a_zero_threshold_is_refused() {
    let mut c = stored(&[0], HONEST);
    c.witness.policy.0[16] = 0;
    for signature in [vec![], c.witness.signature.0.clone()] {
        c.witness.signature = Bytes(signature);
        let value = commitment(&c);
        claim(&mut c, [5; 32], value);
        let (root, nodes) = tree(&slot_path(&[5; 32]), &string(&value), &[0], HONEST);
        put(&mut c, &list(&account(&root)), nodes);
        refuses(&c, "threshold of zero");
    }
}

/// Only the policy's own signers are hashed, but the program reads sixteen. A key past the end is the prover's own.
#[test]
fn a_signer_past_the_end_is_refused() {
    let mut c = stored(&[0], HONEST);
    let signers = usize::from(c.witness.policy.0[18]);
    let size = keystore_leanvm::policy::SIGNATURE_LEN;
    let own = |c: &Case, i: usize| c.witness.policy.0[32 + 48 * i..][..48].to_vec();
    // The real policy leaves out the last signer. The signature uses them all the same.
    let last = c.witness.signature.0.chunks(size).last().unwrap()[0] as usize;
    let order: Vec<usize> = (0..signers).filter(|i| *i != last).chain([last]).collect();
    let mut wide = c.witness.policy.0[..32].to_vec();
    for i in &order {
        wide.extend(own(&c, *i));
    }
    let mut signature = c.witness.signature.0.clone();
    for s in signature.chunks_mut(size) {
        s[0] = order.iter().position(|i| *i == usize::from(s[0])).unwrap() as u8;
    }
    let mut real = wide[..wide.len() - 48].to_vec();
    real[18] -= 1;

    let value = keccak(&[&c.witness.secret.0, &keccak(&[&real])]);
    claim(&mut c, [5; 32], value);
    let (root, nodes) = tree(&slot_path(&[5; 32]), &string(&value), &[0], HONEST);
    put(&mut c, &list(&account(&root)), nodes);
    c.witness.policy = Bytes(wide);
    c.witness.signature = Bytes(signature);
    refuses_with(&c, "a wider policy than the one committed to", |_| ());
    refuses_with(&c, "a signer past the end", |h| {
        h.entry_mut("policy_counts", 0).unwrap()[2] = count(signers - 1)
    });
}

/// A signer entry must carry its tag. Otherwise its last cell would be free.
#[test]
fn a_signer_without_its_tag_is_refused() {
    let mut c = stored(&[0], HONEST);
    c.witness.policy.0[32 + 47] ^= 1;
    let value = commitment(&c);
    claim(&mut c, [5; 32], value);
    let (root, nodes) = tree(&slot_path(&[5; 32]), &string(&value), &[0], HONEST);
    put(&mut c, &list(&account(&root)), nodes);
    refuses(&c, "a changed tag");
    refuses_with(&c, "a changed tag, hidden from the signature check", |h| {
        let e = h.entry_mut("policy_signer", 0).unwrap();
        e[2] = e[2]
            + cell(&{
                let mut b = [0; 16];
                b[15] = 1;
                b
            });
    });
}
