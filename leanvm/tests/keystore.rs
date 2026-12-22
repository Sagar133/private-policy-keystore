use keystore_leanvm::case::{Case, Fixed};
use keystore_leanvm::cells::count;
use keystore_leanvm::witness::Hints;
use keystore_leanvm::{Keystore, Refusal, policy};
use primitives::field::F192;
use serde::Deserialize;
use serde_json::Value;
use std::sync::OnceLock;

fn vectors() -> &'static (Keystore, Vec<(Value, Case)>) {
    static ALL: OnceLock<(Keystore, Vec<(Value, Case)>)> = OnceLock::new();
    ALL.get_or_init(|| {
        let file: Value = serde_json::from_str(include_str!("../../vectors/leanvm.json")).unwrap();
        let cases = file["vectors"].as_array().unwrap().iter();
        let cases = cases
            .map(|v| (v.clone(), Case::deserialize(v).unwrap()))
            .collect();
        (
            Keystore::new(Fixed::<20>::deserialize(&file["policyStore"]).unwrap().0),
            cases,
        )
    })
}

fn case(name: &str) -> Case {
    vectors()
        .1
        .iter()
        .find(|(_, c)| c.name == name)
        .unwrap_or_else(|| panic!("no case {name}"))
        .1
        .clone()
}

/// Every case, and for a refusal, that the program is what refused unless the case has parts nothing reads.
#[test]
fn the_program_agrees_with_the_vectors() {
    let (keystore, cases) = vectors();
    assert_eq!(cases.len(), 32);
    for (v, c) in cases {
        let got = keystore.check(c);
        assert_eq!(got.is_ok(), v["expect"] == "accept", "{}: {got:?}", c.name);
        let spare = [
            "spend_unused_proof_node",
            "spend_empty_store_placeholder_node",
        ]
        .contains(&c.name.as_str());
        assert_eq!(
            matches!(got, Err(Refusal::Input(_))),
            spare,
            "{}: {got:?}",
            c.name
        );
    }
}

/// The signature check inside the program and leanVM's ordinary one say the same.
#[test]
fn the_policy_agrees_with_ordinary_code() {
    for (v, c) in &vectors().1 {
        let (p, w) = (&c.public_inputs, &c.witness);
        let ok = policy::approves(
            &w.policy.0,
            &p.sighash.0,
            p.sender_policy_hash.is_none(),
            &w.signature.0,
        );
        if v["expect"] == "accept" || v["expect"] == "PolicyRejected" {
            assert_eq!(ok, v["expect"] == "accept", "{}", c.name);
        }
    }
}

#[test]
fn a_proof_is_bound_to_every_public_input() {
    let keystore = &vectors().0;
    for name in [
        "spend_after_rotation",
        "hatch_default_policy",
        "update_first",
    ] {
        let c = case(name);
        let (proof, _) = keystore.prove(&c).unwrap();
        let p = &c.public_inputs;
        assert!(keystore.verify(p, &proof), "{name}");

        let flip = |w: Fixed<32>| Fixed(w.0.map(|b| b ^ 1));
        let changed = |edit: &dyn Fn(&mut keystore_leanvm::case::PublicInputs)| {
            let mut q = p.clone();
            edit(&mut q);
            q
        };
        for (what, q) in [
            (
                "sender_commitment",
                changed(&|q| q.sender_commitment = flip(q.sender_commitment)),
            ),
            ("sighash", changed(&|q| q.sighash = flip(q.sighash))),
            ("root", changed(&|q| q.root = flip(q.root))),
            (
                "sender_policy_hash",
                changed(&|q| {
                    q.sender_policy_hash = q.sender_policy_hash.map(flip).or(Some(Fixed([0; 32])))
                }),
            ),
            (
                "spend as update",
                changed(&|q| {
                    q.sender_policy_hash =
                        q.sender_policy_hash.map_or(Some(Fixed([1; 32])), |_| None)
                }),
            ),
            (
                "public pair",
                changed(&|q| {
                    let zero = q.policy_key_public.is_none().then_some(Fixed([0; 32]));
                    (q.policy_key_public, q.policy_hash_public) = (zero, zero);
                }),
            ),
        ] {
            assert!(
                !keystore.verify(&q, &proof),
                "{name}: accepted with another {what}"
            );
        }
        for at in [0, proof.len() / 3, proof.len() / 2, proof.len() - 1] {
            let mut bad = proof.clone();
            bad[at] ^= 1;
            assert!(
                !keystore.verify(p, &bad),
                "{name}: accepted with byte {at} changed"
            );
        }
        assert!(!keystore.verify(p, &proof[..proof.len() - 1]));
    }
}

/// A program for another store has other proofs.
#[test]
fn a_proof_is_bound_to_the_store() {
    let c = case("hatch_default_policy");
    let (proof, _) = vectors().0.prove(&c).unwrap();
    assert!(!Keystore::new([7; 20]).verify(&c.public_inputs, &proof));
}

/// The replaced policy claims its entry was never set. Each lie a prover could tell about the branch is refused.
#[test]
fn a_dishonest_branch_is_refused() {
    let keystore = &vectors().0;
    let c = case("spend_old_policy_new_root");
    let honest = keystore.hints(&c).unwrap();
    let streams = |name: &str| honest.0.iter().find(|(n, _)| n == name).unwrap().1.len();
    let (nodes, walks) = (streams("node"), streams("walk_nodes"));
    let differs = streams("node_match");
    assert_eq!(walks, 2);

    type Lie = Box<dyn Fn(&mut Hints)>;
    let mut lies: Vec<(String, Lie)> = vec![
        (
            "the store is empty".into(),
            Box::new(|h| h.entry_mut("storage_empty", 0).unwrap()[0] = F192::ONE),
        ),
        (
            "the walk ends early".into(),
            Box::new(|h| h.entry_mut("walk_nodes", 1).unwrap()[0] = count(1)),
        ),
        (
            "the walk has no nodes".into(),
            Box::new(|h| h.entry_mut("walk_nodes", 1).unwrap()[0] = count(0)),
        ),
    ];
    for i in 0..nodes {
        for kind in [F192::ZERO, F192::ONE] {
            lies.push((
                format!("node {i} is of kind {kind:?}"),
                Box::new(move |h| h.entry_mut("node_kind", i).unwrap()[0] = kind),
            ));
        }
    }
    // The leaf's path does match. Claim a difference at every place there is, and some that there are not.
    for i in 0..differs {
        for j in 0..70 {
            for half in 1..3 {
                lies.push((
                    format!("short node {i} differs at {j}.{half}"),
                    Box::new(move |h| {
                        h.entry_mut("node_match", i).unwrap()[0] = F192::ZERO;
                        h.0.push((
                            "node_differs".into(),
                            vec![vec![count(j), F192::new(half, 0, 0)]; 4],
                        ));
                    }),
                ));
            }
        }
    }
    for (what, lie) in lies {
        let mut h = keystore.hints(&c).unwrap();
        lie(&mut h);
        assert!(
            keystore.check_hints(&c.public_inputs, &h).is_err(),
            "accepted: {what}"
        );
    }
}

/// Random changes to what the prover supplies never turn a refused statement into an accepted one.
#[test]
fn random_changes_do_not_rescue_a_false_statement() {
    let (keystore, cases) = vectors();
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    for (_, c) in cases.iter().filter(|(v, _)| v["expect"] != "accept") {
        for _ in 0..40 {
            let Ok(mut h) = keystore.hints(c) else { break };
            for _ in 0..1 + next(3) {
                let s = next(h.0.len());
                let (name, entries) = &mut h.0[s];
                // The statement itself is not the prover's to change.
                if name == "statement" || name == "flags" {
                    continue;
                }
                let e = next(entries.len());
                let k = next(entries[e].len());
                entries[e][k] = match next(4) {
                    0 => F192::ZERO,
                    1 => F192::ONE,
                    2 => count(next(300)),
                    _ => entries[e][k] + F192::new(1 << next(64), 0, 0),
                };
            }
            assert!(
                keystore.check_hints(&c.public_inputs, &h).is_err(),
                "{}",
                c.name
            );
        }
    }
}
