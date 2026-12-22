//! `serve` answers JSON requests, one a line, for the test tools. `prove` and `verify` work on files.

use keystore_leanvm::case::{Bytes, Case, Fixed, PublicInputs, Word, hex};
use keystore_leanvm::witness::statement;
use keystore_leanvm::{Keystore, policy};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::time::Instant;

const USAGE: &str = "usage:
  keystore-leanvm serve                               answer JSON requests on stdin, one a line
  keystore-leanvm check  <cases.json> [name]          run the program on every case, or one, without proving
  keystore-leanvm prove  <cases.json> <name> <proof>  write a proof of one case
  keystore-leanvm verify <cases.json> <name> <proof>  check it, reading only the case's public inputs";

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
enum Request {
    /// Sign as each seed's key, in order. `signers` gives each key's place in the policy.
    Sign {
        seeds: Vec<Word>,
        signers: Vec<u8>,
        sighash: Word,
        is_update: bool,
    },
    /// The policy with these seeds' keys.
    Policy {
        seeds: Vec<Word>,
        spend: u8,
        update: u8,
    },
    /// The hash that a proof for these public inputs is for, or null if there is none.
    Statement { public_inputs: PublicInputs },
    /// The policy's check by ordinary code, not by the program.
    Approves {
        policy: Bytes,
        signature: Bytes,
        sighash: Word,
        is_update: bool,
    },
}

struct Server {
    keys: HashMap<[u8; 32], lean_sphincs::LeanSphincsExpandedSecretKey>,
    stores: HashMap<[u8; 20], Keystore>,
}

impl Server {
    fn key(&mut self, seed: &Word) -> &lean_sphincs::LeanSphincsExpandedSecretKey {
        self.keys
            .entry(seed.0)
            .or_insert_with(|| lean_sphincs::LeanSphincsExpandedSecretKey::new(&seed.0))
    }

    fn store(&mut self, store: [u8; 20]) -> &Keystore {
        self.stores
            .entry(store)
            .or_insert_with(|| Keystore::new(store))
    }

    fn answer(&mut self, request: Value) -> Result<Value, String> {
        // A request without `op` is a conformance case: docs/CONFORMANCE.md.
        if request.get("op").is_none() {
            let store =
                Fixed::<20>::deserialize(&request["policyStore"]).map_err(|e| e.to_string())?;
            let case = Case::deserialize(&request).map_err(|e| e.to_string())?;
            return Ok(match self.store(store.0).check(&case) {
                Ok(steps) => json!({ "result": "accept", "steps": steps }),
                Err(why) => json!({ "result": "reject", "reason": why.to_string() }),
            });
        }
        match serde_json::from_value(request).map_err(|e| e.to_string())? {
            Request::Policy {
                seeds,
                spend,
                update,
            } => {
                let head = [spend, update, seeds.len() as u8];
                let mut out = [&keystore_leanvm::guest::POLICY_TAG[..], &head, &[0; 13]].concat();
                for seed in &seeds {
                    out.extend(policy::signer_entry(&self.key(seed).public_key()));
                }
                Ok(json!(hex(&out)))
            }
            Request::Sign {
                seeds,
                signers,
                sighash,
                is_update,
            } => {
                let message = policy::message(&sighash.0, is_update);
                let mut out = Vec::new();
                for (seed, place) in seeds.iter().zip(signers) {
                    out.push(place);
                    out.extend(self.key(seed).sign(&message).to_bytes());
                }
                Ok(json!(hex(&out)))
            }
            Request::Statement { public_inputs } => {
                Ok(json!(statement(&public_inputs).map(|h| hex(&h))))
            }
            Request::Approves {
                policy,
                signature,
                sighash,
                is_update,
            } => Ok(json!(policy::approves(
                &policy.0,
                &sighash.0,
                is_update,
                &signature.0
            ))),
        }
    }
}

fn serve() {
    let mut server = Server {
        keys: HashMap::new(),
        stores: HashMap::new(),
    };
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("stdin is text");
        if line.trim().is_empty() {
            continue;
        }
        let answer = serde_json::from_str(&line)
            .map_err(|e| e.to_string())
            .and_then(|r| server.answer(r));
        writeln!(out, "{}", answer.unwrap_or_else(|e| json!({ "error": e })))
            .expect("stdout is open");
        out.flush().expect("stdout is open");
    }
}

fn read(path: &str) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    serde_json::from_str(&text).unwrap_or_else(|e| fail(&format!("{path}: {e}")))
}

fn fail(why: &str) -> ! {
    eprintln!("{why}");
    std::process::exit(1)
}

fn case<'a>(file: &'a Value, name: &str) -> &'a Value {
    let found = file["vectors"]
        .as_array()
        .and_then(|v| v.iter().find(|c| c["name"] == name));
    found.unwrap_or_else(|| fail(&format!("no case named {name}")))
}

fn keystore(file: &Value) -> Keystore {
    let store = Fixed::<20>::deserialize(&file["policyStore"])
        .unwrap_or_else(|e| fail(&format!("policyStore: {e}")));
    Keystore::new(store.0)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["serve"] => serve(),
        ["check", path, name @ ..] if name.len() < 2 => {
            let file = read(path);
            let keystore = keystore(&file);
            let all = file["vectors"].as_array().cloned().unwrap_or_default();
            let mut wrong = 0;
            for c in all
                .iter()
                .filter(|c| name.is_empty() || c["name"] == name[0])
            {
                let parsed =
                    Case::deserialize(c).unwrap_or_else(|e| fail(&format!("{}: {e}", c["name"])));
                let got = keystore.check(&parsed);
                let same = got.is_ok() == (c["expect"] == "accept");
                wrong += usize::from(!same);
                let said = got.map_or_else(
                    |e| format!("reject ({e})"),
                    |steps| format!("accept ({steps} steps)"),
                );
                println!(
                    "{} {:<36} {said}",
                    if same { "ok  " } else { "FAIL" },
                    parsed.name
                );
            }
            if wrong > 0 {
                fail(&format!("{wrong} cases differ from what the file expects"));
            }
        }
        ["prove", path, name, out] => {
            let file = read(path);
            let keystore = keystore(&file);
            let case =
                Case::deserialize(case(&file, name)).unwrap_or_else(|e| fail(&e.to_string()));
            let start = Instant::now();
            let (proof, _) = keystore
                .prove(&case)
                .unwrap_or_else(|e| fail(&format!("no proof: {e}")));
            println!(
                "proved in {:.2?}, {} bytes. This proof is not zero knowledge.",
                start.elapsed(),
                proof.len()
            );
            std::fs::write(out, proof).unwrap_or_else(|e| fail(&format!("{out}: {e}")));
        }
        ["verify", path, name, proof] => {
            let file = read(path);
            let keystore = keystore(&file);
            let inputs = PublicInputs::deserialize(&case(&file, name)["publicInputs"])
                .unwrap_or_else(|e| fail(&e.to_string()));
            let proof = std::fs::read(proof).unwrap_or_else(|e| fail(&format!("{proof}: {e}")));
            let start = Instant::now();
            if !keystore.verify(&inputs, &proof) {
                fail("the proof is not valid for these public inputs");
            }
            println!("valid, checked in {:.2?}", start.elapsed());
        }
        _ => fail(USAGE),
    }
}
