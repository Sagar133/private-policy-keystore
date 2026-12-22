//! A test case, in the JSON form that vectors/*.json and the conformance runner use.

use serde::{Deserialize, Deserializer};

fn bytes_of(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").ok_or("hex must start with 0x")?;
    if s.len() % 2 != 0 || !s.is_ascii() {
        return Err("bad hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// A hex string of exactly `N` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fixed<const N: usize>(pub [u8; N]);
/// A hex string of any length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);
pub type Word = Fixed<32>;

impl<'de, const N: usize> Deserialize<'de> for Fixed<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let b = bytes_of(&String::deserialize(d)?).map_err(serde::de::Error::custom)?;
        b.try_into()
            .map(Self)
            .map_err(|_| serde::de::Error::custom(format!("expected {N} bytes")))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        bytes_of(&String::deserialize(d)?)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold("0x".into(), |s, b| format!("{s}{b:02x}"))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicInputs {
    pub sender_commitment: Word,
    pub sighash: Word,
    pub root: Word,
    pub sender_policy_hash: Option<Word>,
    pub policy_key_public: Option<Word>,
    pub policy_hash_public: Option<Word>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Witness {
    pub policy_key: Word,
    pub secret: Word,
    pub salt: Word,
    pub policy_hash: Word,
    pub account_proof: Vec<Bytes>,
    pub storage_proof: Vec<Bytes>,
    pub policy: Bytes,
    pub signature: Bytes,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Case {
    #[serde(default)]
    pub name: String,
    pub public_inputs: PublicInputs,
    pub witness: Witness,
}
