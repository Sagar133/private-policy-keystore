//! The k-of-n leanSPHINCS policy, outside the program: its encoding, signing, and an ordinary check with leanVM's own
//! `lean_sphincs::verify`. The tests hold the program to this check.

use crate::guest::{MAX_SIGNERS, MESSAGE_TAG, POLICY_TAG, SIGNER_TAG};
use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, Message, PUB_KEY_SIZE, SIG_SIZE};

/// A signer's entry: root, seed, tag.
pub const SIGNER_LEN: usize = 48;
/// A signature's entry: the signer's place in the policy, then the signature.
pub const SIGNATURE_LEN: usize = 1 + SIG_SIZE;

pub struct Policy {
    pub spend: u8,
    pub update: u8,
    /// Each signer's 48 bytes as they are.
    pub signers: Vec<[u8; SIGNER_LEN]>,
}

impl Policy {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let (head, rest) = bytes
            .split_at_checked(32)
            .ok_or("the policy is too short")?;
        let n = usize::from(head[18]);
        if &head[..16] != POLICY_TAG || head[19..].iter().any(|&b| b != 0) {
            return Err("not a leanSPHINCS policy".into());
        }
        if n == 0 || n > MAX_SIGNERS || rest.len() != n * SIGNER_LEN {
            return Err(format!(
                "a policy has 1 to {MAX_SIGNERS} signers of {SIGNER_LEN} bytes"
            ));
        }
        let signers = rest
            .chunks(SIGNER_LEN)
            .map(|c| c.try_into().unwrap())
            .collect();
        Ok(Self {
            spend: head[16],
            update: head[17],
            signers,
        })
    }

    pub fn key(&self, i: usize) -> LeanSphincsPublicKey {
        let s = &self.signers[i];
        let mut key = [0; PUB_KEY_SIZE];
        key[..20].copy_from_slice(&s[20..40]);
        key[20..].copy_from_slice(&s[..20]);
        LeanSphincsPublicKey::from_bytes(&key)
    }
}

pub fn signer_entry(key: &LeanSphincsPublicKey) -> [u8; SIGNER_LEN] {
    let k = key.to_bytes();
    [&k[20..], &k[..20], SIGNER_TAG]
        .concat()
        .try_into()
        .unwrap()
}

pub fn message(sighash: &[u8; 32], is_update: bool) -> Message {
    let digest =
        keccak256::hash(&[&MESSAGE_TAG[..], &[is_update.into()], &[0; 15], sighash].concat());
    [&SIGNER_TAG[..], &digest].concat().try_into().unwrap()
}

pub fn signatures(bytes: &[u8]) -> Result<Vec<(usize, LeanSphincsSignature)>, String> {
    if bytes.len() % SIGNATURE_LEN != 0 {
        return Err(format!("signatures are {SIGNATURE_LEN} bytes each"));
    }
    let one = |c: &[u8]| {
        (
            usize::from(c[0]),
            LeanSphincsSignature::from_bytes(c[1..].try_into().unwrap()),
        )
    };
    Ok(bytes.chunks(SIGNATURE_LEN).map(one).collect())
}

pub fn approves(policy: &[u8], sighash: &[u8; 32], is_update: bool, signature: &[u8]) -> bool {
    let (Ok(policy), Ok(signed)) = (Policy::parse(policy), signatures(signature)) else {
        return false;
    };
    let threshold = usize::from(if is_update {
        policy.update
    } else {
        policy.spend
    });
    let message = message(sighash, is_update);
    threshold > 0
        && signed.len() >= threshold
        && policy.signers.iter().all(|s| &s[40..] == SIGNER_TAG)
        && signed.windows(2).all(|p| p[0].0 < p[1].0)
        && signed.iter().all(|(i, s)| {
            *i < policy.signers.len() && lean_sphincs::verify(&policy.key(*i), &message, s)
        })
}
