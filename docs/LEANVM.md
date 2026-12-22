# The program on leanVM

`leanvm/guest/keystore.py` is `POLICY_KEYSTORE_PROGRAM` in zkDSL, the language of
[leanVM](https://github.com/leanEthereum/leanVM), pinned to commit `9c35d8392099`. It checks the same things as the
Solidity and the TypeScript, including the state branches, and leanVM proves that it did.

```sh
npm run try -- --keys sphincs --signers 5 --spend 3 --by 0,2,4 --prove
```

On an 8-core Apple laptop a proof takes about 0.1 to 0.2 s, checks in under 10 ms and is 160 to 200 kB. Size grows
with the work, so a proof's size says something about the policy. The draft's proofs should not do that.

## What it is not

- **Not zero knowledge.** leanVM does not hide a proof's private inputs. Treat a proof as if it published the witness.
- **Not checked on chain.** The contracts use `TransparentVerifier`. `KeystoreHash.statement` computes the value
  such a proof is for, and is tested against the Rust, so a verifier contract could take its place behind
  `IKeystoreVerifier`.
- **Not general.** The draft runs the account's own policy program and verifies its proof inside this one. Here the
  policy is always k-of-n leanSPHINCS, the signature scheme the draft recommends, checked directly.
- **Not audited**, and leanVM itself says it is not ready for production.

## Choices

- **Statement.** The proof's public input is
  `keccak256("PPKS statement 1" | is_update | key_is_public | 14 zero bytes | six words)`. The words are in the order
  of the draft's public inputs, zero where NULL. The two flag bytes tell NULL and zero apart.
- **Policy.** `"PPKS sphincs k/n" | spend | update | n | 13 zero bytes`, then for each of 1 to 16 signers
  `root (20) | seed (20) | "PPKS-key"`.
- **Signatures.** One byte for the signer's place in the policy, then the leanSPHINCS signature, places ascending. A
  signature covers `"PPKS-key" | keccak256("PPKS message v1." | is_update | 15 zero bytes | sighash)`, so one for a
  spend is not one for an update.
- **Embedded nodes are refused.** A trie node under 32 bytes sits inside its parent instead of being hashed. In the
  state and storage tries the paths are hashes, and leaves for accounts and commitments are longer than that, so an
  honest proof meets one only where a small storage value has a very long shared path.

## Tests

`npm run test:leanvm` runs:

- the 32 cases, and proofs that fail when any public input or byte of the proof tried is changed,
- `tests/keystore.rs` and `tests/forged.rs`: a prover that lies about the branch, malformed nodes with correct hashes,
  a signer past the end of the policy, a byte written in a second form, and random changes to the private inputs,
- 300 random cases compared with the TypeScript.

To see how much the tests notice, each of the program's 77 `assert`s was removed in turn. The tests failed for 40 of
them. For the other 37 nothing tried here gets through without the check, so either another check covers it or the
attack is missing from the tests. A new attack is a welcome contribution.
