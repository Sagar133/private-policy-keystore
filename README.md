# Private Policy Keystore: a runnable model

An executable model and test vectors for the draft ERC
[Private Policy Keystore](https://github.com/ethereum/ERCs/pull/2413) (Vitalik Buterin, Nicolas Consigny).
Written against commit `b17f7a06ba` of the draft. Independent work, not affiliated with the authors.

> **This is not private and not audited.** The draft proves its checks in zero knowledge with leanVM.
> The contracts here take the witness itself as the "proof", so the secret, the policy and the policy key are
> all published. `leanvm/` makes real leanVM proofs, but leanVM is not zero knowledge today, so those are not
> private either. The point is to pin down what the program must accept and reject. Do not use it with real funds.

## The idea

Your signing rules (the *policy*) live in one shared store. Each account holds only a salted hash of
where to look, so accounts that share a policy do not look related. Change the policy once and every
account follows.

## What is here

| Path | What it does |
| --- | --- |
| `src/PolicyStore.sol` | The store from the draft: `set`, `policyCommitments`, `nonces` |
| `src/TransparentVerifier.sol` | `POLICY_KEYSTORE_PROGRAM` in Solidity, behind a verifier interface a ZK verifier could replace |
| `src/KeystoreAccount.sol` | An account that follows a policy, on today's EVM |
| `src/lib/MerklePatricia.sol` | Trie reads that also prove absence, needed for a policy that was never set |
| `src/RecentRootAccount.sol` | The same account taking its root from EIP-8272, tested against that EIP's own bytecode |
| `ref/program.ts` | The same program in TypeScript, sharing no code with the Solidity |
| `leanvm/` | The same program for leanVM, with leanSPHINCS signers and real proofs: [docs/LEANVM.md](docs/LEANVM.md) |
| `vectors/` | 32 program cases, the same 32 with leanSPHINCS policies, 87 trie cases and the hash derivations, as JSON |
| `docs/CONFORMANCE.md` | How to run the cases against your own implementation |
| `docs/OPEN-QUESTIONS.md` | Where the draft can be read two ways, and what this model chose |

Each program vector has the public inputs, the witness, the expected result and a sentence on why.
Expected results name the first failing check in this model's order. Another implementation only needs
to agree on accept or reject.

## Run it

Needs Node 22.18 or later and Foundry.

```sh
git submodule update --init && npm install && forge build
npm test          # types, TypeScript vectors, Solidity vectors, end-to-end run on anvil
npm run vectors   # regenerate vectors/ (deterministic)
```

The leanVM program also needs Rust. Building it takes under a minute on a laptop:

```sh
npm run leanvm:build
npm run test:leanvm
```

## Test your own

**Another implementation**, in any language. It reads a JSON case a line and answers `accept` or `reject`:

```sh
npm run conform -- "python3 my_program.py"
```

**Your own case.** Choose the signers, the thresholds, who signs, the size of the state and what is broken:

```sh
npm run try -- --signers 5 --spend 3 --by 0,2,4
npm run try -- --mode update --break signature
npm run try -- --keys sphincs --prove     # a real leanVM proof
npm run try -- --help
```

**Random cases**, half of them broken, answered by two implementations that must agree:

```sh
npm run fuzz -- --count 2000 --seed anything
npm run fuzz -- --against leanvm
```

The end-to-end run uses real state roots and `eth_getProof` branches. Three accounts spend under a
one-signer policy, one update moves them to 2-of-3, and the old policy is refused after 64 blocks.

## Differences from the draft

- No zero knowledge, so no privacy.
- No contract here checks a leanVM proof. That is not practical on today's EVM.
- The draft needs EIP-8141, EIP-8272 and EIP-8288, none of them live. `KeystoreAccount` checks a block header
  with `BLOCKHASH` instead, and counts root age in blocks rather than slots. `RecentRootAccount` uses EIP-8272's
  contract and real slots, in Foundry only, and calls it directly instead of reading an EIP-8141 frame.
- The draft's inner policy is any leanVM program. Here it is always k-of-n: ECDSA for the contracts, which is not
  post-quantum, and leanSPHINCS for leanVM.
- Notes, L2s and wrapped policies are not modelled.

MIT licensed. `leanvm/guest/sphincs.py` and `leanvm/src/sphincs.rs` come from
[leanVM](https://github.com/leanEthereum/leanVM): see `leanvm/guest/LICENSE-leanVM`.
