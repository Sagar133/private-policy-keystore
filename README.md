# Private Policy Keystore: a runnable model

An executable model and test vectors for the draft ERC
[Private Policy Keystore](https://github.com/ethereum/ERCs/pull/2413) (Vitalik Buterin, Nicolas Consigny).
Written against commit `b17f7a06ba` of the draft. Independent work, not affiliated with the authors.

> **This is not private and not audited.** The draft proves its checks in zero knowledge with LeanVM.
> Here the "proof" is the witness itself, so the secret, the policy and the policy key are all published.
> The point is to pin down what the program must accept and reject. Do not use it with real funds.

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
| `ref/program.ts` | The same program in TypeScript, sharing no code with the Solidity |
| `vectors/` | 32 program cases, 87 trie cases and the hash derivations, as JSON |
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

The end-to-end run uses real state roots and `eth_getProof` branches. Three accounts spend under a
one-signer policy, one update moves them to 2-of-3, and the old policy is refused after 64 blocks.

## Differences from the draft

- No zero knowledge, so no privacy.
- The draft needs EIP-8141, EIP-8272 and EIP-8288, none of them live. The account checks a block header
  with `BLOCKHASH` instead, and counts root age in blocks rather than slots.
- The inner policy is k-of-n ECDSA instead of a LeanVM program. It is not post-quantum.
- Notes, L2s and wrapped policies are not modelled.

MIT licensed.
