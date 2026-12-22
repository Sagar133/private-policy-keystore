# Testing another implementation

```sh
npm run conform -- "<command>"
```

The command is started once, in this folder. For each case it reads one line of JSON from standard input and writes one
line to standard output: `accept`, or `reject` and optionally a reason. `{"result": "accept"}` works too. Only accept or
reject is compared, never the reason.

Three implementations here answer the same protocol: `npm run conform -- typescript`, `solidity` and `leanvm`.
`ref/serve.ts` is an example to copy.

## A case

```jsonc
{
  "name": "spend_after_rotation",
  "policyStore": "0x…",          // POLICY_STORE_ADDRESS, 20 bytes
  "publicInputs": {
    "senderCommitment": "0x…",   // 32 bytes each
    "sighash": "0x…",
    "root": "0x…",
    "senderPolicyHash": "0x…",   // or null, which makes it an update
    "policyKeyPublic": null,     // null, or a value: the escape hatch and updates
    "policyHashPublic": null
  },
  "witness": {
    "policyKey": "0x…", "secret": "0x…", "salt": "0x…", "policyHash": "0x…",
    "accountProof": ["0x…"],     // `branch`: state root to the store's account, then to its entry
    "storageProof": ["0x…"],
    "policy": "0x…", "signature": "0x…"
  },
  "encodedInputs": "0x…",        // the same two, ABI encoded as in IKeystoreVerifier.sol and TransparentVerifier.sol
  "encodedWitness": "0x…"
}
```

## The policy inside

The draft's inner policy is any leanVM program. These cases need a concrete one, so there are two suites:

- `--suite program` (default): k-of-n ECDSA. `policy` is `abi.encode(uint256 spend, uint256 update, address[] signers)`.
  `signature` is 65 bytes a signer, in ascending order of address, over
  `keccak256(abi.encode(keccak256("private-policy-keystore.threshold-policy.v1"), bool isUpdate, bytes32 sighash))`.
  High `s` values and a threshold of zero are refused. See `ref/policy.ts`.
- `--suite leanvm`: k-of-n leanSPHINCS. See [LEANVM.md](LEANVM.md).

`--suite my-cases.json` runs a file of your own, for example one saved by `npm run try -- --out my-cases.json`.
`--only text` picks cases by name, and `--verbose` prints every answer.

## If you disagree with a case

Each case says why it is accepted or refused, and `docs/OPEN-QUESTIONS.md` lists where the draft can be read two ways.
A case that fails for your implementation may be a wrong choice here. Issues are welcome.
