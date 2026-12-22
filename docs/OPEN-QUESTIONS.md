# Open questions in the draft

Found while implementing it. Each says what this model does; none of these choices is official.
Items marked † were raised first by reviewers on the pull request; the vectors make them concrete.

### 1. NULL cannot be encoded as zero †
`policy_hash_public` is `policyCommitments[A]`, which is a real zero until the first `set`. The draft also
says it is NULL exactly when `policy_key_public` is NULL. If NULL were encoded as zero, the first `set` for
any key would break that rule and be refused, so no default policy could ever be replaced. The same applies
to the escape hatch for an account that never set a policy.
**Here:** a separate presence flag. **Vectors:** `update_first`, `hatch_default_policy`, `hatch_hash_null`.

### 2. `set(A, A)` puts the default policy back †
Setting an entry to zero is banned so that a default policy with retired keys cannot regain control.
`set(A, A)` has the same effect. The policy in force must approve it, so a leaked default key is not enough
by itself, but a wallet could do it by mistake.
**Here:** allowed, as written. **Vectors:** `update_back_to_default`, `spend_default_after_set_back`.

### 3. The format of `branch`
The draft says only `Bytes`. Three details matter for interoperability:
- **Empty storage trie.** Some nodes return no proof nodes, anvil returns the single node `0x80`.
- **Embedded nodes.** Some libraries list trie nodes under 32 bytes separately, others leave them in the parent.
- **Leading zeros.** Storage values lose them, so about 1 commitment in 256 is shorter than 32 bytes.

**Here:** two lists of nodes, no placeholder, no embedded nodes, no spare nodes, values padded on the left.
**Vectors:** `spend_empty_store_placeholder_node`, `spend_commitment_leading_zero`, `spend_unused_proof_node`, `trie.json`.

### 4. A root from before the store existed
Is a missing store account an unset policy, or an invalid proof?
**Here:** invalid. **Vector:** `spend_store_not_deployed`.

### 5. Width of `address_or_note_hash` †
`sender_commitment` hashes an address or a note hash, which have different lengths.
**Here:** addresses are left-padded to 32 bytes. **File:** `hashes.json`.

### 6. Should the inner policy see `sender_commitment`? †
The policy receives `sighash`, `root` and `is_update`, so it cannot tell which account is spending unless
`sighash` covers the account. It does under EIP-8141, but a privacy protocol or L2 defines its own.
**Here:** the account's sighash includes its address and chain ID.

### 7. The leanVM statement
A leanVM proof has one public input, two 128-bit cells. The draft lists six public inputs and does not say how they
become one.
**Here:** a Keccak hash of all six and the two NULL flags. **Vectors:** `statement` in `leanvm.json`.

### 8. Whose recent roots?
The draft reads state roots from EIP-8272 under "the source under which the protocol writes state roots". EIP-8272
identifies a source by address and salt, and neither document names one. EIP-8272 also accepts roots up to 8191 slots
old, so a shorter limit is the account's to check.
**Here:** the source is a constructor argument and the account checks the age. **File:** `RecentRootAccount.sol`.
