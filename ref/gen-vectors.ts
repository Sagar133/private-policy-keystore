// Writes vectors/*.json. Deterministic: fixed keys, and tries built from scratch, so no node is needed.
import { createMPT, createMerkleProof } from '@ethereumjs/mpt'
import { mkdirSync, writeFileSync } from 'node:fs'
import { bytesToHex, concat, hexToBytes, keccak256, numberToHex, toHex, toRlp, type Address, type Hex } from 'viem'
import { privateKeyToAddress } from 'viem/accounts'
import { encodeInputs, encodeWitness } from './encode.ts'
import * as H from './hash.ts'
import { encodeAccount, readTrie, trimWord } from './mpt.ts'
import { encodePolicy, signPolicy } from './policy.ts'
import { run, type PublicInputs, type Reason, type Witness } from './program.ts'

const CHAIN = 1n
const STORE: Address = '0x000000000000000000000000000000000000c0de'
const ACCOUNT: Address = '0x00000000000000000000000000000000000acc01'
const seed = (s: string) => keccak256(toHex(`private-policy-keystore.vectors.${s}`))

type Entries = [Hex, Hex][]
async function trie(entries: Entries) {
  const t = await createMPT()
  for (const [path, value] of entries) await t.put(hexToBytes(path), hexToBytes(value))
  return {
    root: bytesToHex(t.root()),
    // This library also lists embedded nodes (under 32 bytes). eth_getProof leaves them inside their parent.
    prove: async (path: Hex) =>
      (await createMerkleProof(t, hexToBytes(path))).filter((n, i) => i === 0 || n.length >= 32).map((n) => bytesToHex(n)),
  }
}

/** A state trie holding the policy store (with `policies` set) and some unrelated accounts. */
async function world(policies: Entries, withStore = true) {
  const slots: Entries = policies.map(([key, value]) => [keccak256(H.commitmentSlot(key)), toRlp(trimWord(value))])
  const storage = await trie(slots)
  const accounts: Entries = Array.from({ length: 20 }, (_, i) => [keccak256(numberToHex(i + 1, { size: 20 })), encodeAccount(keccak256('0x80'))])
  if (withStore) accounts.push([keccak256(STORE), encodeAccount(storage.root)])
  const state = await trie(accounts)
  return {
    root: state.root,
    branch: async (key: Hex) => ({
      accountProof: await state.prove(keccak256(STORE)),
      storageProof: slots.length ? await storage.prove(keccak256(H.commitmentSlot(key))) : [],
    }),
  }
}

const keys = [1, 2, 3, 4, 5].map((i) => seed(`key${i}`))
const addr = keys.map((k) => privateKeyToAddress(k))
const secret = seed('secret')
const salt = H.deriveSalt(secret, 0n)
const defaultPolicy = encodePolicy(1, 1, [addr[0]])
const multisig = encodePolicy(2, 3, [addr[1], addr[2], addr[3]])
const A = H.policyCommitment(secret, keccak256(defaultPolicy))
const rotated = H.policyCommitment(secret, keccak256(multisig))
const noise: Entries = Array.from({ length: 30 }, (_, i) => [seed(`other${i}`), seed(`value${i}`)])

const before = await world(noise)
const after = await world([...noise, [A, rotated]])
const emptyStore = await world([])
const noStore = await world([], false)

const sighash = seed('sighash')
const spend = (root: Hex): PublicInputs => ({
  senderCommitment: H.senderCommitment(CHAIN, ACCOUNT), sighash, root,
  senderPolicyHash: H.senderPolicyHash(salt, A), policyKeyPublic: null, policyHashPublic: null,
})
const update = (current: Hex, nonce: bigint, next: Hex): PublicInputs => ({
  senderCommitment: H.senderCommitment(CHAIN, STORE), sighash: H.updateSighash(CHAIN, STORE, A, nonce, next), root: H.ZERO,
  senderPolicyHash: null, policyKeyPublic: A, policyHashPublic: current,
})
const none = { accountProof: [] as Hex[], storageProof: [] as Hex[] }
const base = { policyKey: A, secret, salt }

const vectors: { name: string; about: string; expect: 'accept' | Reason; publicInputs: PublicInputs; witness: Witness; encodedInputs: Hex; encodedWitness: Hex }[] = []
async function add(name: string, about: string, expect: 'accept' | Reason, publicInputs: PublicInputs, witness: Witness) {
  const got = (await run(STORE, publicInputs, witness)) ?? 'accept'
  if (got !== expect) throw new Error(`${name}: expected ${expect}, reference gave ${got}`)
  vectors.push({ name, about, expect, publicInputs, witness, encodedInputs: encodeInputs(publicInputs), encodedWitness: encodeWitness(witness) })
}

const sigDefault = await signPolicy([keys[0]], sighash, false)
const sigMulti = await signPolicy([keys[1], keys[2]], sighash, false)
const wDefault: Witness = { ...base, policyHash: H.ZERO, ...(await before.branch(A)), policy: defaultPolicy, signature: sigDefault }
const wMulti: Witness = { ...base, policyHash: rotated, ...(await after.branch(A)), policy: multisig, signature: sigMulti }

// Spending
await add('spend_default_policy', 'The entry was never set. The branch proves the slot is absent and the key itself is the policy commitment.', 'accept', spend(before.root), wDefault)
await add('spend_default_policy_empty_store', 'No entry exists at all, so the storage trie is empty and its proof has no nodes.', 'accept', spend(emptyStore.root), { ...wDefault, ...(await emptyStore.branch(A)) })
await add('spend_empty_store_placeholder_node', 'Some nodes return 0x80 as the proof for an empty trie. Refused here, so that each statement has one valid branch. Provers must drop it.', 'BadProof', spend(emptyStore.root), { ...wDefault, ...(await emptyStore.branch(A)), storageProof: ['0x80'] })
await add('spend_after_rotation', 'The entry holds a 2-of-3 policy.', 'accept', spend(after.root), wMulti)
await add('spend_all_signers', 'More signatures than the threshold are fine.', 'accept', spend(after.root), { ...wMulti, signature: await signPolicy([keys[1], keys[2], keys[3]], sighash, false) })
await add('spend_old_policy_old_root', 'A replaced policy still satisfies the program against a root from before the change. Only MAX_ROOT_AGE, checked by the account, stops it.', 'accept', spend(before.root), wDefault)
await add('spend_old_policy_new_root', 'Against a root from after the change, the replaced policy is refused.', 'BranchValueMismatch', spend(after.root), { ...wDefault, ...(await after.branch(A)) })
await add('spend_old_policy_true_value', 'As above, but the witness admits the real entry. The default policy does not match it.', 'PolicyCommitmentMismatch', spend(after.root), { ...wDefault, policyHash: rotated, ...(await after.branch(A)) })
await add('spend_mixed_root_and_branch', 'Branch from the old state, root from the new one.', 'BadProof', spend(after.root), wDefault)
await add('spend_store_not_deployed', 'The root is from before the store existed. Treated as a rejection, not as an unset policy.', 'StoreAccountMissing', spend(noStore.root), { ...wDefault, ...(await noStore.branch(A)) })
await add('spend_wrong_salt', 'The salt belongs to another account of the same user.', 'SenderPolicyHashMismatch', spend(before.root), { ...wDefault, salt: H.deriveSalt(secret, 1n) })
await add('spend_wrong_secret', 'The right policy under the wrong secret.', 'PolicyCommitmentMismatch', spend(before.root), { ...wDefault, secret: seed('other secret') })
await add('spend_below_threshold', 'One signature where two are needed.', 'PolicyRejected', spend(after.root), { ...wMulti, signature: await signPolicy([keys[1]], sighash, false) })
await add('spend_duplicate_signer', 'The same signature twice does not count as two signers.', 'PolicyRejected', spend(after.root), { ...wMulti, signature: concat([sigMulti.slice(0, 132) as Hex, sigMulti.slice(0, 132) as Hex]) })
await add('spend_outsider', 'One of the two signers is not in the policy.', 'PolicyRejected', spend(after.root), { ...wMulti, signature: await signPolicy([keys[1], keys[4]], sighash, false) })
await add('spend_other_sighash', 'Valid signatures over a different operation.', 'PolicyRejected', { ...spend(after.root), sighash: seed('other sighash') }, wMulti)
await add('spend_unused_proof_node', 'A proof with a spare node at the end is refused, so each statement has one valid branch.', 'BadProof', spend(after.root), { ...wMulti, storageProof: [...wMulti.storageProof, wMulti.storageProof[0]] })
await add('spend_truncated_proof', 'The storage proof stops before the leaf.', 'BadProof', spend(after.root), { ...wMulti, storageProof: wMulti.storageProof.slice(0, -1) })

// Leading zero bytes. Storage tries strip them, so a careless reader gets a different 32-byte word.
let zeroSecret = secret
for (let i = 0; !H.policyCommitment(zeroSecret, keccak256(multisig)).startsWith('0x00'); i++) zeroSecret = seed(`zero secret ${i}`)
const zeroCommitment = H.policyCommitment(zeroSecret, keccak256(multisig))
const zeroWorld = await world([...noise, [A, zeroCommitment]])
await add('spend_commitment_leading_zero', 'The stored commitment starts with a zero byte, which the trie removes. It must be padded back on the left.', 'accept', spend(zeroWorld.root), { ...wMulti, secret: zeroSecret, policyHash: zeroCommitment, ...(await zeroWorld.branch(A)) })

// Escape hatch
const hatch = (h: Hex): PublicInputs => ({ ...spend(H.ZERO), policyKeyPublic: A, policyHashPublic: h })
await add('hatch_default_policy', 'policy_hash_public is a real zero here: the entry is unset. An encoding that uses zero for NULL cannot express this.', 'accept', hatch(H.ZERO), { ...wDefault, ...none })
await add('hatch_after_rotation', 'The entry is read from current state, so no branch is needed.', 'accept', hatch(rotated), { ...wMulti, ...none })
await add('hatch_old_policy', 'The replaced policy cannot use the hatch at all, whatever the age of its proof.', 'PublicPolicyMismatch', hatch(rotated), { ...wDefault, ...none })
await add('hatch_hash_null', 'A key without a hash. The ERC says the two are NULL together.', 'PublicPairMismatch', { ...hatch(H.ZERO), policyHashPublic: null }, { ...wDefault, ...none })
await add('hatch_key_null', 'A hash without a key.', 'PublicPairMismatch', { ...hatch(H.ZERO), policyKeyPublic: null }, { ...wDefault, ...none })
const other = seed('other0')
await add('hatch_other_key', "Someone else's key and entry.", 'PublicPolicyMismatch', { ...hatch(seed('value0')), policyKeyPublic: other }, { ...wDefault, ...none })

// Updates
const first = update(H.ZERO, 0n, rotated)
await add('update_first', 'The first change is approved by the default policy. policy_hash_public is a real zero, as in hatch_default_policy.', 'accept', first, { ...wDefault, ...none, signature: await signPolicy([keys[0]], first.sighash, true) })
const second = update(rotated, 1n, seed('next'))
await add('update_needs_more_signers', 'This policy asks for 3 of 3 to update and gets them.', 'accept', second, { ...wMulti, ...none, signature: await signPolicy([keys[1], keys[2], keys[3]], second.sighash, true) })
await add('update_with_spend_threshold', 'Two signatures are enough to spend but not to update.', 'PolicyRejected', second, { ...wMulti, ...none, signature: await signPolicy([keys[1], keys[2]], second.sighash, true) })
await add('update_with_spend_signature', 'Signatures made for a spend with the same sighash. is_update is signed, so they do not carry over.', 'PolicyRejected', second, { ...wMulti, ...none, signature: await signPolicy([keys[1], keys[2], keys[3]], second.sighash, false) })
const replay = update(rotated, 2n, seed('next'))
await add('update_replayed_nonce', 'Signatures for nonce 1 offered at nonce 2.', 'PolicyRejected', replay, { ...wMulti, ...none, signature: await signPolicy([keys[1], keys[2], keys[3]], second.sighash, true) })
const back = update(rotated, 1n, A)
await add('update_back_to_default', 'set(A, A) is not zero, so the draft allows it, and it puts the default policy back in force. The current policy must approve.', 'accept', back, { ...wMulti, ...none, signature: await signPolicy([keys[1], keys[2], keys[3]], back.sighash, true) })
const selfWorld = await world([...noise, [A, A]])
await add('spend_default_after_set_back', 'After set(A, A) the default policy spends again, though the entry is not empty.', 'accept', spend(selfWorld.root), { ...wDefault, policyHash: A, ...(await selfWorld.branch(A)) })

// Trie reads on their own, including children small enough to be embedded in their parent.
const mpt: { name: string; root: Hex; path: Hex; proof: Hex[]; value: Hex | null }[] = []
async function addTrie(name: string, entries: Entries, path: Hex) {
  const t = await trie(entries)
  const proof = entries.length ? await t.prove(path) : []
  const value = entries.find(([p]) => p === path)?.[1] ?? null
  if (readTrie(t.root, path, proof) !== value) throw new Error(`trie vector ${name}`)
  mpt.push({ name, root: t.root, path, proof, value })
}
const near = (last: string): Hex => `0x${'ab'.repeat(31)}${last}`
const close: Entries = [[near('00'), '0x01'], [near('01'), '0x02'], [near('10'), '0x03']]
await addTrie('single_leaf', [[near('00'), '0x01']], near('00'))
await addTrie('single_leaf_other_path', [[near('00'), '0x01']], near('01'))
await addTrie('embedded_leaf', close, near('01'))
await addTrie('embedded_branch_empty_child', close, near('02'))
await addTrie('extension_diverges', close, `0x${'ac'.repeat(32)}`)
await addTrie('extension_diverges_late', close, `0x${'ab'.repeat(30)}cd00`)
await addTrie('empty_trie', [], near('00'))
for (let i = 0; i < 40; i++) {
  const big: Entries = Array.from({ length: 1 + i * 7 }, (_, j) => [seed(`p${i}.${j}`), toRlp(seed(`v${i}.${j}`))])
  await addTrie(`random_present_${i}`, big, big[i % big.length][0])
  await addTrie(`random_absent_${i}`, big, seed(`missing${i}`))
}

mkdirSync('vectors', { recursive: true })
const save = (file: string, body: object) => writeFileSync(`vectors/${file}`, JSON.stringify(body, null, 2) + '\n')
save('program.json', { policyStore: STORE, count: vectors.length, vectors })
save('trie.json', { count: mpt.length, vectors: mpt.map((v) => ({ ...v, present: v.value !== null, value: v.value ?? '0x' })) })
save('hashes.json', {
  chainId: Number(CHAIN), policyStore: STORE, account: ACCOUNT, secret, index: 0, salt, policy: defaultPolicy, policyHash: keccak256(defaultPolicy),
  policyKey: A, senderPolicyHash: H.senderPolicyHash(salt, A), senderCommitment: H.senderCommitment(CHAIN, ACCOUNT),
  commitmentSlot: H.commitmentSlot(A), nonce: 7, newCommitment: rotated, updateSighash: H.updateSighash(CHAIN, STORE, A, 7n, rotated),
})
console.log(`${vectors.length} program vectors, ${mpt.length} trie vectors`)
