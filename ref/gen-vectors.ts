// Writes vectors/*.json. Deterministic: fixed keys, and tries built from scratch, so no node is needed.
import { mkdirSync, writeFileSync } from 'node:fs'
import { keccak256, toRlp, type Hex } from 'viem'
import { ACCOUNT, buildCases, CHAIN, seed, STORE, trie, type Entries } from './cases.ts'
import { encodeInputs, encodeWitness } from './encode.ts'
import * as H from './hash.ts'
import { readTrie } from './mpt.ts'
import { ecdsa } from './policy.ts'

const { vectors: cases, secret, salt, A, defaultPolicy, rotated } = await buildCases(ecdsa)
const vectors = cases.map((c) => ({ ...c, encodedInputs: encodeInputs(c.publicInputs), encodedWitness: encodeWitness(c.witness) }))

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
