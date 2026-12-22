// Builds one case from choices: how many signers, what is stored, who signs, and what is broken.
import { keccak256, type Hex } from 'viem'
import { ACCOUNT, CHAIN, seed, STORE, world, type Entries, type Scheme } from './cases.ts'
import * as H from './hash.ts'
import type { PublicInputs, Witness } from './program.ts'

export type Mode = 'spend' | 'hatch' | 'update'
export interface Choices {
  mode: Mode
  /** Signers in the policy, and the thresholds. */
  signers: number
  spend: number
  update: number
  /** Which signers sign, from 0. A number past the last is an outsider. */
  by: number[]
  /** Whether the policy was put in the store. If not, it is the default policy and its key is its commitment. */
  stored: boolean
  /** Other entries in the store, and other accounts in the state. */
  entries: number
  accounts: number
  /** Makes every secret and value different. The keys stay, because leanSPHINCS keys are slow to make. */
  tag: string
}

export async function scenario(scheme: Scheme, c: Choices): Promise<{ publicInputs: PublicInputs; witness: Witness }> {
  const s = (what: string) => seed(`${c.tag}.${what}`)
  const key = (i: number) => seed(`scenario.key${i}`)
  const keys = Array.from({ length: c.signers }, (_, i) => key(i))
  const secret = s('secret')
  const salt = H.deriveSalt(secret, 0n)
  const policy = await scheme.policy(c.spend, c.update, keys)
  const commitment = H.policyCommitment(secret, keccak256(policy))
  const A = c.stored ? H.policyCommitment(secret, s('default policy')) : commitment
  const policyHash = c.stored ? commitment : H.ZERO
  const noise: Entries = Array.from({ length: c.entries }, (_, i) => [s(`other${i}`), s(`value${i}`)])
  const at = await world(c.stored ? [...noise, [A, commitment]] : noise, true, c.accounts)

  const update = c.mode === 'update'
  const open = c.mode !== 'spend'
  const sighash = update ? H.updateSighash(CHAIN, STORE, A, 0n, s('next')) : s('sighash')
  return {
    publicInputs: {
      senderCommitment: H.senderCommitment(CHAIN, update ? STORE : ACCOUNT), sighash, root: open ? H.ZERO : at.root,
      senderPolicyHash: update ? null : H.senderPolicyHash(salt, A),
      policyKeyPublic: open ? A : null, policyHashPublic: open ? policyHash : null,
    },
    witness: {
      policyKey: A, secret, salt, policyHash, ...(open ? { accountProof: [], storageProof: [] } : await at.branch(A)), policy,
      signature: await scheme.sign(keys, c.by.map(key), sighash, update),
    },
  }
}

const flip = (h: Hex, at: number): Hex => {
  const i = 2 + (at % (h.length - 2))
  return `${h.slice(0, i)}${(parseInt(h[i], 16) ^ 1).toString(16)}${h.slice(i + 1)}` as Hex
}

type Case = { publicInputs: PublicInputs; witness: Witness }
/** Ways to break a case. `n` picks the place. */
export const BREAK: Record<string, (c: Case, n: number) => void> = {
  sighash: ({ publicInputs: p }, n) => { p.sighash = flip(p.sighash, n) },
  root: ({ publicInputs: p }, n) => { p.root = flip(p.root, n) },
  'sender-policy-hash': ({ publicInputs: p }, n) => { p.senderPolicyHash = p.senderPolicyHash === null ? H.ZERO : flip(p.senderPolicyHash, n) },
  'sender-null': ({ publicInputs: p }) => { p.senderPolicyHash = null },
  'key-null': ({ publicInputs: p }) => { p.policyKeyPublic = null },
  'hash-null': ({ publicInputs: p }) => { p.policyHashPublic = null },
  'hash-zero': ({ publicInputs: p }) => { p.policyHashPublic = H.ZERO },
  'policy-key': ({ witness: w }, n) => { w.policyKey = flip(w.policyKey, n) },
  secret: ({ witness: w }, n) => { w.secret = flip(w.secret, n) },
  salt: ({ witness: w }, n) => { w.salt = flip(w.salt, n) },
  'policy-hash': ({ witness: w }, n) => { w.policyHash = flip(w.policyHash, n) },
  'policy-hash-zero': ({ witness: w }) => { w.policyHash = H.ZERO },
  policy: ({ witness: w }, n) => { w.policy = flip(w.policy, n) },
  signature: ({ witness: w }, n) => { if (w.signature.length > 2) w.signature = flip(w.signature, n) },
  'proof-byte': ({ witness: w }, n) => {
    const all = n % 2 ? w.storageProof : w.accountProof
    if (all.length) all[(n >> 1) % all.length] = flip(all[(n >> 1) % all.length], n >> 4)
  },
  'proof-short': ({ witness: w }, n) => { (n % 2 ? w.storageProof : w.accountProof).pop() },
  'proof-long': ({ witness: w }, n) => { const p = n % 2 ? w.storageProof : w.accountProof; if (p.length) p.push(p[0]) },
  'proof-swap': ({ witness: w }) => { [w.accountProof, w.storageProof] = [w.storageProof, w.accountProof] },
}
