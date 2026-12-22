import { keccak256, type Address, type Hex } from 'viem'
import * as H from './hash.ts'
import { accountStorageRoot, readTrie, storageWord } from './mpt.ts'
import { approves as ecdsaApproves } from './policy.ts'

export interface PublicInputs {
  senderCommitment: Hex
  sighash: Hex
  root: Hex
  senderPolicyHash: Hex | null
  policyKeyPublic: Hex | null
  policyHashPublic: Hex | null
}

export interface Witness {
  policyKey: Hex
  secret: Hex
  salt: Hex
  policyHash: Hex
  accountProof: Hex[]
  storageProof: Hex[]
  policy: Hex
  signature: Hex
}

export type Reason =
  | 'SenderPolicyHashMismatch' | 'PublicPairMismatch' | 'PublicPolicyMismatch' | 'BadProof'
  | 'StoreAccountMissing' | 'BranchValueMismatch' | 'PolicyCommitmentMismatch' | 'PolicyRejected'

/** The inner policy's check. The draft makes this a LeanVM program of the user's choice. */
export type Approves = (policy: Hex, sighash: Hex, isUpdate: boolean, signature: Hex) => Promise<boolean>

/** POLICY_KEYSTORE_PROGRAM as an ordinary function. Returns null if it accepts, or why it rejects. */
export async function run(store: Address, pub: PublicInputs, w: Witness, approves: Approves = ecdsaApproves): Promise<Reason | null> {
  const isUpdate = pub.senderPolicyHash === null
  if (!isUpdate && pub.senderPolicyHash !== H.senderPolicyHash(w.salt, w.policyKey)) return 'SenderPolicyHashMismatch'

  if ((pub.policyKeyPublic === null) !== (pub.policyHashPublic === null)) return 'PublicPairMismatch'
  if (pub.policyKeyPublic !== null) {
    if (pub.policyKeyPublic !== w.policyKey || pub.policyHashPublic !== w.policyHash) return 'PublicPolicyMismatch'
  } else {
    try {
      const account = readTrie(pub.root, keccak256(store), w.accountProof)
      if (account === null) return 'StoreAccountMissing'
      const raw = readTrie(accountStorageRoot(account), keccak256(H.commitmentSlot(w.policyKey)), w.storageProof)
      if ((raw === null ? H.ZERO : storageWord(raw)) !== w.policyHash) return 'BranchValueMismatch'
    } catch {
      return 'BadProof'
    }
  }

  const expected = w.policyHash === H.ZERO ? w.policyKey : w.policyHash
  if (H.policyCommitment(w.secret, keccak256(w.policy)) !== expected) return 'PolicyCommitmentMismatch'
  return (await approves(w.policy, pub.sighash, isUpdate, w.signature)) ? null : 'PolicyRejected'
}
