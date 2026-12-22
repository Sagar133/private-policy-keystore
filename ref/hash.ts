import { concat, keccak256, numberToHex, pad, type Address, type Hex } from 'viem'

export const ZERO: Hex = `0x${'00'.repeat(32)}`
const u64 = (n: bigint) => numberToHex(n, { size: 8 })

/** KECCAK256(secret, policy) */
export const policyCommitment = (secret: Hex, policyHash: Hex) => keccak256(concat([secret, policyHash]))
/** KECCAK256(secret, index), index as bytes8 */
export const deriveSalt = (secret: Hex, index: bigint) => keccak256(concat([secret, u64(index)]))
/** KECCAK256(salt, A) */
export const senderPolicyHash = (salt: Hex, policyKey: Hex) => keccak256(concat([salt, policyKey]))
/** KECCAK256(bytes8(chainid), address_or_note_hash), address left-padded to 32 bytes */
export const senderCommitment = (chainId: bigint, account: Hex) =>
  keccak256(concat([u64(chainId), pad(account, { size: 32 })]))
/** KECCAK256(bytes8(chainid), POLICY_STORE_ADDRESS, A, nonces[A], new_commitment) */
export const updateSighash = (chainId: bigint, store: Address, key: Hex, nonce: bigint, next: Hex) =>
  keccak256(concat([u64(chainId), store, key, u64(nonce), next]))
/** Storage slot of policyCommitments[A] */
export const commitmentSlot = (policyKey: Hex) => keccak256(concat([policyKey, ZERO]))
