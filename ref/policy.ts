import {
  concat, decodeAbiParameters, encodeAbiParameters, getAddress, keccak256, recoverAddress, size, slice, toHex,
  type Address, type Hex,
} from 'viem'
import { sign, privateKeyToAddress } from 'viem/accounts'

const HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n
const TAG = keccak256(toHex('private-policy-keystore.threshold-policy.v1'))
const POLICY = [{ type: 'uint256' }, { type: 'uint256' }, { type: 'address[]' }] as const

export const encodePolicy = (spend: number, update: number, signers: Address[]): Hex =>
  encodeAbiParameters(POLICY, [BigInt(spend), BigInt(update), signers])

export const policyDigest = (sighash: Hex, isUpdate: boolean) =>
  keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'bool' }, { type: 'bytes32' }], [TAG, isUpdate, sighash]))

export async function signPolicy(keys: Hex[], sighash: Hex, isUpdate: boolean): Promise<Hex> {
  if (keys.length === 0) return '0x' // viem's concat of nothing is not a hex string
  const sorted = [...keys].sort((a, b) => (BigInt(privateKeyToAddress(a)) < BigInt(privateKeyToAddress(b)) ? -1 : 1))
  const hash = policyDigest(sighash, isUpdate)
  return concat(await Promise.all(sorted.map((privateKey) => sign({ hash, privateKey, to: 'hex' }))))
}

export async function approves(policy: Hex, sighash: Hex, isUpdate: boolean, signature: Hex): Promise<boolean> {
  const [spend, update, signers] = decodeAbiParameters(POLICY, policy)
  const threshold = isUpdate ? update : spend
  const bytes = size(signature)
  if (threshold === 0n || bytes % 65 !== 0 || BigInt(bytes / 65) < threshold) return false
  const hash = policyDigest(sighash, isUpdate)
  let last = 0n
  for (let i = 0; i < bytes; i += 65) {
    const sig = slice(signature, i, i + 65)
    if (BigInt(slice(sig, 32, 64)) > HALF_N) return false
    const who = await recoverAddress({ hash, signature: sig }).catch(() => null)
    if (!who || BigInt(who) <= last || !signers.map((s) => getAddress(s)).includes(who)) return false
    last = BigInt(who)
  }
  return true
}

/** k-of-n ECDSA, the policy the Solidity model uses. */
export const ecdsa = {
  policy: async (spend: number, update: number, keys: Hex[]) => encodePolicy(spend, update, keys.map((k) => privateKeyToAddress(k))),
  sign: (_keys: Hex[], by: Hex[], sighash: Hex, isUpdate: boolean) => signPolicy(by, sighash, isUpdate),
  approves,
}
