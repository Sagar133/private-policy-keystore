import { encodeAbiParameters, type Hex } from 'viem'
import { ZERO } from './hash.ts'
import type { PublicInputs, Witness } from './program.ts'

const maybe = <N extends string>(name: N) =>
  ({ name, type: 'tuple', components: [{ name: 'isSome', type: 'bool' }, { name: 'value', type: 'bytes32' }] }) as const
const b32 = <N extends string>(name: N) => ({ name, type: 'bytes32' }) as const

const INPUTS = [{
  type: 'tuple',
  components: [b32('senderCommitment'), b32('sighash'), b32('root'), maybe('senderPolicyHash'), maybe('policyKeyPublic'), maybe('policyHashPublic')],
}] as const
const WITNESS = [{
  type: 'tuple',
  components: [
    b32('policyKey'), b32('secret'), b32('salt'), b32('policyHash'),
    { name: 'accountProof', type: 'bytes[]' }, { name: 'storageProof', type: 'bytes[]' },
    { name: 'policy', type: 'bytes' }, { name: 'signature', type: 'bytes' },
  ],
}] as const

const some = (value: Hex | null) => ({ isSome: value !== null, value: value ?? ZERO })

/** The Solidity encoding of the public inputs and the witness. */
export const encodeInputs = (p: PublicInputs) =>
  encodeAbiParameters(INPUTS, [{
    ...p,
    senderPolicyHash: some(p.senderPolicyHash),
    policyKeyPublic: some(p.policyKeyPublic),
    policyHashPublic: some(p.policyHashPublic),
  }])
export const encodeWitness = (w: Witness) => encodeAbiParameters(WITNESS, [w])
