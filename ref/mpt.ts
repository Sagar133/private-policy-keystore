import { bytesToHex, fromRlp, hexToBytes, keccak256, toRlp, type Hex } from 'viem'

type Rlp = Hex | readonly Rlp[]
const EMPTY_ROOT = keccak256('0x80')

export class BadProof extends Error {}
const need = (ok: boolean, why: string) => {
  if (!ok) throw new BadProof(why)
}

/** Value stored at a 32-byte path, or null if the proof shows the path is absent. Throws otherwise. */
export function readTrie(root: Hex, path: Hex, proof: readonly Hex[]): Hex | null {
  if (proof.length === 0) {
    need(root === EMPTY_ROOT, 'empty proof for a non-empty trie')
    return null
  }
  const queue = [...proof]
  const byHash = (hash: Hex): readonly Rlp[] => {
    const raw = queue.shift()
    need(raw !== undefined, 'proof ends early')
    need(keccak256(raw!) === hash, 'node hash mismatch')
    return asList(fromRlp(raw!, 'hex') as Rlp)
  }
  // Children shorter than 32 bytes are embedded in the parent rather than referenced by hash.
  const follow = (ref: Rlp): readonly Rlp[] => {
    if (typeof ref !== 'string') return ref
    need(ref.length === 66, 'bad child reference')
    return byHash(ref)
  }

  let node = byHash(root)
  let rest = path.slice(2)
  let found: Hex | null = null
  for (;;) {
    if (node.length === 17) {
      need(rest.length > 0, 'branch below a full path')
      const child = node[parseInt(rest[0], 16)]
      rest = rest.slice(1)
      if (child === '0x') break
      node = follow(child)
      continue
    }
    need(node.length === 2, 'node is neither a branch nor a short node')
    const [encoded, target] = node
    need(typeof encoded === 'string' && encoded.length > 2, 'bad path encoding')
    const nibbles = (encoded as string).slice(2)
    const flag = parseInt(nibbles[0], 16)
    need(flag <= 3 && (flag % 2 === 1 || nibbles[1] === '0'), 'bad path flag')
    const segment = nibbles.slice(flag % 2 === 1 ? 1 : 2)
    if (flag >= 2) {
      need(segment.length === rest.length, 'leaf at the wrong depth')
      if (segment === rest) {
        need(typeof target === 'string', 'leaf value is a list')
        found = target as Hex
      }
      break
    }
    need(segment.length > 0 && segment.length <= rest.length, 'bad extension length')
    if (!rest.startsWith(segment)) break
    rest = rest.slice(segment.length)
    node = follow(target)
  }
  need(queue.length === 0, 'unused proof nodes')
  return found
}

function asList(v: Rlp): readonly Rlp[] {
  need(typeof v !== 'string', 'node is not a list')
  return v as readonly Rlp[]
}

export const encodeAccount = (storageRoot: Hex): Hex =>
  toRlp(['0x01', '0x', storageRoot, keccak256('0x')])

export function accountStorageRoot(account: Hex): Hex {
  const f = asList(fromRlp(account, 'hex') as Rlp)
  need(f.length === 4 && typeof f[2] === 'string' && f[2].length === 66, 'bad account')
  return f[2] as Hex
}

/** Decodes an RLP storage value, restoring the leading zero bytes that the trie strips. */
export function storageWord(value: Hex): Hex {
  const v = fromRlp(value, 'hex') as Rlp
  need(typeof v === 'string' && v.length <= 66, 'bad storage value')
  return `0x${(v as string).slice(2).padStart(64, '0')}`
}

export const trimWord = (word: Hex): Hex => {
  const b = hexToBytes(word)
  const i = b.findIndex((x) => x !== 0)
  return i < 0 ? '0x' : bytesToHex(b.slice(i))
}
