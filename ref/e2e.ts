// The whole flow on a local anvil chain, with real state roots and eth_getProof branches:
// three unlinked accounts follow one policy, it is rotated once, and all three follow the change.
import { spawn } from 'node:child_process'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import {
  createPublicClient, createTestClient, createWalletClient, getAddress, getContractAddress, http, keccak256, parseEther, size, toHex, toRlp,
  type Abi, type Address, type Hex,
} from 'viem'
import { generatePrivateKey, privateKeyToAccount, privateKeyToAddress } from 'viem/accounts'
import { foundry } from 'viem/chains'
import { encodeWitness } from './encode.ts'
import * as H from './hash.ts'
import { encodePolicy, signPolicy } from './policy.ts'
import { run } from './program.ts'

const PORT = 8571
const transport = http(`http://127.0.0.1:${PORT}`)
const anvil = spawn('anvil', ['--port', String(PORT), '--silent'], { stdio: 'inherit' })
const pub = createPublicClient({ chain: foundry, transport, pollingInterval: 50, cacheTime: 0 })
const chain = createTestClient({ mode: 'anvil', chain: foundry, transport })
// anvil's first published development key
const relayer = createWalletClient({
  account: privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'), chain: foundry, transport,
})

const artifact = (n: string) => JSON.parse(readFileSync(new URL(`../out/${n}.sol/${n}.json`, import.meta.url), 'utf8')) as { abi: Abi; bytecode: { object: Hex } }
const [Store, Verifier, Account] = ['PolicyStore', 'TransparentVerifier', 'KeystoreAccount'].map(artifact)
// The verifier's errors bubble up through the account, so decode them there too.
Account.abi = [...Account.abi, ...Verifier.abi.filter((x) => x.type === 'error' && !Account.abi.some((y) => y.type === 'error' && y.name === x.name))]

async function deploy(a: typeof Store, args: unknown[], value = 0n): Promise<Address> {
  const hash = await relayer.deployContract({ abi: a.abi, bytecode: a.bytecode.object, args, value })
  return (await pub.waitForTransactionReceipt({ hash })).contractAddress!
}
async function send(a: typeof Store, address: Address, functionName: string, args: unknown[]) {
  const { request } = await pub.simulateContract({ account: relayer.account, address, abi: a.abi, functionName, args })
  const receipt = await pub.waitForTransactionReceipt({ hash: await relayer.writeContract(request) })
  assert.equal(receipt.status, 'success')
  return receipt.gasUsed
}
const read = (a: typeof Store, address: Address, functionName: string, args: unknown[] = []) =>
  pub.readContract({ address, abi: a.abi, functionName, args }) as Promise<any>

/** The RLP header whose hash is the block hash. Field order is fixed by the protocol. */
async function header(blockNumber: bigint): Promise<{ raw: Hex; root: Hex }> {
  const b = (await pub.request({ method: 'eth_getBlockByNumber', params: [toHex(blockNumber), false] })) as any
  const n = (x: Hex): Hex => (BigInt(x) === 0n ? '0x' : toHex(BigInt(x)))
  const fields: Hex[] = [
    b.parentHash, b.sha3Uncles, b.miner, b.stateRoot, b.transactionsRoot, b.receiptsRoot, b.logsBloom, n(b.difficulty), n(b.number),
    n(b.gasLimit), n(b.gasUsed), n(b.timestamp), b.extraData, b.mixHash, b.nonce, n(b.baseFeePerGas),
  ]
  if (b.withdrawalsRoot) fields.push(b.withdrawalsRoot)
  if (b.blobGasUsed !== undefined) fields.push(n(b.blobGasUsed), n(b.excessBlobGas), b.parentBeaconBlockRoot)
  if (b.requestsHash) fields.push(b.requestsHash)
  const raw = toRlp(fields)
  assert.equal(keccak256(raw), b.hash, 'rebuilt header does not hash to the block hash')
  return { raw, root: b.stateRoot }
}

/** For an empty trie anvil returns the single node 0x80. The program expects no nodes. */
const canonical = (proof: Hex[]) => (proof.length === 1 && proof[0] === '0x80' ? [] : proof)

async function main() {
  for (let i = 0; ; i++) {
    try { await pub.getBlockNumber(); break } catch (e) { if (i > 50) throw e; await new Promise((r) => setTimeout(r, 100)) }
  }
  const chainId = BigInt(await pub.getChainId())
  const keys = Array.from({ length: 4 }, generatePrivateKey)
  const addr = keys.map((k) => privateKeyToAddress(k))
  const secret = generatePrivateKey()
  const single = encodePolicy(1, 1, [addr[0]])
  const multisig = encodePolicy(2, 2, [addr[1], addr[2], addr[3]])
  const A = H.policyCommitment(secret, keccak256(single))
  const rotated = H.policyCommitment(secret, keccak256(multisig))

  // The verifier needs the store's address and the store needs the verifier's, so predict one.
  const nonce = await pub.getTransactionCount({ address: relayer.account.address })
  const predicted = getContractAddress({ from: relayer.account.address, nonce: BigInt(nonce + 1) })
  const verifier = await deploy(Verifier, [predicted])
  const store = await deploy(Store, [verifier])
  assert.equal(getAddress(store), predicted)
  const salts = [0n, 1n, 2n].map((i) => H.deriveSalt(secret, i))
  const accounts: Address[] = []
  for (const s of salts) accounts.push(await deploy(Account, [store, H.senderPolicyHash(s, A)], parseEther('1')))
  console.log('deployed store and 3 accounts')

  const to = '0x00000000000000000000000000000000deadbeef'
  const value = parseEther('0.1')
  async function spend(i: number, policy: Hex, signers: Hex[], policyHash: Hex, at?: bigint) {
    const blockNumber = at ?? (await pub.getBlockNumber()) - 1n
    const { raw, root } = await header(blockNumber)
    const p = await pub.getProof({ address: store, storageKeys: [H.commitmentSlot(A)], blockNumber })
    const sighash = await read(Account, accounts[i], 'spendSighash', [to, value, '0x'])
    const w = {
      policyKey: A, secret, salt: salts[i], policyHash, accountProof: p.accountProof, storageProof: canonical(p.storageProof[0].proof),
      policy, signature: await signPolicy(signers, sighash, false),
    }
    const reason = await run(store, {
      senderCommitment: H.senderCommitment(chainId, accounts[i]), sighash, root,
      senderPolicyHash: H.senderPolicyHash(salts[i], A), policyKeyPublic: null, policyHashPublic: null,
    }, w)
    return { reason, args: [to, value, '0x', raw, encodeWitness(w)] }
  }
  const go = async (i: number, s: Awaited<ReturnType<typeof spend>>) => {
    assert.equal(s.reason, null)
    return send(Account, accounts[i], 'execute', s.args)
  }
  const refuse = async (i: number, s: Awaited<ReturnType<typeof spend>>, error: string) =>
    assert.rejects(send(Account, accounts[i], 'execute', s.args), new RegExp(error))

  await chain.mine({ blocks: 2 })
  for (let i = 0; i < 3; i++) await go(i, await spend(i, single, [keys[0]], H.ZERO))
  console.log('all 3 accounts spent under the default policy, with nothing in the store')

  const beforeRotation = await pub.getBlockNumber()
  const sighash = H.updateSighash(chainId, store, A, 0n, rotated)
  const setGas = await send(Store, store, 'set', [A, rotated, encodeWitness({
    policyKey: A, secret, salt: H.ZERO, policyHash: H.ZERO, accountProof: [], storageProof: [], policy: single, signature: await signPolicy([keys[0]], sighash, true),
  })])
  await chain.mine({ blocks: 2 })
  console.log('one update: 1 signer -> 2 of 3')

  await go(0, await spend(0, single, [keys[0]], H.ZERO, beforeRotation))
  console.log('old policy still spends against an old root (the window the draft describes)')
  const oldPolicyNewRoot = await spend(1, single, [keys[0]], H.ZERO)
  assert.equal(oldPolicyNewRoot.reason, 'BranchValueMismatch')
  await refuse(1, oldPolicyNewRoot, 'BranchValueMismatch')
  let gas = 0n
  let proofBytes = 0
  for (let i = 0; i < 3; i++) {
    const s = await spend(i, multisig, [keys[1], keys[3]], rotated)
    proofBytes = size(s.args[4] as Hex)
    gas = await go(i, s)
  }
  console.log('all 3 accounts now follow the 2-of-3 policy')

  await chain.mine({ blocks: 64 })
  await refuse(0, await spend(0, single, [keys[0]], H.ZERO, beforeRotation), 'StaleRoot')
  console.log('after 64 blocks the old policy is refused: StaleRoot')
  assert.equal(await pub.getBalance({ address: to }), value * 7n)
  console.log(`gas on this small chain, no ZK: set ${setGas}, spend ${gas} (${proofBytes}-byte witness)`)
}

try { await main() } finally { anvil.kill() }
