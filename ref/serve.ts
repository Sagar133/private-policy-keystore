// The two reference implementations as conformance servers: node ref/serve.ts typescript | solidity
// Read a JSON case a line, answer accept or reject a line. docs/CONFORMANCE.md describes the format.
import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { createInterface } from 'node:readline'
import { createPublicClient, createWalletClient, http, type Abi, type Address, type Hex } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { foundry } from 'viem/chains'
import { encodeWitness } from './encode.ts'
import { run, type PublicInputs, type Witness } from './program.ts'

interface Request { policyStore: Address; publicInputs: PublicInputs; witness: Witness }

async function typescript() {
  return { answer: (r: Request) => run(r.policyStore, r.publicInputs, r.witness), stop: () => {} }
}

async function solidity() {
  const port = 8572 + (process.pid % 1000)
  const anvil = spawn('anvil', ['--port', String(port), '--silent'], { stdio: ['ignore', 'ignore', 'inherit'] })
  process.on('exit', () => anvil.kill())
  const transport = http(`http://127.0.0.1:${port}`)
  const pub = createPublicClient({ chain: foundry, transport, pollingInterval: 20, cacheTime: 0 })
  // anvil's first published development key
  const account = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80')
  const wallet = createWalletClient({ account, chain: foundry, transport })
  for (let i = 0; ; i++) {
    try { await pub.getBlockNumber(); break } catch (e) { if (i > 50) throw e; await new Promise((r) => setTimeout(r, 100)) }
  }
  const { abi, bytecode } = JSON.parse(readFileSync(new URL('../out/TransparentVerifier.sol/TransparentVerifier.json', import.meta.url), 'utf8')) as { abi: Abi; bytecode: { object: Hex } }
  const { abi: trie } = JSON.parse(readFileSync(new URL('../out/MerklePatricia.sol/MerklePatricia.json', import.meta.url), 'utf8')) as { abi: Abi }
  const errors = [...abi, ...trie.filter((x) => x.type === 'error' && !abi.some((y) => y.type === 'error' && y.name === x.name))]
  const verifiers = new Map<Address, Address>()
  async function verifier(store: Address) {
    if (!verifiers.has(store)) {
      const hash = await wallet.deployContract({ abi, bytecode: bytecode.object, args: [store] })
      verifiers.set(store, (await pub.waitForTransactionReceipt({ hash })).contractAddress!)
    }
    return verifiers.get(store)!
  }
  const some = (value: Hex | null) => ({ isSome: value !== null, value: value ?? `0x${'00'.repeat(32)}` })
  return {
    async answer({ policyStore, publicInputs: p, witness }: Request) {
      const address = await verifier(policyStore)
      const inputs = { ...p, senderPolicyHash: some(p.senderPolicyHash), policyKeyPublic: some(p.policyKeyPublic), policyHashPublic: some(p.policyHashPublic) }
      try {
        await pub.readContract({ address, abi: errors, functionName: 'verify', args: [inputs, encodeWitness(witness)] })
        return null
      } catch (e: any) {
        const revert = e.walk?.((x: any) => x.name === 'ContractFunctionRevertedError')
        if (!revert) throw e
        return revert.data?.errorName ?? 'reverted'
      }
    },
    stop: () => anvil.kill(),
  }
}

const which = { typescript, solidity }[process.argv[2] ?? '']
if (!which) {
  console.error('usage: node ref/serve.ts typescript | solidity')
  process.exit(1)
}
const { answer, stop } = await which()
for await (const line of createInterface({ input: process.stdin })) {
  if (!line.trim()) continue
  const r = JSON.parse(line) as Request
  const why = await answer(r)
  console.log(why === null ? 'accept' : `reject ${why}`)
}
stop()
process.exit(0)
