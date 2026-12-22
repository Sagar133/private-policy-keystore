// Runs the test vectors against any implementation: node ref/conform.ts [--suite program|leanvm|file.json] <command>
import { readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { encodeInputs, encodeWitness } from './encode.ts'
import { BINARY, lineServer } from './leanvm.ts'
import type { Vector } from './cases.ts'

const BUILT_IN: Record<string, string> = {
  typescript: 'node ref/serve.ts typescript',
  solidity: 'node ref/serve.ts solidity',
  leanvm: `"${BINARY}" serve`,
}
const USAGE = `usage: npm run conform -- [--suite program|leanvm|file.json] [--only text] [--verbose] <command>

The command is started once. It reads a JSON case a line and answers "accept" or "reject" a line.
Instead of a command: ${Object.keys(BUILT_IN).join(', ')}. The format is in docs/CONFORMANCE.md.`

export function verdict(line: string): 'accept' | 'reject' {
  let said = line.trim()
  if (said.startsWith('{')) said = JSON.parse(said).result ?? said
  if (/^accept\b/.test(said)) return 'accept'
  if (/^reject\b/.test(said)) return 'reject'
  throw new Error(`answer is neither accept nor reject: ${line.slice(0, 200)}`)
}

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { suite: { type: 'string' }, only: { type: 'string' }, verbose: { type: 'boolean' }, help: { type: 'boolean' } },
})
if (values.help || positionals.length === 0) {
  console.log(USAGE)
  process.exit(values.help ? 0 : 1)
}
const name = positionals.join(' ')
const suite = values.suite ?? (name === 'leanvm' ? 'leanvm' : 'program')
const file = ['program', 'leanvm'].includes(suite) ? new URL(`../vectors/${suite}.json`, import.meta.url) : suite
const { policyStore, vectors } = JSON.parse(readFileSync(file, 'utf8')) as { policyStore: string; vectors: Vector[] }
const chosen = vectors.filter((v) => v.name.includes(values.only ?? ''))
if (chosen.length === 0) throw new Error('no such vectors')

process.on('uncaughtException', (e) => {
  console.error(e.message)
  process.exit(1)
})
const server = lineServer(BUILT_IN[name] ?? name, [], true)
let wrong = 0
for (const v of chosen) {
  const { publicInputs, witness } = v
  const line = await server.ask({
    name: v.name, policyStore, publicInputs, witness, encodedInputs: encodeInputs(publicInputs), encodedWitness: encodeWitness(witness),
  })
  const want = v.expect === 'accept' ? 'accept' : 'reject'
  const ok = verdict(line) === want
  if (!ok) wrong++
  if (!ok || values.verbose) console.log(`${ok ? 'ok  ' : 'FAIL'} ${v.name}: ${line.trim().slice(0, 160)}`)
  if (!ok) console.log(`     expected ${want}. ${v.about}`)
}
server.stop()
console.log(`${chosen.length - wrong} of ${chosen.length} agree (${suite})`)
process.exit(wrong ? 1 : 0)
