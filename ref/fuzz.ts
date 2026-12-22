// Random cases, many of them broken, answered by two implementations that must agree.
//   node ref/fuzz.ts [--count 300] [--seed text] [--against solidity|leanvm]
import { writeFileSync } from 'node:fs'
import { keccak256, toHex } from 'viem'
import { parseArgs } from 'node:util'
import { STORE } from './cases.ts'
import { lineServer, startLeanvm } from './leanvm.ts'
import { ecdsa } from './policy.ts'
import { run } from './program.ts'
import { BREAK, scenario, type Mode } from './scenario.ts'

const { values } = parseArgs({ options: { count: { type: 'string', default: '300' }, seed: { type: 'string', default: '1' }, against: { type: 'string', default: 'solidity' } } })
const count = Number(values.count)
let state = BigInt(keccak256(toHex(`fuzz.${values.seed}`)))
const pick = (n: number) => {
  state = BigInt(keccak256(toHex(state, { size: 32 })))
  return Number(state % BigInt(n))
}

const leanvm = values.against === 'leanvm' ? startLeanvm() : null
const other = leanvm ?? lineServer('node', ['ref/serve.ts', 'solidity'])
const scheme = leanvm?.sphincs ?? ecdsa
const seen: Record<string, number> = {}
for (let i = 0; i < count; i++) {
  const signers = 1 + pick(5)
  // Mostly enough signers in order, sometimes too few, sometimes an outsider.
  const by = Array.from({ length: signers }, (_, k) => k).filter(() => pick(4) > 0)
  if (pick(12) === 0) by.push(signers)
  const c = await scenario(scheme, {
    mode: (['spend', 'spend', 'hatch', 'update'] as Mode[])[pick(4)], signers, spend: pick(12) === 0 ? 0 : 1 + pick(signers), update: 1 + pick(signers),
    by, stored: pick(2) === 0, entries: [0, 1, 2, 5, 40, 300][pick(6)], accounts: [0, 1, 3, 20, 200][pick(5)], tag: `fuzz.${values.seed}.${i}`,
  })
  const broken = pick(2) ? Object.keys(BREAK)[pick(Object.keys(BREAK).length)] : 'nothing'
  BREAK[broken]?.(c, pick(1 << 20))
  // The reference throws on some inputs that are not even well formed. That is a refusal.
  const mine = await run(STORE, c.publicInputs, c.witness, scheme.approves).catch(() => 'Malformed')
  const line = await other.ask({ policyStore: STORE, ...c })
  if (line.includes('"error"')) throw new Error(`case ${i}: ${line}`)
  const theirs = /^accept|"result":"accept"/.test(line)
  if ((mine === null) !== theirs) {
    writeFileSync('fuzz-failure.json', JSON.stringify({ policyStore: STORE, vectors: [{ name: `fuzz_${values.seed}_${i}`, about: `broken: ${broken}`, expect: mine ?? 'accept', ...c }] }, null, 1))
    console.error(`case ${i} (broken: ${broken}): reference says ${mine ?? 'accept'}, ${values.against} says ${line.slice(0, 200)}\nsaved to fuzz-failure.json`)
    process.exit(1)
  }
  seen[mine ?? 'accept'] = (seen[mine ?? 'accept'] ?? 0) + 1
}
other.stop()
console.log(`${count} random cases, ${values.against} agrees with the reference on all`)
console.log(Object.entries(seen).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${k} ${n}`).join(', '))
