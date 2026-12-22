// Try the program with your own choices. npm run try -- --help
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import { size } from 'viem'
import { STORE } from './cases.ts'
import { BINARY, startLeanvm } from './leanvm.ts'
import { ecdsa } from './policy.ts'
import { run } from './program.ts'
import { BREAK, scenario, type Mode } from './scenario.ts'

const { values: v } = parseArgs({
  options: {
    mode: { type: 'string', default: 'spend' }, keys: { type: 'string', default: 'ecdsa' }, signers: { type: 'string', default: '3' },
    spend: { type: 'string', default: '2' }, update: { type: 'string', default: '3' }, by: { type: 'string' }, default: { type: 'boolean', default: false },
    entries: { type: 'string', default: '30' }, accounts: { type: 'string', default: '20' }, break: { type: 'string' },
    prove: { type: 'boolean', default: false }, out: { type: 'string' }, help: { type: 'boolean', default: false },
  },
})
const fail = (why: string): never => {
  console.error(`${why}\nSee: npm run try -- --help`)
  process.exit(1)
}
if (v.help) {
  console.log(`npm run try -- [options]

  --mode spend|hatch|update   what is being authorized (spend)
  --keys ecdsa|sphincs        signers' keys. sphincs also runs the leanVM program (ecdsa)
  --signers 3 --spend 2 --update 3
  --by 0,2                    who signs, from 0. A number past the last is an outsider (just enough signers)
  --default                   the policy was never stored, so it is the default one
  --entries 30 --accounts 20  size of the store and of the state around it
  --break WHAT                ${Object.keys(BREAK).join(' ')}
  --prove                     make and check a real leanVM proof (needs --keys sphincs)
  --out FILE                  save the case, for npm run conform -- --suite FILE`)
  process.exit(0)
}
const number = (name: 'signers' | 'spend' | 'update' | 'entries' | 'accounts', max: number) => {
  const n = Number(v[name])
  return Number.isInteger(n) && n >= 0 && n <= max ? n : fail(`--${name} must be a whole number up to ${max}`)
}
const mode = v.mode as Mode
if (!['spend', 'hatch', 'update'].includes(mode)) fail('--mode is spend, hatch or update')
if (!['ecdsa', 'sphincs'].includes(v.keys)) fail('--keys is ecdsa or sphincs')
if (v.break && !BREAK[v.break]) fail(`--break does not know "${v.break}"`)
if (v.prove && v.keys !== 'sphincs') fail('--prove needs --keys sphincs')
const signers = number('signers', 16) || fail('--signers must be at least 1')
const [spend, update] = [number('spend', 255), number('update', 255)]
const by = v.by === undefined
  ? Array.from({ length: Math.min(signers, mode === 'update' ? update : spend) }, (_, i) => i)
  : v.by.split(',').filter((x) => x !== '').map((x) => (/^\d+$/.test(x) ? Number(x) : fail('--by is a list like 0,2')))

const leanvm = v.keys === 'sphincs' ? startLeanvm() : null
const scheme = leanvm?.sphincs ?? ecdsa
const c = await scenario(scheme, { mode, signers, spend, update, by, stored: !v.default, entries: number('entries', 5000), accounts: number('accounts', 5000), tag: 'try' })
if (v.break) BREAK[v.break](c, 0)

console.log(`${mode}, ${spend} of ${signers} to spend, ${update} of ${signers} to update, ${by.length ? `signed by ${by.join(', ')}` : 'not signed'}${v.break ? `, broken: ${v.break}` : ''}`)
const nodes = c.witness.accountProof.length + c.witness.storageProof.length
console.log(`branch: ${nodes} nodes, ${[...c.witness.accountProof, ...c.witness.storageProof].reduce((n, x) => n + size(x), 0)} bytes; signatures: ${size(c.witness.signature)} bytes`)
const mine = await run(STORE, c.publicInputs, c.witness, scheme.approves).catch(() => 'Malformed')
console.log(`TypeScript: ${mine === null ? 'accept' : `reject, ${mine}`}`)
const vector = { name: 'try', about: 'Made with npm run try.', expect: mine ?? 'accept', ...c }
const text = JSON.stringify({ policyStore: STORE, vectors: [vector] }, null, 1)
if (leanvm) {
  const a = JSON.parse(await leanvm.ask({ policyStore: STORE, ...c }))
  console.log(`leanVM:     ${a.result === 'accept' ? `accept, ${a.steps} steps` : `reject, ${a.reason}`}`)
  leanvm.stop()
}
if (v.out) {
  if (existsSync(v.out)) fail(`${v.out} already exists`)
  writeFileSync(v.out, text)
  console.log(`saved to ${v.out}`)
}
if (v.prove && mine !== null) console.log('nothing to prove: the program refuses this')
else if (v.prove) {
  const dir = mkdtempSync(join(tmpdir(), 'keystore-'))
  const [file, proof] = [join(dir, 'case.json'), join(dir, 'proof')]
  writeFileSync(file, text)
  for (const step of ['prove', 'verify']) spawnSync(BINARY, [step, file, 'try', proof], { stdio: 'inherit' })
  rmSync(dir, { recursive: true })
}
