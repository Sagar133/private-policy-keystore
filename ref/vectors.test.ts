import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { readTrie } from './mpt.ts'
import { run } from './program.ts'

const load = (f: string) => JSON.parse(readFileSync(new URL(`../vectors/${f}`, import.meta.url), 'utf8'))

const program = load('program.json')
for (const v of program.vectors)
  test(v.name, async () => assert.equal((await run(program.policyStore, v.publicInputs, v.witness)) ?? 'accept', v.expect))

test('trie vectors', () => {
  for (const v of load('trie.json').vectors) assert.equal(readTrie(v.root, v.path, v.proof), v.present ? v.value : null, v.name)
})
