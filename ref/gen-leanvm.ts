// Writes vectors/leanvm.json: the cases of vectors/program.json again, under leanSPHINCS policies.
import { writeFileSync } from 'node:fs'
import { buildCases, STORE } from './cases.ts'
import { encodeInputs } from './encode.ts'
import { startLeanvm } from './leanvm.ts'

const leanvm = startLeanvm()
const cases = await buildCases(leanvm.sphincs)
const vectors = []
for (const v of cases.vectors)
  vectors.push({ ...v, encodedInputs: encodeInputs(v.publicInputs), statement: await leanvm.statement(v.publicInputs) })
leanvm.stop()
writeFileSync('vectors/leanvm.json', JSON.stringify({ policyStore: STORE, count: vectors.length, vectors }, null, 1) + '\n')
console.log(`${vectors.length} leanVM vectors`)
