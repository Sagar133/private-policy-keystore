// Talks to the leanVM program (leanvm/). One process answers every request, one JSON line each way.
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import type { Hex } from 'viem'
import type { Scheme } from './cases.ts'
import type { PublicInputs } from './program.ts'

export const BINARY = fileURLToPath(new URL('../leanvm/target/release/keystore-leanvm', import.meta.url))

/** Starts a program that answers JSON lines. `ask` keeps answers in the order of the questions. */
export function lineServer(command: string, args: string[], shell = false) {
  const child = spawn(command, args, { shell, stdio: ['pipe', 'pipe', 'inherit'] })
  const waiting: { resolve: (line: string) => void; reject: (e: Error) => void }[] = []
  let dead: Error | null = null
  const fail = (e: Error) => {
    dead = e
    for (const w of waiting.splice(0)) w.reject(e)
  }
  createInterface({ input: child.stdout }).on('line', (line) => waiting.shift()?.resolve(line))
  child.on('error', fail)
  child.on('close', (code) => fail(new Error(`${command} stopped (exit ${code}) before answering`)))
  child.stdin.on('error', () => {}) // reported by 'close'
  return {
    ask: (request: object) =>
      new Promise<string>((resolve, reject) => {
        if (dead) return reject(dead)
        waiting.push({ resolve, reject })
        child.stdin.write(JSON.stringify(request) + '\n')
      }),
    stop: () => child.stdin.end(),
  }
}

export function startLeanvm() {
  if (!existsSync(BINARY)) throw new Error('The leanVM program is not built. Run: npm run leanvm:build')
  const server = lineServer(BINARY, ['serve'])
  const ask = async (request: object) => {
    const answer = JSON.parse(await server.ask(request))
    if (answer?.error) throw new Error(answer.error)
    return answer
  }
  /** k-of-n leanSPHINCS. Keys are 32-byte seeds. */
  const sphincs: Scheme = {
    policy: (spend, update, seeds) => ask({ op: 'policy', seeds, spend, update }) as Promise<Hex>,
    sign: (keys, by, sighash, isUpdate) => {
      const place = (k: Hex) => (keys.includes(k) ? keys.indexOf(k) : keys.length - 1)
      return ask({ op: 'sign', seeds: by, signers: by.map(place), sighash, isUpdate }) as Promise<Hex>
    },
    approves: (policy, sighash, isUpdate, signature) => ask({ op: 'approves', policy, sighash, isUpdate, signature }) as Promise<boolean>,
  }
  const statement = (publicInputs: PublicInputs) => ask({ op: 'statement', publicInputs }) as Promise<Hex | null>
  return { ...server, sphincs, statement }
}
