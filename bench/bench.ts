import { generateKeyPairSync } from 'node:crypto'
import { cpus } from 'node:os'
import * as native from '@mike.js/native'
import * as wasm from '@mike.js/wasm'
import { LEVELS, type Level, type Mike } from '../test/conformance.ts'

/** Median milliseconds per call, over at least one second and ten calls. */
function median(operation: () => unknown): number {
  operation()
  const times: number[] = []
  const end = performance.now() + 1000
  while (times.length < 10 || performance.now() < end) {
    const start = performance.now()
    operation()
    times.push(performance.now() - start)
  }
  return times.sort((a, b) => a - b)[times.length >> 1]!
}

function rawX25519() {
  const { x, d } = generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' })
  return { publicKey: Buffer.from(x!, 'base64url'), secretKey: Buffer.from(d!, 'base64url') }
}

function measure(mike: Mike, level: Level) {
  const alice = mike.generateKeypair(level)
  const bob = mike.generateKeypair(level)
  return {
    generateKeypair: median(() => mike.generateKeypair(level)),
    validatePublicKey: median(() => mike.validatePublicKey(bob.publicKey, level)),
    deriveSharedSecret: median(() =>
      mike.deriveSharedSecret(alice.secretKey, bob.publicKey, level)
    )
  }
}

function measureHybrid(level: Level): number {
  const mikeSecret = native.generateKeypair(level).secretKey
  const mikePublic = native.generateKeypair(level).publicKey
  const x25519Secret = rawX25519().secretKey
  const x25519Public = rawX25519().publicKey
  return median(() =>
    native.hybridDerive(mikeSecret, mikePublic, x25519Secret, x25519Public, level)
  )
}

function printRow(level: string, operation: string, ...results: string[]) {
  const columns = results.map((result) => result.padStart(10))
  console.log(level.padEnd(7) + operation.padEnd(20) + columns.join(''))
}

const ms = (time: number) => time.toFixed(2)

console.log(`Node ${process.version}, ${process.platform} ${process.arch}, ${cpus()[0]?.model}`)
console.log('Median milliseconds per operation\n')
printRow('Level', 'Operation', 'native', 'wasm')
for (const level of LEVELS) {
  const [nativeTimes, wasmTimes] = [measure(native, level), measure(wasm, level)]
  for (const operation of ['generateKeypair', 'validatePublicKey', 'deriveSharedSecret'] as const) {
    printRow(level, operation, ms(nativeTimes[operation]), ms(wasmTimes[operation]))
  }
  printRow(level, 'hybridDerive', ms(measureHybrid(level)), '-')
}
