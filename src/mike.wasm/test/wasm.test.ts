import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'
import * as node from '@mike.js/wasm'
import { conformance, type Level } from '../../../test/conformance.ts'
import * as bundler from '../dist/bundler/mike.js'

const required: typeof node = createRequire(import.meta.url)('@mike.js/wasm')

conformance('@mike.js/wasm, nodejs target', node)
// Node loads .wasm files as ES modules, so it can run the bundler output unmodified.
conformance('@mike.js/wasm, bundler target', bundler)

for (const [target, mike] of Object.entries({ nodejs: node, bundler })) {
  describe(`@mike.js/wasm API, ${target} target`, () => {
    it('exports the security levels', () => {
      assert.deepEqual(mike.SecurityLevel, { I: 'I', III: 'III', V: 'V' })
      const level: node.SecurityLevel = mike.SecurityLevel.III
      assert.equal(mike.generateKeypair(level).publicKey.length, 122)
    })

    it('returns plain objects and plain errors', () => {
      const keypair: node.Keypair = mike.generateKeypair()
      assert.equal(Object.getPrototypeOf(keypair), Object.prototype)
      assert.deepEqual(Object.keys(keypair), ['publicKey', 'secretKey'])
      assert.throws(
        () => mike.deriveSharedSecret(keypair.secretKey, new Uint8Array()),
        (error) => error instanceof Error && Object.getPrototypeOf(error) === Error.prototype
      )
    })

    it('rejects levels that are not strings', () => {
      for (const level of [0, 1, true, {}, ['I'], Symbol('I')]) {
        assert.throws(() => mike.generateKeypair(level as Level), {
          code: 'ERR_MIKE_INVALID_LEVEL'
        })
      }
    })
  })
}

describe("require('@mike.js/wasm')", () => {
  it('returns the module that import returns', () => {
    assert.equal(required.generateKeypair, node.generateKeypair)
    const alice = required.generateKeypair()
    const bob = node.generateKeypair()
    assert.deepEqual(
      required.deriveSharedSecret(alice.secretKey, bob.publicKey),
      node.deriveSharedSecret(bob.secretKey, alice.publicKey)
    )
  })
})
