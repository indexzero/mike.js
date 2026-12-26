import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import * as native from '@mike.js/native'
import * as wasm from '@mike.js/wasm'
import { invalidPublicKeys, LEVELS, type Level, type Mike } from './conformance.ts'

const packages: [string, Mike][] = [
  ['native', native],
  ['wasm', wasm]
]

/** What a caller can observe about the error that `operation` throws. */
function failure(operation: () => unknown) {
  try {
    operation()
  } catch (error) {
    assert.ok(error instanceof Error && 'code' in error)
    return { name: error.name, code: error.code, message: error.message }
  }
  assert.fail('Expected an error')
}

for (const level of LEVELS) {
  describe(`@mike.js/native and @mike.js/wasm at MIKE-${level}`, () => {
    const alice = native.generateKeypair(level)
    const bob = wasm.generateKeypair(level)

    for (const [aliceName, forAlice] of packages) {
      for (const [bobName, forBob] of packages) {
        it(`agree when ${aliceName} uses the native key and ${bobName} the wasm key`, () => {
          const a = forAlice.deriveSharedSecret(alice.secretKey, bob.publicKey, level)
          const b = forBob.deriveSharedSecret(bob.secretKey, alice.publicKey, level)
          assert.equal(a.length, 32)
          assert.deepEqual(new Uint8Array(a), new Uint8Array(b))
        })
      }
    }

    it("accept each other's public keys", () => {
      assert.equal(native.validatePublicKey(bob.publicKey, level), true)
      assert.equal(wasm.validatePublicKey(alice.publicKey, level), true)
    })

    for (const [reason, key] of Object.entries(invalidPublicKeys(bob.publicKey, level))) {
      it(`reject a public key that ${reason} with the same error`, () => {
        assert.equal(native.validatePublicKey(key, level), false)
        assert.equal(wasm.validatePublicKey(key, level), false)

        const error = failure(() => native.deriveSharedSecret(alice.secretKey, key, level))
        assert.equal(error.code, 'ERR_MIKE_INVALID_PUBLIC_KEY')
        assert.deepEqual(
          failure(() => wasm.deriveSharedSecret(alice.secretKey, key, level)),
          error
        )
      })
    }
  })
}

describe('@mike.js/native and @mike.js/wasm', () => {
  it('read a null level as level I', () => {
    const level = null as unknown as Level
    for (const [, mike] of packages) assert.equal(mike.generateKeypair(level).publicKey.length, 80)
  })

  it('reject other levels with the same error, whatever their type', () => {
    for (const level of ['', 'i', 'II', 1, true, {}, ['I'], Symbol('I')]) {
      const error = failure(() => native.generateKeypair(level as Level))
      assert.equal(error.code, 'ERR_MIKE_INVALID_LEVEL')
      assert.deepEqual(
        failure(() => wasm.generateKeypair(level as Level)),
        error
      )
    }
  })
})
