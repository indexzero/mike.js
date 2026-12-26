import assert from 'node:assert/strict'
import { it } from 'node:test'
import * as mike from '@mike.js/native'
import { conformance } from '../../../test/conformance.ts'

conformance('@mike.js/native', mike)

it('exports only the documented API', () => {
  assert.deepEqual(Object.keys(mike).sort(), [
    'SecurityLevel',
    'deriveSharedSecret',
    'generateKeypair',
    'hybridDerive',
    'validatePublicKey'
  ])
  assert.deepEqual(mike.SecurityLevel, { I: 'I', III: 'III', V: 'V' })
})

it('returns Buffers', () => {
  const { publicKey, secretKey } = mike.generateKeypair(mike.SecurityLevel.III)
  assert.ok(Buffer.isBuffer(publicKey))
  assert.ok(Buffer.isBuffer(secretKey))
  assert.ok(Buffer.isBuffer(mike.deriveSharedSecret(secretKey, publicKey, 'III')))
})
