import assert from 'node:assert/strict'
import { createHmac, generateKeyPairSync } from 'node:crypto'
import { describe, it } from 'node:test'
import { generateKeypair, hybridDerive, type SecurityLevel } from '@mike.js/native'
import { invalidPublicKeys, knownAnswers, LEVELS } from '../../../test/conformance.ts'

const hex = (value: string) => Buffer.from(value, 'hex')

/** The X25519 example from RFC 7748, section 6.1. */
const X25519 = {
  alice: {
    secretKey: hex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'),
    publicKey: hex('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
  },
  bob: {
    secretKey: hex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb'),
    publicKey: hex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
  },
  sharedSecret: hex('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')
}

const INVALID_X25519_PUBLIC_KEY = {
  name: 'Error',
  code: 'ERR_X25519_INVALID_PUBLIC_KEY',
  message: 'Invalid X25519 public key'
}
const INVALID_X25519_SECRET_KEY = {
  name: 'Error',
  code: 'ERR_X25519_INVALID_SECRET_KEY',
  message: 'Invalid X25519 secret key'
}

interface Party {
  mike: { publicKey: Uint8Array; secretKey: Uint8Array }
  x25519: { publicKey: Uint8Array; secretKey: Uint8Array }
}

function generateParty(level: SecurityLevel): Party {
  const { x, d } = generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' })
  assert.ok(x && d)
  return {
    mike: generateKeypair(level),
    x25519: { publicKey: Buffer.from(x, 'base64url'), secretKey: Buffer.from(d, 'base64url') }
  }
}

function derive(local: Party, peer: Party, level?: SecurityLevel): Buffer {
  return hybridDerive(
    local.mike.secretKey,
    peer.mike.publicKey,
    local.x25519.secretKey,
    peer.x25519.publicKey,
    level
  )
}

describe('hybridDerive', () => {
  for (const level of LEVELS) {
    const known = knownAnswers(level)
    const alice: Party = { mike: known.alice, x25519: X25519.alice }
    const bob: Party = { mike: known.bob, x25519: X25519.bob }

    describe(`MIKE-${level}`, () => {
      it('agrees in both directions', () => {
        const a = generateParty(level)
        const b = generateParty(level)
        const secret = derive(a, b, level)
        assert.ok(Buffer.isBuffer(secret))
        assert.equal(secret.length, 32)
        assert.deepEqual(secret, derive(b, a, level))
      })

      it('depends on both the MIKE key and the X25519 key', () => {
        const eve = generateParty(level)
        const outputs = [
          derive(alice, bob, level),
          derive(alice, { ...bob, mike: eve.mike }, level),
          derive(alice, { ...bob, x25519: eve.x25519 }, level),
          derive({ ...alice, mike: eve.mike }, bob, level),
          derive({ ...alice, x25519: eve.x25519 }, bob, level)
        ]
        assert.equal(new Set(outputs.map((output) => output.toString('hex'))).size, 5)
      })

      it('is HKDF-SHA256 over both secrets and the sorted public keys', () => {
        const publicKeys = [alice, bob]
          .map(({ mike, x25519 }) => Buffer.concat([mike.publicKey, x25519.publicKey]))
          .sort(Buffer.compare)
        const ikm = Buffer.concat([known.sharedSecret, X25519.sharedSecret, ...publicKeys])
        // RFC 5869: an absent salt is 32 zero bytes, and 32 bytes of output need one block.
        const prk = createHmac('sha256', Buffer.alloc(32)).update(ikm).digest()
        const expected = createHmac('sha256', prk)
          .update(`mike.js/hybrid/v1/MIKE-${level}+X25519\x01`)
          .digest()
        assert.deepEqual(derive(alice, bob, level), expected)
        assert.deepEqual(derive(bob, alice, level), expected)
      })

      it('passes MIKE errors through', () => {
        for (const publicKey of Object.values(invalidPublicKeys(bob.mike.publicKey, level))) {
          const peer = { ...bob, mike: { ...bob.mike, publicKey } }
          assert.throws(() => derive(alice, peer, level), {
            name: 'Error',
            code: 'ERR_MIKE_INVALID_PUBLIC_KEY',
            message: 'Invalid MIKE public key'
          })
        }
        const local = { ...alice, mike: { ...alice.mike, secretKey: new Uint8Array() } }
        assert.throws(() => derive(local, bob, level), {
          name: 'Error',
          code: 'ERR_MIKE_INVALID_SECRET_KEY',
          message: 'Invalid MIKE secret key'
        })
      })
    })
  }

  const known = knownAnswers('I')
  const alice: Party = { mike: known.alice, x25519: X25519.alice }
  const bob: Party = { mike: known.bob, x25519: X25519.bob }

  it('defaults to level I', () => {
    const secret = derive(alice, bob, 'I')
    assert.deepEqual(derive(alice, bob), secret)
    assert.deepEqual(derive(alice, bob, null as unknown as SecurityLevel), secret)
  })

  it('rejects an unknown level', () => {
    assert.throws(() => derive(alice, bob, 'II' as SecurityLevel), {
      name: 'Error',
      code: 'ERR_MIKE_INVALID_LEVEL'
    })
  })

  const invalidX25519PublicKeys = {
    'is empty': new Uint8Array(),
    'is one byte short': X25519.bob.publicKey.subarray(1),
    'is one byte long': Buffer.concat([X25519.bob.publicKey, Buffer.alloc(1)]),
    // Points of order 2, 4, 8 and 8, then the non-canonical encodings of 0 and 1.
    'is zero': new Uint8Array(32),
    'is one': hex(`01${'00'.repeat(31)}`),
    'has order 8': hex('e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800'),
    'has order 8 (second point)': hex(
      '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157'
    ),
    'encodes zero as p': hex(`ed${'ff'.repeat(30)}7f`),
    'encodes one as p + 1': hex(`ee${'ff'.repeat(30)}7f`)
  }
  for (const [reason, publicKey] of Object.entries(invalidX25519PublicKeys)) {
    it(`rejects an X25519 public key that ${reason}`, () => {
      const peer = { ...bob, x25519: { ...bob.x25519, publicKey } }
      assert.throws(() => derive(alice, peer), INVALID_X25519_PUBLIC_KEY)
    })
  }

  it('rejects X25519 secret keys of the wrong length', () => {
    const { secretKey } = alice.x25519
    for (const malformed of [
      new Uint8Array(),
      secretKey.subarray(1),
      Buffer.concat([secretKey, Buffer.alloc(1)])
    ]) {
      const local = { ...alice, x25519: { ...alice.x25519, secretKey: malformed } }
      assert.throws(() => derive(local, bob), INVALID_X25519_SECRET_KEY)
    }
  })

  it('rejects X25519 keys of the wrong type without quoting them', () => {
    for (const value of ['k'.repeat(32), Array(32).fill(1), new Uint16Array(32), undefined, null]) {
      const key = value as unknown as Uint8Array
      const local = { ...alice, x25519: { ...alice.x25519, secretKey: key } }
      assert.throws(() => derive(local, bob), INVALID_X25519_SECRET_KEY)
      const peer = { ...bob, x25519: { ...bob.x25519, publicKey: key } }
      assert.throws(() => derive(alice, peer), INVALID_X25519_PUBLIC_KEY)
    }
  })
})
