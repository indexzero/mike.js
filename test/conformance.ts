import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import vectors from './vectors.json' with { type: 'json' }

export type Level = 'I' | 'III' | 'V'

/** The API that `@mike.js/native` and `@mike.js/wasm` have in common. */
export interface Mike {
  generateKeypair(level?: Level): { publicKey: Uint8Array; secretKey: Uint8Array }
  validatePublicKey(publicKey: Uint8Array, level?: Level): boolean
  deriveSharedSecret(secretKey: Uint8Array, peerPublicKey: Uint8Array, level?: Level): Uint8Array
}

/** Each field has characteristic `p = c * 2^f - 1`. Keys are little-endian. */
export const PARAMETERS = {
  I: { p: 633n * 2n ** 308n - 1n, publicKeyLength: 80, secretKeyLength: 29 },
  III: { p: 593n * 2n ** 474n - 1n, publicKeyLength: 122, secretKeyLength: 43 },
  V: { p: 317n * 2n ** 628n - 1n, publicKeyLength: 160, secretKeyLength: 57 }
} as const

export const LEVELS = ['I', 'III', 'V'] as const

const INVALID_PUBLIC_KEY = {
  name: 'Error',
  code: 'ERR_MIKE_INVALID_PUBLIC_KEY',
  message: 'Invalid MIKE public key'
}
const INVALID_SECRET_KEY = {
  name: 'Error',
  code: 'ERR_MIKE_INVALID_SECRET_KEY',
  message: 'Invalid MIKE secret key'
}
const INVALID_LEVEL = {
  name: 'Error',
  code: 'ERR_MIKE_INVALID_LEVEL',
  message: "Invalid security level: expected 'I', 'III' or 'V'"
}

/** Known answers from the test data in `mike_rs`, as plain `Uint8Array`s. */
export function knownAnswers(level: Level) {
  const { alice, bob, sharedSecret } = vectors[level]
  const bytes = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'))
  return {
    alice: { publicKey: bytes(alice.publicKey), secretKey: bytes(alice.secretKey) },
    bob: { publicKey: bytes(bob.publicKey), secretKey: bytes(bob.secretKey) },
    sharedSecret: bytes(sharedSecret)
  }
}

function encode(x: bigint, length: number): Uint8Array {
  return Uint8Array.from({ length }, (_, i) => Number((x >> BigInt(8 * i)) & 0xffn))
}

function decode(bytes: Uint8Array): bigint {
  return bytes.reduceRight((x, byte) => (x << 8n) | BigInt(byte), 0n)
}

/** Encode the curve coefficient `A = re + im * i` as a public key. */
function encodeA(re: bigint, im: bigint, level: Level): Uint8Array {
  const half = PARAMETERS[level].publicKeyLength / 2
  return new Uint8Array([...encode(re, half), ...encode(im, half)])
}

/** Byte strings that are not public keys, by the check that should reject them. */
export function invalidPublicKeys(publicKey: Uint8Array, level: Level): Record<string, Uint8Array> {
  const { p } = PARAMETERS[level]
  const half = publicKey.length / 2
  const re = decode(publicKey.subarray(0, half))
  const im = decode(publicKey.subarray(half))
  const startingCurve = Buffer.from(vectors[level].startingCurve, 'hex')
  const quarter = (p + 1n) / 4n
  const flip = (index: number) => publicKey.map((byte, i) => (i === index ? byte ^ 1 : byte))
  return {
    'is empty': new Uint8Array(),
    'is one byte short': publicKey.slice(0, -1),
    'is one byte long': new Uint8Array([...publicKey, 0]),
    'is all zeros': new Uint8Array(publicKey.length),
    'is all ones': new Uint8Array(publicKey.length).fill(0xff),
    'has a real part equal to p': encodeA(p, im, level),
    'has an imaginary part equal to p': encodeA(re, p, level),
    'is in the base field': encodeA(re, 0n, level),
    // mike_rs starts from a curve in the base field. Negating it gives the canonical twin,
    // for which `shared_secret` returns a secret, so only the base-field check rejects it.
    'is a supersingular curve in the base field': encodeA(
      p - decode(startingCurve.subarray(0, half)),
      0n,
      level
    ),
    'is a singular curve': encodeA(2n, 0n, level),
    'is an ordinary curve': encodeA(0n, 1n, level),
    // A = (9 - 7i) / 4 is a square, and the real part of A^2 is 2.
    'makes mike_rs search forever for a torsion point': encodeA(
      (9n * quarter) % p,
      ((p - 7n) * quarter) % p,
      level
    ),
    'is the non-canonical twin of a valid key': encodeA(p - re, p - im, level),
    'has a bit flipped in the real part': flip(0),
    'has a bit flipped in the imaginary part': flip(half)
  }
}

/** Run the suite that every MIKE implementation in this repository must pass. */
export function conformance(name: string, mike: Mike): void {
  describe(name, () => {
    for (const level of LEVELS) {
      const { publicKeyLength, secretKeyLength } = PARAMETERS[level]
      const known = knownAnswers(level)

      describe(`MIKE-${level}`, () => {
        it('generates distinct, valid keypairs', () => {
          const a = mike.generateKeypair(level)
          const b = mike.generateKeypair(level)
          assert.ok(a.publicKey instanceof Uint8Array && a.secretKey instanceof Uint8Array)
          assert.equal(a.publicKey.length, publicKeyLength)
          assert.equal(a.secretKey.length, secretKeyLength)
          assert.notDeepEqual(a.publicKey, b.publicKey)
          assert.notDeepEqual(a.secretKey, b.secretKey)
          assert.equal(mike.validatePublicKey(a.publicKey, level), true)
          assert.equal(mike.validatePublicKey(b.publicKey, level), true)
        })

        it('agrees on a shared secret in both directions', () => {
          const alice = mike.generateKeypair(level)
          const bob = mike.generateKeypair(level)
          const secret = mike.deriveSharedSecret(alice.secretKey, bob.publicKey, level)
          assert.ok(secret instanceof Uint8Array)
          assert.equal(secret.length, 32)
          assert.deepEqual(secret, mike.deriveSharedSecret(bob.secretKey, alice.publicKey, level))

          const eve = mike.generateKeypair(level)
          assert.notDeepEqual(secret, mike.deriveSharedSecret(eve.secretKey, bob.publicKey, level))
        })

        it('matches the mike_rs known answers', () => {
          const { alice, bob, sharedSecret } = known
          const derive = (secretKey: Uint8Array, publicKey: Uint8Array) =>
            new Uint8Array(mike.deriveSharedSecret(secretKey, publicKey, level))
          assert.deepEqual(derive(alice.secretKey, bob.publicKey), sharedSecret)
          assert.deepEqual(derive(bob.secretKey, alice.publicKey), sharedSecret)
        })

        for (const [reason, key] of Object.entries(invalidPublicKeys(known.bob.publicKey, level))) {
          it(`rejects a public key that ${reason}`, () => {
            assert.equal(mike.validatePublicKey(key, level), false)
            assert.throws(
              () => mike.deriveSharedSecret(known.alice.secretKey, key, level),
              INVALID_PUBLIC_KEY
            )
          })
        }

        it('rejects malformed secret keys', () => {
          const { alice, bob } = known
          const malformed = [
            new Uint8Array(),
            alice.secretKey.slice(1),
            new Uint8Array([...alice.secretKey, 0]),
            // Every MIKE scalar is 3 mod 8.
            alice.secretKey.map((byte, i) => (i === 0 ? byte ^ 1 : byte)),
            // The top bits of the last byte are always clear.
            alice.secretKey.map((byte, i) => (i === secretKeyLength - 1 ? byte | 0x80 : byte))
          ]
          for (const secretKey of malformed) {
            assert.throws(
              () => mike.deriveSharedSecret(secretKey, bob.publicKey, level),
              INVALID_SECRET_KEY
            )
          }
        })
      })
    }

    it('defaults to level I', () => {
      const { alice, bob, sharedSecret } = knownAnswers('I')
      assert.equal(mike.generateKeypair().publicKey.length, PARAMETERS.I.publicKeyLength)
      assert.equal(mike.validatePublicKey(bob.publicKey), true)
      assert.deepEqual(
        new Uint8Array(mike.deriveSharedSecret(alice.secretKey, bob.publicKey)),
        sharedSecret
      )
    })

    it('rejects a public key from another level', () => {
      assert.equal(mike.validatePublicKey(knownAnswers('III').bob.publicKey, 'I'), false)
      assert.equal(mike.validatePublicKey(knownAnswers('I').bob.publicKey, 'III'), false)
    })

    it('rejects an unknown level', () => {
      const { alice, bob } = knownAnswers('I')
      const level = 'II' as Level
      assert.throws(() => mike.generateKeypair(level), INVALID_LEVEL)
      assert.throws(() => mike.validatePublicKey(bob.publicKey, level), INVALID_LEVEL)
      assert.throws(
        () => mike.deriveSharedSecret(alice.secretKey, bob.publicKey, level),
        INVALID_LEVEL
      )
    })

    it('accepts Buffers and views into larger buffers, and leaves them unchanged', () => {
      const { alice, bob, sharedSecret } = knownAnswers('I')
      const backing = new Uint8Array([1, 2, 3, ...bob.publicKey, 4, 5])
      const view = backing.subarray(3, 3 + bob.publicKey.length)
      const before = backing.slice()
      assert.equal(mike.validatePublicKey(view), true)
      assert.deepEqual(
        new Uint8Array(mike.deriveSharedSecret(Buffer.from(alice.secretKey), view)),
        sharedSecret
      )
      assert.deepEqual(backing, before)
    })
  })
}
