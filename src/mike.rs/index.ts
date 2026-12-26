/// <reference types="node" preserve="true" />
import { createPrivateKey, createPublicKey, diffieHellman, hkdfSync } from 'node:crypto'
import { types } from 'node:util'
import * as binding from './binding.cjs'

/** NIST security level of a MIKE parameter set. */
export type SecurityLevel = 'I' | 'III' | 'V'
export const SecurityLevel = { I: 'I', III: 'III', V: 'V' } as const

export interface Keypair {
  publicKey: Buffer
  secretKey: Buffer
}

/** Generate a MIKE keypair from the system random number generator. */
export const generateKeypair: (level?: SecurityLevel) => Keypair = binding.generateKeypair

/** Whether `publicKey` is the canonical encoding of a supersingular curve at `level`. */
export const validatePublicKey: (publicKey: Uint8Array, level?: SecurityLevel) => boolean =
  binding.validatePublicKey

/**
 * Derive the 32-byte MIKE shared secret. The peer's public key is always validated first.
 *
 * @throws `ERR_MIKE_INVALID_PUBLIC_KEY` or `ERR_MIKE_INVALID_SECRET_KEY`
 */
export const deriveSharedSecret: (
  secretKey: Uint8Array,
  peerPublicKey: Uint8Array,
  level?: SecurityLevel
) => Buffer = binding.deriveSharedSecret

// DER headers that turn a raw 32-byte X25519 key into PKCS#8 and SPKI.
const PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex')
const SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex')

/**
 * Derive a 32-byte secret that stays secure while either MIKE or X25519 does.
 *
 * X25519 keys are raw 32-byte values. With `pk = mikePublicKey || x25519PublicKey` for
 * each party, the output is HKDF-SHA256 with
 *
 * - `ikm = mikeSharedSecret || x25519SharedSecret || smaller pk || larger pk`, where the
 *   two `pk` values are in bytewise order so that both parties build the same input;
 * - an empty salt, because the parties share no public random value to use as one;
 * - `info = "mike.js/hybrid/v1/MIKE-<level>+X25519"`, which keeps the output separate from
 *   other uses of the same keys, other levels and later versions of this construction.
 *
 * The result authenticates neither party. The caller must authenticate the public keys.
 *
 * @throws `ERR_X25519_INVALID_PUBLIC_KEY`, `ERR_X25519_INVALID_SECRET_KEY`, or the errors
 * of {@link deriveSharedSecret}. No failure falls back to a single algorithm.
 */
export function hybridDerive(
  localMikeSecret: Uint8Array,
  peerMikePublic: Uint8Array,
  localX25519Secret: Uint8Array,
  peerX25519Public: Uint8Array,
  level?: SecurityLevel
): Buffer {
  // Not a default parameter: the bindings also read `null` as level I, and `info` must agree.
  level ??= 'I'
  const mikeSecret = binding.deriveSharedSecret(localMikeSecret, peerMikePublic, level)
  const x25519 = deriveX25519(localX25519Secret, peerX25519Public)

  const localPublic = Buffer.concat([
    binding.publicKeyOf(localMikeSecret, level),
    x25519.localPublic
  ])
  const peerPublic = Buffer.concat([peerMikePublic, peerX25519Public])
  const publicKeys = [localPublic, peerPublic].sort(Buffer.compare)

  const ikm = Buffer.concat([mikeSecret, x25519.sharedSecret, ...publicKeys])
  return Buffer.from(hkdfSync('sha256', ikm, '', `mike.js/hybrid/v1/MIKE-${level}+X25519`, 32))
}

function deriveX25519(secretKey: Uint8Array, peerPublicKey: Uint8Array) {
  // OpenSSL ignores bytes after a 32-byte key, so it cannot be trusted to check the length.
  // Check the type too, or the error from Buffer.concat would quote the secret key.
  if (!types.isUint8Array(secretKey) || secretKey.length !== 32) {
    throw x25519Error('ERR_X25519_INVALID_SECRET_KEY', 'Invalid X25519 secret key')
  }
  if (!types.isUint8Array(peerPublicKey) || peerPublicKey.length !== 32) {
    throw x25519Error('ERR_X25519_INVALID_PUBLIC_KEY', 'Invalid X25519 public key')
  }
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, secretKey]),
    format: 'der',
    type: 'pkcs8'
  })
  const publicKey = createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, peerPublicKey]),
    format: 'der',
    type: 'spki'
  })
  const localPublic = createPublicKey(privateKey)
    .export({ format: 'der', type: 'spki' })
    .subarray(SPKI_PREFIX.length)
  try {
    return { localPublic, sharedSecret: diffieHellman({ privateKey, publicKey }) }
  } catch (cause) {
    // The derivation fails when a low-order point makes the shared secret zero.
    throw x25519Error('ERR_X25519_INVALID_PUBLIC_KEY', 'Invalid X25519 public key', { cause })
  }
}

function x25519Error(code: string, message: string, options?: ErrorOptions): Error {
  return Object.assign(new Error(message, options), { code })
}
