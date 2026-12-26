# mike.js

MIKE (Module Isogeny Key Exchange) is a non-interactive key exchange designed to resist quantum
computers. As with X25519, two parties derive the same secret from their own secret key and the
other's public key, without exchanging any other messages. This repository makes the Rust
implementation, [`mike_rs`](https://github.com/tensor-MIKE/mike_rs), available to JavaScript.

MIKE and `mike_rs` are new and unaudited. Read the [security notes](#security-notes) before using
this code.

## Packages

| Package | Directory | Contents |
| --- | --- | --- |
| `@mike.js/native` | `src/mike.rs` | Native Node.js addon, and a hybrid of MIKE and X25519 |
| `@mike.js/wasm` | `src/mike.wasm` | WebAssembly for Node.js and bundlers |
| `mike.js` | `src/mike.js` | Empty placeholder for a TypeScript implementation |

Both implementations give the same results and throw the same errors. The native addon is four to
five times as fast on an Apple M1 Max; run `pnpm bench` to compare them on your machine.

## Build

The packages are not published, so build them from source. You need:

- Node.js 22.19 or later. The built packages themselves need Node.js 22 or later.
- pnpm 10.
- Rust 1.85 or later, with the WebAssembly target: `rustup target add wasm32-unknown-unknown`.
- A network connection for the first build. Cargo fetches crates from crates.io and `mike_rs` from
  GitHub, and `wasm-pack` fetches the tools listed below.

```sh
pnpm install
pnpm build
pnpm test
```

A full build takes several minutes, mostly in `wasm-opt`. `pnpm typecheck` and `pnpm bench` also
need a finished build. `pnpm clean` deletes all build output.

No install scripts are needed, so `ignore-scripts=true` works. Instead, the first build downloads
prebuilt programs:

- The `wasm-pack` npm package downloads the `wasm-pack` program from its GitHub releases into
  `node_modules`. It does not verify a checksum.
- `wasm-pack` downloads `wasm-bindgen` and `wasm-opt` into its own cache directory, which on macOS
  is `~/Library/Caches/.wasm-pack`.

The native build contains a binary only for the platform it was built on.

## Usage

### `@mike.js/native`

```js
import { deriveSharedSecret, generateKeypair } from '@mike.js/native'

const alice = generateKeypair()
const bob = generateKeypair()

const a = deriveSharedSecret(alice.secretKey, bob.publicKey)
const b = deriveSharedSecret(bob.secretKey, alice.publicKey)
console.log(a.equals(b)) // true
```

Keys can be passed as a `Buffer` or any other `Uint8Array`. Results are `Buffer`s. The package is an
ES module, so loading it with `require` needs Node.js 22.12 or later.

### `@mike.js/wasm`

The functions are the same, but results are plain `Uint8Array`s. Every function takes the security
level as an optional last argument, in both packages.

```js
import { deriveSharedSecret, generateKeypair, SecurityLevel } from '@mike.js/wasm'

const level = SecurityLevel.III // or just 'III'
const alice = generateKeypair(level)
const bob = generateKeypair(level)

const a = deriveSharedSecret(alice.secretKey, bob.publicKey, level)
const b = deriveSharedSecret(bob.secretKey, alice.publicKey, level)
console.log(Buffer.compare(a, b) === 0) // true
```

In Node.js, `require('@mike.js/wasm')` also works. Elsewhere, the package needs a bundler that can
import `.wasm` files as modules, such as webpack with `experiments.asyncWebAssembly`. That output is
tested in Node.js, but not yet with a bundler or in a browser. The `.wasm` file is 4.6 MB, or 1.5 MB
with gzip.

When you bundle code to run in Node.js, mark both packages as external. The bundler does not copy
`mike_bg.wasm`, so a bundle that includes `@mike.js/wasm` builds but fails when it starts.

### `validatePublicKey`

Use this to check a key that you want to store but not use yet. `deriveSharedSecret` always runs the
same check itself.

```js
import { generateKeypair, validatePublicKey } from '@mike.js/native'

const { publicKey } = generateKeypair('V')
console.log(validatePublicKey(publicKey, 'V')) // true

publicKey[0] ^= 1
console.log(validatePublicKey(publicKey, 'V')) // false
```

### `hybridDerive`

`@mike.js/native` can combine MIKE with X25519. The result is meant to stay secret as long as either
of the two is secure. X25519 keys are raw 32-byte values.

```js
import { generateKeyPairSync } from 'node:crypto'
import { generateKeypair, hybridDerive } from '@mike.js/native'

function generateX25519() {
  const { x, d } = generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' })
  return { publicKey: Buffer.from(x, 'base64url'), secretKey: Buffer.from(d, 'base64url') }
}

const alice = { mike: generateKeypair(), x25519: generateX25519() }
const bob = { mike: generateKeypair(), x25519: generateX25519() }

const a = hybridDerive(
  alice.mike.secretKey,
  bob.mike.publicKey,
  alice.x25519.secretKey,
  bob.x25519.publicKey
)
const b = hybridDerive(
  bob.mike.secretKey,
  alice.mike.publicKey,
  bob.x25519.secretKey,
  alice.x25519.publicKey
)
console.log(a.equals(b)) // true
```

The output is 32 bytes of HKDF-SHA256 (RFC 5869), where `||` joins byte strings:

```text
pk_A = mike_public_key_A || x25519_public_key_A
pk_B = mike_public_key_B || x25519_public_key_B

ikm  = mike_shared_secret || x25519_shared_secret || first || second
salt = empty
info = "mike.js/hybrid/v1/MIKE-<level>+X25519"
```

`first` and `second` are `pk_A` and `pk_B` in ascending bytewise order, so both parties build the
same input. `<level>` is `I`, `III` or `V`.

## Levels and sizes

The level names are the NIST security categories that the parameter sets target. The default is `I`.
Sizes are in bytes.

| Level | Parameter set | Public key | Secret key | Shared secret |
| --- | --- | ---: | ---: | ---: |
| `I` | `p308_633` | 80 | 29 | 32 |
| `III` | `p474_593` | 122 | 43 | 32 |
| `V` | `p628_317` | 160 | 57 | 32 |

These are the default "FastMIKE" parameters of `mike_rs`. It also has larger "RigorousMIKE"
parameters for each level, behind its `conservative_parameters` feature, which these packages do not
enable.

## Errors

Failures throw an `Error` with one of these `code` values. An invalid public key makes
`validatePublicKey` return `false` instead.

| Code | Cause |
| --- | --- |
| `ERR_MIKE_INVALID_LEVEL` | The level is not `'I'`, `'III'` or `'V'` |
| `ERR_MIKE_INVALID_PUBLIC_KEY` | The MIKE public key has the wrong length, is not canonical, or is not a supersingular curve |
| `ERR_MIKE_INVALID_SECRET_KEY` | The MIKE secret key has the wrong length or a value that `generateKeypair` cannot produce |
| `ERR_MIKE_RNG_FAILURE` | The system random number generator failed |
| `ERR_X25519_INVALID_PUBLIC_KEY` | `hybridDerive` only: the X25519 public key is not a 32-byte `Uint8Array`, or is a low-order point |
| `ERR_X25519_INVALID_SECRET_KEY` | `hybridDerive` only: the X25519 secret key is not a 32-byte `Uint8Array` |

The `ERR_MIKE_*` codes do not cover keys of the wrong JavaScript type, such as strings.
`@mike.js/native` throws an error with the code `InvalidArg` for those. `@mike.js/wasm` does not
check the type and may convert the value to bytes.

## Security notes

- MIKE and `mike_rs` are new and unaudited. The first commit to `mike_rs` is from October 2026, and
  its repository mentions no audit. This repository has not been audited either.
- `mike_rs` is not on crates.io. Both packages pin it to one Git commit, so upstream fixes arrive only
  when that commit is updated in both `Cargo.toml` files.
- Secret keys and shared secrets are not wiped from memory after use. `mike_rs` does not wipe its own
  copies, so wiping the ones made here would not remove them all.
- `validatePublicKey` costs about as much as `deriveSharedSecret`, which already validates the key.
  Calling both for the same key does the work twice.
- `hybridDerive` authenticates neither party, so you must make sure that the public keys belong to
  whom you expect. With long-term keys it also has no forward secrecy: the same keys always give the
  same output, and anyone who later obtains either party's secret keys can compute it.

## License

Apache-2.0; see [LICENSE](LICENSE). The built packages contain compiled code from `mike_rs`, which
has the same license.
