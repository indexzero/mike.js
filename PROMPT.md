Initialize and implement the `mike.js` pnpm monorepo exposing `tensor-MIKE/mike_rs` to Node.js via both a native `napi-rs` addon and a `wasm-bindgen` WebAssembly package, plus a hybrid X25519 + MIKE combiner.

### 1. Monorepo Layout & Workspace Setup
Create or configure the root `pnpm-workspace.yaml` and `package.json` to match this exact directory structure (`src/` acts as the workspace packages directory):

```text
mike.js/
  pnpm-workspace.yaml        # packages: ["src/*"]
  package.json               # root scripts: build, test, bench, clean
  Cargo.toml                 # optional Rust workspace for shared target caching
  src/
    mike.rs/                 # @mike.js/native (napi-rs native Node.js addon)
    mike.wasm/               # @mike.js/wasm (wasm-bindgen dual ESM/CJS target)
    mike.js/                 # mike.js (placeholder package stub for future pure-JS/TS + hybrid wrapper)
```

### 2. Upstream Crate Inspection (`tensor-MIKE/mike_rs`)
Before writing Rust bindings:
1. Inspect `https://github.com` (clone temporarily into `/tmp/mike_rs` or fetch `Cargo.toml` and `src/lib.rs`) to verify the exact crate name, feature flags (e.g., parameter sets like `p308_633` / NIST Level I, III, V, `std` vs `no_std`, and RNG/getrandom features), and public Rust API signatures for key generation, public-key validation, and shared-secret derivation.
2. Pin `mike_rs` via Git (`git = "https://github.com"`) in both `src/mike.rs/Cargo.toml` and `src/mike.wasm/Cargo.toml`.

### 3. Package Specifications

#### A. `src/mike.rs/` (`@mike.js/native` via `@napi-rs/cli`)
- Configure `crate-type = ["cdylib"]` with `napi = { version = "2", features = ["napi8"] }` and `napi-derive = "2"`.
- Expose clean TypeScript-typed functions accepting/returning `Buffer` or `Uint8Array` (and an optional parameter-level enum/string, defaulting to NIST Level I):
  - `generateKeypair(level?: SecurityLevel): { publicKey: Buffer; secretKey: Buffer }`
  - `validatePublicKey(publicKey: Buffer, level?: SecurityLevel): boolean`
  - `deriveSharedSecret(secretKey: Buffer, peerPublicKey: Buffer, level?: SecurityLevel): Buffer`
  - `hybridDerive(localMikeSecret: Buffer, peerMikePublic: Buffer, localX25519Secret: Buffer, peerX25519Public: Buffer, level?: SecurityLevel): Buffer` (implementing the HKDF-SHA256 combiner `HKDF(mike_ss || x25519_ss || sorted(pk_A, pk_B))` cleanly in TypeScript/Node `node:crypto` alongside the native bindings).
- Ensure `deriveSharedSecret` ALWAYS runs MIKE's supersingularity/canonical public-key validation check before computing the shared secret and throws a JS `Error` if validation fails.
- Configure `package.json` build scripts using `napi build --platform --release` and generate `index.d.ts` and `index.js`.

#### B. `src/mike.wasm/` (`@mike.js/wasm` via `wasm-bindgen` / `wasm-pack`)
- Configure `crate-type = ["cdylib", "rlib"]` with `wasm-bindgen = "0.2"` and `getrandom` configured with the `js` feature so key generation works in both Node.js and browsers.
- Expose matching `Uint8Array`-based functions (`generateKeypair`, `validatePublicKey`, `deriveSharedSecret`) with identical error semantics on invalid public keys.
- Build both Node (`--target nodejs`) and bundler/ESM (`--target bundler`) outputs wired cleanly via conditional `exports` in `src/mike.wasm/package.json`.

#### C. `src/mike.js/` (`mike.js` placeholder)
- Leave `src/mike.js/` minimal as a clean workspace stub (`package.json`, `tsconfig.json`, and an empty `src/index.ts` with a TODO comment) ready for a future pure-TS/hybrid implementation.

### 4. Verification & Cross-Compatibility Tests
1. Add a test suite (using `node:test` + native Node TypeScript execution) verifying:
   - Keypair generation, public-key validation (rejecting mutated/non-supersingular byte arrays), and shared secret agreement (`Alice -> Bob === Bob -> Alice`) inside `@mike.js/native`.
   - Identical test suite inside `@mike.js/wasm`.
   - **Cross-implementation interoperability**: a keypair generated in `@mike.js/native` derives the exact same shared secret when exchanged with a keypair generated in `@mike.js/wasm`.
2. Run `pnpm install`, `pnpm build`, and `pnpm test` end-to-end and fix any compiler, linker, or `wasm32` target issues until everything passes cleanly.
