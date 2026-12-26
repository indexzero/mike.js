import { execFileSync } from 'node:child_process'
import { appendFileSync, rmSync, writeFileSync } from 'node:fs'

process.chdir(import.meta.dirname)
rmSync('dist', { recursive: true, force: true })

for (const target of ['nodejs', 'bundler']) {
  const output = ['--out-dir', `dist/${target}`, '--out-name', 'mike', '--no-pack', '--no-gitignore']
  execFileSync('wasm-pack', ['build', '--release', '--target', target, ...output], {
    stdio: 'inherit'
  })
}

// The nodejs target is CommonJS, but the package is `type: module`.
writeFileSync('dist/nodejs/package.json', '{ "type": "commonjs" }\n')

// lib.rs declares the type of `SecurityLevel`.
const levels = "Object.freeze({ I: 'I', III: 'III', V: 'V' })"
appendFileSync('dist/nodejs/mike.js', `exports.SecurityLevel = ${levels}\n`)
appendFileSync('dist/bundler/mike.js', `export const SecurityLevel = ${levels}\n`)
