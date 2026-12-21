import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { expect } from 'aegir/chai'

const execFileAsync = promisify(execFile)
const cryptoIndexUrl = new URL('../src/crypto/index.js', import.meta.url).href

function roundTripScript (setup: string): string {
  return `
    ${setup}
    const { defaultCrypto, asCrypto } = await import(${JSON.stringify(cryptoIndexUrl)})
    const k = new Uint8Array(32).fill(1)
    const nonce = new Uint8Array(12)
    const ad = new Uint8Array(0)
    const plaintext = new TextEncoder().encode('hello')
    const ciphertext = defaultCrypto.chaCha20Poly1305Encrypt(plaintext, nonce, ad, k)
    const decrypted = defaultCrypto.chaCha20Poly1305Decrypt(ciphertext, nonce, ad, k)
    let asError
    try {
      asCrypto.chaCha20Poly1305Encrypt(plaintext, nonce, ad, k)
    } catch (err) {
      asError = err.message
    }
    if (asError !== 'WebAssembly is not available in this environment') {
      throw new Error('Expected asCrypto to throw, got: ' + asError)
    }
    process.stdout.write(new TextDecoder().decode(decrypted.subarray()))
  `
}

describe('node', () => {
  beforeEach(function () {
    if (process.versions.electron != null) {
      this.skip()
    }
  })

  it('should load and encrypt without WebAssembly (V8 --jitless)', async () => {
    const script = roundTripScript(`
      if (typeof WebAssembly !== 'undefined') throw new Error('WebAssembly should be unavailable')
    `)

    const { stdout } = await execFileAsync(process.execPath, ['--jitless', '--input-type=module', '-e', script])

    expect(stdout).to.equal('hello')
  })

  it('should load and encrypt when WebAssembly compilation is disallowed', async () => {
    const script = roundTripScript(`
      WebAssembly.Module = function () {
        throw new WebAssembly.CompileError('Wasm code generation disallowed by embedder')
      }
    `)

    const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script])

    expect(stdout).to.equal('hello')
  })

  it('should load and encrypt when WebAssembly instantiation is disallowed', async () => {
    const script = roundTripScript(`
      WebAssembly.Instance = function () {
        throw new WebAssembly.CompileError('Wasm instantiation disallowed by embedder')
      }
    `)

    const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script])

    expect(stdout).to.equal('hello')
  })
})
