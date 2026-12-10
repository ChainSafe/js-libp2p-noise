import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { expect } from 'aegir/chai'

const execFileAsync = promisify(execFile)

describe('node', () => {
  it('should load and encrypt without WebAssembly (V8 --jitless)', async function () {
    if (process.versions.electron != null) {
      this.skip()
    }

    const script = `
      if (typeof WebAssembly !== 'undefined') throw new Error('WebAssembly should be unavailable')
      const { defaultCrypto } = await import(${JSON.stringify(new URL('../src/crypto/index.js', import.meta.url).href)})
      const k = new Uint8Array(32).fill(1)
      const nonce = new Uint8Array(12)
      const ad = new Uint8Array(0)
      const plaintext = new TextEncoder().encode('hello')
      const ciphertext = defaultCrypto.chaCha20Poly1305Encrypt(plaintext, nonce, ad, k)
      const decrypted = defaultCrypto.chaCha20Poly1305Decrypt(ciphertext, nonce, ad, k)
      process.stdout.write(new TextDecoder().decode(decrypted.subarray()))
    `

    const { stdout } = await execFileAsync(process.execPath, ['--jitless', '--input-type=module', '-e', script])

    expect(stdout).to.equal('hello')
  })
})
