import { defaultLogger } from '@libp2p/logger'
import { multiaddrConnectionPair } from '@libp2p/utils'
import { expect } from 'aegir/chai'
import { stubInterface } from 'sinon-ts'
import { equals as uint8ArrayEquals } from 'uint8arrays/equals'
import { NoiseHFS, NOISE_HFS_IDENTITY_BOUND_PROTOCOL_ID } from '../src/noise-hfs.js'
import { Noise } from '../src/noise.js'
import {
  canonicalProtocols,
  DowngradeDetectedError,
  expectedProtocol,
  toTranscriptBindingConfig,
  transcriptSignaturePayload
} from '../src/transcript-binding.js'
import { createHandshakePayload, decodeHandshakePayload, getSignaturePayload } from '../src/utils.js'
import { createPeerIdsFromFixtures } from './fixtures/peer.js'
import type { TranscriptBindingInit } from '../src/noise.js'
import type { PeerId, PrivateKey, Upgrader } from '@libp2p/interface'

const HFS = '/noise-mlkem768-hfs/0.2.0'
const CLASSICAL = '/noise'
const HFS_BOUND = NOISE_HFS_IDENTITY_BOUND_PROTOCOL_ID
// Stands in for a protocol both peers prefer over the one in use, which is
// the state a tampered negotiation leaves behind.
const STRONGER = '/noise-future/1.0.0'

describe('transcript binding', () => {
  let remotePeer: { peerId: PeerId, privateKey: PrivateKey }
  let localPeer: { peerId: PeerId, privateKey: PrivateKey }

  before(async () => {
    [localPeer, remotePeer] = await createPeerIdsFromFixtures(2)
  })

  function makeNoise (peer: { peerId: PeerId, privateKey: PrivateKey }, transcriptBinding?: TranscriptBindingInit): Noise {
    return new Noise({
      ...peer,
      logger: defaultLogger(),
      upgrader: stubInterface<Upgrader>({
        getStreamMuxers: () => new Map()
      })
    }, { transcriptBinding })
  }

  /**
   * Run a full handshake between two peers with the given binding options.
   *
   * Both instances are `/noise`, so `actualProtocol` is `/noise` on both
   * sides. A peer listing HFS ahead of `/noise` while the session runs
   * `/noise` is exactly the state an on-path downgrade leaves behind.
   */
  async function handshake (initOpts?: TranscriptBindingInit, respOpts?: TranscriptBindingInit): Promise<void> {
    const [inboundConnection, outboundConnection] = multiaddrConnectionPair()

    await Promise.all([
      makeNoise(localPeer, initOpts).secureOutbound(outboundConnection, { remotePeer: remotePeer.peerId }),
      makeNoise(remotePeer, respOpts).secureInbound(inboundConnection, { remotePeer: localPeer.peerId })
    ])
  }

  describe('canonical encoding', () => {
    it('distinguishes lists that plain concatenation would collide', () => {
      // Without length prefixes both encode to the bytes 'abc', so a single
      // signature would be valid for two different protocol lists.
      expect(uint8ArrayEquals(canonicalProtocols(['ab', 'c']), canonicalProtocols(['a', 'bc']))).to.equal(false)
    })

    it('is order sensitive', () => {
      expect(uint8ArrayEquals(canonicalProtocols([HFS, CLASSICAL]), canonicalProtocols([CLASSICAL, HFS]))).to.equal(false)
    })

    it('encodes each entry as a uint16 length followed by its utf-8 bytes', () => {
      expect(canonicalProtocols(['ab'])).to.deep.equal(Uint8Array.from([0, 2, 0x61, 0x62]))
      expect(canonicalProtocols([])).to.deep.equal(new Uint8Array(0))
    })

    it('refuses an implausible number of protocols', () => {
      expect(() => canonicalProtocols(new Array(33).fill('/noise'))).to.throw(/too many security protocols/)
    })

    it('matches a hand-computed encoding', () => {
      // 0002 'a' 'b' 0001 'c', written out rather than derived from the code
      // under test, so the vector asserts the format and not just itself.
      expect(canonicalProtocols(['ab', 'c'])).to.deep.equal(Uint8Array.from([0x00, 0x02, 0x61, 0x62, 0x00, 0x01, 0x63]))
    })

    it('refuses a list whose encoding exceeds the cap', () => {
      // 32 identifiers of 0xffff bytes would be about 2 MiB, far past the
      // Noise message the list travels in, so the total is capped as well.
      const perEntry = 2048
      expect(() => canonicalProtocols(['x'.repeat(perEntry), 'y'.repeat(perEntry)])).to.throw(/encoded security protocol list/)
    })

    it('accepts a list exactly at the cap', () => {
      const body = (4096 - 4) / 2
      expect(canonicalProtocols(['x'.repeat(body), 'y'.repeat(body)]).byteLength).to.equal(4096)
    })
  })

  describe('expected protocol', () => {
    it('is the dialer\'s first choice that the listener supports', () => {
      expect(expectedProtocol([HFS, CLASSICAL], [CLASSICAL, HFS])).to.equal(HFS)
    })

    it('follows the dialer\'s order, not the listener\'s', () => {
      expect(expectedProtocol([CLASSICAL, HFS], [HFS, CLASSICAL])).to.equal(CLASSICAL)
    })

    it('is undefined when the two offers do not intersect', () => {
      expect(expectedProtocol([HFS], [CLASSICAL])).to.equal(undefined)
    })
  })

  describe('configuration', () => {
    it('keeps its own copy of the protocol list', () => {
      // The list is what gets signed and what the check compares against, so
      // a caller mutating its array later must not change either.
      const protocols = [HFS, CLASSICAL]
      const config = toTranscriptBindingConfig({ securityProtocols: protocols }, CLASSICAL)
      protocols.reverse()

      expect(config?.protocols).to.deep.equal([HFS, CLASSICAL])
    })

    it('rejects a protocol list that omits the encrypter\'s own protocol', () => {
      expect(() => toTranscriptBindingConfig({ securityProtocols: [HFS] }, CLASSICAL))
        .to.throw(/must include this encrypter's own protocol/)
    })

    it('defaults to enforcing the extension variant', () => {
      const config = toTranscriptBindingConfig({ securityProtocols: [CLASSICAL] }, CLASSICAL)

      expect(config).to.include({ mode: 'enforce', variant: 'extension', actualProtocol: CLASSICAL })
    })

    it('is disabled when the option is absent', () => {
      expect(toTranscriptBindingConfig(undefined, CLASSICAL)).to.equal(undefined)
    })
  })

  // The two variants are deployed in different places, so they are tested in
  // different places. `extension` is wire compatible and rides on the existing
  // /noise identifier; `identity` is not, so it lives on the hybrid encrypter
  // behind an identifier of its own. See TRANSCRIPT_BINDING_SPEC.md.
  describe('extension variant on /noise', () => {
    it('completes an honest handshake', async () => {
      await handshake(
        { securityProtocols: [CLASSICAL] },
        { securityProtocols: [CLASSICAL] }
      )
    })

    it('allows a session on the weaker protocol when the listener genuinely lacks the stronger one', async () => {
      // The dialer prefers HFS, the listener does not implement it, so
      // /noise is the honest outcome and must not be flagged.
      await handshake(
        { securityProtocols: [HFS, CLASSICAL] },
        { securityProtocols: [CLASSICAL] }
      )
    })

    it('refuses a session both peers should have run over the stronger protocol', async () => {
      // Both support HFS and both prefer it, yet the session is /noise.
      // Only a tampered negotiation produces that.
      await expect(handshake(
        { securityProtocols: [HFS, CLASSICAL] },
        { securityProtocols: [HFS, CLASSICAL] }
      )).to.eventually.be.rejected
        .with.property('message')
        .that.matches(/downgrade/)
    })

    it('continues but reports in warn mode', async () => {
      await handshake(
        { mode: 'warn', securityProtocols: [HFS, CLASSICAL] },
        { mode: 'warn', securityProtocols: [HFS, CLASSICAL] }
      )
    })

    it('does not check anything in off mode', async () => {
      await handshake(
        { mode: 'off', securityProtocols: [HFS, CLASSICAL] },
        { mode: 'off', securityProtocols: [HFS, CLASSICAL] }
      )
    })
  })

  describe('the identity variant is refused on /noise', () => {
    // /noise is an identifier every libp2p implementation already answers to,
    // so a peer using the identity variant under it would negotiate
    // successfully and then fail signature verification against all of them.
    // Refusing at construction turns a network partition into a config error.
    it('throws at construction rather than failing per connection', () => {
      expect(() => makeNoise(localPeer, { variant: 'identity', securityProtocols: [CLASSICAL] }))
        .to.throw(/not available on \/noise/)
    })

    it('throws in warn mode too, since mode cannot soften a signature mismatch', () => {
      expect(() => makeNoise(localPeer, { variant: 'identity', mode: 'warn', securityProtocols: [CLASSICAL] }))
        .to.throw(/not available on \/noise/)
    })

    it('permits the extension variant, which older peers ignore', () => {
      expect(() => makeNoise(localPeer, { variant: 'extension', securityProtocols: [CLASSICAL] }))
        .to.not.throw()
    })

    it('permits the identity variant when the mechanism is off', () => {
      expect(() => makeNoise(localPeer, { variant: 'identity', mode: 'off', securityProtocols: [CLASSICAL] }))
        .to.not.throw()
    })
  })

  describe('interoperability with peers that do not implement it', () => {
    it('accepts a peer that sends no binding, rather than treating it as an attack', async () => {
      // The responder is an older peer. The initiator cannot conclude anything
      // from the absent field, so the handshake must succeed.
      await handshake({ securityProtocols: [HFS, CLASSICAL] }, undefined)
    })

    it('is accepted by a peer that does not implement it', async () => {
      await handshake(undefined, { securityProtocols: [HFS, CLASSICAL] })
    })

    // The identity variant is no longer reachable on /noise at all, so the
    // incompatibility it used to produce per connection is now a construction
    // error. That is covered above; what remains for it is on the hybrid
    // encrypter, which carries its own identifier.
  })

  describe('identity variant on the hybrid encrypter', () => {
    function makeHfs (
      peer: { peerId: PeerId, privateKey: PrivateKey },
      transcriptBinding?: TranscriptBindingInit
    ): NoiseHFS {
      return new NoiseHFS({
        ...peer,
        logger: defaultLogger(),
        upgrader: stubInterface<Upgrader>({
          getStreamMuxers: () => new Map()
        })
      }, { transcriptBinding })
    }

    async function hfsHandshake (
      initOpts?: TranscriptBindingInit,
      respOpts?: TranscriptBindingInit
    ): Promise<void> {
      const [inboundConnection, outboundConnection] = multiaddrConnectionPair()

      await Promise.all([
        makeHfs(localPeer, initOpts).secureOutbound(outboundConnection, { remotePeer: remotePeer.peerId }),
        makeHfs(remotePeer, respOpts).secureInbound(inboundConnection, { remotePeer: localPeer.peerId })
      ])
    }

    // The identifier is what keeps the two apart. A peer binding with the
    // identity variant verifies a different message, so it must not answer to
    // the identifier used by peers that do not.
    it('advertises a different protocol identifier when the binding is on', () => {
      expect(makeHfs(localPeer, { variant: 'identity', securityProtocols: [HFS_BOUND] }).protocol)
        .to.equal(HFS_BOUND)
    })

    it('keeps the ordinary identifier for the extension variant', () => {
      expect(makeHfs(localPeer, { variant: 'extension', securityProtocols: [HFS] }).protocol)
        .to.equal(HFS)
    })

    it('keeps the ordinary identifier when the mechanism is off', () => {
      expect(makeHfs(localPeer, { variant: 'identity', mode: 'off', securityProtocols: [HFS] }).protocol)
        .to.equal(HFS)
      expect(makeHfs(localPeer).protocol).to.equal(HFS)
    })

    it('completes an honest handshake', async () => {
      await hfsHandshake(
        { variant: 'identity', securityProtocols: [HFS_BOUND] },
        { variant: 'identity', securityProtocols: [HFS_BOUND] }
      )
    })

    it('refuses a session both peers should have run over a protocol they both prefer', async () => {
      await expect(hfsHandshake(
        { variant: 'identity', securityProtocols: [STRONGER, HFS_BOUND] },
        { variant: 'identity', securityProtocols: [STRONGER, HFS_BOUND] }
      )).to.eventually.be.rejected
        .with.property('message')
        .that.matches(/downgrade/)
    })

    it('does not flag a session the listener genuinely could not improve on', async () => {
      await hfsHandshake(
        { variant: 'identity', securityProtocols: [STRONGER, HFS_BOUND] },
        { variant: 'identity', securityProtocols: [HFS_BOUND] }
      )
    })
  })

  describe('signature verification', () => {
    const payloadHash = Uint8Array.from({ length: 32 }, (_, i) => i)

    it('rejects a payload whose protocol list was altered in flight', async () => {
      const staticKey = Uint8Array.from({ length: 32 }, (_, i) => 255 - i)
      const bytes = await createHandshakePayload(
        localPeer.privateKey,
        staticKey,
        undefined,
        { payloadHash, protocols: [HFS, CLASSICAL], variant: 'extension' }
      )

      // An attacker strips HFS from the list so the victim believes only
      // /noise was ever on offer. The signature no longer covers the list.
      const { NoiseHandshakePayload } = await import('../src/proto/payload.js')
      const decoded = NoiseHandshakePayload.decode(bytes)
      const tampered = NoiseHandshakePayload.encode({
        ...decoded,
        extensions: {
          ...decoded.extensions,
          webtransportCerthashes: decoded.extensions?.webtransportCerthashes ?? [],
          streamMuxers: decoded.extensions?.streamMuxers ?? [],
          transcriptSig: decoded.extensions?.transcriptSig ?? new Uint8Array(0),
          securityProtocols: [CLASSICAL]
        }
      })

      await expect(decodeHandshakePayload(tampered, staticKey, localPeer.privateKey.publicKey, { payloadHash, variant: 'extension' }))
        .to.eventually.be.rejected
        .with.property('message')
        .that.matches(/transcript binding signature/)
    })

    it('rejects a binding signed against a different transcript', async () => {
      const staticKey = Uint8Array.from({ length: 32 }, (_, i) => 255 - i)
      const bytes = await createHandshakePayload(
        localPeer.privateKey,
        staticKey,
        undefined,
        { payloadHash, protocols: [CLASSICAL], variant: 'extension' }
      )

      // Same signed list, replayed into a different session.
      const otherHash = Uint8Array.from({ length: 32 }, () => 7)

      await expect(decodeHandshakePayload(bytes, staticKey, localPeer.privateKey.publicKey, { payloadHash: otherHash, variant: 'extension' }))
        .to.eventually.be.rejected
        .with.property('message')
        .that.matches(/transcript binding signature/)
    })

    /**
     * Re-encode a signed payload with some extension fields replaced, as an
     * on-path attacker would have to, or as a malformed peer might.
     */
    async function withExtensions (bytes: Uint8Array, changes: { securityProtocols?: string[], transcriptSig?: Uint8Array, identitySig?: Uint8Array }): Promise<Uint8Array> {
      const { NoiseHandshakePayload } = await import('../src/proto/payload.js')
      const decoded = NoiseHandshakePayload.decode(bytes)
      return NoiseHandshakePayload.encode({
        ...decoded,
        identitySig: changes.identitySig ?? decoded.identitySig,
        extensions: {
          webtransportCerthashes: decoded.extensions?.webtransportCerthashes ?? [],
          streamMuxers: decoded.extensions?.streamMuxers ?? [],
          securityProtocols: changes.securityProtocols ?? decoded.extensions?.securityProtocols ?? [],
          transcriptSig: changes.transcriptSig ?? decoded.extensions?.transcriptSig ?? new Uint8Array(0)
        }
      })
    }

    const staticKey = Uint8Array.from({ length: 32 }, (_, i) => 255 - i)

    async function signedPayload (variant: 'extension' | 'identity'): Promise<Uint8Array> {
      const bytes = await createHandshakePayload(localPeer.privateKey, staticKey, undefined, { payloadHash, protocols: [HFS, CLASSICAL], variant })
      return bytes.subarray()
    }

    it('rejects a list whose order was changed in flight', async () => {
      const tampered = await withExtensions(await signedPayload('extension'), { securityProtocols: [CLASSICAL, HFS] })

      await expect(decodeHandshakePayload(tampered, staticKey, localPeer.privateKey.publicKey, { payloadHash, variant: 'extension' }))
        .to.eventually.be.rejected.with.property('message').that.matches(/transcript binding signature/)
    })

    it('rejects a garbage transcript signature', async () => {
      const tampered = await withExtensions(await signedPayload('extension'), { transcriptSig: new Uint8Array(64) })

      await expect(decodeHandshakePayload(tampered, staticKey, localPeer.privateKey.publicKey, { payloadHash, variant: 'extension' }))
        .to.eventually.be.rejected.with.property('message').that.matches(/transcript binding signature/)
    })

    // An older peer sends neither field. One without the other is malformed
    // rather than old, and both travel under the handshake AEAD, so an
    // on-path attacker cannot produce it either. It is refused, and warn mode
    // cannot soften it, because decoding happens before any mode is applied.
    it('rejects a list sent without its signature', async () => {
      const partial = await withExtensions(await signedPayload('extension'), { transcriptSig: new Uint8Array(0) })

      await expect(decodeHandshakePayload(partial, staticKey, localPeer.privateKey.publicKey, { payloadHash, variant: 'extension' }))
        .to.eventually.be.rejected.with.property('message').that.matches(/partial transcript binding/)
    })

    it('rejects a signature sent without its list', async () => {
      const partial = await withExtensions(await signedPayload('extension'), { securityProtocols: [] })

      await expect(decodeHandshakePayload(partial, staticKey, localPeer.privateKey.publicKey, { payloadHash, variant: 'extension' }))
        .to.eventually.be.rejected.with.property('message').that.matches(/partial transcript binding/)
    })

    it('rejects a signed empty list under the identity variant', async () => {
      // No honest config produces an empty list, since it must name the
      // encrypter's own protocol. Accepting one would let the peer skip the
      // downgrade check under the variant that is meant to fail closed.
      const identitySig = await localPeer.privateKey.sign(getSignaturePayload(staticKey, { payloadHash, protocols: [] }).subarray())
      const empty = await withExtensions(await signedPayload('identity'), { securityProtocols: [], identitySig })

      await expect(decodeHandshakePayload(empty, staticKey, localPeer.privateKey.publicKey, { payloadHash, variant: 'identity' }))
        .to.eventually.be.rejected.with.property('message').that.matches(/identity binding lists nothing/)
    })

    it('binds the list and the transcript together, not separately', () => {
      // Moving a byte across the hash/list boundary must change the signed
      // message, otherwise the two fields could be traded off against
      // each other.
      const a = transcriptSignaturePayload(payloadHash, ['ab'])
      const b = transcriptSignaturePayload(payloadHash, ['a', 'b'])

      expect(uint8ArrayEquals(a, b)).to.equal(false)
    })
  })

  describe('error type', () => {
    it('is distinguishable from an ordinary handshake failure', async () => {
      const error = await handshake(
        { securityProtocols: [HFS, CLASSICAL] },
        { securityProtocols: [HFS, CLASSICAL] }
      ).then(() => undefined, (err: Error) => err)

      expect(error?.message).to.match(/downgrade/)
      expect(DowngradeDetectedError.code).to.equal('ERR_SECURITY_PROTOCOL_DOWNGRADE')
    })

    it('names itself, so it reads as more than a generic Error in logs', () => {
      const error = new DowngradeDetectedError('test')

      expect(error.name).to.equal('DowngradeDetectedError')
      expect(error.code).to.equal('ERR_SECURITY_PROTOCOL_DOWNGRADE')
    })
  })
})
