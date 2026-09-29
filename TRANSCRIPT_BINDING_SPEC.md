# Transcript-Bound Security Protocol Negotiation

Status: prototype / work in progress (milestone B)

## Problem

libp2p selects a connection encrypter with multistream-select, which runs
unauthenticated and in plaintext before any handshake. An active attacker on the
path can:

1. Strip a dialer's proposal for a preferred protocol, so the listener never
   sees that it was offered, or
2. Forge an `na` response, so the dialer believes the listener does not support
   the preferred protocol.

Either way both peers complete a perfectly valid handshake over the weaker of
the two protocols and neither can tell. `experiments/downgrade-demo` in the
pq-noise-artifacts repository demonstrates this end to end against
`/noise-mlkem768-hfs/0.2.0` and `/noise`.

Nothing in the current Noise handshake detects it. `identity_sig` covers the
string `noise-libp2p-static-key:` followed by the static public key, and nothing
else. It is a statement about a key, not about a session, so it is equally valid
in a downgraded session as in an honest one.

## Mechanism

Each peer states, inside the encrypted and authenticated handshake payload, the
ordered list of security protocols it has configured. Each peer then recomputes
what the negotiation should have produced and compares that against the protocol
it is actually running.

```
expected(dialerOffered, listenerSupported) =
    the first p in dialerOffered such that p is in listenerSupported
```

Both sides can evaluate this once the payloads have been exchanged:

| Role     | Has locally        | Learns from payload | Detects                       |
|----------|--------------------|---------------------|-------------------------------|
| Dialer   | its offered list   | listener's list     | a forged `na`                 |
| Listener | its supported list | dialer's list       | a stripped proposal           |

The selected protocol is never sent, because each peer already knows which
protocol it is running. If `expected` differs from that protocol, the
negotiation was tampered with.

This is the same shape as the TLS 1.3 downgrade sentinel in RFC 8446 section
4.1.3, with one difference: TLS signals a detected downgrade through a value the
server places in `ServerHello.random`, whereas here both peers independently
recompute the expected outcome from two signed lists.

## Binding

The list is only meaningful if it is bound to this session. A bare signed list
is a static claim about a peer's configuration, so an attacker could replay a
list signed at a time when the peer supported fewer protocols. Binding the
signature to the Noise handshake hash `h` makes the statement session-specific.

`h` at the moment a peer encrypts its handshake payload covers the protocol
name, the prologue, both ephemeral public keys and the static key material
exchanged so far. The peer that decrypts that payload holds the identical `h`
value at the corresponding point, which is the standard Noise transcript
property, so no extra round trip and no extra wire field are needed to agree on
what was signed.

Precisely: the signed `h` is the handshake hash after every token of the
message has been processed and immediately before `EncryptAndHash` is applied
to the payload, and the receiver uses `h` immediately before `DecryptAndHash`
of that payload. In XX that is after `s, es` in message B (responder) and after
`s, se` in message C (initiator). XXhfs is the same, except that message B
processes `ekem1` before `s, es`, so the responder's signed `h` also covers the
KEM ciphertext. It is not the value after the payload's own `MixHash`. This is the
likeliest point for two implementations to disagree by one token, and the
shared vectors do not yet pin it at handshake level (see Gates).

## Two variants under evaluation

The prototype implements both so the cost and the complexity can be compared
rather than asserted.

### Variant A: separate signature in the extension registry

`NoiseExtensions` gains two fields:

```proto
message NoiseExtensions {
    repeated bytes webtransport_certhashes = 1;
    repeated string stream_muxers = 2;
    // Field 3 is skipped: py-libp2p already ships it as its own early_data
    // extension. See Cross-implementation vectors below.
    repeated string security_protocols = 4;
    bytes transcript_sig = 5;
}
```

`transcript_sig` is a signature by the identity key over:

```
"noise-libp2p-transcript:" || h || canonical(security_protocols)
```

`canonical` encodes the list unambiguously (see Encoding below). `identity_sig`
is untouched.

Properties: an unmodified peer ignores unknown extension fields, so this is
wire-compatible in both directions and can be deployed incrementally on the
existing `/noise` protocol. Cost is one extra signature and one extra
verification per handshake, plus the encoded list and signature on the wire.

### Variant B: fold the binding into the identity signature

`getSignaturePayload` becomes a signature over:

```
"noise-libp2p-static-key:" || s_pub || h || canonical(security_protocols)
```

Properties: one signature instead of two and a smaller payload, but every libp2p
peer verifies `identity_sig`, so this cannot ship incrementally. It would
require a coordinated change to `/noise` itself, or a new protocol identifier.

## Where each variant is deployed

The two variants are not competing answers to one question, and only one of
them answers the downgrade question at all.

**Downgrade detection happens only on the protocol a session is downgraded
to.** A downgraded session never runs the protocol that was stripped, so a
check that lives inside that protocol never executes. The defence therefore
MUST be enabled on every encrypter a session can be downgraded to, which in
practice means classical `/noise`. Enabling it only on the hybrid encrypter,
which is the natural instinct, protects nothing: an attacker strips the hybrid
offer, the session lands on an unbound `/noise`, and no check runs.

The `extension` variant is the one that does this, and it is the only one that
can ship incrementally, so it is available on classical `/noise`, which is
where the install base is. An older peer ignores the unknown fields and the
handshake completes.

The `identity` variant answers a different question. On a session that is
running the protocol it is configured on, it proves that the peer's identity
key is live in this session (see "Is the extra signature redundant?" below),
which matters once that key is ML-DSA. It detects a downgrade only when some
protocol is ranked above the one it runs on, since a session that reaches the
top-ranked protocol cannot have been downgraded. On the hybrid suite, where
nothing is ranked above it today, it detects no downgrades.

`identity` changes what `identity_sig` covers, and `/noise` is an identifier
every libp2p implementation already answers to. A peer using it under that
identifier would negotiate `/noise` successfully and then fail signature
verification against every peer that does not, in any mode. So it is refused at
construction on `/noise`, which turns a network-wide partition into a
configuration error the operator sees immediately.

On the hybrid suite it is available, and it moves the protocol identifier:

| Identifier | Meaning |
|------------|---------|
| `/noise-mlkem768-hfs/0.2.0` | binding off, or the extension variant |
| `/noise-mlkem768-hfs/0.3.0` | the identity variant |

The identifier is what keeps the two apart. Since a peer binding with the
identity variant verifies a different message, it must not answer to the
identifier used by peers that do not, or multistream-select would pair them and
the handshake would then fail on a signature. Letting negotiation separate them
is the difference between "no common protocol" and a confusing crypto error.

`0.3.0` is derived from the `0.2.0` this implementation ships. The base
identifier is still open in libp2p/specs#727, and this follows whatever that
settles on.

## Is the extra signature redundant?

Worth asking, because the answer nearly changed the design. The handshake
payload is AEAD-encrypted with `h` as associated data under keys derived from
`ee`, `es` and `se`, and `identity_sig` binds the peer's static key to its
identity key. So a list carried inside that payload is already unforgeable by
an on-path attacker who holds neither static key: it cannot be altered,
reordered, replayed across sessions, or spliced between the classical and
hybrid suites, since the protocol name seeds `h` and therefore the whole key
schedule. Against the multistream-select attacker this document targets,
`transcript_sig` adds nothing, and the mechanism would work with the list
alone, at +37 bytes and no new cryptography.

The reason to keep it is that `identity_sig` is session-independent. It covers
`"noise-libp2p-static-key:" || s_pub` and nothing else: no transcript, no
nonce. It is a replayable bearer token over a long-lived key. So the
authentication of everything in the payload actually rests on possession of
the X25519 static key, not on possession of the identity key. Anyone who
learns `sk_s` can harvest a peer's `(identity_key, identity_sig)` pair by
dialling it once, then impersonate it indefinitely and assert any protocol
list they like.

A transcript-bound signature is the only element in the handshake that proves
the identity key is live in this session. That matters most exactly where this
project is aimed: `XXhfs` gives post-quantum confidentiality, but `es` and
`se` are X25519 and `identity_sig` is a static token, so an adversary who can
compute discrete logarithms recovers `sk_s` once and impersonates the peer
forever. With an ML-DSA identity key, the transcript-bound signature is the
only post-quantum-authenticated element in the handshake. This is the same gap
the header comment in `src/noise-hfs.ts` already describes: PQ authentication
needs "an identity signature covering the handshake hash rather than only the
static key". That is what this is.

One consequence for the current code: because a peer that omits the fields is
always accepted, `transcript_sig`'s extra unforgeability buys no operational
downgrade detection today. It is a primitive that becomes load-bearing the
moment there is a mode that requires the binding, or a post-quantum identity
profile.

An alternative neither variant implements: put each peer's view of the
multistream-select exchange into the Noise prologue, which is mixed into `h`
and is currently empty. Honest peers derive identical prologues, a tampered
negotiation makes them differ, and the handshake dies at the first AEAD in
message B. No new field, no signature, no payload growth. It is not
incrementally deployable, but neither is the identity variant, and it does not
provide the session-fresh identity proof above.

## Encoding

`canonical(list)` is the concatenation, in the order the peer offers them, of
each protocol identifier encoded as a big-endian `uint16` length followed by its
UTF-8 bytes. Length prefixes prevent a peer from splitting or merging
identifiers to produce a different list with the same encoding.

The order is significant and is the peer's own preference order. It is not
sorted, because the dialer's order is what determines the negotiation outcome.

Limits, enforced on both the sending and the receiving side: at most 32
identifiers, each at most 65535 bytes of UTF-8, and at most 4096 bytes for the
encoding as a whole. The last bound exists because the first two allow about
2 MiB, far past the 65535-byte Noise message the list has to travel in.
Identifiers are compared as byte strings after UTF-8 encoding; no Unicode
normalisation is applied.

**The list MUST be the list multistream-select actually offers.** The expected
outcome is computed from the configured lists, so the rule is only correct if
each peer's configured list equals, in order, the security protocols its
upgrader offers (as dialer) and supports (as listener) on that connection. If
the two drift, `enforce` either refuses honest connections or misses real
downgrades. Both prototypes take the list as configuration today; deriving it
from the upgrader is the intended placement (see "What this does not do").

## Behaviour

Controlled by a single option, `transcriptBinding`, with `mode` and `variant`.
Under the extension variant:

| Value      | Sends the field | On a missing binding | On a malformed binding | On a mismatch |
|------------|-----------------|----------------------|------------------------|---------------|
| `off`      | no              | ignore               | not checked            | not checked   |
| `warn`     | yes             | ignore               | abort                  | log only      |
| `enforce`  | yes             | ignore               | abort                  | abort         |

A *missing* binding means neither `security_protocols` nor `transcript_sig` is
present. That is what a peer that does not implement this extension sends, so it
is ignored in every mode.

A *malformed* binding is anything else that cannot be relied on: one of the two
fields without the other, a `transcript_sig` that does not verify, or a list
whose canonical encoding exceeds the limits in Encoding. It aborts the handshake
in every mode except `off`. `warn` softens only the negotiation mismatch, which
is the one outcome a rollout needs to observe; a binding that is present but
unusable is not what an older peer sends, and both fields travel under the
handshake AEAD, so an on-path attacker cannot produce one either.

**Ordering.** The initiator holds both lists once message B is verified, and
MUST run the negotiation check before it sends message C. Sending first would
put its payload, and on classical XX any early data, into a session it is
about to refuse. The responder cannot check until it has message C, so its
message B payload is necessarily sent first; it MUST NOT carry data that
depends on the session being undowngraded.

**The identity variant does not behave this way, and `mode` does not change
it.** The protocol list is inside `identity_sig`, so a peer that sends no list
is verifying a different message: the handshake fails during signature
verification, before any mode is consulted. A node configured with
`variant: 'identity'` therefore cannot connect to a stock libp2p peer on
`/noise` at all, and cannot connect to a peer using the extension variant
either. This is fail-closed rather than a security hole, but it is a total
partition, not graceful degradation, and it is not negotiated on the wire, so a
configuration skew between two of your own nodes presents as an unexplained
connectivity outage. `test/transcript-binding.spec.ts` pins all four of these
cases. Deploying the identity variant requires a distinct protocol identifier.

A mismatch aborts with `DowngradeDetectedError`
(`ERR_SECURITY_PROTOCOL_DOWNGRADE`), exported from the package entry point, and
increments `libp2p_noise_security_protocol_downgrades_total`. Detection is
counted separately from generic handshake errors, and it is counted in warn
mode too, since warn mode is where a deployment would collect rollout data.

## What this does not do

Three limits, stated rather than discovered later. The first is the one that
matters most.

**It cannot see a downgrade out of Noise entirely.** A real node's
`securityProtocols` may include `/tls/1.0.0`. An attacker who strips every
Noise proposal forces TLS, no Noise handshake runs, and nothing checks
anything. That is the attacker's best move. Covering it needs the check in the
shared upgrader, where the full offered set lives, not inside one connection
encrypter. This prototype is the mechanism, not the final placement.

**It protects a session only when both peers implement it, on the protocol the
session ends up on.** A missing binding is indistinguishable from an older
peer, so a session with a peer that has not enabled the extension on that
encrypter is unprotected. This is the inherent cost of incremental
deployability. Note what this is not: an on-path attacker cannot strip the
fields from a peer that does send them, because they travel inside the
AEAD-protected payload (see "Is the extra signature redundant?"). The gaps are
the peer, not the path.

**It does not survive a compromised static key.** Everything in the payload
rests, operationally, on the X25519 static key. An adversary who holds `sk_s`,
for instance by computing discrete logarithms, can impersonate the peer and
assert any list. The `identity` variant's session-bound identity proof with an
ML-DSA identity key is what closes this, and it is not deployed.

## Measured cost

`benchmarks/benchmark-transcript-binding.js`, Node v22.17.1, Ed25519 identity
keys, two offered protocols (`/noise` and `/noise-mlkem768-hfs/0.2.0`), 300
handshakes per configuration, configurations interleaved in a shuffled order
within each round.

Handshake payload, encoded bytes:

| Configuration | Payload | Added |
|---------------|---------|-------|
| binding off   | 104     |       |
| extension     | 207     | +103  |
| identity      | 141     | +37   |

The extension variant adds the protocol list (37 bytes here) plus a second
Ed25519 signature and its field framing. The identity variant adds only the
list, because it reuses the signature that is already there.

Full `/noise` handshake time, median over three runs, relative to the binding
being off:

| Configuration | Run 1 | Run 2 | Run 3 |
|---------------|-------|-------|-------|
| extension     | 1.10x | 1.08x | 1.05x |
| identity      | 1.03x | 0.98x | 0.99x |

The identity variant is not distinguishable from the baseline, which is what
one would expect: it signs a slightly longer message with the same single
signature. The extension variant costs a consistent few percent, from the
extra signature and verification.

A caveat this benchmark cannot settle: with Ed25519 the second signature is a
few percent. With an ML-DSA-65 identity key it would be a second ML-DSA
signature and verification, and a second 3,309-byte signature on the wire.
That is not measured here, and it is the strongest cost argument for the
identity variant in a post-quantum-identity deployment. Note also that under
the extension variant a responder performs two identity signatures in response
to message A, which is unauthenticated, so the pre-authentication work an
attacker can compel per TCP connection doubles.

Two earlier versions of this benchmark are worth recording as a method note.
The first ran each configuration to completion in turn and reported the bound
handshakes as faster than the unbound one, which is impossible: the machine
drifts by more than the effect. Interleaving the configurations fixed it. The
numbers above are from the interleaved harness.

## Cross-implementation vectors

Two implementations can agree on every word of this document and still fail to
interoperate over one byte: a different canonical encoding, a different
signature prefix, or different protobuf field numbers. Each side's own tests
pass and the handshake fails in the field.

`test/fixtures/transcript-binding-vectors.json` pins the shared format from
fixed inputs, so agreement can be checked without running a handshake.
Generated by `scripts/generate-transcript-vectors.js`, guarded on this side by
`test/transcript-vectors.spec.ts`, and consumed by py-libp2p at
`tests/security/noise/test_transcript_vectors.py`, which verifies signatures
produced by this implementation rather than round-tripping its own.

Two of the five vectors are `['ab', 'c']` and `['a', 'bc']`, which collide
under naive concatenation. An implementation that omits the length prefixes
passes its own round-trip tests and fails this file.

The field numbers are 4 and 5, not 3 and 4, because py-libp2p already ships
field 3 as its own `early_data` extension. Renumbering a field another
implementation already uses would break its wire format for no gain.

None of fields 3, 4 and 5 is allocated in the libp2p/specs Noise extension
registry, which assigns only 1 (`webtransport_certhashes`) and 2
(`stream_muxers`). Before this is promoted beyond a prototype, 4 and 5 need to
be requested there, together with 3 for py-libp2p's existing use, or a future
allocation could collide with them.

## Gates for this milestone

| Gate | Status |
|------|--------|
| TypeScript and Python agree on the wire format | Met, by shared vectors: Python verifies TS-produced signatures and parses TS-produced payloads |
| Both refuse a session whose offered sets are inconsistent | Met within each implementation |
| `experiments/downgrade-demo` refuses the attack it used to complete | Met |
| Honest connections unaffected by the defence | Met, `baseline-tap-defended` still negotiates hybrid |
| The existing suites still pass | Met, 205 TypeScript (the full Node suite) and 418 Python (the Noise test tree), 29 September 2026 |
| The added cost is measured, not estimated | Met, see above |
| Extension on `/noise`, identity behind its own identifier | Met, and the wrong pairing is refused at construction |
| A config naming another encrypter's identifier is refused | Met in both. Python's `/noise` transport lacked the check until 29 September |
| The initiator refuses before sending message C | Met in both. Python sent message C first until 29 September |
| A malformed binding aborts in every mode | Met in both, with the same limits and error text |
| A live TypeScript-to-Python handshake with the flag on | Met, 25 September 2026, through the interop harnesses |
| The 48-run interop matrix re-run | Met, off and `extension`, 48 of 48 each; `identity` 12 of 12 over TS and Python |
| A cross-language strip through real multistream-select on `/noise` | Met, 29 September 2026: `experiments/downgrade-demo-xlang` in pq-noise-artifacts, real js-libp2p and py-libp2p nodes, both directions. The strip connects silently with the defence off and is refused with it on, the dialer raising the downgrade error after message B. One run, loopback, `extension` only |
| A handshake-level vector pinning the signed `h` | **Not met.** The vectors fix `payload_hash`, so an off-by-one-token choice of `h` would pass them |

The wire-format agreement is the stronger of the interop facts, since it pins
the bytes rather than one successful connection. The flag-on matrix shows the
binding is wire compatible and that the check fires, through a control in
which both peers claim to prefer a protocol neither runs. The cross-language
experiment is what shows a real downgrade being caught, and it is narrower: one
loopback run, two languages, the `extension` variant and the strip attacker
only.

## Conformance

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in
RFC 2119. This section collects the normative content of the sections above
for an independent implementer.

1. A peer that enables the binding MUST enable it on every encrypter a session
   can be downgraded to, and SHOULD treat enabling it only on the most
   preferred encrypter as a configuration error.
2. The bound list MUST equal, in order, the security protocols the peer's
   upgrader offers or supports on that connection.
3. `canonical(list)` MUST be as defined in Encoding, and a peer MUST refuse to
   send, and MUST reject on receipt, a list that exceeds its limits.
4. The signed `h` MUST be the value defined in Binding.
5. Under `extension`, a peer MUST treat a payload with neither field as an
   older peer, and MUST abort on one field without the other or on a
   `transcript_sig` that does not verify, in every mode other than `off`.
6. Under `identity`, a peer MUST reject a verified but empty list.
7. The `identity` variant MUST NOT be offered under an identifier that peers
   without it answer to; on the hybrid suite it is `/noise-mlkem768-hfs/0.3.0`.
8. The initiator MUST run the negotiation check before sending message C. The
   responder's message B payload MUST NOT carry data that depends on the
   session being undowngraded.
9. In `warn` mode a peer MUST log a detected mismatch at warning level or
   above and SHOULD count it; in `enforce` mode it MUST abort the handshake.
