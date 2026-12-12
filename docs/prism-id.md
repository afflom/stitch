# Prism id

Prism id is a login-free identity. A prism comes into being in the browser the
first time it is used, and its id is the kappa of its genesis record. No
account, password, email, OAuth provider or server is involved.

- Model: `app/src/Stitch/PrismId.lex.tex` (`Stitch.PrismId`). Every
  authorization decision in the runtime calls its generated binding.
- Runtime: `src/prism-id.js`.
- Tests: `tests/prism-id.test.js`; the substrate bus, `tests/prism-bus.test.js`.

## Kappa

kappa = `sha256:` + lowercase hex SHA-256 of uor-addr canonical JSON: RFC 8785
shape, strings must already be NFC (they are refused, not normalized), integers
only, object members ordered by the UTF-8 bytes of their names. This matches
LexLean's `kappa` package and PrismPM ADR-017. It differs from the older
`docs/canonical-json.md` form, which sorts by UTF-16 and does not check NFC.

## Records

| Kind | Signed by | Meaning |
| --- | --- | --- |
| `prism/device/1` | none (public record) | A device's class (`browser`, `native`, `mobile`, `embedded`, `recovery`), its claimed key protection (`software`, `platform`, `secure-element`, `threshold-shares`), its P-256 signing and agreement public keys, an optional ML-KEM-768 public key (`kem`), an optional ML-DSA-65 public key (`pqsign`), and an optional passkey binding (`presence`: rp id, origin, P-256 credential key). Its kappa is the device id. Private keys are non-extractable. |
| `prism/genesis/1` | the first device | Creates the prism. prism id = kappa of this body. The first device is a member. |
| `prism/bind/1` | an active member | Links a device as a `member` (no scope), a `delegate` (a non-empty list of actions), or the `recovery` device. Once a recovery device exists, only it may bind a new one. |
| `prism/revoke/1` | a linked member | Removes a device. `keep` lists the binds the revoked device made that stay valid. `epoch` and `wraps` carry a new private boundary key wrapped to each remaining member. |
| `prism/action/1` | an active device | An action for a host: `action`, `audience`, `payload`, `at`, `nonce`. A recovery device never signs one. |
| `prism/persona/1` | an active member | Names the persona prism for one host, and carries its recovery key wrapped to the main recovery device. Main log only. |
| `prism/persona-key/1` | an active device | Asks for this device's persona key for one host to be bound in that persona. Main log only. |

The prism log is a set of signed records keyed by the kappa of each envelope, so
merging two logs is set union: commutative, associative and idempotent.
`resolvePrism` decides which devices are active, using
`Stitch.PrismId.bindAllowed` and `deviceMaySign`.

Revocation wins over a concurrent bind: a bind made by a revoked device counts
only if the revocation lists it in `keep`. Rotating away from the genesis device
keeps every device that was already linked. Two members that revoke each other
are both revoked. The recovery device's revocations take precedence: a device it
revoked has no revocations that count (`Stitch.PrismId.revocationCounts`), and a
member can neither revoke it nor replace it (`recoveryBindAllowed`).

## Device classes and roles

Every device, whether a browser tab, a native install, a mobile app or an embedded device, uses the same records and the same primitives: P-256 ECDSA and ECDH, HKDF-SHA-256, HMAC-SHA-256, AES-256-GCM and SHA-256. P-256 is the curve that WebCrypto, Apple Secure Enclave, Android Keystore, TPM 2.0 and common secure elements all support, so a native implementation can keep its keys in hardware.

A **member** holds the private boundary and can link and revoke devices. A **delegate** is scoped: it may sign only the actions in its scope, never receives the private boundary, and cannot link or revoke (`Stitch.PrismId.mayAdminister`, `receivesPrivateBoundary`, `actionAllowed`). Embedded devices join as delegates.

The `protection` field is the device's own claim. A host that requires hardware-held keys admits a device only through `admitDevice(policy, record, evidence, verifiers)`: a verifier the host pinned for the evidence format must confirm hardware protection of exactly this device's signing key (`Stitch.PrismId.attestationBinds`, `hostAdmitsDevice`). Platform verifiers (App Attest, Android key attestation, TPM) plug in as host code.

A **hardened** device (`hardenSession`) keeps only non-extractable seal and topic keys derived from each boundary key, never the raw bytes. Script in its origin can use them while it runs but cannot copy them out. A hardened device can sync, seal, link delegates and revoke; it cannot link members or set up recovery (`Stitch.PrismId.mayShareBoundary`). Hardening every browser and keeping one native or mobile member as the sharing device is the recommended layout.

A native implementation checks itself against `tests/fixtures/prism-id-vectors.json`. `scripts/verify-prism-id-vectors.py` is an independent implementation of the canonical form that does exactly that.

## Linking a device out of band

1. An active device creates a link offer: prism id, a one-time 32-byte secret,
   an ephemeral ECDH public key, and an expiry. `uri` is what a QR code carries.
2. The new device scans it, and posts a link request to the rendezvous topic
   derived from the secret. The request carries its device record and an HMAC
   under the secret.
3. Both devices show a six-digit code derived from the secret and the joining
   device's kappa. The person confirms that the codes match. Someone who
   photographed the QR code and answered first gets a different code.
4. The offering device accepts only if `Stitch.PrismId.linkOfferAccepted`
   holds (code confirmed, secret matches, not yet used, not expired). It signs
   a bind. For a member, it wraps the boundary keyring to the new device's
   keys: ephemeral ECDH, plus ML-KEM-768 when the device advertises it, into
   HKDF (salt = secret) and AES-GCM. A delegate gets no wrap.
5. The new device checks that the prism lists it with the offered role,
   unwraps the keyring if it is a member, and holds the full log.

The offer URI is plain text, so any channel works: a QR code, NFC, a USB or
serial provisioning line, or typed text. `linkQr(uri)` gives its QR code
(ISO/IEC 18004, byte mode, level M, the smallest version and the mask with the
lowest penalty) as `{ size, modules }`, `modules[y][x]` true for dark; a host
draws it with a four-module quiet zone.

## Revocation rotates the private boundary

Every revocation carries a new boundary key, wrapped to each remaining member
with a fresh ephemeral ECDH key. The current key is the one with the highest
epoch, and ties go to the smaller kappa. A device without the current key
refuses to seal (`Stitch.PrismId.boundaryKeyAdmitted`). The sync topic is
derived from the current key, so a revoked device loses the topic too. After a
rotation, publish once under the previous key so that devices still listening
there take up the new key. Content sealed under earlier keys stays readable to
the devices that hold them.

## Post-quantum wraps and signatures

Every key wrap (linking, rotation, recovery shares, persona recovery) is
hybrid when the recipient's device record carries `kem`: both the ECDH and the
ML-KEM-768 shared secrets feed HKDF, so the wrap holds if either does. A wrap to
such a device without the KEM part is refused, and so is a sender that cannot
encapsulate (`Stitch.PrismId.hybridWrapRequired`). Devices advertise `kem` when
their WebCrypto has ML-KEM (Node 24 does).

A device whose record carries `pqsign` signs every record and action twice:
P-256 ECDSA in `signature` and ML-DSA-65 in `pqsignature`, both over the same
canonical body. A verifier with ML-DSA requires both
(`Stitch.PrismId.hybridSignatureAccepted`), so stripping the ML-DSA signature
is refused. A verifier without ML-DSA checks P-256 alone; a host that must
resist a quantum forger passes `requirePostQuantum: true`.

## Recovery

`createRecovery(session, { threshold, guardians })` binds a recovery device
whose private keys, together with a snapshot of the boundary keyring, exist only
as Shamir shares over GF(256). Each share is wrapped to one guardian: a device
of another prism the person trusts, a spare device of their own, or
`{ paper: true }` for a share to print. Every later rotation also wraps the new
boundary key to the recovery device.

After losing every device, the person creates a new device. Each guardian
confirms the person out of band, compares `recoveryCode(prism, record)` on both
screens, and calls `releaseShare`, which re-wraps the share to the new device.
`recoverPrism` refuses below the threshold (`Stitch.PrismId.thresholdMet`),
binds the new device as a member, revokes every other device ever linked
(including a thief's, whose revocations then stop counting), carries personas
over, and with `rotateRecovery` replaces the recovery device with fresh shares
so the recovered secret is retired.

A retired recovery device stays retired. Its retirement lists in `keep` every
bind and revocation it made, and nothing else it signs counts
(`revocationCounts`, with the retirement as the keep list). So the old shares,
still combining after a recovery, replayed against a log from before it, bind
and revoke nothing: the retirement in the current log never listed the
replay's records. A replay that also signs a second retirement of the old
recovery device, keeping its own records, is a fork. A recovery device is
retired once, so a log holding two retirements that keep different records
does not resolve (`fork`): a host that hears both acts for neither side, and
the replay never acts as the person where the recovery is heard. Devices never hold a fork:
`receiveSync`, and `heardLog(..., { own: true })` for a device checking its
own log, admit records through `admitRecords`, which refuses a retirement of
a recovery device the held log already retires. Recovering again with the
newer kit leaves the retired recovery device as it is.

`replaceRecovery(session, shares, { threshold, guardians })` replaces the
recovery device while a member is at hand: the current recovery device,
combined from its shares, binds a new one with fresh shares and retires
itself. No member holds the recovery secret on the way. A kit of one paper
share gains a guardian this way: two of two over a paper share and a
guardian's, so the paper alone no longer recovers, and a guardian that keeps
its share until it releases it once has nothing to release to a replay.

Recovery needs no copy of the log. Given `bus` instead of `records`, it reads
the sync messages the substrate retained (`bus.retained(topic)`), opening them
with the keyring snapshot in the recovery secret. Every rotation wraps the next
boundary key to the recovery device, and devices publish once under the
previous key after a rotation, so recovery follows the chain of rotations to
the current key and rebuilds the log and the persona logs.

## Personas: one id per host

A host never sees the main prism. `ensurePersona(session, audience)` creates a
persona for that host: a prism of its own, with a non-extractable persona key on
each device. Two hosts see unrelated prism ids and keys, so they cannot link the
person. The persona-to-host map lives only in the main log, which travels sealed
between members. Members keep personas in step on sync: they bind persona keys
requested by active devices with the same role and scope, and revoke persona
keys of devices the main prism revoked. A persona's recovery key is wrapped to
the main recovery device, so recovery restores every persona whose log the host
supplies. `personaFor` returns what a host needs, and `signPersonaAction` signs
under the persona. `ensurePersona(session, audience, { presence })` binds that
host's passkey to the persona device, since a passkey belongs to one relying
party.

## Actions at a host

A device signs an action for one `audience` (a host), with a nonce and a time.
The host verifies it against the prism log: it must be fresh, unseen and for
this audience (`Stitch.PrismId.actionFresh`), and it must come from an active
device inside its scope (`Stitch.PrismId.actionAllowed`). This is how foundry
grants a stakeholder the permissions of their prism context. Hosts are given
the persona for their audience, not the main prism.

A host also hears revocations the signing device does not present. Every
prism has a public log topic (`logTopic(prism)`, derived from the prism id
alone) where devices publish the signed public records (`publishLog`) after a
bind or revocation and on the refresh cadence. `verifyAction(..., { bus })`
merges what that topic retains (`heardLog`) before deciding, so a stolen
device that never syncs is refused once any other device has published its
removal. Only signed records count, so anything else on the topic is ignored.

## Actions checked later, at the head they name

An action that must stay checkable after the window, such as a receipt, names
the head its device held: `signAction(..., { log: await logRoot(session.log) })`
puts that root in the signed body. Any time later a host calls
`verifyAction(prism, records, action, { audience, head })` with exactly the
records of that root. It is allowed when the audience matches, the action
names `head`, the records are that head, the signer is an active device there
and in scope (`Stitch.PrismId.actionAtHead`, then `Stitch.PrismId.actionAllowed`).
No clock or replay set applies: the log fixes when the signer had standing.
A later revocation does not undo such an action, and a device revoked later
can still sign one naming an older head, so the check proves standing in that
state, not signing time. Bind it to an outside clock, such as the other
party's countersignature, where signing time matters.

## Actions the person approves

A host can require the person's approval for chosen actions:
`verifyAction(..., { requirePresence: ['payments/send'] })`. The device signs
the action as usual and passes `presence`, a function that calls
`navigator.credentials.get` with the challenge it is given and
`userVerification: 'required'`. The challenge is the SHA-256 of the canonical
action body (`presenceChallenge`), so the approval covers exactly this action.
The host checks the assertion against the passkey bound in the device record:
type, challenge, origin, rp id hash, the user-present and user-verified flags,
and the signature (`Stitch.PrismId.presenceSatisfied`). Script running in the
origin can still sign with the device key, but it cannot produce that approval
without the person.

## Boundaries

A prism has a private boundary (a key held only by its linked devices) and then
everyone else. A boundary with two or more identities is shared, and is public
to its members (`Stitch.PrismId.boundaryShared`). A published boundary is public
to all. `sealPrivate` and `openPrivate` keep content in the private boundary;
the sealed object's kappa is its address.

## Sync over the substrate

Linked devices sync on a topic derived from the private boundary key, so only
they can find it. Each message is the log and the persona logs, sealed in the
private boundary, bound to the prism id, and padded (ISO 7816-4) to a
power-of-two bucket of at least 1 KiB so relays learn only the bucket.
`createSyncCadence` goes further: called on a fixed timer, its `tick` sends a
pending sync or else a cover message (`publishCover`) padded to the same
bucket, so relays see one message of one size per interval either way.
Receivers ignore cover messages. With `refresh: n`, every n-th tick sends a
real sync and the public log even when nothing changed, so a substrate that
keeps messages only for a while always holds a recent one while any member
is online. Messages over 4 MiB and logs over 4096 records are refused
before any parsing or signature work. The bus contract is `publish(topic, bytes)` and
`subscribe(topic, fn)`, and `retained(topic)` returns the messages the
substrate kept for that topic, which offline devices and recovery read.
`createMemoryBus` implements it for tests. `createRelayBus` implements it on
stitch's substrate: stitch's warm relay with its relay framing across devices
and origins, and BroadcastChannel within one origin. The relay sees a name
hashed from the prism topic and the sealed or HMAC-bound bytes. It retains a
message for the warm lifetime (30 minutes) and promises nothing longer; a
cadence whose refresh is shorter keeps a recent sync there while a member is
online. A device away longer, or a log-free recovery after every member has
been offline that long, catches up only from the next message a member
publishes. Link offers use the same bus
on their `prism-rendezvous:` topic.

The threat and security model is in `docs/prism-id-threat-model.md`.

## Open

These belong in the threat model's residuals (section 10) and designs
(section 12) when its next revision is attested; they are kept here so that
change does not invalidate the retained proof evidence.

- **A replayed old paper kit.** A replayed old kit binds and revokes
  nothing where the recovery that used it is heard (see Recovery), but
  whoever holds it can still sign a second retirement and publish it on the
  public log topic. Hosts that hear both then act for neither side, and a host
  that hears only the replay, because nothing retains the recovery any more,
  takes it for a recovery. So an old kit is denial wherever the recovery is
  heard, and as strong as the current kit wherever it is not.
  No element of stitch can close this for a kit that is only paper shares:
  a recovery after losing every device leaves nothing that knows it happened
  except the kit itself, so whoever later holds a copy of the kit holds
  everything the person held, and only the order of the two uses tells them
  apart. That order needs a witness that outlasts the devices. Guardians
  already are one: a guardian confirms the person out of band before
  `releaseShare`, and refuses whoever replays later. `replaceRecovery` adds
  one to a paper kit. A kit of paper shares alone has none, so it is to be
  kept as secret after use as before, and a paper kit that never left the
  device it was made on, replaced before it was saved, was never exposed. The
  person's own devices are never denied: they hold their log and admit what
  they hear through `admitRecords`.
  The witnessed time of threat-model D4 would close it for paper kits too,
  but needs witnesses that run somewhere, which stitch does not add.
- **Retention when every member is offline.** The refresh cadence keeps a
  recent sync and public log on the warm relay while a member is online. After
  every member has been offline longer than the relay keeps messages, log-free
  recovery and hosts wait for the next publish, until a colder tier of the
  substrate retains them.
- **Hosts that do not read the public log** hear a removal only from the log
  the signing device presents (threat-model G1 2a).
