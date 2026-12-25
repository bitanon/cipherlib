# Integration: notes for cipherlib

Read with the shared `integration` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/integration/SKILL.md>,
or `../agent-skills/plugins/dart/skills/integration/SKILL.md`). These notes win
where the two disagree.

Round-trip checks: decrypt of encrypt returns the input, a changed tag
fails, decaps returns the encapsulated secret. Agreement checks: streamed
== one-shot, a long nonce that holds the counter == the short nonce with
that counter, an AEAD == its construction from the raw cipher.

## Layout

`main.dart` runs the sections of `src/` in README order and throws on
failure; a green run ends with "All checks passed."

- `src/harness.dart`: inputs (`text`, `data`, `aad`, `bytes()`,
  `chunked()`) and `run`/`runAsync`, `check` (bytes by content),
  `checkThrows`/`checkThrowsAsync`, `collect`.
- `src/cipher_api.dart`: `modeApi` for a mode or stream cipher,
  `aeadInterfaceApi` for every member of an AEAD, `singleTagApi` for the
  single-tag streams, `chunkedApi` for `sealer` and `opener` past one
  64 KiB chunk.
- `src/aes.dart`, `block_ciphers.dart`, `stream_ciphers.dart`, `aead.dart`
  (the Poly1305 AEADs), `kem.dart` (KEMs, key agreements, HPKE, RSA
  encryption), `signatures.dart` (signatures, RSA keys, `ecvrfApi`),
  `utilities.dart` (padding, nonces), `scenarios.dart` (end-to-end flows)
  and `extending.dart` (a user padding, mode and KEM).

## Where new API goes

- **A block cipher mode:** a `modeApi` entry for each option through its
  factory, plus checks that its IV-bound encryptor refuses a second use
  and that `dispose()` stops it.
- **A stream cipher:** a `modeApi` entry for every key and nonce size,
  with and without a counter, plus checks that the long nonce equals the
  counter, that each counter refuses to wrap, and `dispose()`.
- **An AEAD:** `aeadInterfaceApi` (`seals: false` when its nonce is too
  short to pick at random), a check against its construction from the raw
  cipher, a rejected key, and `dispose()`. One whose MAC reads the
  ciphertext adds `singleTagApi`.
- **A KEM:** the `KEMBase` list in `kem.dart`. **A key agreement:** a
  section there like `x25519Api`: both sides agree, and a public key it
  must refuse is refused.
- **A signature scheme or form:** the `SignatureBase` list in
  `signatures.dart`, plus its own options, a cut signature, and a public
  key it must refuse. A slow set makes a key pair only.
- **A one-shot AES method** such as `kw()`: for each key size, a round
  trip, a changed byte refused, each length error, and `dispose()`.
- **A core class or primitive:** use it in `extending.dart`.

## Traps

- The app's SDK floor is 3.0 and CI runs it there.
- A 16-byte ChaCha20 or Salsa20 nonce, and a 32-byte XChaCha20 or
  XSalsa20 nonce, carry their own counter: passing a counter too throws.
  A 12-byte ChaCha20 or 28-byte XChaCha20 nonce has a 32-bit counter, so
  its wrap check sits near 2^32 blocks.
- `ChaCha20Poly1305.original`, GCM, CCM, EAX or OCB with a nonce under 12
  bytes, and AES-SIV with one under 12 or none, cannot seal: `seals:
  false`. AES-SIV's chunked stream works at every `nonceSize`.
- A block mode without padding takes only whole blocks: pass no
  `encryptString` to `modeApi`.
- An encryptor bound to an IV encrypts one message: `modeApi` takes a
  function that makes a new one for each use.
- A user padding or cipher used in agreement checks must be deterministic.
