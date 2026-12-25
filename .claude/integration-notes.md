# Integration: notes for cipherlib

Read with the shared `integration` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/integration/SKILL.md>,
or `../agent-skills/plugins/dart/skills/integration/SKILL.md`). These notes win
where the two disagree.

Round-trip checks here: decrypt of encrypt returns the input, an AEAD's tag
verifies and a changed tag does not, ML-KEM decaps returns the encapsulated
secret. Agreement checks: streamed == one-shot (`encryptor`, `decryptor`,
`unverifiedDecryptor`, `sealer`, `opener`), a long nonce that holds the
counter == the short nonce with that counter, an AEAD == its construction
from the raw cipher, a user counter mode on ECB without padding ==
`AES(key).ctr`.

## Layout

```
main.dart                runs the sections in README order, throws on failure
src/harness.dart         inputs (text, data, aad, bytes(), chunked()) and
                         helpers: run / runAsync, check (bytes by content),
                         checkThrows / checkThrowsAsync, collect
src/cipher_api.dart      modeApi(label, input, name:, encrypt:, ...) for
                         a mode or stream cipher, its IV in the closures
                         aeadInterfaceApi(label, AEAD, input, aad:,
                         seals:) for every member of an AEAD
                         singleTagApi(label, AEAD, input, nonce:,
                         encryptor:, unverifiedDecryptor:, aad:) for the
                         single-tag streams
                         chunkedApi(label, AEAD, large, aad:, streams:)
                         for sealer and opener, past one 64 KiB chunk
src/aes.dart             every key size and mode; GCM (with its single-tag
                         streams), CCM, GCM-SIV and SIV (every key size,
                         and with no nonce), EAX (with its single-tag
                         streams, AES-192, and short nonces and tags) and
                         OCB (AES-128, and short nonces and tags)
                         through the AEAD interface, each with its
                         chunked stream; KW and KWP wrap
                         and unwrap; CMAC sign, verify, sink, bind,
                         string and tagSize
src/block_ciphers.dart   Blowfish, Twofish
src/stream_ciphers.dart  ChaCha20, XChaCha20, Salsa20, XSalsa20, XOR
src/aead.dart            the Poly1305 AEADs: ChaCha20Poly1305 (and
                         .original), XChaCha20Poly1305, XSalsa20Poly1305
src/kem.dart             ML-KEM, X-Wing, MLKEM1024-P384 and the twelve sets
                         of FrodoKEM and eFrodoKEM through KEMBase,
                         MLKEM's internals, MLKEM1024-P384's point checks,
                         FrodoKEM's sizes and its AES and SHAKE128 sets
                         apart;
                         X25519 and KeyPair; ECDH; DH in its ten groups;
                         HPKE in all 48 suites: names, ids, sizes, key
                         pairs, a context and one message in both modes,
                         exports, an export-only suite and the refusals;
                         RSAOAEP with each hash, a label and MGF1 of SHA-1,
                         RSAKEM with both KDFs and each hash, and what
                         each refuses
src/signatures.dart      ECDSA, ML-DSA, HashML-DSA, SLH-DSA, Ed25519 and
                         Ed25519ph in every form through SignatureBase;
                         digests, contexts, Ed25519's 64-byte key and the
                         keys each refuses. SLH-DSA makes a key pair in
                         all twelve sets and signs in the two 128f ones.
                         RSA keys: a pair in each size, every DER and PEM
                         form read back, and what each refuses. RSAPSS and
                         RSAPKCS1 with each hash: messages, digests, salt
                         lengths, SHA-1 and a disposed key
src/utilities.dart       Padding, Nonce / Nonce64 / Nonce128
src/scenarios.dart       end-to-end flows: sealed envelope, data key wrapped
                         with AES-KW, password-protected file, ML-KEM key
                         exchange, X-Wing to a stored seed, X25519 key
                         agreement with HKDF, a release signed with
                         ECDSA in DER, authenticated upload, disk
                         sectors, request bound to its ID, a searchable
                         column with AES-SIV and no nonce, sensor frames
                         with a 4-byte AES-CMAC code, legacy Blowfish,
                         encrypted backup
src/extending.dart       a user Padding, a user mode on AES ECB as a
                         Converter, a user KEM on KEMBase
```

A green run ends with "All checks passed."; a failed one throws, listing
the failed checks.

## Where new API goes

- **A new block cipher mode:** a `modeApi` entry for each option through
  its factory (`AES`, `Blowfish`, `Twofish`), plus checks that its
  IV-bound encryptor refuses a second use and that `dispose()` stops it.
- **A new stream cipher** (`ChaCha20`, `XChaCha20`, `Salsa20`,
  `XSalsa20`): a `modeApi` entry for every key and nonce size, with and
  without a counter, plus checks that the long nonce equals the counter,
  that each counter refuses to wrap, and that `dispose()` stops it.
- **A new AEAD:** `aeadInterfaceApi` (`seals: false` when its nonce is too
  short to pick at random), a check against its construction from the raw
  cipher, a rejected key, and `dispose()`. One whose MAC reads the
  ciphertext (`ChaCha20Poly1305`, `XChaCha20Poly1305`, `AESGCM`, `AESEAX`)
  adds `singleTagApi`.
- **A new KEM:** add it to the `KEMBase` list in `kem.dart`.
- **A new key agreement:** a section in `kem.dart` like `x25519Api` or
  `ecdhApi`: both sides agree, and a public key it must refuse (a point of
  small order, or one off the curve) is refused.
- **A new signature scheme or form:** add it to the `SignatureBase` list
  in `signatures.dart`, plus its own options, a cut signature, and a
  public key it must refuse.
- **A one-shot AES method** such as `kw()`: for each key size, a round
  trip, a changed byte refused, each length error, and `dispose()`.
- **A new core class or primitive:** use it in `extending.dart`.

## Traps

- The app's SDK floor is 3.0 and CI runs it there: no language feature
  newer than 3.0.
- A 16-byte ChaCha20 or Salsa20 nonce, and a 32-byte XChaCha20 or
  XSalsa20 nonce, carry their own counter: passing a counter too throws.
- A 12-byte ChaCha20 or 28-byte XChaCha20 nonce has a 32-bit counter, so
  its wrap check sits near 2^32 blocks, not 2^64.
- `ChaCha20Poly1305.original`, GCM, CCM, EAX or OCB with a nonce under 12
  bytes, and AES-SIV with one under 12 or none, cannot seal: give them
  `seals: false`. AES-SIV's chunked stream works at every `nonceSize`.
- A block mode without padding takes only whole blocks: pass no
  `encryptString` to `modeApi`.
- A 0.10 encryptor bound to an IV encrypts one message: `modeApi` takes a
  function that makes a new one for each use.
- A user padding or cipher used in agreement checks must be deterministic.
