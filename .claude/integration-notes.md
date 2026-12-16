# Integration: notes for cipherlib

Read with the shared `integration` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/integration/SKILL.md>,
or `../agent-skills/plugins/dart/skills/integration/SKILL.md`). These notes win
where the two disagree.

Round-trip checks here: decrypt of encrypt returns the input, an AEAD's tag
verifies and a changed tag does not, ML-KEM decaps returns the encapsulated
secret. Agreement checks: the one-shot helper == the class (`chacha20()` ==
`ChaCha20`), streamed == one-shot (`bind`, `signStream`, the byte-stream
extension), a mode class == its `AES` factory, each one-direction class ==
its pair, a user counter mode on ECB without padding == `AES(key).ctr`.

## Layout

```
main.dart                runs the sections in README order, throws on failure
src/harness.dart         inputs (text, data, aad, bytes(), chunked()) and
                         helpers: run / runAsync, check (bytes by content),
                         checkThrows / checkThrowsAsync, collect
src/cipher_api.dart      pairApi(label, CipherPair, input, strings:)
                         modeApi(label, input, name:, encrypt:, ...) for
                         a mode of the 0.10 shape, its IV in the closures
                         cipherApi(label, StreamCipher, input, expected)
                         streamCipherApi(label, create, input)
                         aeadPairApi(label, create, input)
                         aeadApi(label, create, input)
                         aeadInterfaceApi(label, AEAD, input, aad:) for
                         every member of an AEAD of the 0.10 shape
src/aes.dart             every key size and mode, ECB/CBC/PCBC/IGE/XTS in
                         the 0.10 shape, the 0.9-shape mode classes, the
                         one-direction classes, the GCM and CCM cores
src/block_ciphers.dart   Blowfish, Twofish
src/stream_ciphers.dart  ChaCha20, XChaCha20, Salsa20, XSalsa20, XOR
src/aead.dart            the Poly1305 AEADs: facades, seal and open,
                         one-shot helpers, AEADCipher; XSalsa20Poly1305
                         through aeadInterfaceApi
src/kem.dart             ML-KEM through KEMBase, and MLKEM's internals
src/utilities.dart       Padding, Nonce / Nonce64 / Nonce128, stream()
src/scenarios.dart       end-to-end flows: sealed envelope, password-protected
                         file, ML-KEM key exchange, authenticated upload, disk
                         sectors, request bound to its ID, legacy Blowfish
src/extending.dart       a user Padding, a user mode on AES ECB, a user KEM
                         on KEMBase
```

A green run ends with "All checks passed."; a failed one throws, listing
the failed checks.

## Where new API goes

- **A new block cipher mode:** a `pairApi` entry through the factory
  (`AES`), the mode class constructed directly with each option, and a
  `cipherApi` for each one-direction class built from the pair's own
  fields. A mode of the 0.10 shape (`AES` ECB, CBC, PCBC, IGE and XTS,
  `Blowfish`, `Twofish`) gets a `modeApi` entry for each option instead,
  plus checks that its IV-bound encryptor refuses a second use and that
  `dispose()` stops it.
- **A new stream cipher:** `streamCipherApi` for every nonce size, and its
  one-shot helper checked against the class. One of the 0.10 shape
  (`Salsa20`, `XSalsa20`) gets a `modeApi` entry for every key and nonce
  size, with and without a counter, plus checks that the long nonce equals
  the counter, that the counter refuses to wrap, and that `dispose()` stops
  it.
- **A new AEAD:** a facade like `ChaCha20Poly1305`: `aeadPairApi` through
  `withNonce`, and `_sealApi` for `seal`, `sealText` and `sealer`. One of
  the 0.10 shape (`XSalsa20Poly1305`) gets `aeadInterfaceApi`, a check
  against its construction from the raw cipher, and `dispose()`.
- **A new KEM:** add it to the `KEMBase` list in `kem.dart`.
- **A new core class or primitive:** use it in `extending.dart`.

## Traps

- The app's SDK floor is 3.0 and CI runs it there: no language feature
  newer than 3.0.
- A 16-byte Salsa20 nonce, and a 32-byte XSalsa20 nonce, carry their own
  counter: passing a counter too throws.
- A block mode without padding takes only whole blocks: pass
  `strings: false` to `pairApi`, or no `encryptString` to `modeApi`.
- A 0.10 encryptor bound to an IV encrypts one message: `modeApi` takes a
  function that makes a new one for each use.
- A GCM or CCM core keeps state: use a fresh one per operation, and call
  `initialize()` on a GCM core first.
- A user padding or cipher used in agreement checks must be deterministic.
