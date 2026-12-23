# cipherlib guides

New to encryption? Read the first three guides in order. After that, pick the
how-to for the task in front of you, and the advanced guides when you work
near a limit, keep secrets in memory or read the stream format. The
contributor guides are for working on cipherlib itself, and the vocabulary
explains the words every guide uses. Moving code from cipherlib 0.9? Start
with the migration guide.

| Section     | Guide                                                     | What you will learn                                                                     |
| ----------- | --------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Get started | [Getting started](getting-started.md)                     | Install, make a key, seal and open a message, and what a failed check throws.           |
| Get started | [Choosing a cipher](choosing-a-cipher.md)                 | Which class fits new data, data for other software, repeated nonces or a key swap.      |
| Get started | [Authenticated encryption](authenticated-encryption.md)   | Every AEAD: seal and open, additional data, explicit nonces and detached tags.          |
| How-to      | [Large data and files](large-data.md)                     | Encrypt files and streams chunk by chunk, and single-tag streams for other software.    |
| How-to      | [Block cipher modes](block-cipher-modes.md)               | AES, Blowfish and Twofish modes, IVs, padding, what they leave open, key wrap and CMAC. |
| How-to      | [Stream ciphers](stream-ciphers.md)                       | ChaCha20, XChaCha20, Salsa20 and XSalsa20: nonces, counters and the nonce helpers.      |
| How-to      | [Key encapsulation](key-encapsulation.md)                 | ML-KEM, X-Wing and MLKEM1024-P384, X25519, ECDH and DH, and a key for an AEAD.          |
| How-to      | [Signatures](signatures.md)                               | Sign and verify with ECDSA, Ed25519, ML-DSA, SLH-DSA and RSA: forms, keys, and checks.  |
| How-to      | [Migrating to 0.10](migrating-to-0.10.md)                 | The new shape, every renamed and removed call, and which 0.9 data decrypts.             |
| Advanced    | [Nonces and limits](nonces-and-limits.md)                 | Why a nonce never repeats, random nonces, and every length limit and its error.         |
| Advanced    | [Secrets in memory](secrets-and-memory.md)                | What cipherlib copies and zeroes, `dispose()`, timing, and what no Dart code wipes.     |
| Advanced    | [The stream format](stream-format.md)                     | The chunked format of `sealer` and `opener`, byte by byte, for other readers.           |
| Advanced    | [Performance and platforms](performance-and-platforms.md) | What a call costs, streams against one-shot, and the VM, web and wasm.                  |
| Contributor | [Architecture](architecture.md)                           | The libraries, engines and AEAD core, and how a call reaches an algorithm.              |
| Contributor | [Contributing](contributing.md)                           | Set up, the checks every change passes, and adding a cipher end to end.                 |
| Contributor | [Testing](testing.md)                                     | Where tests live, outside references, contract tests, and every platform.               |
| Contributor | [Benchmarking](benchmarking.md)                           | Measure a change, add a benchmark, and how `BENCHMARK.md` is made.                      |
| Reference   | [Vocabulary](vocabulary.md)                               | The words the guides and the API use, from AAD to XOR.                                  |

The [README](../README.md) lists every algorithm, and the
[API reference](https://pub.dev/documentation/cipherlib/latest/) documents
every symbol, grouped in the same topics as these guides.
