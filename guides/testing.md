# Testing

A cipher can be wrong and still look right. A wrong keystream, counter or
tag still decrypts what it encrypted, so a round trip proves nothing about
it. Only a value from outside the code can show it is wrong. cipherlib's
tests take every expected value from a spec, from a reference
implementation or from another Dart package, never from cipherlib itself.
This guide covers where the tests live, what they check, and how to run
them on every platform.

## Where the tests live

```text
test/
  <cipher>_test.dart          one cipher or mode: known answers, its
                              parameters, its contract tests, rejection
  aead_contract.dart          the contract every AEAD meets
  aead_chunked_contract.dart  the chunked sealer and opener, against the
                              format built by hand
  stream_cipher_contract.dart the contract every stream cipher meets
  padding_test.dart           every padding scheme
  core/                       the shared code: AES core, converters, the
                              chunked stream, typed data
  compare/                    the ciphers against other Dart packages
  regression/                 checks that cut across the ciphers, for bugs
                              a round trip misses
  fixtures/                   long vector tables, <cipher>_vectors.dart
  utils.dart                  inputTypes, expectInputTypesAgree, throwsWith
test_integration/             an app that calls every public API element
```

## Known answers

Every cipher's file starts from the vectors of its standard, and each cites
its source in a comment above the test. When there is a choice, the source
comes in this order: the spec itself, Project Wycheproof, libsodium's tests,
then Go's `x/crypto` vectors.

| Cipher                      | Known answers from                                  |
| --------------------------- | --------------------------------------------------- |
| AES block function          | FIPS 197                                            |
| AES ECB, CBC, CFB, OFB, CTR | NIST SP 800-38A                                     |
| AES GCM                     | the NIST GCM specification                          |
| AES CCM                     | RFC 3610                                            |
| AES GCM-SIV                 | RFC 8452, and Project Wycheproof                    |
| AES XTS                     | IEEE 1619, and the NIST CAVP vectors                |
| AES IGE                     | OpenSSL's `igetest.c`                               |
| AES KW, KWP                 | RFC 3394 and RFC 5649, and Project Wycheproof       |
| AES CMAC                    | RFC 4493 and RFC 4494, and Project Wycheproof       |
| AES SIV                     | RFC 5297, and Project Wycheproof                    |
| Blowfish, Twofish           | the vector files on Bruce Schneier's site           |
| ChaCha20, ChaCha20-Poly1305 | RFC 8439, an IETF draft of extra vectors, libsodium |
| XChaCha20, its AEAD         | the IETF XChaCha draft, and Go's `x/crypto` vectors |
| Salsa20, XSalsa20           | the Salsa20 spec, and Go's `x/crypto` vectors       |
| XSalsa20-Poly1305           | libsodium's `secretbox_easy.c`                      |
| ML-KEM                      | the NIST ACVP server vectors, and C2SP's CCTV       |
| X25519                      | RFC 7748, and Project Wycheproof                    |
| X-Wing                      | its draft, and the CFRG's MLKEM768-X25519 vectors   |
| MLKEM1024-P384              | its draft, and its Rust reference implementation    |
| FrodoKEM, eFrodoKEM         | its C reference's NIST files, and its Python one    |
| HPKE                        | RFC 9180, Cloudflare's CIRCL, and hpke-js           |
| ECDH P-256, P-384, P-521    | Project Wycheproof, and pyca/cryptography           |
| ECDSA P-256, P-384, P-521   | RFC 6979, Project Wycheproof, and pyca/cryptography |
| ECDH secp256k1              | Project Wycheproof, and pyca/cryptography           |
| ECDSA secp256k1             | Project Wycheproof, pyca/cryptography, python-ecdsa |
| ECDH Brainpool              | RFC 7027, Project Wycheproof, and pyca/cryptography |
| ECDSA Brainpool             | Project Wycheproof, pyca/cryptography, python-ecdsa |
| Schnorr                     | BIP 340's vectors, and its reference implementation |
| ECVRF                       | RFC 9381, RFC 9380, and the Rust crate vrf-rfc9381  |

Some checks need more than a list of vectors:

- **A second reference.** `aes_gcm_test.dart` computes GHASH with `BigInt`
  from NIST SP 800-38D, `aes_ccm_test.dart` builds CCM from RFC 3610 on
  AES ECB, `aes_gcm_siv_test.dart` computes POLYVAL with `BigInt`, and
  `aes_siv_test.dart` builds S2V and SIV from RFC 5297 on AES ECB and
  AES-CMAC, with a 128-bit counter. Each compares cipherlib with its
  reference over many sizes.
- **The construction.** The Poly1305 AEAD tests rebuild each tag from the
  raw cipher and hashlib's `poly1305auth`, so the layout is checked apart
  from the vectors.
- **Tag comparisons.** `CountingTagReadList` in `aes_gcm_test.dart` checks
  that the comparison reads every tag byte even after a mismatch. This
  test counts reads and makes no claim about execution time.
- **No outside vector.** A form that no standard covers has its output
  pinned as SHA-256 digests, recorded from a reference build, in a group
  such as `ChaCha20 matches 0.9`.

## Contract tests

Every cipher of one shape runs the same contract, a function each test file
calls with its sizes:

- `expectStreamCipherContract` (`stream_cipher_contract.dart`) for
  ChaCha20, XChaCha20, Salsa20 and XSalsa20: the counter and its limit,
  streams in chunks of many sizes, input types, `dispose()` and rejection.
- `expectAEADContract` (`aead_contract.dart`) for every AEAD: round trips,
  `seal` and `open`, a change at every byte, a cut input, a wrong or short
  tag, nonce rejection and `dispose()`.
- `expectAEADStreamContract`, in the same file, for the AEADs with a
  single-tag `encryptor` and `unverifiedDecryptor`: AES-GCM, AES-EAX,
  ChaCha20-Poly1305 and XChaCha20-Poly1305.
- `expectAEADChunkedContract` (`aead_chunked_contract.dart`) for every
  AEAD: `sealer` and `opener` against a stream built by hand from
  `encrypt`, so the code is held to the frozen format.

The contracts check that a call never changes its input and keeps its own
copy of the key and nonce. They check that every list type in `inputTypes`
gives the same output, views at offsets 1 to 7 included, and that elements
outside 0 to 255 are read as their low byte. An error is checked by its
type and its exact message, with `throwsWith<T>(message)`.

## Other Dart packages

`test/compare/` checks the ciphers byte for byte against other
implementations over random inputs of many lengths:

- `pointycastle_test.dart`: AES in ECB, CBC, IGE, CFB, OFB, GCM and CCM,
  AES-128 CMAC and EAX at every tag size, ChaCha20, Salsa20, and through
  `cryptography` the ChaCha20 AEADs. pointycastle 4.0.0's CMAC, on which
  its EAX runs, refuses 24- and 32-byte keys, so those rest on the
  vectors. On P-256, P-384, P-521, secp256k1 and the Brainpool curves:
  ECDH's public keys and secrets, ECDSA's deterministic signatures, and
  each library verifying the other's signatures.
- `pointycastle_v4_test.dart`: Blowfish and Twofish, which only
  pointycastle 4 has.
- `pqcrypto_test.dart`: ML-KEM.
- `cryptography_test.dart`: X25519.

No Dart package has X-Wing, MLKEM1024-P384, AES key wrap or AES-SIV, so
their vectors are their references: those of X-Wing's two drafts; for
MLKEM1024-P384, its draft's and 14 cases of the draft's Rust reference
implementation, which a model built from kyber-py, OpenSSL and Python's
hashlib also gives; and for key wrap and AES-SIV the RFC examples and
every Wycheproof case, the invalid ones included. AES-SIV also has its reference S2V and SIV, built from RFC 5297.
No Dart package has FrodoKEM either. `frodokem_test.dart` reads the first
entries of the twelve known-answer files of the C reference, whose random
bytes `test/nist_drbg.dart` makes again from each entry's seed, and
vectors made with the reference's Python code, written apart from the C
code, for what those files lack: ciphertexts changed at three places, and
the secret each must give.
No Dart package here has HPKE. `hpke_test.dart` reads the vectors of
RFC 9180 in its two modes, which have no P-384 and no SHA-384, and
vectors made with Cloudflare's CIRCL in Go for every suite with a cipher.
hpke-js, a third implementation, gives the same output for each of those
and made the vectors of the export-only suites.
No Dart package here has the ECVRF of RFC 9381 either. `ecvrf_test.dart`
reads the twelve examples of the RFC, with the point each input hashes
to, the vectors of RFC 9380 for the two maps and for
expand_message_xmd, and proofs made with the Rust crate vrf-rfc9381,
which is built on other curve code. A scratch run against that crate
agreed on 1,200 random keys and inputs.
AES-EAX has the vectors of the EAX paper and every Wycheproof case, and a
reference built from `cmac()` and ECB as the paper defines it, which must
first give the paper's vectors.

No Dart package has AES-OCB either, and Wycheproof has no OCB vectors. Its
tests have the samples of RFC 7253, appendix A, its iterated test for
every key size and tag length, and a reference built from ECB as section 4
of the RFC defines it, which must first give the samples. A scratch run
against PyCryptodome and the `cryptography` package agreed on 5,000 random
cases, every nonce and tag size among them. PyCryptodome before 3.17 used
a 15-byte nonce as a 14-byte one, its changelog says, so its output for
those differs: check a reference's version before trusting it.

A reference that disagrees with the spec loses. A mismatch is a finding,
not a test to adjust: shipped output does not change without the
maintainer's decision.

## Regression tests

`test/regression/` holds checks that run over many ciphers at once, and the
tests of the nonce helpers:

- `correctness_test.dart`: round trips at every size from 0 to 24 bytes,
  and at sizes up to 124568 bytes.
- `counter_boundary_test.dart`: counter continuity. Block `j` of a run from
  counter `C` must equal block 0 of a run from `C + j`. Starting near each
  carry, it reaches the 32-bit and 64-bit carries that no real message
  could. A wrong carry in AES-GCM on wasm once reached a release this way.
- `converter_output_test.dart`: every converter pipes into a consumer of
  `List<int>`, as an `IOSink` is.
- `list_values_test.dart`: values outside 0 to 255 in messages, keys, IVs
  and tweaks.
- `unpad_test.dart`: a pad longer than a block is refused.
- `nonce_test.dart`: the `Nonce`, `Nonce64` and `Nonce128` helpers.

## Every platform

```sh
dart test -p vm      # quick, while you work
dart test            # the VM and node, as dart_test.yaml sets
dart test -P wasm    # dart2wasm in Chrome; run it on its own
```

The wasm preset runs two suites at a time, as more could hang a dart2wasm
compile. Run it as a command of its own, not chained after another.

Tags go on a `library;` directive. `vm-only` marks a test that runs on the
VM alone, such as one that needs `dart:io`. `stable-only` marks one whose
package does not resolve on Dart 3.0, such as pqcrypto or pointycastle 4,
and CI leaves it out on 3.0 and beta.
`aes_ccm_limit_test.dart` uses `dart:ffi` to fake 4 GiB of additional
data, so it carries `@TestOn('vm')`. Every test has a 1-minute timeout.

The VM runs every case, with one exception: Wycheproof's ECDSA file of
`r then s` signatures repeats the cases of its DER file, so the cases only
that file holds run, and every eighth of the repeats. The web takes a
sample where a sweep is slow there:

- The curves over 256 bits run every sixteenth Wycheproof case (`step` in
  `test/ec_curves.dart`), and leave the checks of recovery and digests
  with random keys to the 256-bit curves (`deep`), which run every case
  through the same loops.
- The SLH-DSA sets over 128 bits sign one known answer each, and their
  small sets make no key (`vmOnly` in `slhdsa_test.dart`).
- The DH groups over 2048 bits run their vectors, not the checks against
  `BigInt`, and the RSA files thin their rounds under `onWeb`.
- LMS and HSS change the fields of every third signature (`changed` in
  `test/lms_test.dart`), and verify every known answer.
- XMSS and XMSS^MT change the fields of every second of their sample
  signatures (`cases` in `test/xmss_test.dart`), and verify every known
  answer.

dart2js and dart2wasm compile each test file on its own, the library and
the test framework again each time. So CI runs node and wasm as four jobs
each, and a job runs its files as two programs: `dart run
tool/test_shard.dart 4 0 --bundle=2` writes `test/web_bundle_0_0.dart` and
`test/web_bundle_0_1.dart`, which import the test files of the first group
and run the `main` of each in a group named after its file, and prints
their paths for `dart test`. The same works here:

```sh
dart test -p node $(dart run tool/test_shard.dart 1 0 --bundle=4)
```

A bundle leaves out a file that runs on the VM only. So that a file can go
in one, its `main` takes no argument, and the only annotations of its
library are `@TestOn('vm')` and `@Tags`. `dart run tool/test_shard.dart 4`
lists the four groups; every `*_test.dart` file is in exactly one. When a
file grows heavy, put its seconds in the table at the top of the tool, so
the groups stay even.

The VM runs `arith_64bit.dart` of ML-KEM and the web runs
`arith_32bit.dart`, so a change to either needs `dart test -p node`. The
`ML-KEM serialization` sweeps in `mlkem_test.dart` reach the twin of each
platform. X25519 has twins of the same names, and the `X25519 twins` group
of `x25519_test.dart` runs both on the VM, against every Wycheproof case
and against each other. The curves of ECDH and ECDSA have twins too, and
`ec_arith_test.dart` checks both on the VM against `BigInt`, for each
curve: the constants, products, sums, powers and conversions. FrodoKEM's
two products with its matrix have the twins `matrix_64bit.dart` and
`matrix_32bit.dart`, and `frodokem_matrix_test.dart` checks both on the VM
against the matrix and the products as the draft defines them.

## Coverage

`lib/` stays at 100% line coverage. CI collects it, but does not fail on a
drop, so check it after every change to `lib/`:

```sh
sh scripts/coverage.sh
dart run tool/check_coverage.dart
```

The checker prints each file with uncovered lines, and their numbers.
Coverage runs on the VM only. Close an uncovered line with a test that
reaches it for a reason, not by deleting the line.

## The integration app

`test_integration/` is a package of its own that depends on cipherlib and
uses every public feature the way an app does, one `src/` file per area of
the README. It proves the package resolves, compiles and works, and prints
`All checks passed.` at the end. `dart run tool/check_integration_api.dart`
fails if a public element is never named there, so a new API needs a call
in `test_integration/src/`.

## Next

- [Benchmarking](benchmarking.md): measure a change against the code
  before it.
- [Contributing](contributing.md): the checks every change passes.
- [Architecture](architecture.md): the code the contracts hold to.

[All guides](README.md) · Next: [Benchmarking](benchmarking.md)
