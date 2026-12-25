# Testing: notes for cipherlib

Read with the shared `testing` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/testing/SKILL.md>,
or `../agent-skills/plugins/dart/skills/testing/SKILL.md`). These notes add
only what it cannot know, and win where the two disagree. Each fixture file
in `test/fixtures/` cites its own sources: don't list them again here.

## Layout

The skill's layout, plus:

- `test/<cipher>_test.dart`: parameters, known answers, round trip, paths
  agree, rejection. KATs from several sources keep the source in the group
  name (`'AES-CBC known answers: NIST SP 800-38A'`).
- `core/`: the AES core, the converter sink, length checks and copies, the
  chunked stream. `regression/`: every cipher's agreement, counters,
  out-of-range values, converters that pipe into an `IOSink`, strict unpad,
  nonces.
- `compare/`: `pointycastle` (its v4 file is stable-only), `cryptography`
  and `pqcrypto`, the three dev dependencies.
- Contracts every class of a kind runs: `aead_contract.dart`
  (`expectAEADContract`, and `expectAEADStreamContract` for those with
  `encryptor` and `unverifiedDecryptor`; it takes a 12- to 16-byte tag, so
  a shorter tag gets a stream test of its own),
  `aead_chunked_contract.dart` (`expectAEADChunkedContract`: the stream
  built by hand from the one-shot `encrypt`) and
  `stream_cipher_contract.dart` (`expectStreamCipherContract`;
  `nonce32Size` adds the 32-bit counter group).
- `test/ec_curves.dart` lists the curves with their sizes and vectors;
  `ecdh_test.dart`, `ecdsa_test.dart` and `ec_arith_test.dart` loop over
  it. `test/rsa_utils.dart` is RSA in `BigInt`. `test/nist_drbg.dart` is
  the AES-256 CTR_DRBG of NIST's known-answer files, for any scheme with
  such files.
- Each kernel with twins has a test that runs both on the VM against a
  plain reference (`BigInt`, hashlib's one-shot hash, the definition
  written out): `ec_arith`, `rsa_arith`, `frodokem_matrix`, the
  `*_hash_test.dart` files, the 'ECVRF twins' group. It is the only test
  of a web kernel that the VM coverage sees.

## Keeping the suite fast

The suite takes each piece of evidence once. The whole VM suite takes
about 40 s; a new file that adds more than a few seconds needs a reason.

- **Every vector source stays** (RFC, NIST ACVP, Wycheproof, OpenSSL,
  pyca) for every algorithm and parameter set. What goes is a repeat,
  never a source.
- **A structural check runs on one representative of a code path,** not
  on every curve, group or parameter set: list types, values outside a
  byte, no input changed, a change anywhere fails (`EcCurve.shared`,
  `small` in `dh_test.dart`, `one` in `slhdsa_test.dart`).
- **A slow call takes every list in one type at a time:** `eachInputType`
  in `test/utils.dart`.
- **A second file of the same cases runs what the first does not hold:**
  93% of Wycheproof's ECDSA `r then s` cases repeat a DER case; the test
  runs the others and every eighth repeat, and pins the count
  (`EcCurve.ecdsaP1363Own`).
- **Forms that share a path split the cases:** raw and DER signatures take
  half the vectors each, a hedged and a deterministic form one message
  length each, each pre-hash of HashML-DSA one set. A message length only
  reaches the hash: two lengths, not the block edges.
- **A third library gets one fast set of each family and a few rounds**
  where two vector sources already cover the algorithm.
- **A slow set does not sign or sweep:** the SLH-DSA `s` sets have key
  generation and verification vectors only (`signs`), RSA makes keys of
  2048 and 3072 bits, and the 8192-bit vectors do not run. The JIT runs
  hashlib's SHA-512 about 200 times slower than AOT, so `signSkip` skips
  the SHA-512 `f` sets there but one case.
- **A sweep takes a handful of values:** the block edges, the first and
  the last.
- **The web takes a sample:** it proves that the 32-bit twins give the
  VM's answers, not every case again (`step` and `deep` in
  `ec_curves.dart`, `onWeb` in the RSA files, `_onWeb` in `dh_test.dart`,
  `vmOnly` in `slhdsa_test.dart`, `changed` in `lms_test.dart`, `cases` in
  `xmss_test.dart`). A test with random keys or `BigInt` runs on the
  smallest parameters only there.
- **The web runs compile bundles:** CI runs node and wasm in four groups
  of files from `tool/test_shard.dart` (`--bundle=2`); a heavy file gets
  its seconds in the `_heavy` table. A test file needs a plain
  `void main()` and no library annotation but `@TestOn('vm')` and `@Tags`.
  A test costs about 15 ms on node before its own work, so a vector file
  of hundreds of cases is one test with the case in each `reason`.
- **Measure before adding:** `dart test -p vm --reporter failures-only
  --file-reporter json:build/times.json` (on node:
  `dart test -p node $(dart run tool/test_shard.dart 1 0 --bundle=4) ...`),
  then the time from each `testStart` to its `testDone`.

## Specifics

- **No KAT, no claim** (`AGENTS.md` §0, Stop-1). Error types and messages
  are asserted exactly (§3.5). Traps that still round-trip: §4 B1-B9.
- **Mutation runs:** delete `.dart_tool/test` before each run (a stale
  incremental kernel let 2 mutants pass), and give the run a timeout (DH
  without its check for a public key of 0 never returns).
- **Scripts write the fixtures** from sources pinned to a commit; a script
  that makes new keys each run (the pyca and OpenSSL parts) changes the
  file.
- **Hooks for what the public API cannot reach:** `$rsaKeygen` takes the
  random function (a pinned key, the redraw of a q too near p, the
  `StateError` after 5 x 2048 candidates); `$rsaPssSign` and
  `$rsaOaepEncrypt` take the salt or seed of a vector; `$hpkeSender` takes
  `ikmE`, `$hpkeSequence` sets the message counter, and `$hpkeCandidates`
  runs DeriveKeyPair's rejection loop; `$p256VrfH` and `$edVrfH` take the
  number of tries (the `StateError` of no point in 256 hashes), and
  `$p256Sswu` and `$edEll2` the message and tag of RFC 9380's vectors.
- **AES:** EAX's counter carries into its high words only in Wycheproof's
  CounterWrap cases (tcIds 11 to 18): keep them. PyCryptodome before 3.17
  used a 15-byte OCB nonce as a 14-byte one. Equivalent mutant: 0x87 to
  0x86 in OCB's halving of K1.
- **ECDSA:** a hash of n or more and a first candidate k of n or more
  happen once in 2^32 on P-256 and never in practice elsewhere:
  `ecdsaP256EdgeVectors` holds one message of each, the only cover of
  those paths for every curve. An r or s of 0 is out of reach: check it by
  reading. Equivalent mutants: dropping verify's range check of r or its
  point-at-infinity check; keep both checks, FIPS 186-5 requires them.
- **Ed25519:** `ruleVectors` makes what no outside vector reaches (a
  non-canonical R that every other rule passes, a Q with a component of
  order 8) from a big-integer model of libsodium's rule. Equivalent
  mutants: accepting S = L; a third doubling before the x check. The
  64-byte key check is tested at every byte.
- **RSA:** the primitive follows RFC 8017, not SP 800-56B: it takes 0, 1
  and n - 1, which ACVP marks as failures. Wycheproof's acceptable
  signature cases (a DigestInfo without its NULL) must fail, a signature
  whose MGF1 hash differs must fail, and its three acceptable OAEP cases
  must decrypt. KDF3 and KDF2 of ANS X9.44 count from 1 (RFC 9690's
  example settles it). CAVP gives n, e and d only: the script finds the
  primes.
- **DH:** `BigInt` powers take up to a minute on the web in the large
  groups, so the random rounds run at 2048 and 3072 bits only. The file
  takes about 85 s on node.
- **SLH-DSA:** a scratch program ran every pure ACVP case of the twelve
  sets natively (912 checks); the suite keeps the signing cases of the `f`
  sets and one key generation case a set. Tests that make a whole tree of
  an `s` set take `Timeout.factor(4)`. Mutant out of reach: comparing all
  but the last byte of the root in `verify` (it takes a hash preimage).
- **LMS and HSS:** cipherlib only verifies, so a negative case that needs
  a valid signature over bad bytes comes from pyhsslms
  (`hssUnknownSignedKeyVector`). A tree of height 15 or more is not built:
  its one-time key signs and a random path stands for the other leaves. A
  scratch program gave 9,622 changed inputs the verdict of pyhsslms.
  Mutants out of reach: `lms > 25` or `ots > 17` in `_family`, and `_hss`
  without `if (len < 0) return false`.
- **XMSS:** RFC 8391 and NIST publish no vectors, so the two sources are
  implementations (go-xmssmt, and the reference code for trees of height
  20), each accepting the other's vectors. go-xmssmt does not sign with
  the last leaf. A leaf number past the tree is refused here where both
  references accept it (`xmssPastTreeVectors`). A compare that keeps only
  the last byte of the root passes one wrong root in 256: its test is a
  key byte found by a search with that mutant.
- **FrodoKEM:** the suite reads the first five entries of each `.rsp` file
  (a scratch run did all 1,200), and vectors from the reference's Python
  code for a changed cipher text. That code takes 5 to 27 s a set: keep it
  out of the suite. The file takes 22 s on node, so the web reads one
  entry a file.
- **HPKE:** RFC 9180's file has no P-384 or SHA-384 and CIRCL no
  export-only suite, so an export-only suite on those rests on hpke-js
  alone. Mutation pass: 59 of 60 killed; out of reach, the name in the
  error of a seed whose 256 candidates all fail. The web reads each third
  of the P-384 and P-521 vectors.
- **ECVRF:** the Rust crate `vrf-rfc9381` 0.0.7 takes an s of L or more
  and a y that is not canonical, where RFC 9381 and this library refuse
  both: only valid proofs are compared (a scratch run agreed on 1,200).
  The file takes about 4 s on node.
