# Testing: notes for cipherlib

Read with the shared `testing` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/testing/SKILL.md>,
or `../agent-skills/plugins/dart/skills/testing/SKILL.md`). These notes add only
what it cannot know, and win where the two disagree.

## Layout

The skill's layout, with these folders:

```text
test/
  <cipher>_test.dart   one per cipher, mode or AEAD: parameters, known
                       answers, round trip, paths agree, rejection
  padding_test.dart    the padding schemes
  core/                shared code: the AES core, the converter sink,
                       length checks and copies (typed_data), the chunked
                       stream
  compare/             against pointycastle (pointycastle_test.dart, with
                       cryptography for the ChaCha20 AEADs, and ECDH and
                       ECDSA on the three curves;
                       pointycastle_v4_test.dart is stable-only),
                       cryptography for X25519 and Ed25519
                       (cryptography_test.dart), and pqcrypto for ML-KEM,
                       ML-DSA and SLH-DSA
  regression/          cross-cutting: every cipher's agreement
                       (correctness), counters (counter_boundary),
                       out-of-range values (list_values), converters that
                       pipe into an IOSink (converter_output), strict
                       unpad (unpad), nonces
  fixtures/            bulk vectors, <cipher>_vectors.dart: maps of hex
                       strings
  utils.dart           inputTypes, expectInputTypesAgree
  aead_contract.dart   expectAEADContract, run by every 0.10 AEAD, and
                       expectAEADStreamContract, run by those with
                       encryptor and unverifiedDecryptor
  aead_chunked_contract.dart
                       expectAEADChunkedContract, run by every AEAD with
                       sealer and opener: the stream built by hand from
                       the one-shot encrypt; core/aead_stream_test.dart
                       covers small chunks and the chunk limit
  stream_cipher_contract.dart
                       expectStreamCipherContract, run by every 0.10
                       stream cipher (ChaCha20, XChaCha20, Salsa20,
                       XSalsa20); nonce32Size adds the 32-bit counter
                       group
```

- **Groups:** KATs from several sources keep the source in the group name
  (`'AES-CBC known answers: NIST SP 800-38A'`); a `parameters` group holds
  names, defaults and accepted sizes.

## Keeping the suite fast

The suite takes each piece of evidence once. When adding or changing a
test:

- **Every vector source stays** (RFC, NIST ACVP, Wycheproof, OpenSSL,
  pyca) for every algorithm and parameter set. What goes is a repeat, never
  a source.
- **A structural check runs on one representative of a code path**, not
  on every curve, group or parameter set: list types, values outside a
  byte, no input changed, a change anywhere fails. `EcCurve.shared` in
  `test/ec_curves.dart` declares such a test for the 256-bit curves only;
  `small` in `dh_test.dart` and `one` in `slhdsa_test.dart` do the same.
- **A slow call takes every list in one type at a time:** `eachInputType`
  in `test/utils.dart` gives all the arguments in one list type per call,
  so a signature test signs 11 times, not 11 times for each argument.
- **A second file of the same cases runs what the first does not hold:**
  93% of Wycheproof's ECDSA `r then s` cases are a DER case with the same
  key, message, r, s and result. The test finds them by the DER of each,
  runs the others and every eighth repeat, and pins the count of the
  others (`EcCurve.ecdsaP1363Own`), so a wrong match fails.
- **Forms that share a path split the cases:** raw and DER signatures of
  one r and s take half of the vectors each, a hedged and a deterministic
  form one message length each, and each pre-hash of HashML-DSA one set.
  A message length only reaches the hash: two lengths, not the block edges.
- **A third library gets one fast set of each family and a few rounds**
  where two vector sources already cover the algorithm.
- **A slow set does not sign or sweep:** the SLH-DSA `s` sets have key
  generation and verification vectors, RSA makes keys of 2048 bits and of
  the default 3072, and the 8192-bit vectors do not run.
- **A sweep takes a handful of values:** the block edges, the first and
  the last, not every length or byte.
- **Measure before adding:** `dart test -p vm --reporter failures-only
  --file-reporter json:build/times.json`, then the time from each
  `testStart` to its `testDone`. The whole VM suite takes about 40 s; a new
  file that adds more than a few seconds needs a reason.

## Specifics

- **References:** spec KATs (NIST SP 800-38*, RFC 8439, FIPS 197 and 203,
  the reference repositories), fixtures in `test/fixtures/`; the dev
  dependencies `pointycastle`, `cryptography` and `pqcrypto`.
- **No KAT, no claim:** a keystream, counter, state layout, tag or padding
  path without a spec KAT is unproven (`AGENTS.md` §0, Stop-1).
- **Error types and messages** are asserted exactly (`AGENTS.md` §3.5).
- **Traps that still round-trip:** `AGENTS.md` §4 B1-B9.
- **Carries only a vector reaches:** AES-EAX's counter carries into its
  high words only in Wycheproof's CounterWrap cases (tcIds 11 to 18); a
  dropped carry into the top word fails one test. Keep those cases.
- **`expectAEADStreamContract` takes a 12- to 16-byte tag**, as it splits
  its streams at fixed offsets: a shorter tag gets a stream test of its own
  (`aes_eax_test.dart`'s 4-byte tag).
- **A reference's version matters:** PyCryptodome before 3.17 used a
  15-byte OCB nonce as a 14-byte one, so a differential against it fails
  every 15-byte nonce. Use 3.17 or later, or `cryptography` (12- to
  15-byte nonces, 16-byte tags only).
- **An equivalent mutant:** 0x87 to 0x86 in OCB's halving of K1 into L_*
  changes nothing, as the shift drops bit 0; mutate another bit.
- **ECDSA's rare paths:** a hash of n or more (bits2octets' reduction)
  and a candidate k of n or more (RFC 6979's retry) happen about 2^-190 of
  the time on P-384 and less on P-521, but once in 2^32 on P-256, whose n
  is 2^256 - 2^224 + ...: `ecdsaP256EdgeVectors` holds a Wycheproof
  message with such a hash and a message with such a first candidate,
  found by a search of 2^32.4 messages, both signed by pyca/cryptography.
  They are the only cover of those two paths, for every curve. An r or s
  of 0 stays out of reach: check it by reading. The
  hedged nonce's k' shows only in that two signatures of one message
  differ, so no test can tell whether both HMAC updates take it.
- **Equivalent ECDSA mutants:** dropping verify's range check of r (an r
  of n or more never equals x mod n) or its point-at-infinity check (x is
  then 0, and r is at least 1) changes no result a test can reach. Keep
  both: FIPS 186-5 requires them, and they guard each other.
- **Mutation runs:** package:test keeps an incremental kernel in
  `.dart_tool/test`; a script that mutates and reruns in a loop let 2
  mutants pass on a stale compile. Delete that folder before each run.
- **SLH-DSA references:** NIST's ACVP vectors for FIPS 205 (keyGen,
  sigGen and sigVer, pinned to a commit) and OpenSSL 3.5
  (`test/fixtures/slhdsa_acvp_vectors.dart`, a sample of each set with the
  signatures as SHA-256 digests, and `slhdsa_openssl_vectors.dart`);
  `pqcrypto` in `compare/` for one `f` set of each family. `slhdsa_hash_test.dart`
  checks both SHAKE twins against SHAKE256 of the definition's input on
  the VM. A scratch program ran every pure ACVP case of the twelve sets
  natively (912 checks); the suite keeps the signing cases of the `f`
  sets, and one key generation case a set.
- **The SLH-DSA `s` sets do not sign in the suite:** a signature of an
  `s` set is about two million hashes, seconds on the VM and up to a
  minute on the web, and the `s` sets run the code of the `f` sets on
  other numbers. Their known answers are key generation and verification
  (`signs` in `slhdsa_test.dart`). The JIT also runs hashlib's SHA-512
  about 200 times slower than native code, so `signSkip` skips the SHA-2
  `f` sets on SHA-512 there but one case: they sign on the web and in
  `dart test -p vm -c exe`.
  The tests that make a whole tree of an `s` set take `Timeout.factor(4)`.
- **The web runs take a sample:** the web proves that the 32-bit twins
  give the answers of the VM, not every case again. The slow sweeps thin
  out there (`step` and `deep` in `ec_curves.dart`, `onWeb` in the RSA
  files, `_onWeb` in `dh_test.dart`, `vmOnly` in `slhdsa_test.dart`,
  `changed` in `lms_test.dart`, `cases` in `xmss_test.dart`): a
  test of shared code with random keys or BigInt runs on the smallest
  parameters only.
- **The web runs compile bundles:** CI runs node and wasm in four groups
  of files from `tool/test_shard.dart`, each group as two programs
  (`--bundle=2`), since a compile of one test file took 5 to 10 s and a
  bundle of fifteen takes 11 to 14 s. A test file needs a plain
  `void main()` and no library annotation but `@TestOn('vm')` and `@Tags`.
  A test costs about 15 ms on node before its own work, so a vector file
  of hundreds of cases is one test with the case in each `reason`, not a
  test a case. To find what is slow: `dart test -p node $(dart run
  tool/test_shard.dart 1 0 --bundle=4) --file-reporter
  json:build/times.json`, then the time from each `testStart` to its
  `testDone`, by the file name at the start of each test's name; a
  bundle's `loading` test is its compile time.
- **An SLH-DSA mutant no test reaches:** comparing all but the last byte
  of the root in `verify`. H_msg hashes the public key, so changing its
  root changes the digest and every node; reaching the compare with a
  one-byte difference takes a hash preimage. Check it by reading.
- **LMS and HSS references** (`test/lms_test.dart`,
  `test/fixtures/lms_vectors.dart`, written by a script): the test cases
  of RFC 8554, appendix F, and RFC 9858, appendix A; NIST ACVP's LMS
  sigVer cases and the first sigGen cases of each group (pinned to a
  commit); and keys and signatures made with pyhsslms, one for each of the
  20 LMS types with the LM-OTS types in turn, and HSS keys of 1 to 8
  levels. A tree of height 15 or more is not built: its one-time key signs
  and a random path stands for the other leaves. `lms_hash_test.dart`
  checks both twins of each hash family on the VM against hashlib's
  one-shot hash of the definition's input.
  - cipherlib only verifies, so a negative case that needs a valid
    signature over bad bytes comes from pyhsslms:
    `hssUnknownSignedKeyVector` is a first level that signs a key of the
    LMS type 25, with a last signature that verifies if 25 is read as a
    tree of height 5.
  - A scratch program gave 9,622 changed keys, messages and signatures
    (a bit at each structural byte, cuts, longer inputs, every type code
    in each type field, every number of levels) the verdict of pyhsslms:
    none differs, on the JIT and natively.
  - Mutants no test can reach, by the layout: `lms > 25` or `ots > 17` in
    `_family` (a type past the last has no partner of its family), and
    `_hss` without `if (len < 0) return false` (the key size read a byte
    early then finds the top bytes of an LM-OTS type, zeros, where a type
    of 1 to 16 would be, and refuses).
- **XMSS and XMSS^MT references** (`test/xmss_test.dart`,
  `test/fixtures/xmss_vectors.dart`, written by a script): RFC 8391 and
  NIST publish no vectors, so the two sources are implementations, and
  each accepts every valid vector of the other. go-xmssmt (pinned to a
  commit) made a key and a signature for each of the 32 sets whose trees
  are of height 16 or less; the functions of the reference code of RFC
  8391 (pinned to a commit) made the 12 with a tree of height 20, each a
  path without its tree: the one-time keys on the path come from a seed,
  the authentication paths are arbitrary, and the root they lead to is
  the public key. `xmss_hash_test.dart` checks both twins of each hash
  family on the VM against hashlib's one-shot hash of the definition's
  input.
  - go-xmssmt does not sign with the last leaf of a key, so its vectors
    of the highest leaf number use the one before; the reference code
    gives the last.
  - A leaf number past the tree is refused here, where both references
    take the bits above the height for part of the tree number:
    `xmssPastTreeVectors` are three signatures that both accept and
    cipherlib must refuse.
  - A compare that keeps only the last byte of the root (`a =` for `a |=`)
    accepts a wrong root one time in 256, so the negative cases catch it
    only by luck: the test of a root that differs from the key's but not
    in its last byte is a change of one key byte found by a search with
    that mutant, and both references refuse it. A compare that skips a
    byte is out of reach, as in SLH-DSA; `h < 33` for `h < 32` in the
    range check is the same code, since no set has a height of 32.
- **FrodoKEM references** (`test/frodokem_test.dart`,
  `test/fixtures/frodokem_vectors.dart`, written by a script): the twelve
  `.rsp` files of the C reference (microsoft/PQCrypto-LWEKE, pinned to a
  commit), the first five entries of each with the keys and the cipher
  text as SHA-256 digests, and vectors made with the reference's Python
  code, a second implementation written from the specification, for what
  the files lack: other random bytes, and a cipher text changed in B', in
  C and in its last byte, with the secret each gives, which the test also
  computes as SHAKE(ct' || s). A scratch program ran all 100 entries of
  the twelve files natively (1,200 checks).
  - `test/nist_drbg.dart` is the generator of the NIST known-answer files,
    AES-256 CTR_DRBG with no derivation function: an entry's 48-byte seed
    starts it, key generation draws `seedSize` bytes from it and
    encapsulation mu and the salt in one call. It serves any other scheme
    with such files. Its own known answer is the first seed of a file, made
    from the bytes 0 to 47.
  - The Python code needs `bitstring` and takes 5 to 27 s a set; keep it
    out of the suite.
  - `frodokem_matrix_test.dart` checks both product twins on the VM
    against A as the draft defines it, made with the public `AES` and
    `Shake128`, and the products one number at a time: samples at both
    ends (12 and -12, by row and by column), sizes around a SHAKE128 block
    and around 256 columns, and seedA at an offset.
  - The file takes 22 s on node and 34 on wasm, nearly all of it the
    SHAKE sets on hashlib's 32-bit Keccak, so the web reads one entry a
    file and one changed cipher text a set.
- **HPKE references** (`test/hpke_test.dart`,
  `test/fixtures/hpke_vectors.dart`, written by a script): the
  `test-vectors.json` of RFC 9180 (cfrg/draft-irtf-cfrg-hpke, pinned to a
  commit), the 48 of its 128 vectors in the base and PSK modes; 72
  vectors made with Cloudflare's CIRCL in Go, every KEM, KDF and cipher
  in both modes; and 24 of the export-only suites made with hpke-js, which
  also gave the output of all 72 CIRCL vectors (867 checks).
  - The RFC's file has no P-384 and no SHA-384, and CIRCL no export-only
    suite, so an export-only suite on P-384 or with SHA-384 rests on
    hpke-js alone; its parts each have two sources in another suite.
  - A vector's sender needs its ephemeral key: `$hpkeSender` takes the
    seed `ikmE`. `$hpkeSequence` is the message counter, set to reach the
    carries and the limit, where the test makes each nonce from the
    vector's `key` and `base_nonce` with the public `AESGCM`.
  - No seed is known whose DeriveKeyPair refuses a candidate on a NIST
    curve (one in 2^32 on P-256), so `$hpkeCandidates` runs the loop with
    the test of a scalar given, against LabeledExpand written from the RFC
    in the test.
  - Mutation pass: 59 of 60 killed. Out of reach: the name in the error of
    a seed whose 256 candidates all fail, which `keygen` gives `seed`.
  - The file takes 13 s on node unsampled, nearly all of it the curve
    arithmetic of P-384 and P-521, so the web reads each third of their
    vectors.
- **Ed25519 references:** RFC 8032 7.1-7.3, Wycheproof's
  `ed25519_test.json`, ed25519-speccheck's twelve cases and ACVP EDDSA
  (`test/fixtures/ed25519_vectors.dart`, each pinned to a commit); a model
  of libsodium's rule in big integers (RFC 8032's Python code with the
  cofactored check and the refusals of small order) for speccheck's
  expected row, the hedged nonces and `ruleVectors`; `cryptography` in
  `compare/`. OpenSSL 3.5 agreed as a one-off differential on Ed25519,
  Ed25519ctx and Ed25519ph, but its `pkeyutl` cannot read an empty
  message file.
- **What no outside Ed25519 vector reaches:** a non-canonical R that every
  other rule passes, and a Q with a component of order 8. `ruleVectors`
  makes both with a key whose scalar the model knows: S = k * a with R of
  y = p or p + 1, and R = r * B + T with T of order 8.
- **Equivalent Ed25519 mutants:** accepting S = L needs a valid signature
  with S = 0, a hash preimage; a third doubling before the x check changes
  nothing (4Q and 8Q have x = 0 for the same Q). The 64-byte key check is
  tested at every byte: a step of 3 missed a loop that stopped at byte 31.
- **RSA references:** Wycheproof's `rsa_pkcs1_*_test.json` (decryption),
  `rsa_signature_*_test.json` (verification) and `primality_test.json`,
  ACVP's RSA decryption and signature primitives with their CRT numbers
  (the full runs of `rsa_test.dart`; `test/fixtures/rsa_wycheproof_vectors.dart`
  and `rsa_acvp_vectors.dart`, each pinned to a commit), and pyca/cryptography
  keys in all eight forms, DER and PEM
  (`rsa_pyca_vectors.dart`). `test/rsa_utils.dart` is RSA in `BigInt`, with
  the two paddings those vectors need until the library has them, and
  `rsa_arith_test.dart` checks both twins against `BigInt` on the VM.
  `pointycastle` in `compare/` makes keys that are read here and takes the
  keys made here.
- **RSA signature references** (`test/rsa_signature_test.dart`; the
  fixtures `rsa_sig_wycheproof_vectors.dart`, `rsa_sig_nist_vectors.dart`
  and `rsa_sig_pyca_vectors.dart`, written by a script): Wycheproof's
  `rsa_pss_*` files and `rsa_pss_misc_test.json`, and its
  `rsa_signature_*` files with SHA-384 and SHA-512 beside the SHA-256 ones
  of the key tests; NIST CAVP's FIPS 186-3 files, whose SigGenPSS gives the
  salt of each signature, so `$rsaPssSign` reproduces them, and whose
  SigVer files hold SHA-1 and 1024-bit keys; ACVP's FIPS 186-5 sample; and
  signatures made by pyca/cryptography under keys of 1024 to 3072 bits,
  two of them a bit past a byte (1025 and 2049), where the encoding of
  RSASSA-PSS is a byte shorter than the modulus. `pointycastle` in
  `compare/` gives the same bytes for RSASSA-PKCS1-v1_5 and for RSASSA-PSS
  with the same salt. The other way was run once by hand: pyca verified
  468 signatures made here.
  - CAVP gives n, e and d only: the script finds the primes from the two
    exponents and writes the PKCS #1 key.
  - Wycheproof's acceptable cases (a DigestInfo without its NULL) are
    expected to fail, and so are valid signatures whose MGF1 hash differs
    from the message's; a salt longer than the digest is expected to throw.
  - Wycheproof's files of one scheme hold a signature of the other
    ("RSASSA-PSS signature"), which does verify as that other scheme.
  - OpenSSL makes 2048 bits when asked for 2049: the script multiplies
    primes of 1024 and 1025 bits until the product has 2049.
- **RSA encryption references** (`test/rsa_encryption_test.dart`; the
  fixtures `rsa_oaep_wycheproof_vectors.dart`, `rsa_oaep_pyca_vectors.dart`,
  `rsa_oaep_acvp_vectors.dart` and `rsa_kem_vectors.dart`, written by a
  script and then formatted; the script makes new keys for the pyca and
  OpenSSL parts each time it runs):
  Wycheproof's fifteen `rsa_oaep_*` files of SHA-1 and SHA-2 in full, and
  `rsa_oaep_misc_test.json` without SHA-224 and 8192 bits; the examples of
  RSA Laboratories for PKCS #1 v2.1, whose seeds `$rsaOaepEncrypt`
  reproduces, on keys of 1024 to 1031 bits; pyca's SHA-2 examples, checked
  there against Bouncy Castle; ciphertexts made by pyca/cryptography with
  labels; and the KTS-OAEP sample of NIST's ACVP server, whose label is the
  key length in bits as four bytes, the two identifiers and the test's
  label, and whose public exponents have 33 to 56 bits. For RSA-KEM, the
  example of RFC 9690 and the RSASVE encapsulations of OpenSSL with the
  KDFs of pyca/cryptography.
  `pointycastle` in `compare/` opens RSAES-OAEP made here and the reverse.
  The other way was run once by hand: pyca opened 1696 ciphertexts made
  here, and OpenSSL with pyca's KDFs 288 encapsulations.
  - KDF3 and KDF2 of ANS X9.44 count from 1 (KDF3 of ISO 18033-2 counts
    from 0): the example of the RFC settles it. With no other information
    they are the one-step KDF of SP 800-56A and the KDF of ANS X9.63,
    which is where the second implementation comes from.
  - pyca names its files `oaep-<mgf1 hash>-<hash>.txt`: read the hashes
    from the `alg=` and `mgf1=` of each example.
  - Wycheproof's three acceptable cases are the ciphertexts 0 and 1 of an
    encoding made to be that number; they are expected to decrypt.
  - A test message that starts with a 1 makes a second separator: a zero
    in place of the first one gives a valid, shorter message.
- **RSA's primitive follows RFC 8017, not SP 800-56B:** it takes 0, 1 and
  n - 1, which ACVP's decryption primitive marks as failures; the test
  expects them back unchanged. The range of SP 800-56B belongs to the
  encryption that uses the primitive.
- **Key generation is tested with a seeded source:** `$rsaKeygen` takes the
  random function, so a pinned key (the SHA-256 of its PKCS #1 form) is the
  same on the VM and on node, a crafted source reaches the redraw of a q
  too near p, and one that returns zeros reaches the `StateError` after
  5 x 2048 candidates.
- **DH references** (`test/dh_test.dart`, `test/fixtures/dh_vectors.dart`,
  written by a script): the primes as RFC 7919 and RFC 3526 print them,
  which the script also rebuilds from the formulas with e and pi; the
  dhEphem cases of NIST ACVP's KAS-FFC-SSC sample (ffdhe2048, private keys
  as long as p); OpenSSL's `evppkey_ffdhe.txt` (every ffdhe group, one
  secret with leading zeros); and pairs made by pyca/cryptography in all
  ten groups. `BigInt` gives the expected powers from the RFC's prime, and
  Euler's criterion the order of a public key. That power takes `BigInt` up
  to a minute on the web in the large groups, so the random rounds run in
  the 2048- and 3072-bit groups, and the others take the vectors, 2, 4,
  their negatives and a power of 2. The file takes about 85 s on node.
  A mutation run needs a timeout: without the check for a public key of
  0, the order check never returns.
- **ECDH and ECDSA references:** for each curve, Wycheproof's
  `ecdh_secp256r1`, `ecdh_secp384r1` and `ecdh_secp521r1` with their
  `_ecpoint` forms (private keys padded to the key size),
  `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384` and
  `ecdsa_secp521r1_sha512` with their `_p1363` forms, RFC 6979 A.2.5 to
  A.2.7, and pyca/cryptography for seeds, secrets and deterministic
  signatures (`test/fixtures/ecdh_<curve>_vectors.dart`,
  `ecdsa_<curve>_vectors.dart`). `test/ec_curves.dart` lists the curves
  with their sizes and vectors, and `ecdh_test.dart`, `ecdsa_test.dart`
  and `ec_arith_test.dart` loop over it; the last checks both arithmetic
  twins against `BigInt` on the VM.
