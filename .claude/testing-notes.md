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
  `pqcrypto` in `compare/` for the six `f` sets. `slhdsa_hash_test.dart`
  checks both SHAKE twins against SHAKE256 of the definition's input on
  the VM. A scratch program ran every pure ACVP case of the twelve sets
  natively (912 checks); the suite keeps one or two signing cases a set.
- **SLH-DSA signing is too slow for some platforms:** a signature of an
  `s` set is about two million hashes. The JIT runs hashlib's SHA-512
  about 200 times slower than native code (62 s for SHA2-192s), and the
  web its Keccak (22 to 37 s for a SHAKE `s` set on node). `signSkip` in
  `slhdsa_test.dart` skips those signing cases there: each runs on
  another platform and in `dart test -p vm -c exe`, which runs them all.
  SHA2-192s and SHA2-256s sign nowhere on the JIT and take 20 s on wasm,
  so node is the one CI platform that signs with them, once each, in the
  OpenSSL case: do not skip that case on node too.
  The tests that make a whole tree of an `s` set take `Timeout.factor(4)`.
- **The web runs take a sample:** the whole suite took a node job 9 to 11
  minutes and wasm 12 to 25, so the slow sweeps thin out there (`step` in
  `ec_curves.dart`, `onWeb` in the RSA files, `signSkip`), and CI runs
  node and wasm in four groups of files from `tool/test_shard.dart`. To
  find what is slow: `dart test -p node --reporter json`, then the time
  from each `testStart` to its `testDone`; a file's `loading` test is its
  compile time (5 to 10 s a file on node).
- **An SLH-DSA mutant no test reaches:** comparing all but the last byte
  of the root in `verify`. H_msg hashes the public key, so changing its
  root changes the digest and every node; reaching the compare with a
  one-byte difference takes a hash preimage. Check it by reading.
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
