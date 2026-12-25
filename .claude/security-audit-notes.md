# Security audit: notes for cipherlib

Read with the shared `security-audit` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/security-audit/SKILL.md>,
or `../agent-skills/plugins/dart/skills/security-audit/SKILL.md`). These notes
add only what it cannot know, and win where the two disagree.

## Attacker model

Callers encrypt with keys they hold. The attacker sees and changes
ciphertexts, tags and nonces, picks what a caller decrypts, sees error
text and timing, and gains when a caller keeps every default. The attacker
may also read the process memory after the fact, through a crash dump, a
swap or hibernation file, or a memory-disclosure bug, so a key, keystream,
one-time key, tag or plaintext copy that a call or a stream leaves
unzeroed rates Medium. Scope: SECURITY.md.

## Surfaces

- Every AEAD: the Poly1305 AEADs, AES-GCM, AES-CCM, AES-GCM-SIV, AES-SIV,
  AES-EAX and AES-OCB, with `seal`/`open`, detached tags, `encryptor` and
  `unverifiedDecryptor`.
- The chunked stream format v1 (`sealer`, `opener`,
  `core/aead_stream.dart`): chunk boundaries, the last-chunk flag, an early
  end.
- The AES, Blowfish and Twofish modes with their padding, and the raw
  stream ciphers with their counter limits.
- Key setup and `dispose()` on every keyed object, and what each call
  zeroes (AGENTS.md D4).
- The nonce helpers (`Nonce64`, `Nonce128`).
- ML-KEM: keygen, encapsulation, decapsulation with its H(ek) check, and
  seeds, and both kernel twins (`mlkem/arith_64bit.dart`,
  `mlkem/arith_32bit.dart`). The VM twin writes sigma into the SHAKE256
  state and reads the noise from it, so its sampler zeroes that state.
- ML-DSA (`mldsa.dart`, `algorithms/mldsa/`): skDecode's range check of
  s1 and s2, which throws for a value below -eta, whose encoding holds down
  to -5 or -11; the context's length and the prefix 0 || |ctx| || ctx;
  hedged signing, rnd from `randomBytes` or zero; `verify`'s hint
  unpacking, which refuses a count above omega or below the last, indices
  out of order and any nonzero byte after the last, its z bound and its
  compare of c~; the wipes of the key, seed and rnd copies, s1, s2, t0,
  rho', rho'', y, z, w0, w1, c s2 and c t0, w1's encoding, every sponge
  and ExpandMask's output, after success and failure; and both
  kernel twins (`mldsa/arith_64bit.dart`, `mldsa/arith_32bit.dart`). The
  VM twin writes rho' and rho'' into the SHAKE256 state, so its samplers
  zero that state.
- HashML-DSA (`HashMLDSA` in `algorithms/mldsa/mldsa.dart`): `preHash` is
  found by reference, then by name, among hashlib's twelve constants, and
  the message is hashed with that constant, so the OID always matches the
  hash that ran; any other hash throws before a key is read. The prefix 1
  || |ctx| || ctx || DER(OID); a digest of another length throws; the
  same signing and its wipes as ML-DSA. A pre-hash signature never
  verifies as pure ML-DSA or under another hash, and the other way round.
- SLH-DSA (`slhdsa.dart`, `algorithms/slhdsa/`): the context's length and
  the prefix 0 || |ctx| || ctx; hedged signing, opt_rand from
  `randomBytes` or PK.seed; `verify`'s length check of the signature, on
  which the unchecked hashes rely, and its compare of the root over every
  byte; the split of the digest into FORS leaves, a tree index of up to 64
  bits in two halves and a leaf; the wipes of the key, seed and opt_rand
  copies, SK.seed, the WOTS+ values, the tree stacks, the digest, HMAC's
  key copy and tag, and every hash state, after success and failure; and
  both SHAKE twins (`slhdsa/shake_64bit.dart`, `slhdsa/shake_32bit.dart`).
  Which hashes run depends on the digest only, which is public: no branch
  or index depends on SK.seed or SK.prf.- X25519: the clamped private key copy, the ladder's masked swap, the
  fixed-base comb's masked select and negation (VM only), the
  low-order refusal in `sharedSecret`, and both field twins
  (`x25519/arith_64bit.dart`, `x25519/arith_32bit.dart`).
- Ed25519 and Ed25519ph (`ed25519.dart`, `algorithms/ed25519/`):
  libsodium's verification, each rule its own test (canonical A and R by
  `_canonical`, S below L by `_belowL`, small-order A and R by
  `_smallOrder`, with either sign bit, then the cofactored check: X of 4Q
  is 0); A checked before the signature, and a key that fails throws
  while a bad signature returns false; the context's length and dom2; the
  64-byte private key's public half compared with an OR of differences
  after it is derived again; the hedged nonce's prefix, SHA-512(prefix ||
  Z) cut to 32 bytes; the scalars mod L (generated, `tool/`), and on the
  web their carries by division; the wipes of the key copy, h, the hedged
  prefix and Z, r, and every buffer of `_comb` and `$edBase2`, after
  success and after a failed key check; and both arithmetic twins
  (`ed25519/arith_64bit.dart`, `ed25519/arith_32bit.dart`).
- The hybrid KEMs (`hybrid.dart`, `algorithms/hybrid/`). X-Wing: the seed
  expansion and its wipes, the order of the combiner's inputs, and the
  ML-KEM-768 modulus check in `encaps`.
- MLKEM1024-P384: the same as X-Wing, plus the P-384 point checks in
  `encaps` and `decaps`, made before the scalar is read, and the range
  check of RandomScalar in `$p384Group` (`_Curve.nominal` in
  `algorithms/ec/curve.dart`).
- FrodoKEM and eFrodoKEM (`frodokem.dart`, `algorithms/frodokem/`): the
  sampler, which compares each value with the whole table and applies the
  sign with a mask; Decode's rounding; decapsulation's compare of B'' and
  C' with what came, every number of both, B' under the mask of q, and its
  masked choice of k' or s; the salt's place in the hash and the cipher
  text; the wipes of the seed, r, S, E, E'', the pairs and sums of the VM
  products, mu, seedSE || k, k, M, B'' and C' and the copy of the
  decapsulation key, after success and failure; and both product twins
  (`frodokem/matrix_64bit.dart`, `matrix_32bit.dart`). The VM twin's pair
  sums are exact only while a sum stays below 2^31, which samples of at
  most 12 hold; its unchecked reads rest on `_checkSizes`, and the AES
  tables it indexes on a row index below 2^16.
- HPKE (`hpke.dart`, `algorithms/hpke/`): the suite ids in every labeled
  input; kem_context as enc then pkR; the checks of section 7.1.4, made by
  `_Curve.nominal` for a NIST point and by the all-zero test of the
  X25519 secret; the mode byte and VerifyPSKInputs, where an empty value
  is not given and a `psk` under 32 bytes is refused; the nonce as the
  base nonce XORed with the counter, which a failed `open` leaves alone
  and which stops at 2^96 - 1; the wipes of the ephemeral private key,
  the Diffie-Hellman secret, the extracts, the shared secret, the cipher
  key and the copy of the `psk`, after success and failure, and of the
  context at `dispose()`. `next` and `increment` read without bounds
  checks, which rests on the 12 bytes of `seq`, `nonce` and the base nonce.
  The recipient makes its public key from the private key on every call,
  so no caller can pass one that does not match.
- DH (`rsa.dart`, `algorithms/dh/`): the prime built from the constant
  and X; the public key's length, its range 2 to p - 1 and its order by
  `_residue` (which also refuses p - 1, of order 2, and loops for ever on
  0, so the range check comes first), variable-time on that public value;
  it stands for
  the q-th power only because every group here is a safe prime; the
  private key's two lengths and its range 1 to q - 1, both flags taken
  before the branch; the seed's reduction mod 2^N - 1 by `_divide`; the
  exponent's windows counted from the length, never from the value;
  `powerOfTwo`'s masked doubling, left below 2 m for the square, which
  needs 4 m below R (4 free bits at least in every group, on both twins);
  the wipes of the key copy, the limbs of
  the exponent, the base and the result, the table and the scratch of the
  products. The secret cannot be 1: the key has the order q and the
  exponent is below q.
- ECDH and ECDSA on P-256, P-384 and P-521 (`ec.dart`,
  `algorithms/ec/`), one code for the three: SEC 1 decoding
  (x and y below p, the curve equation, the root of a compressed point);
  the private key's range check; the seed's masked reduction mod n - 1;
  the secret scalar's masked 16-entry select and complete additions;
  verify's range checks of r and s, its point-at-infinity check, strict
  DER (with the two-byte length of P-521) and its OR-diff compare; RFC
  6979's HMAC-DRBG with the hedged k', its K and V as long as the hash
  and P-521's bits2int, which drops 7 bits;
  the wipes of the work list, K, V, int2octets(d), bits2octets(h), k' and
  keygen's random seed; and both arithmetic twins
  (`ec/arith_64bit.dart` with its written-out parts, whose index proofs
  stand in for bounds checks, and `ec/arith_32bit.dart`).
- RSA keys (`rsa.dart`, `algorithms/rsa/`, `core/der.dart`,
  `core/pem.dart`): the strict DER reader (one-byte tags, minimal lengths
  and integers, nothing left over) and the PEM reader; the checks of a
  private key (n = p q, both odd, the three CRT numbers and d against
  both primes, qInv below p), which do not test the primes for primality;
  the limits of 1024 to 8192 bits and of e; key generation by FIPS 186-5
  A.1.3 (the top two bits, the distance of p and q, the Miller-Rabin
  rounds of Table B.1 with bases by rejection, the counts of tries); the
  private-key operation (range check, blinding redrawn every 32 uses, the
  fixed window with its masked select, the CRT, the check with the public
  key before any output); the wipes of every work list, of both twins'
  scratch and of the key on `dispose()`; and both arithmetic twins
  (`rsa/arith_64bit.dart`, whose index proofs stand in for bounds checks,
  and `rsa/arith_32bit.dart`, whose sums must stay below 2^53).
  Known and accepted: `_modSmall` and `_invertE` divide by a small public
  number with the processor's division, in key generation only; a
  private key's PEM passes through the base64 codec of hashlib, whose
  buffers are not wiped.
- RSA signatures (`algorithms/rsa/signature.dart`): the four hashes and
  their DigestInfo bytes; SHA-1 refused for signing; EMSA-PKCS1-v1_5 built
  and compared whole, never parsed; EMSA-PSS (the bits of the encoding, one
  fewer than the modulus, and the byte it drops at 8 k + 1 bits; the top
  bits cleared and checked; the zeros, the 1 and the salt length exact;
  MGF1 over the message's hash only); the salt from the secure random
  generator and its range of 0 to the digest's length; a modulus too short
  for the digest and the salt. Nothing in an encoding is secret, so the
  compares stop early and nothing there is wiped; the private-key operation
  under them is the one of the keys.
- RSA encryption (`algorithms/rsa/encryption.dart`): RSAES-OAEP's decoding
  (the first byte, the hash of the label and the search for the 1 gathered
  into one number with no early exit, one branch at the end, one
  `AuthenticationException` for every failure, a wrong length and a number
  not below the modulus included); the wipes of the encoding, the seed and
  each block of MGF1; the seed from the secure random generator; the limit
  of a message and a modulus too short for two digests. RSA-KEM's number
  (as many bits as the modulus, redrawn whole until below it, never
  reduced), its wipe, KDF3 and KDF2 counting from 1, SHA-1 refused, and
  `decaps` refusing only a wrong length or a number not below the modulus.
  Known and accepted: the length of an OAEP message shows in the size of
  the list returned; the ciphertexts 0 and 1 are taken, as RFC 8017 does
  and SP 800-56B does not; `AuthenticationException` leaves at the one
  branch, after every byte is read.
- AES key wrap (`aes_modes/kw.dart`, `kwp.dart`): `unwrap`'s one
  accumulator over the check value, KWP's length and its zero pad, with no
  early exit; the wipes of the block and of a failed unwrap; the 64-bit
  counter.
- AES-CMAC (`aes_modes/cmac.dart`): the subkey doubling, masked rather
  than branched on the top bit; K1 or K2 by the length of the last block;
  the sink holding back the last 1 to 16 bytes; the wipes of the state and
  of the bytes held back; the subkeys that `AES.dispose` zeroes. `verify`
  uses hashlib's full comparison of equal-length tags. Dart does not
  guarantee constant execution time.
- AES-SIV (`aes_modes/siv.dart`): S2V's components in order (the
  additional data always, empty or not, then the nonce when `nonceSize` is
  above 0, then the message); the last block's xorend in place, undone
  after; bits 31 and 63 of the counter cleared, and the 32-bit add that
  `maxLength` (2^35 bytes) keeps from carrying; decryption before the tag
  check, with the output zeroed on a mismatch; the wipes of `begin`'s
  block, of each message's state, of the stream key halves, and of the
  first S2V step that `dispose` zeroes with both halves' `AES` objects.
- AES-EAX (`aes_modes/eax.dart`): the blocks E([t]) and E([t] ^ K1) that
  the first `eax()` makes, the second for an empty input; the 128-bit
  counter's masked carries; the tag checked before any decryption; the
  stream holding back the last 1 to 16 bytes of ciphertext; the wipes of
  the counter, the OMAC states, the held bytes, the keystream block and
  the scratch block of `_makeBlocks`; the empty nonce refused, and tested
  through `$eaxAnyNonce`. CMAC under an EAX key makes EAX tags: the docs
  say to keep the key for EAX alone.
- AES-OCB (`aes_modes/ocb.dart`): L*$ and L_0 taken from the CMAC
  subkeys, L*\* by a masked halving, and L_1 on by masked doublings into
  each message's own list; the nonce block, then Ktop and the stretch,
  built before HASH runs over the additional data (HASH first once left
  its output in the nonce block); decryption before the tag check, with
  the output zeroed on a mismatch; `seal`'s message off a word encrypted
  in an aligned copy that then holds only ciphertext; the wipe of each
  message's list. Its offsets follow from AES of a zero block, as CMAC's
  subkeys do: the docs say to keep the key for OCB alone.
- `lib/src/core/` and `lib/src/utils/`, which every cipher shares.

## Accepted risks

The guides state each one (`guides/nonces-and-limits.md`,
`guides/secrets-and-memory.md`), so a finding needs more than restating it.

- **Caller-chosen nonces.** `encrypt`, `encryptor` and the raw ciphers take
  the caller's nonce, and a repeat is the caller's; `seal` picks one at
  random. One key used for a raw ChaCha20, XChaCha20 or XSalsa20 and for
  its AEAD gives away the one-time Poly1305 key.
- **Use limits.** Random 12-byte nonces are safe for about 2^32 messages
  under one key, and 24-byte ones for about 2^80. Blowfish needs a new key
  well before 2^32 blocks (32 GiB).
- **Unauthenticated modes.** The block modes and the raw ciphers have no
  tag, and CBC is a padding oracle wherever an application shows its
  padding errors. The docs point to the AEADs.
- **Timing.** AES, GHASH, POLYVAL, Blowfish and Twofish read tables at
  secret positions; the ChaCha and Salsa families read none. AES-FF1 also
  divides message-derived values in hardware (`%` and `~/`), whose time
  varies with the values on many CPUs; the owner chose to document it
  over trading speed for it (2026-12-18). Pure Dart promises no constant
  time.
- **Memory.** The garbage collector may leave copies, and an object never
  disposed keeps its key. `sealString`, `encryptString`, `openString` and
  `decryptString` do not zero the bytes they encode or decode. The padded
  modes leave one more copy of the message: a `List<int>` copied before
  padding, and the decrypted blocks before unpadding. A sink from
  `startChunkedConversion` that is never closed, or one inside a `fuse`d
  converter, keeps its state until it is closed.
- **Stream output.** `unverifiedDecryptor` releases plaintext before the
  tag is checked and ends with an `AuthenticationException`; none of its
  output is usable before a clean end. `opener` releases each chunk only
  after its tag, but its output is whole only after a clean end.
- **X-Wing's X25519 half.** Neither `encaps` nor `decaps` refuses a
  point of small order there, as the draft says: its all-zero X25519 secret
  is hashed with the ML-KEM-768 one, so `decaps` never throws for a cipher
  text of the right length. `X25519.sharedSecret` itself still refuses it.
- **FrodoKEM checks lengths only.** As the draft and its reference do,
  `encaps` takes any encapsulation key of the right length and `decaps`
  any decapsulation key: a changed stored key or pkh gives another secret
  and no error, where ML-KEM throws on its hash check. eFrodoKEM is safe
  only below 2^8 cipher texts a key (draft, section 8); the dartdoc and
  the guide say one exchange. The AES sets run the table-driven AES on
  seedA and the indices alone, all public.
- **Deterministic key wrap.** `AESKW` and `AESKWP` take no nonce, as SP
  800-38F defines them, so the same key data under one KEK wraps to the
  same bytes. The guides say to wrap only keys and other random secrets.
- **CMAC without a nonce.** The same message under one key gives the same
  tag, and a message sent again with its tag passes again; the guides say
  to put a counter or a time in it. A `tagSize` of 4 passes a guess once in
  2^32 tries; the dartdoc says to keep 16 unless a protocol fixes less.
- **ECDSA branches on rejected nonces.** `sign` tests each candidate k
  for k < n and k != 0, and each signature for r != 0 and s != 0, with
  branches; only a rejected candidate takes the other path, about 2^-190
  per signature on P-384 and 2^-32 on P-256, as in RFC 6979 itself: it
  shows that one candidate was n or more, not the key. `verify` and the
  decoding of a public key branch freely: their inputs are public.
- **ML-DSA's signing loop.** As in the reference implementation, the
  number of tries shows in the time a signature takes, and a rejected try
  exits its norm check at the first coefficient out of bound, without
  showing its sign, and makes its hint with branches. The reference treats
  these as public: its `poly_chknorm` says which coefficient fails is
  independent of secret data, but not its sign. The checks run a
  polynomial at a time as the products come, r0 before z, so the time
  shows which check failed first and at which coefficient: the same facts
  the reference's order shows. `verify` and the decoding of a public key
  branch freely.
- **Ed25519's rules and branches.** `verify` follows libsodium, so it
  refuses some keys and signatures that RFC 8032's cofactorless check, Go
  or ZIP 215 accept (small-order A or R) and accepts mixed-order ones that
  the cofactorless check refuses; the owner chose it (2026-12-19), and the
  guide says so. `verify` and the decoding of a public key branch freely,
  as their inputs are public. Signing is deterministic by default, as RFC
  8032 has it, and hedged only with `deterministic: false`.
- **AES-SIV shows equal messages.** Under a repeated nonce, and always
  with `nonceSize: 0`, equal messages with equal additional data give equal
  output, as RFC 5297 defines it; the guides say the deterministic form
  shows which values are equal. Its 2^35-byte limit is below RFC 5297's
  P_MAX of 2^132, from the 32-bit counter add its section 5 allows.

## Traps

- AGENTS.md D3 bans keys and nonces in exceptions: a breach is a finding.
- The chunked format v1 is frozen (AGENTS.md B9): a fix that changes its
  bytes needs a new version, not an edit.
- Functions under `vm:unsafe:no-bounds-checks` (the AES and Twofish cores,
  GHASH, the ChaCha and Salsa rounds and keystreams, XOR, the ML-KEM VM
  kernels and encodings, the ML-DSA VM kernels and the core's encodings,
  `_sign` and `_verify`, X25519's 64-bit field functions and comb, the
  Ed25519 VM decode, slide and verify, RSA's VM product, square and
  `_select`, FrodoKEM's VM products and row maker, `wipe`) corrupt
  memory on a bad index instead of throwing, and only in AOT code. Check
  each against the proof in its comment, and run its tests with
  `dart test -p vm -c exe`. The pragma also drops the checks on a caller's
  `List<int>` once the compiler resolves its class, and stays in effect
  where the function is inlined into a caller: a proof must hold for every
  list a caller can pass, and for every caller.
- On JavaScript, lengths and offsets of 2^32 or more lose their high bits
  in `>>>`, `&` and `<<`, and at -O4 a read past a typed list gives
  `undefined` and a write is lost. Every call and stream chunk checks
  `checkWebLength` (`core/checks.dart`) before any read: a new entry point
  needs it too, and a test in `test/regression/web_length_test.dart`. So
  does every other input read through a view whose length a shift gives,
  not only the message: the additional data and nonce size of AES-SIV and
  AES-EAX, and the additional data of AES-OCB, are. An input of a fixed
  length, which `validateLength` checks before any read,
  as ML-KEM's, X25519's, X-Wing's, MLKEM1024-P384's and FrodoKEM's are,
  needs neither,
  nor does ML-DSA's message, which only hashlib's SHAKE256 reads, nor
  Ed25519's, which only hashlib's SHA-512 reads.
- ML-DSA's VM ExpandA takes a candidate one at a time only past 248 kept
  coefficients after a rejection, about once in 38 million polynomials
  for a q there: a fixed rho in `test/mldsa_arith_test.dart` covers it,
  and a change to that path needs that test, not random seeds. Verify's
  compare of c~ cannot be tested past its first bytes: matching all but
  its last byte takes a preimage, so check its bound by reading.
- KW's step counter goes into its check value as 64 bits. The high word is
  non-zero only past about 5.3 GiB of key data, which no test reaches, and
  `checkWebLength` keeps it zero on the web; dropping it survives every
  test, so check it by reading.
- A keystream, counter or tag finding needs a known answer from a
  reference (`.claude/testing-notes.md`).
- A hash, MAC, KDF or random flaw belongs to hashlib, a codec flaw to
  convertlib. AES-CMAC is cipherlib's own, apart from what `HashBase`,
  `MACHashBase` and `MACSinkBase` give it.
