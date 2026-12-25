# Security audit: notes for cipherlib

Read with the shared `security-audit` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/security-audit/SKILL.md>,
or `../agent-skills/plugins/dart/skills/security-audit/SKILL.md`). These
notes add only what it cannot know, and win where the two disagree.

## Attacker model

Callers encrypt with keys they hold. The attacker sees and changes
ciphertexts, tags and nonces, picks what a caller decrypts, sees error
text and timing, and gains when a caller keeps every default. The attacker
may also read the process memory after the fact (a crash dump, a swap
file, a disclosure bug), so a key, keystream, one-time key, tag or
plaintext copy that a call or a stream leaves unzeroed rates Medium.
Scope: SECURITY.md.

## Surfaces

Every public class is a surface: its inputs' checks, the steps on a
secret (no branch or index on one), what each call wipes after success
and failure (AGENTS.md D4), `dispose()`, and both twins of each kernel.
Beyond that, what a reviewer must know:

- **AEADs and the chunked stream v1** (`core/aead_core.dart`,
  `core/aead_stream.dart`): `seal`/`open`, detached tags, `encryptor` and
  `unverifiedDecryptor`; chunk boundaries, the last-chunk flag, an early
  end. The block modes with their padding, the raw stream ciphers with
  their counter limits, the nonce helpers (`Nonce64`, `Nonce128`).
- **AES-SIV, OCB:** decryption runs before the tag check, with the output
  zeroed on a mismatch. SIV's S2V takes the additional data always, then
  the nonce when `nonceSize` is above 0, then the message; bits 31 and 63
  of its counter are cleared. OCB builds the nonce block, Ktop and the
  stretch before HASH runs (HASH first once left its output in the nonce
  block).
- **AES-EAX:** the tag is checked before any decryption; the empty nonce
  is refused (tested through `$eaxAnyNonce`). **AES-CMAC:** the subkey
  doubling is masked. **KW, KWP:** `unwrap` gathers its check in one
  accumulator with no early exit.
- **ML-KEM, ML-DSA:** the VM twins write their seeds into the SHAKE256
  state, so the samplers zero that state. ML-DSA's skDecode range check,
  `verify`'s hint unpacking and its compare of c~. HashML-DSA finds
  `preHash` among hashlib's twelve constants and hashes with that
  constant, so the OID always matches the hash that ran.
- **SLH-DSA:** `verify`'s length check of the signature, on which the
  unchecked hashes rely; which hashes run depends on the public digest
  only.
- **X25519:** the low-order refusal in `sharedSecret`; the comb's masked
  select and negation (VM only).
- **Ed25519:** libsodium's verification, each rule its own test; A is
  checked before the signature (a bad key throws, a bad signature returns
  false); the 64-byte private key's public half is compared after it is
  derived again.
- **Hybrid KEMs:** the order of the combiner's inputs; ML-KEM's modulus
  check in `encaps`; MLKEM1024-P384's point checks, made before the
  scalar is read.
- **FrodoKEM:** decapsulation's compare of B'' and C' over every number,
  and its masked choice of k' or s. The VM product's pair sums are exact
  only while a sum stays below 2^31, which samples of at most 12 hold.
- **HPKE:** the checks of RFC 9180 section 7.1.4; a `psk` under 32 bytes
  refused; the nonce counter, which a failed `open` leaves alone and
  which stops at 2^96 - 1. The recipient makes its public key from the
  private key on every call, so none can be passed that does not match.
- **ECVRF:** the steps on x and the nonce k are `mulBase` and `mulSecret`
  on P-256 and `$edVrfPoints` on edwards25519. The public key is
  validated on every call; Gamma must be canonical, s below the order,
  and on P-256 U and V not the point at infinity. The VM kernel's split
  of s at bit 127 reads s below 2^255, and `vrf.dart` passes one below L.
- **DH:** the public key's range 2 to p - 1 is checked before its order
  (`_residue` loops for ever on 0), and the Legendre symbol stands for
  the q-th power only because every group is a safe prime.
  `powerOfTwo`'s doubling stays below 2 m, which needs 4 m below R.
- **ECDH and ECDSA** (one code for every curve): SEC 1 decoding, the
  secret scalar's masked 16-entry select and complete additions, strict
  DER, RFC 6979's HMAC-DRBG with the hedged k' (`_Nonces`), and P-521's
  bits2int, which drops 7 bits.
- **RSA:** the strict DER and PEM readers; the checks of a private key,
  which do not test the primes for primality; the private-key operation
  (blinding redrawn every 32 uses, the fixed window with its masked
  select, the check with the public key before any output). PKCS1
  signatures are built and compared whole, never parsed. OAEP decoding
  gathers its checks into one number with one branch at the end and one
  `AuthenticationException` for every failure. The web twin's sums must
  stay below 2^53.

## Accepted risks

The guides state each one (`guides/nonces-and-limits.md`,
`guides/secrets-and-memory.md`), so a finding needs more than restating it.

- **Caller-chosen nonces:** `encrypt`, `encryptor` and the raw ciphers
  take the caller's nonce; `seal` picks one at random. One key used for a
  raw cipher and for its AEAD gives away the one-time Poly1305 key.
- **Use limits:** random 12-byte nonces for about 2^32 messages a key,
  24-byte ones for about 2^80; Blowfish a new key well before 2^32
  blocks.
- **Unauthenticated modes:** the block modes and raw ciphers have no tag,
  and CBC is a padding oracle wherever padding errors show.
- **Timing:** AES, GHASH, POLYVAL, Blowfish and Twofish read tables at
  secret positions. AES-FF1 divides message-derived values in hardware;
  the owner chose to document it over trading speed (2026-12-18). Pure
  Dart promises no constant time.
- **Memory:** the garbage collector may leave copies; an object never
  disposed keeps its key; the `String` forms do not zero the bytes they
  encode or decode; the padded modes leave one more copy of the message;
  a sink never closed, or inside a `fuse`d converter, keeps its state. A
  private RSA key's PEM passes through hashlib's base64 codec, whose
  buffers are not wiped.
- **Stream output:** `unverifiedDecryptor` releases plaintext before the
  tag is checked; `opener` releases each chunk after its tag, but its
  output is whole only after a clean end.
- **X-Wing's X25519 half** refuses no point of small order, as the draft
  says. `X25519.sharedSecret` itself still refuses it.
- **FrodoKEM checks lengths only,** as the draft does: a changed stored
  key gives another secret and no error. eFrodoKEM is for one exchange.
- **Deterministic key wrap:** `AESKW` and `AESKWP` take no nonce.
- **CMAC without a nonce:** a message sent again with its tag passes
  again; a `tagSize` of 4 passes a guess once in 2^32 tries. CMAC under
  an EAX or OCB key breaks that mode: the docs say to keep each key for
  its mode alone.
- **AES-SIV shows equal messages** under a repeated nonce, and always
  with `nonceSize: 0`. Its limit is 2^35 bytes.
- **ECDSA branches on rejected nonces** (a candidate k of n or more, r or
  s of 0), as RFC 6979 does: about 2^-32 a signature on P-256, and it
  shows nothing of the key. `verify` and public-key decoding branch
  freely everywhere: their inputs are public.
- **ML-DSA's signing loop:** the number of tries shows in the time, and a
  rejected try exits its norm check at the first coefficient out of
  bound, as in the reference, which treats these as public. The checks
  run r0 before z.
- **Ed25519 follows libsodium** (the owner's choice, 2026-12-19): it
  refuses small-order A or R that RFC 8032's cofactorless check accepts,
  and accepts mixed-order ones it refuses. Signing is deterministic by
  default.
- **ECVRF's try-and-increment** is not constant time, by its design: its
  time tells of the public key and the input, never of the private key.
- **RSA:** key generation divides by small public numbers in hardware;
  the length of an OAEP message shows in the size of the list returned;
  the ciphertexts 0 and 1 are taken, as RFC 8017 does and SP 800-56B
  does not.

## Traps

- AGENTS.md D3 bans keys and nonces in exceptions: a breach is a finding.
- The chunked format v1 is frozen (AGENTS.md B9): a fix that changes its
  bytes needs a new version.
- **`vm:unsafe:no-bounds-checks`** is on the hot kernels
  (`.claude/optimize-notes.md` lists them). Check each against the proof
  in its comment, for every caller and every list a caller can pass, and
  run its tests with `dart test -p vm -c exe`.
- **Lengths of 2^32 on JavaScript:** every call and stream chunk checks
  `checkWebLength` (`core/checks.dart`) before any read. A new entry
  point needs it for every input read through a view whose length a
  shift gives (the additional data too), and a test in
  `test/regression/web_length_test.dart`. An input of a fixed length that
  `validateLength` checks needs neither, nor a message only hashlib
  reads.
- **Paths no random test reaches:** ML-DSA's VM ExpandA takes a candidate
  one at a time only past 248 kept coefficients after a rejection (a
  fixed rho in `test/mldsa_arith_test.dart` covers it). The compare of
  ML-DSA's c~ past its first bytes, and the high word of KW's 64-bit step
  counter, survive every test: check them by reading.
- A keystream, counter or tag finding needs a known answer from a
  reference (`.claude/testing-notes.md`).
- A hash, MAC, KDF or random flaw belongs to hashlib, a codec flaw to
  convertlib. AES-CMAC is cipherlib's own.
