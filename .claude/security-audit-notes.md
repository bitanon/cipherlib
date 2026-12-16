# Security audit: notes for cipherlib

Read with the shared `security-audit` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/security-audit/SKILL.md>,
or `../agent-skills/plugins/dart/skills/security-audit/SKILL.md`). These notes
add only what it cannot know, and win where the two disagree.

## Attacker model

Callers encrypt with keys they hold. The attacker sees and changes
ciphertexts, tags and nonces, picks what a caller decrypts, sees error
text and timing, and gains when a caller keeps every default. Scope:
SECURITY.md.

## Surfaces

- Every AEAD: the Poly1305 AEADs, AES-GCM, AES-CCM and AES-GCM-SIV, with
  `seal`/`open`, detached tags, `encryptor` and `unverifiedDecryptor`.
- The chunked stream format v1 (`sealer`, `opener`,
  `core/aead_stream.dart`): chunk boundaries, the last-chunk flag, an early
  end.
- The AES, Blowfish and Twofish modes with their padding, and the raw
  stream ciphers with their counter limits.
- Key setup and `dispose()` on every keyed object, and what each call
  zeroes (AGENTS.md D4).
- The nonce helpers (`Nonce64`, `Nonce128`).
- ML-KEM: keygen, encapsulation, decapsulation with its H(ek) check, and
  seeds, and its web-only 32-bit arithmetic (`mlkem/arith_32bit.dart`).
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
  secret positions; the ChaCha and Salsa families read none. Pure Dart
  promises no constant time.
- **Memory.** The garbage collector may leave copies, and an object never
  disposed keeps its key. `sealString`, `encryptString`, `openString` and
  `decryptString` do not zero the bytes they encode or decode.
- **Stream output.** `unverifiedDecryptor` releases plaintext before the
  tag is checked and ends with an `AuthenticationException`; none of its
  output is usable before a clean end. `opener` releases each chunk only
  after its tag, but its output is whole only after a clean end.

## Traps

- AGENTS.md D3 bans keys and nonces in exceptions: a breach is a finding.
- The chunked format v1 is frozen (AGENTS.md B9): a fix that changes its
  bytes needs a new version, not an edit.
- Functions under `vm:unsafe:no-bounds-checks` (the AES and Twofish cores,
  GHASH, the ChaCha and Salsa rounds and keystreams, XOR, the ML-KEM core,
  `wipe`) corrupt memory on a bad index instead of throwing, and only in
  AOT code. Check each against the proof in its
  comment, and run its tests with `dart test -p vm -c exe`.
- A keystream, counter or tag finding needs a known answer from a
  reference (`.claude/testing-notes.md`).
- A hash, MAC, KDF or random flaw belongs to hashlib, a codec flaw to
  convertlib.
