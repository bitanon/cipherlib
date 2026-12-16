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

- Every AEAD and its streams: the Poly1305 AEADs, AES-GCM, AES-CCM and
  AES-GCM-SIV.
- The AES, Blowfish and Twofish modes, and the raw stream ciphers.
- The nonce helpers (`Nonce64`, `Nonce128`) and padding.
- ML-KEM: keygen, encapsulation, decapsulation and seeds, and its
  web-only 32-bit arithmetic (`mlkem/arith_32bit.dart`).
- `lib/src/utils/`, which every cipher shares.

## Accepted risks

- `unverifiedDecryptor` releases plaintext before the tag is checked. It
  ends with an `AuthenticationException`, and the docs say to use none of
  the output until the stream ends. `opener` releases each chunk only
  after its tag, but its output is whole only after a clean end.
- Raw ciphers keep their key in a public `key` field, and an AEAD object
  holds its key as long as it lives, with no `destroy()`. The docs say so.
- Poly1305's `r` and `s` stay in hashlib's sink until garbage collection;
  that fix belongs to hashlib.

## Traps

- AGENTS.md D3 bans keys and nonces in exceptions: a breach is a finding.
- A keystream, counter or tag finding needs a known answer from a
  reference (`.claude/testing-notes.md`).
- A hash, MAC, KDF or random flaw belongs to hashlib, a codec flaw to
  convertlib.
