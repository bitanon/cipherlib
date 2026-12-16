# Optimize: notes for cipherlib

Read with the shared `optimize` skill, whose sections these notes refer to
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/optimize/SKILL.md>,
or `../agent-skills/plugins/dart/skills/optimize/SKILL.md`). These notes win
where the two disagree.

- **Measure** with the `benchmark` skill (`dart run microbench
  benchmark/<algo>.dart --quick`), and run benchmarks only when the
  maintainer asks. Every row returns comparable bytes, so add `--verify`.
- **Words:** every cipher (the stream ciphers, XOR, the AEADs and every
  AES, Blowfish and Twofish mode) copies the message once into the output
  and works on its words in place (section 6); CFB and OFB take words only
  when a segment is whole words (4, 8, 12 or 16 bytes), and go byte by
  byte otherwise. GCM, CCM and GCM-SIV take words only from a chunk
  position that is a whole word, and a GCM stream carries a partial block across
  chunks. `toUint8List` copies into a new buffer at offset 0, so key, IV
  and state word views are always aligned.
- **GHASH uses the 4-bit table** (`_rem4bit`, section 11): the maintainer
  chose it over the constant-time bit loop. The table of the key lives in
  the `AES` object, built by the first `gcm()`; one-shot GCM runs CTR and
  GHASH in one fused loop. GCM-SIV's POLYVAL uses the same table and
  multiply, but its hash key comes from the nonce, so it builds a table
  and expands a key for every message.
- **No core is exported since 0.10.** The Blowfish and Twofish cores are
  private to their libraries, so their block functions work in place at a
  word index, and Blowfish's S-boxes could be passed as separate views
  (section 5). `AESCore` stays a separate library, out of the barrel,
  which tests and `benchmark/aes_keygen.dart` import; its
  `$encryptAt`/`$decryptAt` work in place at a word index too.
- **AES block functions take only plain lists.** The 0.10 AES modes copy
  each block into a plain `Uint32List(4)` before `$encryptAt` (CFB and OFB
  into words 4 to 7 of a plain `Uint32List(8)`). ECB once
  passed a view of the message instead: the shared core became polymorphic
  and every AES mode benchmarked after ECB slowed down. Over the 42 cells
  of the AES block-mode benchmarks, the geomean against 0.9 went from
  +1.1% with the view to -2.3% once ECB copied too.
- **Bounds checks** (section 11): `AESCore.$encrypt`, `$encryptAt`,
  `$decrypt` and `$decryptAt` call `_checkBlock` once (round keys of 44,
  52 or 60 words, a block of 4 words at `k`) and then run under
  `vm:unsafe:no-bounds-checks`: every AES mode 5-12% faster on the VM,
  each function ~15% smaller. GHASH's `_multiply128` runs under the same
  pragma, since its state and table are always lists this library made
  (4 and 64 words): GCM and GCM-SIV another 8-13%, each GHASH site ~25%
  smaller. In a quick A/B, CFB and AES-256 XTS read 7-23% slower once;
  standard runs put both at 4-11% faster, as the streams benchmark did.
  The Twofish block functions check the same way (a state of 1065 words):
  4-7% faster at 1 MiB and up to 7% at 1 KiB, as each half-round makes 8
  independent S-box lookups. The ChaCha and Salsa keystreams check their
  range once with `RangeError.checkValidRange`, and their rounds take only
  blocks this library made: 1-9% faster. The pragma gained nothing in
  Blowfish, whose F-function chains each lookup into the next, or in
  ML-KEM's `_basemulAcc` (0-5% slower), so neither carries it.
- **Decide small inputs in `benchmark/benchmark.dart`.** In the one-file
  XSalsa20-Poly1305 benchmark, the two Salsa pragmas together read 15-24%
  slower at 32 bytes and 1 KiB, though each alone was 2-5% faster and only
  those two functions changed size; the full program put the pair at 1-4%
  faster.
- **Cold code stays out of line:** `wipe`'s loops and every
  `AEADMessage.erase()` are `vm:never-inline`. Inlined, they made
  `_decrypt` 4x and `_openChunk` 7x larger and a program with every AEAD
  57 KB larger, with no change in speed.
- **Web-only code** is `mlkem/arith_32bit.dart`; everything else is shared
  and decided on the VM.
- **CFB and OFB at half of CTR is the mode, not overhead:** `cfb64` and
  `ofb64` use 8-byte segments, two AES calls per 16 bytes.
- **Proof:** a spec-sourced KAT for every changed keystream, counter, tag or
  padding path (AGENTS.md §0), then the differential dump of section 16 over
  every algorithm, both directions, one-shot and stream.
