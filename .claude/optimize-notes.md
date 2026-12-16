# Optimize: notes for cipherlib

Read with the shared `optimize` skill, whose sections these notes refer to
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/optimize/SKILL.md>,
or `../agent-skills/plugins/dart/skills/optimize/SKILL.md`). These notes win
where the two disagree.

- **Measure** with the `benchmark` skill (`dart run microbench
  benchmark/<algo>.dart --quick`), and run benchmarks only when the
  maintainer asks. Every row returns comparable bytes, so add `--verify`.
- **Words:** AES GCM and CCM, still of the 0.9 shape, read the message
  byte by byte. The stream ciphers, XOR and the 0.10 modes (AES ECB, CBC,
  PCBC, IGE, CTR, CFB, OFB, XTS; Blowfish, Twofish) copy the message once
  into the output and work on its words in place (section 6); CFB and OFB
  take words only when a segment is whole words (4, 8, 12 or 16 bytes),
  and go byte by byte otherwise. `toUint8List` copies into a new buffer at
  offset 0, so key, IV and state word views are always aligned.
- **GHASH uses the 4-bit table** (`_rem4bit`, section 11): the maintainer
  chose it over the constant-time bit loop.
- **No core is exported since 0.10.** The Blowfish and Twofish cores are
  private to their libraries, so their block functions work in place at a
  word index, and Blowfish's S-boxes could be passed as separate views
  (section 5). `AESCore` stays a separate library, out of the barrel, while
  the 0.9-shape AES modes use it; its `$encryptAt`/`$decryptAt` work in
  place at a word index too.
- **AES block functions take only plain lists.** The 0.10 AES modes copy
  each block into a plain `Uint32List(4)` before `$encryptAt` (CFB and OFB
  into words 4 to 7 of a plain `Uint32List(8)`). ECB once
  passed a view of the message instead: the shared core became polymorphic
  and every AES mode benchmarked after ECB slowed down. Over the 42 cells
  of the AES block-mode benchmarks, the geomean against 0.9 went from
  +1.1% with the view to -2.3% once ECB copied too.
- **Web-only code** is `mlkem/arith_32bit.dart`; everything else is shared
  and decided on the VM.
- **CFB and OFB at half of CTR is the mode, not overhead:** `cfb64` and
  `ofb64` use 8-byte segments, two AES calls per 16 bytes.
- **Proof:** a spec-sourced KAT for every changed keystream, counter, tag or
  padding path (AGENTS.md §0), then the differential dump of section 16 over
  every algorithm, both directions, one-shot and stream.
- **Open leads:**
  - AES-CCM's `bind` collects the stream with `input.addAll(chunk)` into a
    `List<int>` (the slow row of section 7) and then reads it through
    `List<int>`; `BytesBuilder` takes the fast path. Not yet measured.
