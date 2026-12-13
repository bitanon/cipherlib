# Optimize: notes for cipherlib

Read with the shared `optimize` skill, whose sections these notes refer to
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/optimize/SKILL.md>,
or `../agent-skills/plugins/dart/skills/optimize/SKILL.md`). These notes win
where the two disagree.

- **Measure** with the `benchmark` skill (`dart run microbench
  benchmark/<algo>.dart --quick`), and run benchmarks only when the
  maintainer asks. Every row returns comparable bytes, so add `--verify`.
- **Words:** block modes read the message through `toUint32Words`
  (`lib/src/utils/typed_data.dart`), and the stream ciphers and XOR copy the
  message once and XOR the keystream a word at a time (section 6).
  `toUint8List` returns a full-buffer view, so key, IV and state word views
  are always aligned.
- **GHASH uses the 4-bit table** (`_rem4bit`, section 11): the maintainer
  chose it over the constant-time bit loop.
- **`$` members keep their signatures.** `AESCore`, `BlowfishCore` and the
  other core classes are exported, so `$encrypt`/`$decrypt` cannot change
  shape (AGENTS.md); that rules out passing Blowfish's S-boxes as separate
  views (section 5).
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
  - Blowfish's key schedule costs ~30 us per call (521 block encryptions),
    all of a 32-byte message. Caching it per instance needs a non-`const`
    mode class: an API change (AGENTS.md Stop-4).
