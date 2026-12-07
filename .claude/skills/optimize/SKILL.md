---
name: optimize
description: Measured playbook for making a cipherlib hot path faster: what paid off and what failed on the VM, node and wasm, plus how to prove byte-identical output. Read before optimizing a cipher, mode, AEAD or ML-KEM, "make it faster", or "review performance".
argument-hint: "<algorithm or file>"
---

# Optimize: measured lessons, not folklore

Numbers are from a Ryzen 7 5800X on Windows, Dart 3.14, Node 20, AOT exe
and `dart compile js -O2`, unless noted. The sibling playbooks hold the
compiler-level costs this file does not repeat: read
`../hashlib/.claude/skills/optimize/SKILL.md` (sinks, inlining, web twins)
and `../convertlib/.claude/skills/optimize/SKILL.md` (VM op costs, harness
traps). **Add to this file** when an optimization lands or fails, with the
delta and the machine.

## 1. Workflow

1. **Baseline in a worktree** (`git worktree add ../cipherlib-baseline
   HEAD`, `dart pub get`), never `git stash`. Copy any pubspec change there
   so only `lib/` differs.
2. **One runner for every algorithm**, compiled in both trees from a copy in
   each tree's git-ignored `build/` (so `package:cipherlib` resolves): 1 MB,
   1 KB and 32 B, all rows in one exe (polymorphic, like real programs), plus
   one warm-up call per row with a plain `List<int>`. Alternate base/new, at
   least twice. The VM decides (AGENTS.md); compile to JS (`-O2`) and run 3
   node processes only for web-only code such as `mlkem/arith_32bit.dart`.
3. **A differential dump proves identical output.** One SHA-256 per
   algorithm and variant (key sizes, nonce sizes, counter wraps, AAD, tag
   sizes, forged tags, one-shot and stream with uneven chunks, decrypt
   sides, ML-KEM with seeds) over lengths 0..300 plus odd large sizes, with
   `Uint8List`, an offset-1 view, and `List<int>` holding values outside
   0..255. Diff base vs new; check the hashes are diverse (an all-errors
   dump is trivially equal). A `-Dvalid=true` switch that drops the
   out-of-range variants tells a real bug apart from a change on invalid
   input.
4. **Then the gates:** KATs for every changed path, `preflight`, 100%
   coverage.

## 2. What paid off (Dec 2026)

- **Read the message once, then work on words.** A polymorphic
  `message[i]` per byte is the most expensive thing in a mode loop: it is an
  interface call once several list classes reach it, and the whole-program
  type flow decides that, so an untouched mode can slow down when another
  file changes (Twofish-CTR read 0.87x after the ChaCha/XOR changes alone).
  Two patterns:
  - **Stream ciphers and CTR-like modes:** copy the message into the output
    (`setRange` for a `Uint8List`, a byte loop otherwise), then XOR the
    keystream in place a word at a time, the tail byte by byte. ChaCha20
    2.3x on the VM (1.15 -> 2.61 Gbps at 1 MB, 32 B 1.27x), Salsa20 1.85x,
    the Poly1305 AEADs 1.8x. XOR: the key repeated to lcm(keyLength, 4)
    bytes, 7x (2.6 -> 17.9 Gbps, 32 B 1.64x).
  - **Block modes:** `toUint32Words(message)` (`utils/typed_data.dart`): a
    view for a 4-aligned `Uint8List`, one byte-truncating copy otherwise;
    each `m[i] ^ (m[i + 1] << 8) ...` becomes `input32[(i >>> 2) + k]`. AES
    ECB/CBC/PCBC/IGE/CTR +20-30% at 1 MB, XTS +31-35%, Blowfish +21-26%,
    Twofish +28-31%.
- **AES, two rounds per loop pass** (no `s = t` shuffle): VM +4-6%.
- **GCM GHASH: Shoup's 4-bit table** (OpenSSL `gcm_gmult_4bit`, 16 entries
  of `H * n` as big-endian words, `_rem4bit` reduction) instead of a branch
  per bit over a 128-row table: 2.9x VM and 3.0x node at 1 MB, 1.7x at 32 B
  on the VM (the 16-entry table is cheaper to build than 128 rows). The
  constant-time masked bit loop (`t ^= H[i] & -bit`) measured 1.4x at
  1 KB+ but 0.88x at 32 B; the maintainer chose Shoup (same cache-timing
  class as the AES T-tables). GCM blocks are also read and written as words
  in place after one copy.
- **Blowfish, 16 rounds written out with unmasked F sums** (only the low 32
  bits are used: XORs, byte-masked indices, final stores): node +7%, VM flat.
  Mask the two final stores (`& _mask32`) for wasm.

## 3. What failed

- **Node-driven reverts were wrong.** AES two rounds per pass (VM +4-6%,
  node -7%) and the word paths at 32 B (node 0.74-0.81x, VM 1.2-1.6x) were
  first reverted for node, then restored: the VM is the first priority
  (AGENTS.md). Measure node only for web-only code.
- **CFB/OFB at half of CTR is not overhead:** `cfb64`/`ofb64` use 8-byte
  segments, two AES calls per 16 bytes.
- **Blowfish's 30 us per call at 32 B** is the key schedule (521 block
  encryptions). Caching it per instance would need a non-`const` mode
  class: an API change (AGENTS.md Stop-4). Twofish's schedule is the spec's
  own work.

## 4. Traps

- **Constant input hides data-dependent branches.** The old GHASH read
  306 Mbps at 1 KB and 198 at 1 MB: repeating one 1 KB message let the
  branch predictor learn its 8K-branch pattern. With 16 rotating messages it
  read 194. Benchmark rotating inputs for any code with data-dependent
  branches.
- **A raw `List<int>` value shifted into a word spills into its
  neighbors.** GCM built words as `m[i] ^ (m[i + 1] << 8) ...`, so 0x100
  flipped a bit of the next byte; the partial-block path truncated. Every
  block mode had it; `toUint32Words` reads each value as its low byte. A
  differential dump with out-of-range `List<int>` input shows such changes:
  they are behavior changes on invalid input, so name them in the CHANGELOG.
- **Plain Node 20 has no `self`:** any path calling `randomBytes` (ML-KEM
  `encaps`, a default nonce) crashes a `dart compile js` runner under
  `node`. Benchmark with explicit nonces and seeds, or skip those rows.
- **`dart format .` also formats scratch files in `build/`.** Delete them
  when done.
