# Optimize: notes for cipherlib

Read with the shared `optimize` skill, whose sections these notes refer to
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/optimize/SKILL.md>,
or `../agent-skills/plugins/dart/skills/optimize/SKILL.md`). These notes win
where the two disagree.

- **Measure** with the `benchmark` skill (`dart run microbench
  benchmark/<algo>.dart --quick`), and run benchmarks only when the
  maintainer asks. Every row returns comparable bytes, so add `--verify`.
  Decide small inputs in `benchmark/benchmark.dart` (section 15).
- **Proof:** a spec-sourced KAT for every changed keystream, counter, tag or
  padding path (AGENTS.md §0), then the differential dump of section 16 over
  every algorithm, both directions, one-shot and stream.
- **Web-only code** is `mlkem/arith_32bit.dart`,
  `x25519/arith_32bit.dart` and `ec/arith_32bit.dart`; everything else is
  shared and decided on the VM. The curve code in `ec/curve.dart`,
  `ecdh.dart` and `ecdsa.dart` is shared and limb-agnostic, so a VM-only
  speedup there belongs in `ec/arith_64bit.dart` instead.
- **Words** (section 6): every cipher copies the message once into the
  output and works on its words in place. CFB and OFB take words only for
  a segment of 4, 8, 12 or 16 bytes; GCM, CCM and GCM-SIV only from a
  chunk position that is a whole word, and a GCM stream carries a partial
  block across chunks. `toUint8List` copies to offset 0, so key, IV and
  state views are aligned. CFB and OFB run at half of CTR by design:
  `cfb64` and `ofb64` use 8-byte segments, two AES calls per 16 bytes.
- **GHASH uses the 4-bit table** (`_rem4bit`, section 11), the maintainer's
  choice over the constant-time bit loop. The key's table lives in the
  `AES` object, built by the first `gcm()`; one-shot GCM runs CTR and
  GHASH in one loop. GCM-SIV builds a table and expands a key per message,
  as its hash key comes from the nonce.
- **Block functions take plain lists at a word index** (section 5). No core
  is exported: the Blowfish and Twofish cores are private, and `AESCore`
  is a library outside the barrel that tests and
  `benchmark/aes_keygen.dart` import. AES modes copy each block into a
  plain `Uint32List(4)` (CFB and OFB into words 4 to 7 of a
  `Uint32List(8)`) before `$encryptAt` or `$decryptAt`.
- **`vm:unsafe:no-bounds-checks`** (section 11) is on `AESCore`'s four
  block functions, after one `_checkBlock` of the round keys (44, 52 or 60
  words) and the block at `k`; GHASH's `_multiply128`, whose state and
  table (4 and 64 words) this library makes; the Twofish block functions
  (a state of 1065 words); the ChaCha and Salsa rounds, after one
  `RangeError.checkValidRange`; and every function of
  `x25519/arith_64bit.dart` that indexes (its `Int64List(10)`s and the
  32-byte k, u and out). Blowfish and ML-KEM's `_basemulAcc` go without:
  it gained nothing there.
- **Cold code stays out of line** (section 8): `wipe`'s loops and every
  `AEADMessage.erase()` are `vm:never-inline`.
- **X25519** (`x25519/arith_64bit.dart`, sections 9 and 11):
  - A ladder step spends 80% of its time in its 5 multiplies and 4
    squares, each about 1.4x the bound of its hardware multiplies; `_mul`
    and `_sq` stay out of line. Its other passes are fused into 3: the
    swap with the first additions, DA ± CB, and E with BB + 121666 * E.
  - Passes over the limbs are written out by hand, with the locals
    declared once and reused, and no one-limb helpers. `_invert` keeps
    its loops of squares: written out they were 0.5-2.2% slower and 4x
    the code; a helper that squares in place timed within ±0.7%.
  - Carries mask: an interval analysis of the ladder's data flow, run
    until the ranges stop growing, puts every sum of products below 2^61
    and the carry left in a limb below 2^17, as `_mul`, `_sq` and `_sumE`
    state. A change to the order of operations needs it redone.
  - A clamped scalar's bit 0 is 0, so the ladder ends unswapped. A null u
    is the base point, and `$scalarMult` returns the OR of its output
    words, which `sharedSecret`'s all-zero check reads.
  - The base point takes ref10's fixed-base comb (`_scalarMultBase`):
    65.6 to 24.7 µs a key, 2.65x; `sharedSecret` unchanged. Its table
    (60 KiB, a top-level `final`) is built on first read: a process's
    first key takes 255 µs, against 86 for the ladder's cold first call,
    so the comb wins from the 6th base-point multiply. The select
    reads all 8 entries of a row in one 10-limb loop of three 8-way masked
    ORs: 5.6 µs for 64 selects, against 11.9 for one pass per entry. The
    Edwards formulas pass `_mul` up to 4 carried elements; the interval
    analysis gives 2^61.54, within 64 bits, with no extra carries. The
    32-bit twin keeps the ladder.
  - The table builder copies into `Int64List(10)`s before each multiply:
    passing an element of a `List<Int64List>` grew `_mul` from 2028 to
    2204 bytes and `_sq` from 1264 to 1304, in the ladder too, as the
    compiler lost the list's class.
  - The builder keeps X, Y and Z of all 256 entries in their table slots
    and takes them to affine with one inversion: 321 to 182 µs warm, and
    168 with a 10-limb copy loop for its 21 `setRange`/`setAll` calls. A
    projective P adds through `_madd` once R's z is multiplied by P's.
  - A generated `const` table lost: reading a `const List<int>` checks and
    untags each value (`_select` 952 to 1240 bytes, keys 6.6% slower), and
    it holds about 170 KiB from launch in any program with X25519, called
    or not. Copied into an `Int64List` on first use, it adds 120 KiB more.
  - Tried, each under 1%: a multiply that reads `g` from the list,
    DA ± CB folded into the squares, the inversion's squares in locals,
    `vm:prefer-inline` on `_sumE`, `vm:unsafe:no-interrupts` on
    `$scalarMult` and `_invert`, and `vm:never-inline` on the add/sub
    passes.
- **FF1** (`aes_modes/ff1.dart`, sections 9 and 11): its 11 AES blocks are
  the floor of a short call, about 780 of 1150 ns for 16 digits.
  - While r^v <= 2^31 (up to 18 decimal digits), each half is one `int`:
    a round writes its bytes into Q, takes y with two `%` (three steps of
    16 bits on the web) and adds it masked, with no NUM, limb or digit
    loop. 16 digits 1.60 to 1.15 µs, 6 digits 1.32 to 1.14.
  - Longer input divides by a reciprocal, the round-up method, checked at
    both ends of every quotient for every radix: the y step below 2^31
    with 64-bit products (the web divides), the digits of a limb below
    2^14 everywhere. 256 numerals of radix 256: 297 to 175 µs.
  - `vm:unsafe:no-bounds-checks` on `_crypt`: 1-4%, geomean 3.3%. The
    tweak goes in by `setRange`, so the pragma covers only lists that
    `_crypt` makes.
  - Lost or in the noise: a reciprocal for the digits of the int halves,
    16 divisions once a call (1-4% slower on x64), and the radix-only
    setup moved into fields (11 ns a call).
