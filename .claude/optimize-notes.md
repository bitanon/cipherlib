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
- **Web-only code** is `mlkem/arith_32bit.dart`, `mldsa/arith_32bit.dart`,
  `slhdsa/shake_32bit.dart`,
  `x25519/arith_32bit.dart`, `ed25519/arith_32bit.dart`,
  `ec/arith_32bit.dart` and `frodokem/matrix_32bit.dart`; everything else is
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
  32-byte k, u and out), and of its part `ed25519/arith_64bit.dart` (the
  verify tables, 256 digits a scalar); and every kernel of `mlkem/arith_64bit.dart` and
  every encoding of `mlkem/mlkem_core.dart`, on lists of the KEM's sizes;
  and every kernel of `mldsa/arith_64bit.dart` that indexes, on lists the
  core makes, and the encodings, SampleInBall, Power2Round, `_sign` and
  `_verify` of `mldsa/mldsa_core.dart`, on lists of the set's sizes;
  and the hash functions of SLH-DSA (F, the chain, H and T_l in
  `slhdsa/slhdsa_hash.dart` and `slhdsa/shake_64bit.dart`), on lists the
  core makes or checks against the set's sizes;
  and the two products and the row maker of `frodokem/matrix_64bit.dart`,
  after one `_checkSizes` of the three matrices (8 n numbers each, n a
  multiple of 8 below 2^16), and `AESCore.$encryptFromRound2`, after the
  same `_checkBlock` as the block functions.
  Blowfish goes without: it gained nothing there.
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
- **Ed25519** (`ed25519/arith_64bit.dart`, a part of
  `x25519/arith_64bit.dart`, sections 9 and 12). Aligned A/B of the pass,
  standard: sign 53.4 to 48.5 µs (-9.2%), verify 78.9 to 76.0 (-3.6%),
  keygen 26.0 to 25.8; 24-36x `cryptography`; X25519 unchanged (+0.2%,
  +0.4%) after `_comb` was split out. Before the pass, sign is
  two base multiplies (24.4 µs each) and 2.7 µs of SHA-512; verify a
  decode (5.2) and the double multiply (72.3); the scalars mod L take 0.07
  and 0.12 µs.
  - Keygen and signing take X25519's comb, `_comb`, split out of
    `_scalarMultBase`, and its table.
  - Signing makes A and R in `$edBase2`: two combs and one inversion of
    z1 z2, times z2 and z1 for each. Sign 52.9 to 47.6 µs (-9.9%), keygen
    and verify within noise.
  - Verify is ref10's double multiply: sliding windows, an 8-entry table of
    -A made per call, and s's digits up to 127 from `_bOdd`, 64 odd
    multiples of B (15 KiB, built on first use). 15 to 127: verify 79.9 to
    76.5 µs (-4.4%).
  - The cofactored check costs 2 doublings and no inversion: 4Q has X = 0
    exactly when 8Q is neutral, as (0, -1) is of order 2 (the file shows
    why). A third doubling, which a mutant showed changed nothing, went.
  - The scalars are ref10's sc_reduce and sc_muladd on 21-bit limbs,
    written by `tool/ed25519_scalar_gen.dart`. The web divides for each
    carry (`((s + 2^20) / 2^21).floor()`). The generator's own check
    simulates the operations, not the emitted text: a missing pair of
    parentheses there passed it and failed only on node.
  - The JIT runs hashlib's SHA-512 (`sha2_1024_64bit.dart`) 170-290x
    slower than AOT: 177 µs for 32 bytes against 0.62, 359 for 160 against
    2.1. So `dart run` signs about 1.2k times a second against 19k native.
    Lead, in hashlib. The cause is the one below: `dart
    --trace-failed-optimization-attempts` prints "Too many
    deoptimizations" for `SHA2of1024.$update`.
  - Leads: a comb on the web, whose ladder takes 1.9 ms a key, 3.8 a
    signature and 1.8 a verify on node (dart2js -O4); verify with scalars
    halved by lattice reduction (Pornin, 2020), about 20-30% estimated. A
    wider table of -A is a loss by count: it costs more additions to build
    than it saves in one double multiply.
- **A written-out function that the JIT never optimizes.** On the JIT, an
  arithmetic operation on two small integers is compiled as one, and the
  function is thrown back to unoptimized code the first time that
  operation overflows; the next compile gives that one operation 64 bits.
  A function that falls back 16 times (`max_deoptimization_counter_threshold`)
  is never optimized again. A kernel with hundreds of written-out
  products falls back once for each, so it stays unoptimized: P-256's
  product took 1535 ns on the JIT against 190 for the plain loop and 39
  compiled ahead of time, and the EC test files took 11 minutes.
  - The fix: every product of the kernels goes through `_m(a, b) => a *
    b` with `vm:prefer-inline` (`ec/arith_64bit.dart`). It is one
    operation, so it falls back once and every use learns from it. JIT:
    P-256 shared secret 20.4 to 0.41 ms, P-384 66.7 to 1.14, P-521 179 to
    2.83; the EC test files 11 minutes to 25 s. Compiled ahead of time,
    all 88 EC functions keep their size to the byte.
  - To find one: `dart --trace-bailout
    --trace-failed-optimization-attempts run x.dart` names the function,
    and `--trace-deoptimization` the line of each fallback. A generator
    of a new kernel must write its products as `_m(...)`.
- **A written-out function larger than the instruction cache.**
  brainpoolP512r1's product, 512 products in one function, compiled to
  33.7 KiB and took 743 ns, against 209 for its square (15.4 KiB) and
  1230 for the loop: past 32 KiB the function no longer fits the level-1
  instruction cache, and it carried 66 bytes a product against about 40.
  - The fix: two functions, the product to 2 L limbs (`_wideBp512`, 9.5
    KiB) and the Montgomery reduction (`_redBp512`, 11 KiB): 290 ns, and
    a shared secret 6.3 to 3.1 ms. The low half goes through the scratch
    at the start of the work list.
  - Only there: split the same way, the 384-bit product went 156 to 170
    ns and the 256-bit one 61 to 73, and every square lost 5 to 20 ns, so
    those stay one function. Check the size of a new kernel with
    `--extra-gen-snapshot-options=--print-instructions-sizes-to=x.json`.
  - The Brainpool primes have no special form, so a reduction is L^2
    products: brainpoolP256r1 takes 56 ns a product against 36 for P-256,
    P384r1 147 against 69, and P512r1 284 against 150 for P-521.
- **RSA** (`rsa/arith_64bit.dart`, `rsa/arith_32bit.dart` and
  `rsa/bignum.dart`). Aligned standard runs of the private-key operation:
  2048 bits 2.88 ms, 3072 bits 8.32 ms, 4096 bits 19.0 ms before the
  last three steps below, about twice `pointycastle`, whose
  `BigInt.modPow` multiplies 64-bit words in the runtime (0.55 µs a
  1024-bit product against 0.97 here then, 0.85 now) and is not
  constant-time. The public-key operation was level with it: 65, 142 and
  250 µs. Two exponentiations are 80% of a private-key operation.
  - Limbs of 28 bits in a `Uint32List`, and sums in `Uint64List` slots
    that take 64 rows before their carries move: 1.11 µs a 1024-bit
    product, against 1.8 to 2.1 for 32-bit limbs with a carry in every
    step.
  - Two rows a pass, which halves the writes to the slots: product 1111
    to 973 ns, square 1045 to 878 ns; the private-key operation -11% to
    -13% and the public one -10% to -13%.
  - A square of its own, each product of two different limbs once and
    doubled: private -9% to -37%, public -11% to -21% over squaring by the
    product.
  - `vm:align-loops` with `vm:unsafe:no-interrupts` on the product, the
    square and their carries: product -3%, square -7% to -8% (931 and 892
    ns to 894 and 814 at 1024 bits); each alone 0-3%.
  - Four rows a pass: product 894 to 850 ns, square 814 to 790.
  - `_select` a limb at a time, 16 masks in locals and one store a limb:
    658 to 173 ns a call of 37 limbs; private -8%, -1.6% and -4.6%.
  - After these three, aligned standard runs: private 2.42, 7.41 and 16.5
    ms (1.65 times `pointycastle`), public 57.6, 124 and 218 µs (faster
    than it at every size).
  - Tried, neutral: `vm:unsafe:no-bounds-checks` on the old `_select`
    (-0.8% by geomean).
  - Tried and lost: 52-bit limbs with the high half from a product of
    doubles (1285-1355 ns a product against 937; each wide product 1.5-1.7
    ns where 1.18 broke even); the doubles kernel of the web on the VM
    (4132 ns against 931); columns summed with no store (25-30% slower);
    the square first and its reduction after (880 ns against 830). A 5-bit
    window gains nothing by count, as each table read doubles.
  - The web twin keeps its limbs as doubles in a `Float64List`: a
    `Uint32List` read is converted to a double for each product, and
    without that a product takes half the time. With doubles the limbs are
    20 bits, not 16, which is a third fewer products: on node a 1024-bit
    product went from 16.4 µs to 5.7 and a square to 4.4, and the RSA
    tests from 116 s to 43. Two sums a column in ints (to keep them below
    2^32) were slower than one.
  - Key generation, median of 15 on the VM: 0.15, 0.45 and 1.5 s for 2048,
    3072 and 4096 bits; on node 0.9, 3.6 and 7.4 s. The time of one call
    spreads by a factor of ten with the candidates drawn.
  - The windows of a CRT exponent counted from the bits of its prime, not
    its limbs (1024 bits are 256 windows, 37 limbs 259), and `$select` in
    the twins, reading two limbs in a 64-bit word on the VM: together
    private 2450 to 2402 µs at 2048 bits, 7406 to 7340 at 3072.
  - No last subtraction inside a power (Walter 1999): where 4 m is below
    R, operands below 2 m give a product below 2 m, so `$Mod.lazy` leaves
    out the subtraction and its masked copy in every step, and the power
    subtracts once at its end. Private 2397 to 2275 µs at 2048 bits and
    7300 to 7015 at 3072; the public operation and DH 1 to 2% (the base 2
    of DH needs 16 m below R, as its doubled value is below 4 m).
  - Why `BigInt.modPow` is faster and what it costs: it trims leading zero
    digits and loops over the trimmed length, subtracts the modulus only
    when needed and slides its window along the exponent. An input just
    above the prime q runs 2.8 µs faster than one just below it (726 µs a
    half, 45 standard errors); the product here shows no gap within
    0.25 µs.
  - Lead, measured as a prototype only: the product on `Float64x2`, two
    columns a step, limbs of 23 bits. The inner loop takes 0.11 ns a
    product against 0.31 here, but there are 1.5 times the products and a
    fixed cost a call: 1080 ns against 928 at 1024 bits, 3153 against 3584
    at 2048. Of 594 ns outside the loop at 1024 bits, 142 turn ints into
    doubles, 94 are the last carries and 266 the q of each row. An
    `int.toDouble()` in a loop costs 2.2 ns and a `Float64x2(x, y)` 4.3;
    the bits of 2^52 + x written as an int and read as a double cost
    less. With more than four operand lists and eight splats in the loop
    the registers run out: reload instead of carrying values over.
    With the limbs kept as doubles between calls, a result left below
    2 m, and the q of the next pass taken before the rest of this one,
    it still lost at 1024 bits: 985 ns against 908. The rest of the
    vector loop is 504 ns of it and the last carries 100; each pass also
    waits about 31 ns on a chain the loop does not hide (q, to double,
    two vector steps, back to int, the next q), where the int kernel's
    chain is about half that. Not taken.
  - The int product runs at one multiply a cycle, so only fewer
    multiplies help. Karatsuba on the product saves 9% of them (6% for a
    square) but needs the product apart from its reduction, which cost 6%
    when tried.
  - A window of 5 bits on the VM (`$window`): 205 windows and a table of
    32 in place of 256 and 16. `$select` reads the table as 16 pairs, the
    top bit of the index masking one of each pair, so it costs twice per
    window and not four times. Aligned, three runs: the private operation
    2254 to 2214 us at 2048 bits, 6874 to 6725 at 3072, 16040 to 15513 at
    4096. Only for an exponent of 512 bits or more: below that the 16 more
    table products cost more than the windows save, and a DH shared
    secret at 2048 bits was 2% slower with 5 bits (887 to 869 ops/s). The
    web twin keeps 4 bits.
- **DH** (`dh/dh.dart`, on RSA's `_Ring`). Aligned standard runs at 2048,
  3072 and 4096 bits: keygen 0.72, 1.83 and 3.76 ms, shared secret 1.13,
  2.81 and 5.65 ms.
  - The windows of an exponent counted from its bits, not its limbs (232
    bits are 58 windows, 9 limbs 63), a square and a masked doubling a bit
    for the base 2 in place of the table and its products, and the order
    check below: keygen -22% to -32%, shared secret -19% to -26% together.
  - The order of a public key by its Legendre symbol, not the q-th power:
    about 0.1 ms at 2048 bits against 10 for the power. Written for a
    public value: all the zero bits of the low limb in one shift, the
    limbs both have at zero left out, a compare from the top that stops at
    the first difference, and the subtraction and the zero test in one
    pass; 0.47 ms a call before those.
  - No R^2 for the base 2, which only leaves Montgomery form: keygen -4%.
  - The doubling of the base 2 left unreduced, below 2 m: the Montgomery
    square takes it where 4 m is below R, which holds for every group on
    both twins. Keygen -3% to -4%. A mutation test found it: the tests
    passed without the reduction.
  - The constants as words of 32 bits, not hex text, packed into limbs a
    whole word at a time on the VM (`$prime` in each twin; a byte at a time
    on the web, whose bit operators see 32 bits): the prime of a call takes
    0.2 µs at 2048 bits, from 0.6, and 0.76 µs at 8192, from 2.5. Too small
    for the benchmark rows. The shared secret read 1 to 2% slower in that
    A/B in both orders while only `prime` changed size, by 364 bytes:
    placement, not the change.
  - Leads: a 5-bit window gains nothing by count below 400-bit exponents;
    m0 is 1 for these primes, whose last 64 bits are ones, which a kernel
    of its own could use.
- **RSA signatures** (`rsa/signature.dart`). By phase on an aligned build,
  the schemes add only their hashes to the key operations: signing costs
  what the private-key operation does (2.47 ms against 2.50 at 2048 bits,
  7.45 against 7.46 at 3072), a PKCS1 verify the public operation and one
  hash (61.2 µs against 60.3), a PSS verify that and one hash a block of
  MGF1, 0.78 µs each (66.2 µs at 2048 bits, 137 against 129 at 3072).
  Nothing to gain in the file; speed here is the arithmetic above.
- **RSA encryption** (`rsa/encryption.dart`). By phase on an aligned build,
  as the signatures: an RSAES-OAEP encryption is the public operation and
  its hashes (65.9 µs against 59.1 at 2048 bits, 141 against 133 at 3072),
  and a decryption or a decapsulation costs what the private-key operation
  does (2.54 and 2.53 ms against 2.54; 7.58 against 7.61). An RSA-KEM
  encapsulation adds the draw of its number, 4.5 µs for 256 random bytes
  and 6.7 for 384 from hashlib's generator, drawn again when it is not
  below the modulus, and one or two hashes (67.9 µs and 145). Nothing to
  gain in the file.
- **P-384** (`ec/p384_64bit.dart` and `ec/curve.dart`, sections 9, 11
  and 12). Aligned A/B of the pass: ECDH keygen 3.93 ms to 207 µs, shared
  secret 3.91 ms to 732 µs; ECDSA keygen 3.89 ms to 212 µs, sign 4.22 ms
  to 262 µs, verify 4.81 ms to 907 µs.
  - P-384's p and n run written-out code, which `$Mont.mul`, `add` and
    `sub` reach by `identical(m, $p384p)`; a script writes it and checks
    it against the loops. A product scans columns: each 32x32 product adds
    its low half to its column and its high half to the next, and the
    columns stay below 2^37. As -p^-1 mod 2^32 = 1, q of a column is its
    low word, and q p adds +-q at five columns with no multiply; n's top
    six limbs are all ones. Product mod p 451 to 73-92 ns, square 49-52,
    product mod n 431 to 118, add 44.8 to 17.6, sub 32.7 to 13.8. Other
    moduli keep the loops, which a test runs with a copy of each
    modulus.
  - `vm:unsafe:no-bounds-checks` on the written-out functions, after one
    check of o, a and b against `s.length - L` that throws a `RangeError`
    from a `vm:never-inline` function: add 20.9 to 16.5 ns, sub 17.4 to
    12.6; the check costs nothing measurable.
  - Doubling by RCB Algorithm 6 instead of the complete addition of P and
    P: 1.53 to 1.30 µs.
  - G takes a fixed-base comb: 97 rows of 8 affine points for signed
    digits from -8 to 7 (74.5 KiB on the VM), built on first use with one
    inversion. A digit is a masked select of 8, a masked negation of y and
    a mixed addition (RCB Algorithm 5) kept by a mask. Keygen 0.85 to
    0.25 ms, sign 0.93 to 0.32.
  - `pow` slides a window of up to 4 bits over 8 odd powers in the work
    list: sign 0.32 to 0.26 ms, verify 1.01 to 0.94.
  - `vm:unsafe:no-bounds-checks` on `mulBase` and `select`, whose
    indexes follow from the sizes of the work list and the tables (the
    proof is a comment, with no check to run): shared secret 826 to
    790 µs, public key and sign 2 to 3%.
  - The seed's reduction loads all but its last byte whole, then takes
    the bits of that byte: keygen 227 to 209 µs.
  - The floor of shared secret and verify is now 384 doublings, about
    0.5 ms. Leads: Jacobian coordinates (cheaper doubling, but incomplete
    formulas: the maintainer's call); signed windows with 8-entry tables
    in `mulSecret` (about 4%, estimated); verify adding u1 G from the comb
    table (about 4%, estimated).
- **P-256 and P-521** (`ec/p256_64bit.dart`, `ec/p521_64bit.dart`, the
  parts of `arith_64bit.dart` the same script writes). The curve code is
  P-384's, so the pass is the written-out kernels alone. Aligned A/B,
  operations a second: P-256 keygen 3.01k to 11.6k, shared secret 737 to
  3.26k, sign 2.49k to 9.36k, verify 570 to 2.86k; P-521 keygen 409 to
  1.82k, shared secret 101 to 498, sign 331 to 1.37k, verify 75.9 to
  416. P-384 the same before and after.
  - Kernels, in ns: P-256 product 40, square 30, add 14, sub 12, product
    mod n 52, square mod n 45; P-521 product 152, square 87, add 27, sub
    22, product mod n 247, square mod n 183.
  - P-256's p has -p^-1 mod 2^32 = 1 and limbs of 0, 1 and all ones, so
    its reduction is additions of +-q, as P-384's. P-521's p is
    2^521 - 1 in 17 limbs with R = 2^544: -p^-1 mod 2^32 = 1 too, and
    q p adds q 2^9 at the top limb and takes q at the column. Each n
    multiplies q by its low limbs only: P-256's by 4 of 8 (32 products in
    the reduction instead of 64), and P-521's, which is 2^521 - 6 2^256
    plus 8 limbs, by those 8 of 17 (136 instead of 289).
  - Leads, as for P-384: Jacobian coordinates, signed windows, verify
    by the comb, and a Solinas reduction in place of Montgomery's for
    P-521, whose p needs no multiply at all.
- **ML-KEM** (`mlkem/arith_64bit.dart`, sections 9 and 11). Aligned A/B
  of the pass: 1.28-1.43x at every size and operation (ML-KEM-1024
  encapsulation 87.5 to 61.5 µs); node within its noise. Steps at k = 4,
  native:
  - Every value stays in the normal domain. A product by a zeta takes
    Shoup's form, `x*z - ((x*zs + 2^31) >> 32)*q` with `zs` computed per
    block, which is at most 1665 from zero for any int16 `x`. NTT 6.4 to
    4.3 µs, inverse NTT 8.5 to 4.7 (with the 128^-1 folded into its last
    layer), both with layers merged in pairs on four locals.
  - Dot products cache `b_odd * zeta` once per vector, sum 8 products per
    4 outputs in 64 bits and reduce once, by a wide Barrett exact below
    3.6e9: the matrix product 12.0 to 5.0 µs. Only ŝ, which goes into dk,
    leaves the NTT reduced; `t = A s + e` reduces once with e added.
  - The samplers write hashlib's 64-bit Keccak state, which is its sink's
    buffer, and permute it with `$update()`: no `reset()` (110 ns, a
    `fillRange`), no absorb. Rejection reads 16 candidates from 3 words
    and stores each, moving on only when it is below q: matrix 31.1 to
    25.5 µs, noise 3.7 to 2.7.
  - The encodings: the pragma, running offsets and written-out locals in
    place of 8-entry temp lists, 1.2-1.9x each; the modulus check ANDs
    `x - q` over the key and tests bit 31 once, 1.25x.
  - The floor is Keccak, about 60% of encapsulation at k = 4: about 460 ns
    a permutation in the program, 435 in a small exe whether its rotations
    go through the helper or are written out, and whether its round
    constants come from the `const` list or an `Int64List`. Lead, in
    hashlib: lane complementing, which drops 20 of the 25 NOTs of a round.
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
- **ML-DSA** (`mldsa/arith_64bit.dart`, sections 9 and 11). Aligned A/B
  of the pass: 17-24% less time at every set and operation (ML-DSA-65 sign
  697 to 551 µs), about 16x `pqcrypto`. Steps at ML-DSA-65, native, as
  keygen, sign and verify: start 163, 705 and 172 µs; the NTT kernels,
  sign 635; the samplers, 144, 576 and 138; the packers, 132, 572 and 137;
  the radix-8 NTTs, 132, 549 and 136.
  - Products by a zeta take Shoup's form rounded down,
    `x*z - ((x*zs) >> 32)*q` with `zs` from a table: rounding to the
    nearest was 5% slower, and q as shifts 7%. The file's header gives the
    bounds.
  - Dot products sum in 64 bits and reduce once by Montgomery's 2^32,
    whose factor the inverse NTT's scale takes back out. Written out by
    hand: 5.9 µs against 6.8-6.9 with 4 or 8 accumulators in a loop, and
    10.0 column-outer.
  - The NTTs run radix-8 passes on eight locals, the inverse with its scale
    folded into the last layer: the inverse of 5 polynomials 7.3 to 6.4 µs.
    That layer only takes q off: its products of values below 172q are at
    least -0.34q, so the masked add of q a mutant showed dead went (within
    noise, geomean -0.4%). Bound each correction before writing it.
  - The samplers write hashlib's 64-bit Keccak state as ML-KEM's do, and
    rejection stores every candidate and moves on only when it is
    accepted, with no branch, while 8 (ExpandA) or 16 (ExpandS) slots are
    free; the rest goes one at a time. z unpacks with
    `ByteData.getUint64`.
  - The floor is Keccak again: a permutation takes about 0.47 µs, and one
    SHAKE256 of 66 bytes 0.65. The lead is the same as ML-KEM's, in
    hashlib.
  - A second pass, aligned A/B of the whole: sign 8.8%, 17.0% and 17.9%
    less time (ML-DSA-44, 65, 87; ML-DSA-65 550 to 456 µs), keygen
    3.1-4.4%, verify 0.6-2.4%; 15.5-20x `pqcrypto`, geomean 17.1x.
  - Signing checks each polynomial as it comes, r0 first: `$polyMul` takes
    one polynomial, and the loop runs `r0 = w0 - c s2`, then `z = y + c
    s1`, then `c t0`, each in one pass with its norm check, which stops at
    the first coefficient past the bound. r0 fails most often (FIPS 204's
    rates at ML-DSA-65: it passes 0.32 of tries, z 0.62), so a try runs
    about 5.3 inverse NTTs instead of 8.7. Sign 5.2%, 14.9% and 16.6%
    faster, the same signatures: a try is kept only when all three pass.
  - `vm:unsafe:no-bounds-checks` on the core's encodings, SampleInBall,
    Power2Round, `_sign` and `_verify`: all nine cells 0.1-2.2% faster,
    geomean 1%.
  - RejBoundedPoly's 16 half-bytes a word written out: ExpandS alone 7.5%
    faster at eta 2, 11-12% at eta 4 (keygen about 1%). The samplers' state
    set-up and ExpandMask's 17-word copy written out: within 1% alone,
    never slower.
  - Decompose and UseHint written out for each gamma2, the branch outside
    the loop: the phase 3-10% faster. `_high` had been inlined; the rest is
    the work itself.
  - The twiddles as one `Int32List` built on first use instead of two
    `const` lists: neutral on x64 (geomean +0.1%), 85 lines to 30, and no
    boxed Shoup constant where pointers are compressed (Smis of 31 bits).
  - HashML-DSA adds within 1.5 µs to a signature of 200-290 µs, timed as
    `signDigest` against the internal sign of the same M' (the same
    tries), alternated in one aligned build; most of it is the wipe of
    the key and rnd copies, which the hook skips. Finding the hash by
    reference before by name: the lookup 116-122 ns to 68 ns for the last
    of the twelve, 68 to 62 for the first, timed alone.
  - Trap, caught on node: |x| as `(x ^ s) - s` with `s = x >> 31` holds on
    the VM, but on dart2js s is 2^32 - 1 for a negative x, so no norm check
    failed. `(x + s) ^ s` puts the XOR last and holds on both.
- **SLH-DSA** (`slhdsa/slhdsa_hash.dart`, `slhdsa/shake_64bit.dart`). A
  signature is hashes and nothing else: about 2.1 million calls of F for
  SLH-DSA-SHA2-128s. Aligned A/B of the pass against the first build, the
  same at keygen, sign and verify: 27-30% less time in the SHA-2 sets
  (128s sign 975 to 708 ms, 192s 1843 to 1289), 20% in the SHAKE sets
  (128s sign 1291 to 1039 ms). Steps:
  - No `Uint8List` view anywhere in the signing path: 27% in the SHA-2
    sets. `Uint8List.sublistView` of the private key, for HMAC's key and
    opt_rand, put the view class in the program, and every list read in
    the hot loops then checked for it. Copies (`sublist`) cost nothing
    here.
  - The VM SHAKE twin writes PK.seed, the address and the input as 64-bit
    lanes into the sponge's `qstate`, keeps the address as four lane
    values, and in the chain keeps the value in locals from one step to
    the next: 20%. The web twin stays on bytes.
  - SHA-2 starts every hash from the state after the block of PK.seed, so
    F is one compression. Its padding sits in the block from the start.
  - The bounds-checks pragma: 2.8% on SHA-2's F and chain, about 1% more
    on H and T_l in the sets on SHA-512, nothing at n = 16.
  - No gain: the state lists as plain fields, not `late final`.
  - The floor is hashlib's: a SHA-256 compression takes about 305 ns, a
    SHA-512 one 390, a Keccak permutation 470, and they are about 95% of a
    signature. Leads, each the owner's call or hashlib's: a program that
    links `randomBytes` compresses SHA-256 in 400-415 ns, a third slower
    (the hedged default, so every real program); the JIT runs SHA-512
    about 200 times slower than native code; the web Keccak takes a SHAKE
    `s` set to 22-37 s a signature on node.
- **HPKE** (`algorithms/hpke/`, sections 2, 8 and 11). A seal or an open
  is two scalar multiplications and little else. Phases, native, X25519
  with SHA-256 and P-256 with SHA-256: the public key 25 and 70 µs, the
  shared secret 67 and 277, and the rest of a context, 8 HMAC calls of
  the labeled extracts and expands, 23 µs on both, 20% of the X25519
  suite and 6% of the P-256 one; P-384 and P-521 are 99% curve.
  - A message of a context costs its AEAD and 10 ns: `next` and
    `increment` with the nonce written out and no bounds checks took an
    empty ChaCha20-Poly1305 message from 486 to 477 ns and an AES-128-GCM
    one from 271 to 261, and 32 bytes from 769 to 749 and 625 to 613.
    Written out with the checks, or the loop without them, gained nothing
    at 0 bytes.
  - Leads, each the owner's call or hashlib's: `recipient` makes its
    public key again on every call, 22% of an X25519 open and 19% of a
    P-256 one, which a `publicKey:` parameter would save; hashlib's
    `HKDF` makes a keyed sink to read the hash length and resets a new
    sink, about 0.55 µs of the 2.84 µs of a one-block expand, five times
    a context.
  - Tree shaking holds: a program with one X25519 suite links no curve of
    `ec.dart` and no AES, and 8.5 KiB of HPKE code.
- **FrodoKEM** (`frodokem/matrix_64bit.dart`, sections 9 and 11). An
  operation is one product with the n by n matrix A, 3.3 million products
  of 16-bit numbers at n = 640 and 14.5 million at 1344, and the 2 n^2
  bytes of A itself. Aligned A/B of the pass against the portable kernel,
  which the web keeps: all 36 cells faster, geomean 52% less time
  (FrodoKEM-640-AES encapsulation 8.4 to 4.1 ms, FrodoKEM-1344-SHAKE 28.7
  to 14.0 ms). Phases at n = 640, 976 and 1344, native:
  - One multiplication serves two rows of S: a multiplier holds
    `s0 + s1 * 2^32`, so a sum of products is two sums, one in each half.
    The low half is a signed word, and `(t >> 32) + ((t >>> 31) & 1)` is
    the other. Exact while a sum stays below 2^31: a sample is at most 12,
    a number of A below 2^16 and a row at most 1344 numbers, so samples up
    to 24 would still hold. A S: 3.2 to 0.46 ms, 7.3 to 1.06 and 14.6 to
    2.1. S' A, with its sums in an `Int64List` of pairs: 3.4 to 0.64 ms,
    8.0 to 1.5 and 15.4 to 2.9.
  - A row of A stays in 64-bit words, four numbers a word: the product
    reads a word and shifts, and the row maker stores no number.
  - SHAKE128 rows write the three words of `i || seedA` and the padding
    into hashlib's Keccak state and copy 21 words a squeeze: 3.1 to 2.4 ms,
    7.2 to 5.6 and 13.2 to 10.3. Keccak is the floor of the SHAKE sets,
    about 70% of an operation, with the lead ML-KEM's notes give.
  - AES rows take two rounds from tables. A block is `i || j || 0...`, so
    after the first round key only one word varies, and after round 1 the
    high byte of j has reached one word and its low byte another: the state
    after round 2 is a part for the row, XOR four words for the high byte
    of j, XOR four for the low byte (`_f` and `_g`, made once a key by
    `AESCore.$byteMix`). `AESCore.$encryptFromRound2` runs the other eight
    rounds: 3.9 to 3.1 ms, 9.0 to 7.4 and 17.7 to 14.0. AES is 75-80% of an
    operation of an AES set. On node the same tables give 8-9% (640-AES
    encapsulation 10.5 to 9.7 ms).
  - Leads: `AESCore`'s tables are `const List<int>`, so typed lists built
    on first use may give every AES mode a few percent (section 12): a
    change to all of AES, to measure on its own. On the web the SHAKE sets
    take 50, 120 and 217 ms an operation on node, nearly all of it
    hashlib's 32-bit Keccak, about 9 µs a permutation.
  - Declined: `Float64x2` for the products. They are 12-21% of an
    operation after the pass, so two lanes would gain 10% at best, and a
    target without unboxed SIMD would box each value.
- **LMS** (`lms/sha256_64bit.dart`, `lms/shake_64bit.dart`, sections 4 and
  11). A verification is Winternitz chains: 132 steps at a width of 1, 4335
  at 8, each one compression of 55 or 47 bytes, then one hash of all the
  chain ends. Aligned A/B of the pass against the first build, on hashlib's
  sinks: the SHA-256 sets 19-24% less time at every width (width 8,
  n = 32: 1.31 to 1.00 ms), the SHAKE sets 3-8% at the widths 1 and 2 and
  nothing at 4 and 8.
  - The SHA-256 chain is its own compression, written out by
    `tool/lms_sha256_gen.py` (`sha256_64bit.dart`): a step 312 to 232 ns.
    Words 0 to 4 of a step's
    block are I and q, so rounds 0 to 4 run once a signature; the value
    stays in 8 (or 6) locals from one step to the next, and never goes
    through bytes; the 16 schedule words are locals with the roles rotating,
    not a list (274-285 ns with the schedule in a `Uint32List`); the
    constant parts of the schedule words 16 to 19 and 30 are folded once;
    the round constants are literals.
  - Lost: registers kept doubled, `x | x << 32`, so that a rotation is one
    shift (258 ns): the VM narrows a chain of `& 0xFFFFFFFF` to 32-bit
    instructions, and 64-bit values defeat that. Sums re-associated into
    balanced trees and Maj with a cached `a ^ b` were within noise.
  - Keep a round on a few short statements, each under 80 columns: one
    expression a round formats to an operand a line, 4,300 lines where
    1,800 do, at the same speed.
  - The VM SHAKE twin XORs input into the sponge a 64-bit lane at a time:
    the hash of the chain ends is 62 blocks at a width of 1, and a block
    absorbed a byte at a time took 663 ns, against 498 for the permutation
    alone.
  - The floor of the SHAKE sets is hashlib's Keccak permutation, about
    500 ns a step. Lead for hashlib: its SHA-256 `$update` keeps the
    schedule in a list and reads the round constants from a table, so the
    same rewrite may give every SHA-256 user 15-20% on the VM.
- **XMSS** (`xmss/sha256_64bit.dart`, `xmss/shake_64bit.dart`, sections 4,
  11 and 12). A verification of one tree is 67 chains (51 with 24-byte
  values) of 7.5 steps on average, each step two PRFs and one F, then
  about 80 nodes of three PRFs and one H: some 2,450 compressions of
  SHA-256 with 32-byte values, 2,000 of them in the chains. XMSS^MT is
  that once a layer. Aligned A/B, standard runs, against the first build
  (the web twins, on hashlib's sinks): XMSS of height 10 on SHA-256 786 to
  565 µs, on SHA-256/192 750 to 516 µs, on SHAKE256/256 1.05 ms to 815 µs,
  on SHAKE256/192 939 to 737 µs, and the same ratios in every shape.
  - First step, 19% in the geomean of 16 cells: a value stays words (or
    lanes) from one hash to the next, the blocks are put together from
    words with the padding as constants, the compression is written out
    with the schedule in locals, and with 32-byte values the state after
    the first block of PRF (the domain number and SEED) is kept for the
    key. A compression 320 to 254 ns.
  - Second step, SHA-256 only, 10-12% with 32-byte values and 19% with 24:
    a block of rounds for each kind of block, written by
    `tool/xmss_sha256_gen.py`, which
    knows which words are numbers and which change when. A word of padding
    goes into its round constant, a schedule word of numbers alone is one
    number, and rounds that take only numbers from the initial state are
    worked out (F and H start with a domain number in zeros: 7 rounds).
    The PRFs of a chain differ in the last two words of the address and
    those of a node in the last, so the rounds of the six words before,
    and the parts of the schedule they give, run once a chain or a node
    and are kept in fields; with 24-byte values SEED shares the block of
    the address, and its 7 rounds run once a key. The second block of a
    24-byte PRF is padding alone: no schedule left. The file is 5,900
    lines, and adds about 100 KB to a program that verifies XMSS on the
    VM; the web has the twin on hashlib's sink.
  - Lost: `vm:unsafe:no-bounds-checks` on the chains, the nodes and the
    SHAKE block (geomean -0.1%, every cell within noise). The rounds index
    no list, bytes are read and written only where a chain or a node
    starts and ends, and the 25 lane stores of a SHAKE block hide behind
    the permutation.
  - The floor of the SHAKE sets is hashlib's Keccak permutation: a
    verification is about 1,800 of them at 455 ns each, which is all of
    its 815 µs. Nothing is left here.
