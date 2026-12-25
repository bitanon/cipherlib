# Optimize: notes for cipherlib

Read with the shared `optimize` skill, whose sections these notes refer to
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/optimize/SKILL.md>,
or `../agent-skills/plugins/dart/skills/optimize/SKILL.md`). These notes win
where the two disagree. Keep an entry to what a later pass needs: what is
in place, the floor, what lost, the leads. The numbers of a step go in its
commit message.

## Rules here

- **Measure** with the `benchmark` skill, only when the maintainer asks.
  Every row returns comparable bytes, so add `--verify`. Decide small
  inputs in `benchmark/benchmark.dart` (section 15).
- **Proof:** a spec-sourced KAT for every changed keystream, counter, tag
  or padding path (AGENTS.md §0), then the differential dump of section 16
  over every algorithm, both directions, one-shot and stream.
- **Web-only code** is the `*_32bit.dart` twins; everything else is shared
  and decided on the VM. The curve code in `ec/curve.dart`, `ecdh.dart`
  and `ecdsa.dart` is shared and limb-agnostic: a VM-only speedup belongs
  in `ec/arith_64bit.dart`.
- **Words** (section 6): every cipher copies the message once into the
  output and works on its words in place. CFB and OFB take words only for
  a segment of 4, 8, 12 or 16 bytes; GCM, CCM and GCM-SIV only from a
  chunk position that is a whole word. `toUint8List` copies to offset 0,
  so key, IV and state views are aligned. CFB and OFB run at half of CTR
  by design (8-byte segments, two AES calls per 16 bytes).
- **GHASH uses the 4-bit table** (`_rem4bit`), the maintainer's choice over
  the constant-time bit loop. The key's table lives in the `AES` object,
  built by the first `gcm()`; GCM-SIV builds one per message.
- **Block functions take plain lists at a word index** (section 5): AES
  modes copy each block into a plain `Uint32List(4)` (CFB and OFB into
  words 4 to 7 of a `Uint32List(8)`) before `$encryptAt`/`$decryptAt`.
- **`vm:unsafe:no-bounds-checks`** (section 11) is on every hot kernel
  whose lists the library makes or checks once per call: `AESCore`'s block
  functions (after `_checkBlock`), `_multiply128`, the Twofish block
  functions, the ChaCha and Salsa rounds (after a
  `RangeError.checkValidRange`), every indexing function of the
  `*_64bit.dart` kernels (X25519, Ed25519, EC, ML-KEM, ML-DSA, SLH-DSA,
  FrodoKEM after `_checkSizes`) and the encodings of the ML-KEM and
  ML-DSA cores. Each carries its proof as a comment. Blowfish goes
  without: it gained nothing.
- **Cold code stays out of line** (section 8): `wipe`'s loops and every
  `AEADMessage.erase()` are `vm:never-inline`.
- **A kernel generator writes its products as `_m(a, b)`**
  (`ec/arith_64bit.dart`, `vm:prefer-inline`). The JIT gives up on a
  function after 16 deoptimizations, and each written-out product
  overflowed once: P-256's product ran 1535 ns on the JIT against 39 AOT,
  and the EC tests took 11 minutes (25 s now). Find one with
  `dart --trace-failed-optimization-attempts --trace-deoptimization`.
- **Keep a written-out function under 32 KiB of code:** brainpoolP512r1's
  product at 33.7 KiB took 743 ns, and 290 split into a product to 2 L
  limbs and a reduction. Smaller kernels lose when split. Check with
  `--extra-gen-snapshot-options=--print-instructions-sizes-to=x.json`.

## By algorithm

- **X25519** (`x25519/arith_64bit.dart`). A ladder step is 80% `_mul` and
  `_sq`, which stay out of line; its other passes are fused into 3 and
  written out by hand. Carries mask: an interval analysis of the data flow
  puts every sum of products below 2^61 (2^61.54 in the comb), and a
  change to the order of operations needs it redone. The base point takes
  ref10's comb, whose 60 KiB table is built on first use with one
  inversion (pays from the 6th key). `$scalarMult` returns the OR of its
  output words for the all-zero check.
  - Lost: a generated `const` table (keys 6.6% slower, 170 KiB at launch);
    `_invert`'s squares written out; passing a `List<Int64List>` element
    to `_mul` (grew it for every caller). Under 1% each: `g` read from the
    list, the squares of the inversion in locals, `vm:prefer-inline` on
    `_sumE`, `vm:unsafe:no-interrupts`, `vm:never-inline` on the add/sub
    passes.
- **Ed25519** (`ed25519/arith_64bit.dart`, a part of the X25519 twin).
  Keygen and signing use X25519's `_comb`; signing makes A and R with one
  shared inversion (`$edBase2`); verify is ref10's sliding-window double
  multiply over a per-call table of -A and `_bOdd`, 64 odd multiples of B
  built on first use. The cofactored check is 2 doublings (4Q has X = 0
  exactly when 8Q is neutral). The scalar arithmetic is written by
  `tool/ed25519_scalar_gen.dart`, whose check simulates the operations,
  not the emitted text: a missing pair of parentheses failed only on node.
  - Leads: a comb on the web (1.9 ms a key on node); verify with scalars
    halved by lattice reduction (Pornin 2020), an estimated 20-30%;
    hashlib's SHA-512 never optimizes on the JIT (170-290x slower than
    AOT). A wider table of -A loses by count.
- **RSA** (`rsa/arith_64bit.dart`, `rsa/arith_32bit.dart`,
  `rsa/bignum.dart`). In place on the VM: 28-bit limbs with late carries
  in `Uint64List` slots, four rows a pass, a square of its own,
  `vm:align-loops` with `vm:unsafe:no-interrupts`, `$select` a limb at a
  time, no last subtraction inside a power (`$Mod.lazy`, Walter 1999),
  windows counted from bits, and a 5-bit window for exponents of 512 bits
  or more (the web keeps 4). A private-key operation is about 1.6 times
  `pointycastle`'s, whose `BigInt.modPow` uses a 64x64 -> 128 instruction
  and is not constant-time (an input just above q runs measurably
  faster); the public operation is faster than it at every size. The web
  twin keeps 20-bit limbs as doubles in a `Float64List`.
  - Lost: 52-bit limbs through doubles; the web's doubles kernel on the
    VM; columns summed with no store; the square and its reduction in two
    passes; Karatsuba (needs the product apart from its reduction, 6%
    slower); `Float64x2` with 23-bit limbs (wins at 2048 bits, loses at
    1024: fixed cost a call); the bounds pragma on `_select`.
  - The signature and encryption schemes (`rsa/signature.dart`,
    `rsa/encryption.dart`) add only their hashes to the key operations:
    nothing to gain there.
- **DH** (`dh/dh.dart`, on RSA's `_Ring`). In place: windows from bits, a
  square and a masked doubling a bit for the base 2 (left unreduced below
  2 m, which every group allows), no R^2 for it, the order check by the
  Legendre symbol (0.1 ms against 10 for the q-th power), and the primes
  as 32-bit words packed a word at a time. A 5-bit window loses below
  400-bit exponents. Lead: m0 is 1 for these primes, which a kernel of
  its own could use.
- **Elliptic curves** (`ec/curve.dart`, `ec/arith_64bit.dart` and its
  parts `p256_64bit.dart`, `p384_64bit.dart`, `p521_64bit.dart` and the
  Brainpool and secp256k1 kernels, written by a script that checks them
  against the generic loops). `$Mont` reaches a written-out kernel by
  `identical(m, ...)`; other moduli keep the loops, which a test runs
  with a copy of each modulus. In place: column-scanned products, the
  reduction without multiplies where -p^-1 mod 2^32 is 1 (the NIST
  primes), a doubling by RCB Algorithm 6, a constant-time comb for G (97
  rows of 8 signed digits, built on first use), a sliding window in
  `pow`, the bounds pragma after one check of the three offsets, and in
  `mulPublic` signed sliding digits (`slide`, odd, to 15) over per-call
  tables of the odd multiples and their negations (`odd`): 51 additions a
  scalar in place of 73 (verify -7 to -11% on every curve, Schnorr -12%).
  For u1 G, digits to 63 over 32 affine odd multiples of G built on first
  use (`oddTable`): 32 mixed additions (verify another -6 to -9% on the
  NIST curves and secp256k1, -1 to -6% on Brainpool; the first
  verification of a process costs the same as before).
  - Kernels in ns (product, square): P-256 40, 30; P-384 73, 50; P-521
    152, 87; Brainpool primes have no special form: 56, 147 and 284 a
    product.
  - The floor of a shared secret or a verification is its doublings.
    The comb is no shortcut for u1 G: 60 mixed additions. Leads: signed
    windows in `mulSecret` (about 4%); a Solinas reduction for P-521;
    Jacobian coordinates, which have incomplete formulas and are the
    maintainer's call.
- **ECVRF** (`ec/vrf.dart`, `ed25519/vrf_64bit.dart`). A proof is three
  multiplications by a secret and a verification two double ones; the
  hash to the curve is 2-6% of a call. In place: a field power costs
  about 20 doublings, so H travels as affine x and y and is never
  decoded, each encoded point is decoded once, and the points a call
  encodes share one inversion; one table of H serves both of a proof's
  multiplications by it; for U = s B - c Y, s B comes from the base table
  and the 128-bit c runs alone over a table of -Y (P-256 verify -16%;
  edwards25519 prove -10%, verify -19%), with the sliding digits of
  `mulPublic` on P-256 (verify -7 to -10%). The edwards25519 VM kernel then
  splits s at bit 127 over tables of B and 2^127 B, so both halves share
  c's doublings (verify another -9%; the second table pays from about the
  6th verification of a process).
  - Lost: the bounds pragma on the kernel's small helpers and on the
    Elligator map (within 0.2%).
  - Lead: a variable-time comb for the public s B, about 2% of a P-256
    verification.
- **ML-KEM** (`mlkem/arith_64bit.dart`). In place: values in the normal
  domain with Shoup products by the zetas, NTT layers merged in pairs,
  dot products summed in 64 bits and reduced once, samplers that write
  hashlib's 64-bit Keccak state and permute it with `$update()`, and
  rejection that stores every candidate and advances only when it is
  accepted. The floor is Keccak, about 60% of an encapsulation at about
  460 ns a permutation. Lead, in hashlib: lane complementing.
- **ML-DSA** (`mldsa/arith_64bit.dart`, `mldsa/mldsa_core.dart`). In
  place: Shoup products rounded down, radix-8 NTT passes on eight locals,
  dot products reduced once by Montgomery's 2^32, ML-KEM's samplers, the
  twiddles in one `Int32List` built on first use, Decompose and UseHint
  written out for each gamma2, and signing that checks r0 first, then z,
  then c t0, stopping at the first coefficient past its bound (about 5.3
  inverse NTTs a try instead of 8.7). HashML-DSA adds under 1.5 µs. The
  floor is Keccak again.
  - Lost: Shoup rounded to the nearest (5%), q as shifts (7%), dot
    products with accumulators in a loop.
  - Trap, caught on node: |x| as `(x ^ s) - s` with `s = x >> 31` fails
    on dart2js, where s is 2^32 - 1 for a negative x. `(x + s) ^ s` holds
    on both.
- **SLH-DSA** (`slhdsa/slhdsa_hash.dart`, `slhdsa/shake_64bit.dart`). A
  signature is about 2 million hash calls. In place: no `Uint8List` view
  anywhere in the signing path (one `sublistView` of the key put the view
  class in every hot loop: 27%), SHAKE inputs written as 64-bit lanes
  with the chain value in locals, SHA-2 started from the state after the
  block of PK.seed, so F is one compression. The floor is hashlib's:
  SHA-256 305 ns a compression, SHA-512 390, Keccak 470, about 95% of a
  signature. Leads, in hashlib: SHA-256 runs a third slower in a program
  that links `randomBytes`; the web Keccak takes a SHAKE `s` set to
  22-37 s a signature on node.
- **LMS** (`lms/sha256_64bit.dart`, `lms/shake_64bit.dart`) and **XMSS**
  (`xmss/sha256_64bit.dart`, `xmss/shake_64bit.dart`). A verification is
  hash chains. In place: SHA-256 compressions written out by
  `tool/lms_sha256_gen.py` and `tool/xmss_sha256_gen.py`, with the
  schedule in locals, the rounds over constant words run once a signature,
  chain or node, and values kept as words between steps (a step 312 to
  232 ns in LMS; XMSS 786 to 565 µs a verification); SHAKE inputs XORed
  in a lane at a time. Keep a round on a few short statements: one
  expression a round formats to an operand a line. XMSS's SHA-256 kernel
  is 5,900 lines, about 100 KB in a program that verifies XMSS.
  - Lost: registers doubled as `x | x << 32` (the VM narrows `& mask`
    chains to 32-bit instructions, which 64-bit values defeat); balanced
    sums; the bounds pragma on the chains and nodes (they index no list).
  - The floor of the SHAKE sets is Keccak. Lead for hashlib: its SHA-256
    `$update` keeps the schedule in a list and reads constants from a
    table; the same rewrite may give every SHA-256 user 15-20%.
- **FrodoKEM** (`frodokem/matrix_64bit.dart`). An operation is one
  product with the n by n matrix A. In place: one multiplication serves
  two rows of S (a multiplier holds `s0 + s1 * 2^32`, exact while a sum
  stays below 2^31), rows of A kept in 64-bit words, SHAKE128 rows written
  straight into hashlib's Keccak state, and AES rows that take two rounds
  from per-key tables (`AESCore.$byteMix`, `$encryptFromRound2`), 52%
  less time in all. Keccak is about 70% of a SHAKE set and AES 75-80% of
  an AES set.
  - Leads: `AESCore`'s tables as typed lists built on first use (a change
    to all of AES). Declined: `Float64x2` for the products (10% at best).
- **FF1** (`aes_modes/ff1.dart`). Its 11 AES blocks are the floor of a
  short call. In place: each half as one `int` while r^v <= 2^31; a
  reciprocal for longer input, checked at both ends of every quotient for
  every radix; the bounds pragma on `_crypt` (3.3%). Lost: a reciprocal
  for 16 divisions a call; the radix setup in fields.
- **HPKE** (`algorithms/hpke/`). A seal or an open is two scalar
  multiplications; the 8 HMAC calls of a context are 23 µs, 20% of an
  X25519 suite. A message of a context costs its AEAD and 10 ns. Tree
  shaking holds: one X25519 suite links no curve of `ec.dart` and no AES.
  - Leads, the owner's call or hashlib's: `recipient` makes its public
    key again on every call (about 20% of an open), which a `publicKey:`
    parameter would save; hashlib's `HKDF` makes a keyed sink only to
    read the hash length (0.55 of 2.84 µs an expand).
