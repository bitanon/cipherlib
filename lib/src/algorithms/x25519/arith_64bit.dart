// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// X25519 for the VM, where an `int` has 64 bits. An element of
// GF(2^255 - 19) is ten limbs of 26 and 25 bits, alternating, the layout of
// the ref10 code in SUPERCOP: limb i starts at bit ceil(25.5 * i), and a
// multiply sums ten products of two limbs, below 2^61. `arith_32bit.dart` is
// the web twin, the same ladder over sixteen 16-bit limbs: any change to the
// math here needs the same change there.
//
// A carry keeps a limb's low bits and moves the rest up
// (h1 += h0 >> 26; h0 &= mask): 2 operations fewer than ref10's rounded
// carry. Limbs are then not negative, save a small last carry, but up to
// twice ref10's size, which 64 bits hold with room to spare. With limbs in
// `Int64List`s, which load without a sign extension, it made X25519 9%
// faster on AOT.
//
// Besides its 5 multiplies and 4 squares, a ladder step makes 3 passes over
// the limbs: [_swapAddSub], [_addSub] and [_sumE]. As 11 passes (2 swaps, 8
// additions and subtractions, and the multiply by 121666) it was 13-15%
// slower on AOT. Each pass over the limbs is written out, by hand or by a
// helper for one limb inlined with constant indices: as loops, the passes
// of a step were 1.3-2.9% slower, and those run once a call (reading u, the
// wipe and the byte stores) took 26.8, 28.7 and 26.4 ns, against 15.8, 18.8
// and 12.8. Inlining [_mul] and [_sq] made it 7% slower, and neither
// keeping the squares of [_invert] in locals between them nor writing out
// its loops of squares gained 1%.
//
// The base point, for key generation, takes ref10's fixed-base multiply
// instead of the ladder: [_scalarMultBase], 64 additions of points from a
// table built on first use, and 4 doublings, on the Edwards curve. Its
// formulas pass [_mul] sums and differences of up to 4 carried elements,
// whose sums of products an interval analysis keeps below 2^61.6, within 64
// bits. The web twin keeps the ladder. Ed25519 shares the field and the comb,
// in its part `../ed25519/arith_64bit.dart`.
//
// Each function that indexes runs under `vm:unsafe:no-bounds-checks`, which
// made X25519 7.5-9% faster on AOT. They index the field elements, each an
// `Int64List(10)`, at indices below 10, the 32-byte lists [$scalarMult]
// takes and writes, and the comb's digits and table, as [_scalarMultBase],
// [_select] and [_copy] show.

import 'dart:typed_data';

part '../ed25519/arith_64bit.dart';
part '../ed25519/vrf_64bit.dart';

/// The base point B of RFC 8032, section 5.1, as its affine x and y, and
/// 2 * d, with d = -121665 / 121666, in limbs
const _bx = [
  52811034, 25909283, 16144682, 17082669, 27570973, //
  30858332, 40966398, 8378388, 20764389, 8758491,
];
const _by = [
  40265304, 26843545, 13421772, 20132659, 26843545, //
  6710886, 53687091, 13421772, 40265318, 26843545,
];
const _d2 = [
  45281625, 27714825, 36363642, 13898781, 229458, //
  15978800, 54557047, 27058993, 29715967, 9444199,
];

/// Writes X25519(k, u) of RFC 7748, section 5, to the 32 bytes of [out]: the
/// u-coordinate of [k] times the point whose u-coordinate is [u]. [k] is a
/// clamped scalar and [u] is read without its bit 255, 32 bytes each; a null
/// [u] is the base point, whose u-coordinate is 9, which [_scalarMultBase]
/// takes. Returns 0 exactly when [out] is all zero.
///
/// The ladder runs 255 steps for every scalar and swaps with a mask, so no
/// branch or index depends on [k]. It zeroes every buffer it makes.
@pragma('vm:unsafe:no-bounds-checks')
int $scalarMult(Uint8List out, Uint8List k, Uint8List? u) {
  if (u == null) {
    return _scalarMultBase(out, k, false);
  }
  final x1 = Int64List(10);
  final x2 = Int64List(10);
  final z2 = Int64List(10);
  final x3 = Int64List(10);
  final z3 = Int64List(10);
  final t0 = Int64List(10);
  final t1 = Int64List(10);

  // In range: k and u are 32 bytes, as the callers of `_scalarMult` in
  // x25519.dart make them or `validateLength` checks the copies, read at
  // k[i >> 3] with i <= 254 and at u[0] to u[31]; x1 to t1 are the
  // `Int64List(10)`s made here, at indices below 10.
  int i, b, v, swap = 0;

  // x1 = x3 = the 255 low bits of u: each limb in [0, 2^26) or [0, 2^25),
  // within the bounds [_mul] takes. Limb i starts at bit p = ceil(25.5 * i):
  // it is the 4 bytes from byte p >> 3, shifted right by p & 7 and masked to
  // its width, as (p & 7) plus the width is at most 32. The last limb ends at
  // bit 254, in byte 31.
  v = (u[0] | u[1] << 8 | u[2] << 16 | u[3] << 24) & 0x3ffffff;
  x1[0] = v;
  x3[0] = v;
  v = ((u[3] | u[4] << 8 | u[5] << 16 | u[6] << 24) >> 2) & 0x1ffffff;
  x1[1] = v;
  x3[1] = v;
  v = ((u[6] | u[7] << 8 | u[8] << 16 | u[9] << 24) >> 3) & 0x3ffffff;
  x1[2] = v;
  x3[2] = v;
  v = ((u[9] | u[10] << 8 | u[11] << 16 | u[12] << 24) >> 5) & 0x1ffffff;
  x1[3] = v;
  x3[3] = v;
  v = ((u[12] | u[13] << 8 | u[14] << 16 | u[15] << 24) >> 6) & 0x3ffffff;
  x1[4] = v;
  x3[4] = v;
  v = (u[16] | u[17] << 8 | u[18] << 16 | u[19] << 24) & 0x1ffffff;
  x1[5] = v;
  x3[5] = v;
  v = ((u[19] | u[20] << 8 | u[21] << 16 | u[22] << 24) >> 1) & 0x3ffffff;
  x1[6] = v;
  x3[6] = v;
  v = ((u[22] | u[23] << 8 | u[24] << 16 | u[25] << 24) >> 3) & 0x1ffffff;
  x1[7] = v;
  x3[7] = v;
  v = ((u[25] | u[26] << 8 | u[27] << 16 | u[28] << 24) >> 4) & 0x3ffffff;
  x1[8] = v;
  x3[8] = v;
  v = ((u[28] | u[29] << 8 | u[30] << 16 | u[31] << 24) >> 6) & 0x1ffffff;
  x1[9] = v;
  x3[9] = v;
  x2[0] = 1;
  z3[0] = 1;

  for (i = 254; i >= 0; i--) {
    b = (k[i >> 3] >> (i & 7)) & 1;
    swap ^= b;
    // A = x2 + z2 into x2, B = x2 - z2 into t1, C = x3 + z3 into z2 and
    // D = x3 - z3 into t0, after the swap
    _swapAddSub(x2, z2, x3, z3, t0, t1, swap);
    swap = b;
    _mul(z3, t0, x2); // DA
    _mul(z2, z2, t1); // CB
    _sq(t0, t1); // BB
    _sq(t1, x2); // AA
    _addSub(x3, z2, z3, z2); // DA + CB, DA - CB
    _mul(x2, t1, t0); // x2 = AA * BB
    _sq(z2, z2); // (DA - CB)^2
    // E = AA - BB into t1, and BB + 121666 * E, which equals
    // AA + 121665 * E, into t0
    _sumE(t1, t0);
    _sq(x3, x3); // x3 = (DA + CB)^2
    _mul(z3, x1, z2); // z3 = x1 * (DA - CB)^2
    _mul(z2, t1, t0); // z2 = E * (AA + 121665 * E)
  }
  // k is clamped, so the last step's bit, bit 0, is 0: the ladder ends
  // unswapped. x2 / z2 = x2 * z2^(p - 2), with x3 and z3 as scratch
  _invert(z2, z2, t0, t1, x3, z3);
  _mul(x2, x2, z2);
  v = _toBytes(out, x2);

  _zero(x1);
  _zero(x2);
  _zero(z2);
  _zero(x3);
  _zero(z3);
  _zero(t0);
  _zero(t1);
  return v;
}

/// Zeroes the 10 limbs of [f].
@pragma('vm:prefer-inline')
@pragma('vm:unsafe:no-bounds-checks')
void _zero(Int64List f) {
  // In range: f is a field element, 10 limbs.
  f[0] = 0;
  f[1] = 0;
  f[2] = 0;
  f[3] = 0;
  f[4] = 0;
  f[5] = 0;
  f[6] = 0;
  f[7] = 0;
  f[8] = 0;
  f[9] = 0;
}

/// Writes [h], reduced to `[0, p)`, to the 32 bytes of [s]. [h] comes from
/// [_mul] or [_sq], or is a sum or difference of two such: the q below then
/// misses floor(h / p) by less than 1 / 2. Returns 0 exactly when [s] is
/// all zero.
@pragma('vm:unsafe:no-bounds-checks')
int _toBytes(Uint8List s, Int64List h) {
  // In range: s is a `Uint8List(32)` made by the callers of `_scalarMult`
  // in x25519.dart or of the Ed25519 functions, and h a field element.
  int h0 = h[0],
      h1 = h[1],
      h2 = h[2],
      h3 = h[3],
      h4 = h[4],
      h5 = h[5],
      h6 = h[6],
      h7 = h[7],
      h8 = h[8],
      h9 = h[9];

  // q = floor(h / p), which is -1, 0 or 1, as in ref10's fe_tobytes: -1
  // when h is negative, as a negative carry left in h1 or h5 can make it
  int q, w0, w1, w2, w3;
  q = (19 * h9 + 16777216) >> 25;
  q = (h0 + q) >> 26;
  q = (h1 + q) >> 25;
  q = (h2 + q) >> 26;
  q = (h3 + q) >> 25;
  q = (h4 + q) >> 26;
  q = (h5 + q) >> 25;
  q = (h6 + q) >> 26;
  q = (h7 + q) >> 25;
  q = (h8 + q) >> 26;
  q = (h9 + q) >> 25;

  // h - q * p is h + 19 * q - q * 2^255: drop the carry out of bit 255
  h0 += 19 * q;
  h1 += h0 >> 26;
  h0 &= 0x3ffffff;
  h2 += h1 >> 25;
  h1 &= 0x1ffffff;
  h3 += h2 >> 26;
  h2 &= 0x3ffffff;
  h4 += h3 >> 25;
  h3 &= 0x1ffffff;
  h5 += h4 >> 26;
  h4 &= 0x3ffffff;
  h6 += h5 >> 25;
  h5 &= 0x1ffffff;
  h7 += h6 >> 26;
  h6 &= 0x3ffffff;
  h8 += h7 >> 25;
  h7 &= 0x1ffffff;
  h9 += h8 >> 26;
  h8 &= 0x3ffffff;
  h9 &= 0x1ffffff;

  // Each limb is now in [0, 2^26) or [0, 2^25). The 255 bits as four 64-bit
  // words, little-endian: limb i is at bit ceil(25.5 * i), so h2 and h7
  // straddle two words, and a shift past bit 63 drops what the next word
  // takes.
  w0 = h0 | h1 << 26 | h2 << 51;
  w1 = h2 >> 13 | h3 << 13 | h4 << 38;
  w2 = h5 | h6 << 25 | h7 << 51;
  w3 = h7 >> 13 | h8 << 12 | h9 << 38;
  s[0] = w0;
  s[1] = w0 >>> 8;
  s[2] = w0 >>> 16;
  s[3] = w0 >>> 24;
  s[4] = w0 >>> 32;
  s[5] = w0 >>> 40;
  s[6] = w0 >>> 48;
  s[7] = w0 >>> 56;
  s[8] = w1;
  s[9] = w1 >>> 8;
  s[10] = w1 >>> 16;
  s[11] = w1 >>> 24;
  s[12] = w1 >>> 32;
  s[13] = w1 >>> 40;
  s[14] = w1 >>> 48;
  s[15] = w1 >>> 56;
  s[16] = w2;
  s[17] = w2 >>> 8;
  s[18] = w2 >>> 16;
  s[19] = w2 >>> 24;
  s[20] = w2 >>> 32;
  s[21] = w2 >>> 40;
  s[22] = w2 >>> 48;
  s[23] = w2 >>> 56;
  s[24] = w3;
  s[25] = w3 >>> 8;
  s[26] = w3 >>> 16;
  s[27] = w3 >>> 24;
  s[28] = w3 >>> 32;
  s[29] = w3 >>> 40;
  s[30] = w3 >>> 48;
  s[31] = w3 >>> 56;
  return w0 | w1 | w2 | w3;
}

/// Swaps (x2, z2) with (x3, z3) if [b] is 1 and keeps them if it is 0,
/// without a branch on [b], then writes x2 + z2 to [x2], x2 - z2 to [t1],
/// x3 + z3 to [z2] and x3 - z3 to [t0], limb by limb, with no carry. All in
/// one pass: [x3] and [z3] keep their values, which the step then replaces.
@pragma('vm:prefer-inline')
@pragma('vm:unsafe:no-bounds-checks')
void _swapAddSub(Int64List x2, Int64List z2, Int64List x3, Int64List z3,
    Int64List t0, Int64List t1, int b) {
  // In range: all six are field elements, 10 limbs each.
  final int m = -b;
  int a2, c2, a3, c3, x, y;
  a2 = x2[0];
  c2 = z2[0];
  a3 = x3[0];
  c3 = z3[0];
  x = m & (a2 ^ a3);
  y = m & (c2 ^ c3);
  a2 ^= x;
  a3 ^= x;
  c2 ^= y;
  c3 ^= y;
  x2[0] = a2 + c2;
  t1[0] = a2 - c2;
  z2[0] = a3 + c3;
  t0[0] = a3 - c3;
  a2 = x2[1];
  c2 = z2[1];
  a3 = x3[1];
  c3 = z3[1];
  x = m & (a2 ^ a3);
  y = m & (c2 ^ c3);
  a2 ^= x;
  a3 ^= x;
  c2 ^= y;
  c3 ^= y;
  x2[1] = a2 + c2;
  t1[1] = a2 - c2;
  z2[1] = a3 + c3;
  t0[1] = a3 - c3;
  a2 = x2[2];
  c2 = z2[2];
  a3 = x3[2];
  c3 = z3[2];
  x = m & (a2 ^ a3);
  y = m & (c2 ^ c3);
  a2 ^= x;
  a3 ^= x;
  c2 ^= y;
  c3 ^= y;
  x2[2] = a2 + c2;
  t1[2] = a2 - c2;
  z2[2] = a3 + c3;
  t0[2] = a3 - c3;
  a2 = x2[3];
  c2 = z2[3];
  a3 = x3[3];
  c3 = z3[3];
  x = m & (a2 ^ a3);
  y = m & (c2 ^ c3);
  a2 ^= x;
  a3 ^= x;
  c2 ^= y;
  c3 ^= y;
  x2[3] = a2 + c2;
  t1[3] = a2 - c2;
  z2[3] = a3 + c3;
  t0[3] = a3 - c3;
  a2 = x2[4];
  c2 = z2[4];
  a3 = x3[4];
  c3 = z3[4];
  x = m & (a2 ^ a3);
  y = m & (c2 ^ c3);
  a2 ^= x;
  a3 ^= x;
  c2 ^= y;
  c3 ^= y;
  x2[4] = a2 + c2;
  t1[4] = a2 - c2;
  z2[4] = a3 + c3;
  t0[4] = a3 - c3;
  a2 = x2[5];
  c2 = z2[5];
  a3 = x3[5];
  c3 = z3[5];
  x = m & (a2 ^ a3);
  y = m & (c2 ^ c3);
  a2 ^= x;
  a3 ^= x;
  c2 ^= y;
  c3 ^= y;
  x2[5] = a2 + c2;
  t1[5] = a2 - c2;
  z2[5] = a3 + c3;
  t0[5] = a3 - c3;
  a2 = x2[6];
  c2 = z2[6];
  a3 = x3[6];
  c3 = z3[6];
  x = m & (a2 ^ a3);
  y = m & (c2 ^ c3);
  a2 ^= x;
  a3 ^= x;
  c2 ^= y;
  c3 ^= y;
  x2[6] = a2 + c2;
  t1[6] = a2 - c2;
  z2[6] = a3 + c3;
  t0[6] = a3 - c3;
  a2 = x2[7];
  c2 = z2[7];
  a3 = x3[7];
  c3 = z3[7];
  x = m & (a2 ^ a3);
  y = m & (c2 ^ c3);
  a2 ^= x;
  a3 ^= x;
  c2 ^= y;
  c3 ^= y;
  x2[7] = a2 + c2;
  t1[7] = a2 - c2;
  z2[7] = a3 + c3;
  t0[7] = a3 - c3;
  a2 = x2[8];
  c2 = z2[8];
  a3 = x3[8];
  c3 = z3[8];
  x = m & (a2 ^ a3);
  y = m & (c2 ^ c3);
  a2 ^= x;
  a3 ^= x;
  c2 ^= y;
  c3 ^= y;
  x2[8] = a2 + c2;
  t1[8] = a2 - c2;
  z2[8] = a3 + c3;
  t0[8] = a3 - c3;
  a2 = x2[9];
  c2 = z2[9];
  a3 = x3[9];
  c3 = z3[9];
  x = m & (a2 ^ a3);
  y = m & (c2 ^ c3);
  a2 ^= x;
  a3 ^= x;
  c2 ^= y;
  c3 ^= y;
  x2[9] = a2 + c2;
  t1[9] = a2 - c2;
  z2[9] = a3 + c3;
  t0[9] = a3 - c3;
}

/// s = f + g and d = f - g, limb by limb, with no carry, in one pass. [s]
/// or [d] may be [f] or [g].
@pragma('vm:prefer-inline')
@pragma('vm:unsafe:no-bounds-checks')
void _addSub(Int64List s, Int64List d, Int64List f, Int64List g) {
  // In range: s, d, f and g are field elements, 10 limbs each.
  int x, y;
  x = f[0];
  y = g[0];
  s[0] = x + y;
  d[0] = x - y;
  x = f[1];
  y = g[1];
  s[1] = x + y;
  d[1] = x - y;
  x = f[2];
  y = g[2];
  s[2] = x + y;
  d[2] = x - y;
  x = f[3];
  y = g[3];
  s[3] = x + y;
  d[3] = x - y;
  x = f[4];
  y = g[4];
  s[4] = x + y;
  d[4] = x - y;
  x = f[5];
  y = g[5];
  s[5] = x + y;
  d[5] = x - y;
  x = f[6];
  y = g[6];
  s[6] = x + y;
  d[6] = x - y;
  x = f[7];
  y = g[7];
  s[7] = x + y;
  d[7] = x - y;
  x = f[8];
  y = g[8];
  s[8] = x + y;
  d[8] = x - y;
  x = f[9];
  y = g[9];
  s[9] = x + y;
  d[9] = x - y;
}

/// out = z^(p - 2) = 1 / z, by the addition chain of ref10: [_pow250], then
/// 5 squares and a multiply, 254 squares and 11 multiplies in all. [out] may
/// be [z]; the scratch [t0] to [t3] may not.
void _invert(Int64List out, Int64List z, Int64List t0, Int64List t1,
    Int64List t2, Int64List t3) {
  _pow250(t1, t0, z, t2, t3);
  for (int i = 0; i < 5; i++) {
    _sq(t1, t1);
  }
  _mul(out, t1, t0); // z^(2^255 - 21)
}

/// t1 = z^(2^250 - 1) and t0 = z^11, the start of ref10's chains for
/// 1 / z and z^((p - 5) / 8), with the scratch [t2] and [t3]. [z] is not
/// changed.
void _pow250(
    Int64List t1, Int64List t0, Int64List z, Int64List t2, Int64List t3) {
  int i;
  _sq(t0, z); // z^2
  _sq(t1, t0);
  _sq(t1, t1); // z^8
  _mul(t1, z, t1); // z^9
  _mul(t0, t0, t1); // z^11
  _sq(t2, t0); // z^22
  _mul(t1, t1, t2); // z^(2^5 - 1)
  _sq(t2, t1);
  for (i = 1; i < 5; i++) {
    _sq(t2, t2);
  }
  _mul(t1, t2, t1); // z^(2^10 - 1)
  _sq(t2, t1);
  for (i = 1; i < 10; i++) {
    _sq(t2, t2);
  }
  _mul(t2, t2, t1); // z^(2^20 - 1)
  _sq(t3, t2);
  for (i = 1; i < 20; i++) {
    _sq(t3, t3);
  }
  _mul(t2, t3, t2); // z^(2^40 - 1)
  for (i = 0; i < 10; i++) {
    _sq(t2, t2);
  }
  _mul(t1, t2, t1); // z^(2^50 - 1)
  _sq(t2, t1);
  for (i = 1; i < 50; i++) {
    _sq(t2, t2);
  }
  _mul(t2, t2, t1); // z^(2^100 - 1)
  _sq(t3, t2);
  for (i = 1; i < 100; i++) {
    _sq(t3, t3);
  }
  _mul(t2, t3, t2); // z^(2^200 - 1)
  for (i = 0; i < 50; i++) {
    _sq(t2, t2);
  }
  _mul(t1, t2, t1); // z^(2^250 - 1)
}

/// e = f - g into [f], limb by limb, then g + 121666 * e, carried, into
/// [g]. [f] and [g] come from [_sq], so each e is a difference of two
/// carried elements and each sum stays below 2^45. The even limbs of [g] end
/// in [0, 2^26), and the odd ones in [0, 2^25) plus the last carry into
/// them, below 2^17 in magnitude.
@pragma('vm:unsafe:no-bounds-checks')
void _sumE(Int64List f, Int64List g) {
  // In range: f and g are field elements, 10 limbs each.
  int e, x;
  x = g[0];
  e = f[0] - x;
  f[0] = e;
  int h0 = x + e * 121666;
  x = g[1];
  e = f[1] - x;
  f[1] = e;
  int h1 = x + e * 121666;
  x = g[2];
  e = f[2] - x;
  f[2] = e;
  int h2 = x + e * 121666;
  x = g[3];
  e = f[3] - x;
  f[3] = e;
  int h3 = x + e * 121666;
  x = g[4];
  e = f[4] - x;
  f[4] = e;
  int h4 = x + e * 121666;
  x = g[5];
  e = f[5] - x;
  f[5] = e;
  int h5 = x + e * 121666;
  x = g[6];
  e = f[6] - x;
  f[6] = e;
  int h6 = x + e * 121666;
  x = g[7];
  e = f[7] - x;
  f[7] = e;
  int h7 = x + e * 121666;
  x = g[8];
  e = f[8] - x;
  f[8] = e;
  int h8 = x + e * 121666;
  x = g[9];
  e = f[9] - x;
  f[9] = e;
  int h9 = x + e * 121666;
  int c;
  c = h9 >> 25;
  h0 += c * 19;
  h9 &= 0x1ffffff;
  c = h1 >> 25;
  h2 += c;
  h1 &= 0x1ffffff;
  c = h3 >> 25;
  h4 += c;
  h3 &= 0x1ffffff;
  c = h5 >> 25;
  h6 += c;
  h5 &= 0x1ffffff;
  c = h7 >> 25;
  h8 += c;
  h7 &= 0x1ffffff;
  c = h0 >> 26;
  h1 += c;
  h0 &= 0x3ffffff;
  c = h2 >> 26;
  h3 += c;
  h2 &= 0x3ffffff;
  c = h4 >> 26;
  h5 += c;
  h4 &= 0x3ffffff;
  c = h6 >> 26;
  h7 += c;
  h6 &= 0x3ffffff;
  c = h8 >> 26;
  h9 += c;
  h8 &= 0x3ffffff;
  g[0] = h0;
  g[1] = h1;
  g[2] = h2;
  g[3] = h3;
  g[4] = h4;
  g[5] = h5;
  g[6] = h6;
  g[7] = h7;
  g[8] = h8;
  g[9] = h9;
}

/// h = f * g, carried: each limb in [0, 2^26) (even) or [0, 2^25) (odd), but
/// h1 and h5 also hold the last carry into them. In the ladder, every limb
/// of [f] and [g] is below 1.01 times 2^27 (even) or 2^26 (odd) in
/// magnitude, as a sum or difference of two carried elements is, so each
/// sum of products stays below 2^61, and that carry below 2^10. The comb's
/// sums of up to 4 elements keep them below 2^61.6. [h] may be [f] or [g].
@pragma('vm:unsafe:no-bounds-checks')
void _mul(Int64List h, Int64List f, Int64List g) {
  // In range: h, f and g are field elements, 10 limbs each.
  final int f0 = f[0],
      f1 = f[1],
      f2 = f[2],
      f3 = f[3],
      f4 = f[4],
      f5 = f[5],
      f6 = f[6],
      f7 = f[7],
      f8 = f[8],
      f9 = f[9];
  final int g0 = g[0],
      g1 = g[1],
      g2 = g[2],
      g3 = g[3],
      g4 = g[4],
      g5 = g[5],
      g6 = g[6],
      g7 = g[7],
      g8 = g[8],
      g9 = g[9];
  final int f1x2 = 2 * f1,
      f3x2 = 2 * f3,
      f5x2 = 2 * f5,
      f7x2 = 2 * f7,
      f9x2 = 2 * f9,
      g1x19 = 19 * g1,
      g2x19 = 19 * g2,
      g3x19 = 19 * g3,
      g4x19 = 19 * g4,
      g5x19 = 19 * g5,
      g6x19 = 19 * g6,
      g7x19 = 19 * g7,
      g8x19 = 19 * g8,
      g9x19 = 19 * g9;
  int h0 = f0 * g0 +
      f1x2 * g9x19 +
      f2 * g8x19 +
      f3x2 * g7x19 +
      f4 * g6x19 +
      f5x2 * g5x19 +
      f6 * g4x19 +
      f7x2 * g3x19 +
      f8 * g2x19 +
      f9x2 * g1x19;
  int h1 = f0 * g1 +
      f1 * g0 +
      f2 * g9x19 +
      f3 * g8x19 +
      f4 * g7x19 +
      f5 * g6x19 +
      f6 * g5x19 +
      f7 * g4x19 +
      f8 * g3x19 +
      f9 * g2x19;
  int h2 = f0 * g2 +
      f1x2 * g1 +
      f2 * g0 +
      f3x2 * g9x19 +
      f4 * g8x19 +
      f5x2 * g7x19 +
      f6 * g6x19 +
      f7x2 * g5x19 +
      f8 * g4x19 +
      f9x2 * g3x19;
  int h3 = f0 * g3 +
      f1 * g2 +
      f2 * g1 +
      f3 * g0 +
      f4 * g9x19 +
      f5 * g8x19 +
      f6 * g7x19 +
      f7 * g6x19 +
      f8 * g5x19 +
      f9 * g4x19;
  int h4 = f0 * g4 +
      f1x2 * g3 +
      f2 * g2 +
      f3x2 * g1 +
      f4 * g0 +
      f5x2 * g9x19 +
      f6 * g8x19 +
      f7x2 * g7x19 +
      f8 * g6x19 +
      f9x2 * g5x19;
  int h5 = f0 * g5 +
      f1 * g4 +
      f2 * g3 +
      f3 * g2 +
      f4 * g1 +
      f5 * g0 +
      f6 * g9x19 +
      f7 * g8x19 +
      f8 * g7x19 +
      f9 * g6x19;
  int h6 = f0 * g6 +
      f1x2 * g5 +
      f2 * g4 +
      f3x2 * g3 +
      f4 * g2 +
      f5x2 * g1 +
      f6 * g0 +
      f7x2 * g9x19 +
      f8 * g8x19 +
      f9x2 * g7x19;
  int h7 = f0 * g7 +
      f1 * g6 +
      f2 * g5 +
      f3 * g4 +
      f4 * g3 +
      f5 * g2 +
      f6 * g1 +
      f7 * g0 +
      f8 * g9x19 +
      f9 * g8x19;
  int h8 = f0 * g8 +
      f1x2 * g7 +
      f2 * g6 +
      f3x2 * g5 +
      f4 * g4 +
      f5x2 * g3 +
      f6 * g2 +
      f7x2 * g1 +
      f8 * g0 +
      f9x2 * g9x19;
  int h9 = f0 * g9 +
      f1 * g8 +
      f2 * g7 +
      f3 * g6 +
      f4 * g5 +
      f5 * g4 +
      f6 * g3 +
      f7 * g2 +
      f8 * g1 +
      f9 * g0;
  h1 += h0 >> 26;
  h0 &= 0x3ffffff;
  h5 += h4 >> 26;
  h4 &= 0x3ffffff;
  h2 += h1 >> 25;
  h1 &= 0x1ffffff;
  h6 += h5 >> 25;
  h5 &= 0x1ffffff;
  h3 += h2 >> 26;
  h2 &= 0x3ffffff;
  h7 += h6 >> 26;
  h6 &= 0x3ffffff;
  h4 += h3 >> 25;
  h3 &= 0x1ffffff;
  h8 += h7 >> 25;
  h7 &= 0x1ffffff;
  h5 += h4 >> 26;
  h4 &= 0x3ffffff;
  h9 += h8 >> 26;
  h8 &= 0x3ffffff;
  h0 += (h9 >> 25) * 19;
  h9 &= 0x1ffffff;
  h1 += h0 >> 26;
  h0 &= 0x3ffffff;
  h[0] = h0;
  h[1] = h1;
  h[2] = h2;
  h[3] = h3;
  h[4] = h4;
  h[5] = h5;
  h[6] = h6;
  h[7] = h7;
  h[8] = h8;
  h[9] = h9;
}

/// h = f * f, as [_mul] does it, with each cross product computed once.
@pragma('vm:unsafe:no-bounds-checks')
void _sq(Int64List h, Int64List f) {
  // In range: h and f are field elements, 10 limbs each.
  final int f0 = f[0],
      f1 = f[1],
      f2 = f[2],
      f3 = f[3],
      f4 = f[4],
      f5 = f[5],
      f6 = f[6],
      f7 = f[7],
      f8 = f[8],
      f9 = f[9];
  final int f0x2 = 2 * f0,
      f1x2 = 2 * f1,
      f2x2 = 2 * f2,
      f3x2 = 2 * f3,
      f4x2 = 2 * f4,
      f5x2 = 2 * f5,
      f5x38 = 38 * f5,
      f6x19 = 19 * f6,
      f6x2 = 2 * f6,
      f7x19 = 19 * f7,
      f7x2 = 2 * f7,
      f7x38 = 38 * f7,
      f8x19 = 19 * f8,
      f8x2 = 2 * f8,
      f9x19 = 19 * f9,
      f9x38 = 38 * f9;
  int h0 = f0 * f0 +
      f1x2 * f9x38 +
      f2x2 * f8x19 +
      f3x2 * f7x38 +
      f4x2 * f6x19 +
      f5 * f5x38;
  int h1 =
      f0x2 * f1 + f2x2 * f9x19 + f3x2 * f8x19 + f4x2 * f7x19 + f5x2 * f6x19;
  int h2 = f0x2 * f2 +
      f1 * f1x2 +
      f3x2 * f9x38 +
      f4x2 * f8x19 +
      f5x2 * f7x38 +
      f6 * f6x19;
  int h3 = f0x2 * f3 + f1x2 * f2 + f4x2 * f9x19 + f5x2 * f8x19 + f6x2 * f7x19;
  int h4 = f0x2 * f4 +
      f1x2 * f3x2 +
      f2 * f2 +
      f5x2 * f9x38 +
      f6x2 * f8x19 +
      f7 * f7x38;
  int h5 = f0x2 * f5 + f1x2 * f4 + f2x2 * f3 + f6x2 * f9x19 + f7x2 * f8x19;
  int h6 = f0x2 * f6 +
      f1x2 * f5x2 +
      f2x2 * f4 +
      f3 * f3x2 +
      f7x2 * f9x38 +
      f8 * f8x19;
  int h7 = f0x2 * f7 + f1x2 * f6 + f2x2 * f5 + f3x2 * f4 + f8x2 * f9x19;
  int h8 =
      f0x2 * f8 + f1x2 * f7x2 + f2x2 * f6 + f3x2 * f5x2 + f4 * f4 + f9 * f9x38;
  int h9 = f0x2 * f9 + f1x2 * f8 + f2x2 * f7 + f3x2 * f6 + f4x2 * f5;
  h1 += h0 >> 26;
  h0 &= 0x3ffffff;
  h5 += h4 >> 26;
  h4 &= 0x3ffffff;
  h2 += h1 >> 25;
  h1 &= 0x1ffffff;
  h6 += h5 >> 25;
  h5 &= 0x1ffffff;
  h3 += h2 >> 26;
  h2 &= 0x3ffffff;
  h7 += h6 >> 26;
  h6 &= 0x3ffffff;
  h4 += h3 >> 25;
  h3 &= 0x1ffffff;
  h8 += h7 >> 25;
  h7 &= 0x1ffffff;
  h5 += h4 >> 26;
  h4 &= 0x3ffffff;
  h9 += h8 >> 26;
  h8 &= 0x3ffffff;
  h0 += (h9 >> 25) * 19;
  h9 &= 0x1ffffff;
  h1 += h0 >> 26;
  h0 &= 0x3ffffff;
  h[0] = h0;
  h[1] = h1;
  h[2] = h2;
  h[3] = h3;
  h[4] = h4;
  h[5] = h5;
  h[6] = h6;
  h[7] = h7;
  h[8] = h8;
  h[9] = h9;
}

/// The table of [_comb], made on first use: entry j of row i is
/// (j + 1) * 256^i * B, for j < 8 and i < 32, as y + x, y - x and
/// 2 * d * x * y of its affine (x, y), 10 limbs each.
final Int64List _base = _baseTable();

/// Writes X25519(k, 9) to the 32 bytes of [out], and returns 0 exactly when
/// [out] is all zero. [k] is a clamped scalar of 32 bytes. It zeroes every
/// buffer it makes. With [ed], it writes instead the encoding of k * B of
/// RFC 8032, section 5.1.2, for the first 32 bytes of [k] as any number
/// below 2^255, for Ed25519.
///
/// The point whose u-coordinate is 9 is B of RFC 8032 on the twisted
/// Edwards curve -x^2 + y^2 = 1 + d * x^2 * y^2, and u = (1 + y) / (1 - y),
/// so X25519(k, 9) is that u of k * B, which [_comb] makes.
int _scalarMultBase(Uint8List out, Uint8List k, bool ed) {
  final e = Int8List(64);
  final x = Int64List(10);
  final y = Int64List(10);
  final z = Int64List(10);
  final t = Int64List(10);
  final tp = Int64List(10);
  final tm = Int64List(10);
  final td = Int64List(10);
  final a = Int64List(10);
  final b = Int64List(10);
  final c = Int64List(10);
  final d = Int64List(10);
  int v;
  _comb(k, e, x, y, z, t, tp, tm, td, a, b, c, d);

  if (ed) {
    // y = Y / Z, with the low bit of x = X / Z as bit 255
    _invert(a, z, b, c, d, tp);
    _encode(out, x, y, a);
    v = 0;
  } else {
    // u = (1 + y) / (1 - y) = (z + y) / (z - y). z - y is not 0: k * B is
    // the neutral point only if B's order L divides k, and a clamped k, a
    // multiple of 8, would then be at least 8 * L, above 2^255
    _addSub(a, b, z, y);
    _invert(b, b, c, d, tp, tm);
    _mul(a, a, b);
    v = _toBytes(out, a);
  }

  _zero(x);
  _zero(y);
  _zero(z);
  _zero(t);
  _zero(tp);
  _zero(tm);
  _zero(td);
  _zero(a);
  _zero(b);
  _zero(c);
  _zero(d);
  return v;
}

/// Writes k * B to [x], [y] and [z], projective, for the first 32 bytes of
/// [k] as a number below 2^255, and zeroes its 64 digits [e]; the others are
/// scratch, which the caller zeroes.
///
/// This is ref10's fixed-base multiply. With k as 64 signed digits of 4
/// bits, k * B takes 64 additions of table points and 4 doublings, against
/// the ladder's 255 steps. The row each addition reads follows from the
/// digit's position, and the entry is picked from all 8 with masks, so no
/// branch or index depends on [k].
@pragma('vm:unsafe:no-bounds-checks')
void _comb(
    Uint8List k,
    Int8List e,
    Int64List x,
    Int64List y,
    Int64List z,
    Int64List t,
    Int64List tp,
    Int64List tm,
    Int64List td,
    Int64List a,
    Int64List b,
    Int64List c,
    Int64List d) {
  final table = _base;

  // In range: k has at least 32 bytes, and only k[0] to k[31] are read: 32,
  // as the callers of `_scalarMult` in x25519.dart make it or
  // `validateLength` checks the copy, or the 64 bytes of a SHA-512 digest
  // that the Ed25519 functions make. e is 64 digits, read below 64, and the
  // rest are field elements.
  int i, v, carry = 0;

  // e[i] = bits 4i to 4i + 3 of k, then carried up so that e[0] to e[62]
  // are in [-8, 8): as bit 255 of k is 0, e[63] ends at most 8
  for (i = 0; i < 32; i++) {
    v = k[i];
    e[2 * i] = v & 15;
    e[2 * i + 1] = v >> 4;
  }
  for (i = 0; i < 63; i++) {
    v = e[i] + carry;
    carry = (v + 8) >> 4;
    e[i] = v - (carry << 4);
  }
  e[63] += carry;

  // (x, y, z, t) = the sum of e[i] * 16^(i - 1) * B over odd i, from the
  // neutral point (0, 1, 1, 0); then 16 times that, plus e[i] * 16^i * B
  // over even i
  _zero(x);
  _zero(y);
  _zero(z);
  _zero(t);
  y[0] = 1;
  z[0] = 1;
  for (i = 1; i < 64; i += 2) {
    _select(tp, tm, td, table, i >> 1, e[i]);
    _madd(x, y, z, t, tp, tm, td, a, b, c, d);
  }

  for (i = 0; i < 4; i++) {
    _dbl(x, y, z, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
  }
  _mul(t, a, b);
  for (i = 0; i < 64; i += 2) {
    _select(tp, tm, td, table, i >> 1, e[i]);
    _madd(x, y, z, t, tp, tm, td, a, b, c, d);
  }
  for (i = 0; i < 64; i++) {
    e[i] = 0;
  }
}

/// Writes e * 256^pos * B to [tp], [tm] and [td], from row [pos] of
/// [table]: entry |e| - 1, negated if e is negative, or the neutral point
/// (1, 1, 0) if e is 0. Each limb is the OR of all 8 entries' limbs under
/// masks, so no branch or index depends on [e], which is in [-8, 8].
@pragma('vm:unsafe:no-bounds-checks')
void _select(
    Int64List tp, Int64List tm, Int64List td, Int64List table, int pos, int e) {
  // In range: table is the 7680 limbs of [_base], read from pos * 240,
  // with pos < 32, to 239 further on.
  final int neg = e >> 63;
  final int a = (e ^ neg) - neg;
  final int m0 = (a - 1) >> 63;
  final int m1 = ((a ^ 1) - 1) >> 63;
  final int m2 = ((a ^ 2) - 1) >> 63;
  final int m3 = ((a ^ 3) - 1) >> 63;
  final int m4 = ((a ^ 4) - 1) >> 63;
  final int m5 = ((a ^ 5) - 1) >> 63;
  final int m6 = ((a ^ 6) - 1) >> 63;
  final int m7 = ((a ^ 7) - 1) >> 63;
  final int m8 = ((a ^ 8) - 1) >> 63;
  final int o = pos * 240;
  int i, j, p, q, x;
  for (i = 0; i < 10; i++) {
    j = o + i;
    tp[i] = m1 & table[j] |
        m2 & table[j + 30] |
        m3 & table[j + 60] |
        m4 & table[j + 90] |
        m5 & table[j + 120] |
        m6 & table[j + 150] |
        m7 & table[j + 180] |
        m8 & table[j + 210];
    j += 10;
    tm[i] = m1 & table[j] |
        m2 & table[j + 30] |
        m3 & table[j + 60] |
        m4 & table[j + 90] |
        m5 & table[j + 120] |
        m6 & table[j + 150] |
        m7 & table[j + 180] |
        m8 & table[j + 210];
    j += 10;
    td[i] = m1 & table[j] |
        m2 & table[j + 30] |
        m3 & table[j + 60] |
        m4 & table[j + 90] |
        m5 & table[j + 120] |
        m6 & table[j + 150] |
        m7 & table[j + 180] |
        m8 & table[j + 210];
  }
  tp[0] |= m0 & 1;
  tm[0] |= m0 & 1;
  // -(x, y) = (-x, y): swap y + x with y - x, and negate 2 * d * x * y
  for (i = 0; i < 10; i++) {
    p = tp[i];
    q = tm[i];
    x = neg & (p ^ q);
    tp[i] = p ^ x;
    tm[i] = q ^ x;
    p = td[i];
    td[i] = p ^ (neg & (p ^ -p));
  }
}

/// (x, y, z, t) += the table point (tp, tm, td), with [a] to [d] as
/// scratch: ref10's ge_madd, then ge_p1p1_to_p3.
void _madd(
    Int64List x,
    Int64List y,
    Int64List z,
    Int64List t,
    Int64List tp,
    Int64List tm,
    Int64List td,
    Int64List a,
    Int64List b,
    Int64List c,
    Int64List d) {
  _maddP1(x, y, z, t, tp, tm, td, a, b, c, d);
  _mul(x, a, d);
  _mul(y, b, c);
  _mul(z, c, d);
  _mul(t, a, b);
}

/// (x, y, z, t) + the table point (tp, tm, td) into [a] to [d], as ref10's
/// ge_madd does, for the caller to multiply out: x = a * d, y = b * c,
/// z = c * d and t = a * b. A point (y + x, y - x, 2 * d * t) whose z is not
/// 1 adds the same way after [z] is multiplied by its z: ref10's ge_add.
@pragma('vm:prefer-inline')
@pragma('vm:unsafe:no-bounds-checks')
void _maddP1(
    Int64List x,
    Int64List y,
    Int64List z,
    Int64List t,
    Int64List tp,
    Int64List tm,
    Int64List td,
    Int64List a,
    Int64List b,
    Int64List c,
    Int64List d) {
  // In range: all eleven are field elements, 10 limbs each.
  int p, q, z2, s;
  _addSub(a, b, y, x);
  _mul(a, a, tp);
  _mul(b, b, tm);
  _mul(c, td, t);
  p = a[0];
  q = b[0];
  z2 = z[0] << 1;
  s = c[0];
  a[0] = p - q;
  b[0] = p + q;
  c[0] = z2 + s;
  d[0] = z2 - s;
  p = a[1];
  q = b[1];
  z2 = z[1] << 1;
  s = c[1];
  a[1] = p - q;
  b[1] = p + q;
  c[1] = z2 + s;
  d[1] = z2 - s;
  p = a[2];
  q = b[2];
  z2 = z[2] << 1;
  s = c[2];
  a[2] = p - q;
  b[2] = p + q;
  c[2] = z2 + s;
  d[2] = z2 - s;
  p = a[3];
  q = b[3];
  z2 = z[3] << 1;
  s = c[3];
  a[3] = p - q;
  b[3] = p + q;
  c[3] = z2 + s;
  d[3] = z2 - s;
  p = a[4];
  q = b[4];
  z2 = z[4] << 1;
  s = c[4];
  a[4] = p - q;
  b[4] = p + q;
  c[4] = z2 + s;
  d[4] = z2 - s;
  p = a[5];
  q = b[5];
  z2 = z[5] << 1;
  s = c[5];
  a[5] = p - q;
  b[5] = p + q;
  c[5] = z2 + s;
  d[5] = z2 - s;
  p = a[6];
  q = b[6];
  z2 = z[6] << 1;
  s = c[6];
  a[6] = p - q;
  b[6] = p + q;
  c[6] = z2 + s;
  d[6] = z2 - s;
  p = a[7];
  q = b[7];
  z2 = z[7] << 1;
  s = c[7];
  a[7] = p - q;
  b[7] = p + q;
  c[7] = z2 + s;
  d[7] = z2 - s;
  p = a[8];
  q = b[8];
  z2 = z[8] << 1;
  s = c[8];
  a[8] = p - q;
  b[8] = p + q;
  c[8] = z2 + s;
  d[8] = z2 - s;
  p = a[9];
  q = b[9];
  z2 = z[9] << 1;
  s = c[9];
  a[9] = p - q;
  b[9] = p + q;
  c[9] = z2 + s;
  d[9] = z2 - s;
}

/// 2 * (x, y, z) into [a] to [d], as ref10's ge_p2_dbl does, for the
/// caller to multiply out: x = a * d, y = b * c, z = c * d and t = a * b.
@pragma('vm:unsafe:no-bounds-checks')
void _dbl(Int64List x, Int64List y, Int64List z, Int64List a, Int64List b,
    Int64List c, Int64List d) {
  // In range: all seven are field elements, 10 limbs each.
  int xx, yy, ny, nz;
  b[0] = x[0] + y[0];
  b[1] = x[1] + y[1];
  b[2] = x[2] + y[2];
  b[3] = x[3] + y[3];
  b[4] = x[4] + y[4];
  b[5] = x[5] + y[5];
  b[6] = x[6] + y[6];
  b[7] = x[7] + y[7];
  b[8] = x[8] + y[8];
  b[9] = x[9] + y[9];
  _sq(a, x);
  _sq(c, y);
  _sq(d, z);
  _sq(b, b);
  xx = a[0];
  yy = c[0];
  ny = yy + xx;
  nz = yy - xx;
  a[0] = b[0] - ny;
  b[0] = ny;
  c[0] = nz;
  d[0] = (d[0] << 1) - nz;
  xx = a[1];
  yy = c[1];
  ny = yy + xx;
  nz = yy - xx;
  a[1] = b[1] - ny;
  b[1] = ny;
  c[1] = nz;
  d[1] = (d[1] << 1) - nz;
  xx = a[2];
  yy = c[2];
  ny = yy + xx;
  nz = yy - xx;
  a[2] = b[2] - ny;
  b[2] = ny;
  c[2] = nz;
  d[2] = (d[2] << 1) - nz;
  xx = a[3];
  yy = c[3];
  ny = yy + xx;
  nz = yy - xx;
  a[3] = b[3] - ny;
  b[3] = ny;
  c[3] = nz;
  d[3] = (d[3] << 1) - nz;
  xx = a[4];
  yy = c[4];
  ny = yy + xx;
  nz = yy - xx;
  a[4] = b[4] - ny;
  b[4] = ny;
  c[4] = nz;
  d[4] = (d[4] << 1) - nz;
  xx = a[5];
  yy = c[5];
  ny = yy + xx;
  nz = yy - xx;
  a[5] = b[5] - ny;
  b[5] = ny;
  c[5] = nz;
  d[5] = (d[5] << 1) - nz;
  xx = a[6];
  yy = c[6];
  ny = yy + xx;
  nz = yy - xx;
  a[6] = b[6] - ny;
  b[6] = ny;
  c[6] = nz;
  d[6] = (d[6] << 1) - nz;
  xx = a[7];
  yy = c[7];
  ny = yy + xx;
  nz = yy - xx;
  a[7] = b[7] - ny;
  b[7] = ny;
  c[7] = nz;
  d[7] = (d[7] << 1) - nz;
  xx = a[8];
  yy = c[8];
  ny = yy + xx;
  nz = yy - xx;
  a[8] = b[8] - ny;
  b[8] = ny;
  c[8] = nz;
  d[8] = (d[8] << 1) - nz;
  xx = a[9];
  yy = c[9];
  ny = yy + xx;
  nz = yy - xx;
  a[9] = b[9] - ny;
  b[9] = ny;
  c[9] = nz;
  d[9] = (d[9] << 1) - nz;
}

/// Makes [_base]. Each row makes 2P to 8P of its point P by additions, and
/// the next row's point, 256P, by 5 doublings of 8P, all projective, with
/// the X, Y and Z of each entry kept in its place in the table. One
/// inversion in [_affine] then takes all 256 to affine.
Int64List _baseTable() {
  final table = Int64List(7680);
  final x = Int64List.fromList(_bx);
  final y = Int64List.fromList(_by);
  final d2 = Int64List.fromList(_d2);
  final z = Int64List(10);
  final t = Int64List(10);
  final rz = Int64List(10);
  final tp = Int64List(10);
  final tm = Int64List(10);
  final td = Int64List(10);
  final a = Int64List(10);
  final b = Int64List(10);
  final c = Int64List(10);
  final d = Int64List(10);
  int i;
  z[0] = 1;
  _mul(t, x, y);
  for (i = 0; i < 7680; i += 240) {
    // P is (x, y, z, t), and R runs from P to 8P in x, y, rz and t: only P's
    // z is read after tp, tm and td. [_madd] adds a point with z = 1, so R's
    // z is multiplied by P's first: with D = 2 * Z1 * Z2, it is the addition
    // of RFC 8032, section 5.1.4
    _addSub(tp, tm, y, x);
    _mul(td, t, d2);
    _copy(table, i, x, 0);
    _copy(table, i + 10, y, 0);
    _copy(table, i + 20, z, 0);
    _mul(rz, z, z);
    _madd(x, y, rz, t, tp, tm, td, a, b, c, d);
    _copy(table, i + 30, x, 0);
    _copy(table, i + 40, y, 0);
    _copy(table, i + 50, rz, 0);
    _mul(rz, rz, z);
    _madd(x, y, rz, t, tp, tm, td, a, b, c, d);
    _copy(table, i + 60, x, 0);
    _copy(table, i + 70, y, 0);
    _copy(table, i + 80, rz, 0);
    _mul(rz, rz, z);
    _madd(x, y, rz, t, tp, tm, td, a, b, c, d);
    _copy(table, i + 90, x, 0);
    _copy(table, i + 100, y, 0);
    _copy(table, i + 110, rz, 0);
    _mul(rz, rz, z);
    _madd(x, y, rz, t, tp, tm, td, a, b, c, d);
    _copy(table, i + 120, x, 0);
    _copy(table, i + 130, y, 0);
    _copy(table, i + 140, rz, 0);
    _mul(rz, rz, z);
    _madd(x, y, rz, t, tp, tm, td, a, b, c, d);
    _copy(table, i + 150, x, 0);
    _copy(table, i + 160, y, 0);
    _copy(table, i + 170, rz, 0);
    _mul(rz, rz, z);
    _madd(x, y, rz, t, tp, tm, td, a, b, c, d);
    _copy(table, i + 180, x, 0);
    _copy(table, i + 190, y, 0);
    _copy(table, i + 200, rz, 0);
    _mul(rz, rz, z);
    _madd(x, y, rz, t, tp, tm, td, a, b, c, d);
    _copy(table, i + 210, x, 0);
    _copy(table, i + 220, y, 0);
    _copy(table, i + 230, rz, 0);

    // the next row's point: 256P, by 5 doublings of 8P
    _dbl(x, y, rz, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
    _dbl(x, y, z, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
    _dbl(x, y, z, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
    _dbl(x, y, z, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
    _dbl(x, y, z, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
    _mul(t, a, b);
  }
  _affine(table, 256);
  return table;
}

/// Takes the [n] points of [table], each X, Y and Z of 10 limbs, to y + x,
/// y - x and 2 * d * x * y of their affine x = X / Z and y = Y / Z, in
/// place, with one inversion: c is the product of all Z's, inverted once,
/// then unwound from the last entry, with a = 1 / Zk and c = 1 / (Z0 * ...
/// * Zk-1) at entry k. Its limbs stay as [_mul] leaves them.
void _affine(Int64List table, int n) {
  // Z0 * ... * Zk-1 at 10 * k. Entries and products reach [_mul] only
  // through copies into the lists below: an `Int64List` taken from a list
  // of lists made [_mul] and [_sq] larger, as the compiler could no longer
  // tell its class.
  final pq = Int64List(10 * n);
  final d2 = Int64List.fromList(_d2);
  final x = Int64List(10);
  final y = Int64List(10);
  final tp = Int64List(10);
  final tm = Int64List(10);
  final td = Int64List(10);
  final a = Int64List(10);
  final b = Int64List(10);
  final c = Int64List(10);
  final d = Int64List(10);
  int i;
  _copy(c, 0, table, 20);
  for (i = 10; i < 10 * n; i += 10) {
    _copy(pq, i, c, 0);
    _copy(a, 0, table, 3 * i + 20);
    _mul(c, c, a);
  }
  _invert(c, c, a, b, d, tp);
  for (i = 10 * n - 10; i >= 0; i -= 10) {
    final o = 3 * i;
    // 1 / Z of the entry: a, or c for the first
    Int64List zi = c;
    if (i > 0) {
      _copy(b, 0, pq, i);
      _mul(a, c, b);
      _copy(b, 0, table, o + 20);
      _mul(c, c, b);
      zi = a;
    }
    _copy(x, 0, table, o);
    _copy(y, 0, table, o + 10);
    _mul(x, x, zi);
    _mul(y, y, zi);
    _addSub(tp, tm, y, x);
    _mul(td, x, y);
    _mul(td, td, d2);
    _copy(table, o, tp, 0);
    _copy(table, o + 10, tm, 0);
    _copy(table, o + 20, td, 0);
  }
}

/// Copies 10 limbs of [src], from [s], to [dst], from [d].
@pragma('vm:prefer-inline')
@pragma('vm:unsafe:no-bounds-checks')
void _copy(Int64List dst, int d, Int64List src, int s) {
  // In range: every caller copies whole field elements, at offsets of at
  // most the list's length minus 10: entries of the tables, of the points
  // from [$edDecode], and field elements at 0.
  for (int i = 0; i < 10; i++) {
    dst[d + i] = src[s + i];
  }
}
