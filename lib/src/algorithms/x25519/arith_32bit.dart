// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// JS-safe mirror of `arith_64bit.dart`, used when compiling for the web,
// where an `int` is a double, exact up to 2^53, and bitwise operators keep
// 32 bits. An element of GF(2^255 - 19) is sixteen limbs of 16 bits, the
// layout of TweetNaCl: a multiply sums the products of a column and folds
// the high columns down with 2^256 = 38, below 2^45. Any change to the math
// here needs the same change there. The VM twin groups a step's additions,
// swaps and multiply by 121666 into fewer passes; this one keeps them apart,
// as the web speed of that grouping is unmeasured.

// dart2js pitfalls this file is built around: a bitwise result is unsigned,
// so every one that can be negative is stored into an `Int32List` at once,
// which takes its low 32 bits as signed; and a carry is a floor division,
// since a column passes 2^32 and may be negative.
//
// Ed25519 shares the field, in its part `../ed25519/arith_32bit.dart`.

import 'dart:typed_data';

part '../ed25519/arith_32bit.dart';
part '../ed25519/vrf_32bit.dart';

/// Writes X25519(k, u) of RFC 7748, section 5, to the 32 bytes of [out]: the
/// u-coordinate of [k] times the point whose u-coordinate is [u]. [k] is a
/// clamped scalar and [u] is read without its bit 255, 32 bytes each; a null
/// [u] is the base point, whose u-coordinate is 9. Returns 0 exactly when
/// [out] is all zero.
///
/// The ladder runs 255 steps for every scalar and swaps with a mask, so no
/// branch or index depends on [k]. It zeroes every buffer it makes.
int $scalarMult(Uint8List out, Uint8List k, Uint8List? u) {
  final x1 = Int32List(16);
  final x2 = Int32List(16);
  final z2 = Int32List(16);
  final x3 = Int32List(16);
  final z3 = Int32List(16);
  final t0 = Int32List(16);
  final t1 = Int32List(16);
  int i, b, z, swap = 0;

  if (u == null) {
    x1[0] = 9;
  } else {
    _fromBytes(x1, u);
  }
  x2[0] = 1;
  for (i = 0; i < 16; i++) {
    x3[i] = x1[i];
  }
  z3[0] = 1;

  for (i = 254; i >= 0; i--) {
    b = (k[i >> 3] >> (i & 7)) & 1;
    swap ^= b;
    _cswap(x2, x3, swap);
    _cswap(z2, z3, swap);
    swap = b;
    _sub(t0, x3, z3); // D = x3 - z3
    _sub(t1, x2, z2); // B = x2 - z2
    _add(x2, x2, z2); // A = x2 + z2
    _add(z2, x3, z3); // C = x3 + z3
    _mul(z3, t0, x2); // DA
    _mul(z2, z2, t1); // CB
    _sq(t0, t1); // BB
    _sq(t1, x2); // AA
    _add(x3, z3, z2); // DA + CB
    _sub(z2, z3, z2); // DA - CB
    _mul(x2, t1, t0); // x2 = AA * BB
    _sub(t1, t1, t0); // E = AA - BB
    _sq(z2, z2); // (DA - CB)^2
    _mul121666(z3, t1); // 121666 * E
    _sq(x3, x3); // x3 = (DA + CB)^2
    _add(t0, t0, z3); // BB + 121666 * E, which equals AA + 121665 * E
    _mul(z3, x1, z2); // z3 = x1 * (DA - CB)^2
    _mul(z2, t1, t0); // z2 = E * (AA + 121665 * E)
  }
  _cswap(x2, x3, swap);
  _cswap(z2, z3, swap);

  // x2 / z2 = x2 * z2^(p - 2), with x3 and z3 as scratch
  _invert(z2, z2, t0, t1, x3, z3);
  _mul(x2, x2, z2);
  z = _toBytes(out, x2, t0, t1);

  _zero(x1);
  _zero(x2);
  _zero(z2);
  _zero(x3);
  _zero(z3);
  _zero(t0);
  _zero(t1);
  return z;
}

/// Reads the 255 low bits of the 32 bytes [s] into [o], 16 bits a limb.
void _fromBytes(Int32List o, Uint8List s) {
  for (int i = 0; i < 16; i++) {
    o[i] = s[2 * i] | (s[2 * i + 1] << 8);
  }
  o[15] &= 0x7FFF;
}

/// Writes [n], reduced to `[0, p)`, to the 32 bytes of [s], with [t] and
/// [m] as scratch: TweetNaCl's pack25519. Three carries bring every limb
/// into `[0, 2^16)`, below 2p, then p is subtracted twice where it fits.
/// Returns 0 exactly when [s] is all zero.
int _toBytes(Uint8List s, Int32List n, Int32List t, Int32List m) {
  int i, j, b, z = 0;
  for (i = 0; i < 16; i++) {
    t[i] = n[i];
  }
  _carry(t);
  _carry(t);
  _carry(t);
  for (j = 0; j < 2; j++) {
    // m = t - p, limb by limb, with the borrow in bit 16 of each limb
    m[0] = t[0] - 0xFFED;
    for (i = 1; i < 15; i++) {
      m[i] = t[i] - 0xFFFF - ((m[i - 1] >> 16) & 1);
      m[i - 1] &= 0xFFFF;
    }
    m[15] = t[15] - 0x7FFF - ((m[14] >> 16) & 1);
    b = (m[15] >> 16) & 1;
    m[14] &= 0xFFFF;
    // keep t if the subtraction borrowed, else take m
    _cswap(t, m, 1 - b);
  }
  for (i = 0; i < 16; i++) {
    s[2 * i] = t[i] & 0xFF;
    s[2 * i + 1] = t[i] >> 8;
    z |= t[i];
  }
  return z;
}

/// Carries each limb of [o] into the next, the last one into the first
/// with 2^256 = 38: TweetNaCl's car25519.
void _carry(Int32List o) {
  int i, v, c = 1;
  for (i = 0; i < 16; i++) {
    v = o[i] + c + 65535;
    c = (v / 65536).floor();
    o[i] = v - c * 65536;
  }
  o[0] += 38 * (c - 1);
}

/// Swaps [f] and [g] if [b] is 1 and keeps them if it is 0, without a
/// branch on [b].
@pragma('dart2js:prefer-inline')
void _cswap(Int32List f, Int32List g, int b) {
  final int m = -b;
  int i, x;
  for (i = 0; i < 16; i++) {
    x = m & (f[i] ^ g[i]);
    f[i] ^= x;
    g[i] ^= x;
  }
}

/// o = a + b, limb by limb, with no carry.
@pragma('dart2js:prefer-inline')
void _add(Int32List o, Int32List a, Int32List b) {
  for (int i = 0; i < 16; i++) {
    o[i] = a[i] + b[i];
  }
}

/// o = a - b, limb by limb, with no carry.
@pragma('dart2js:prefer-inline')
void _sub(Int32List o, Int32List a, Int32List b) {
  for (int i = 0; i < 16; i++) {
    o[i] = a[i] - b[i];
  }
}

/// Sets every limb of [o] to zero.
void _zero(Int32List o) {
  for (int i = 0; i < 16; i++) {
    o[i] = 0;
  }
}

/// out = z^(p - 2) = 1 / z, by the addition chain of ref10: [_pow250], then
/// 5 squares and a multiply, 254 squares and 11 multiplies in all. [out] may
/// be [z]; the scratch [t0] to [t3] may not.
void _invert(Int32List out, Int32List z, Int32List t0, Int32List t1,
    Int32List t2, Int32List t3) {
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
    Int32List t1, Int32List t0, Int32List z, Int32List t2, Int32List t3) {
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

/// o = 121666 * a, carried. [a] is a sum or difference of two carried
/// elements, so each product stays below 2^35; the first pass carries as
/// it multiplies, the second brings the first limb back below 2^16.
void _mul121666(Int32List o, Int32List a) {
  int i, v, c = 1;
  for (i = 0; i < 16; i++) {
    v = a[i] * 121666 + c + 65535;
    c = (v / 65536).floor();
    o[i] = v - c * 65536;
  }
  o[0] += 38 * (c - 1);
  _carry(o);
}

/// o = a * b, carried twice: each limb in `[0, 2^16)`, the first within 38
/// of that range. Every limb of [a] and [b] is below 2^17 + 76 in size, as
/// a sum or difference of two carried elements is. [o] may be [a] or [b].
void _mul(Int32List o, Int32List a, Int32List b) {
  final int a0 = a[0],
      a1 = a[1],
      a2 = a[2],
      a3 = a[3],
      a4 = a[4],
      a5 = a[5],
      a6 = a[6],
      a7 = a[7],
      a8 = a[8],
      a9 = a[9],
      a10 = a[10],
      a11 = a[11],
      a12 = a[12],
      a13 = a[13],
      a14 = a[14],
      a15 = a[15];
  final int b0 = b[0],
      b1 = b[1],
      b2 = b[2],
      b3 = b[3],
      b4 = b[4],
      b5 = b[5],
      b6 = b[6],
      b7 = b[7],
      b8 = b[8],
      b9 = b[9],
      b10 = b[10],
      b11 = b[11],
      b12 = b[12],
      b13 = b[13],
      b14 = b[14],
      b15 = b[15];
  int t0 = a0 * b0;
  int t1 = a0 * b1 + a1 * b0;
  int t2 = a0 * b2 + a1 * b1 + a2 * b0;
  int t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0;
  int t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
  int t5 = a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0;
  int t6 = a0 * b6 + a1 * b5 + a2 * b4 + a3 * b3 + a4 * b2 + a5 * b1 + a6 * b0;
  int t7 = a0 * b7 +
      a1 * b6 +
      a2 * b5 +
      a3 * b4 +
      a4 * b3 +
      a5 * b2 +
      a6 * b1 +
      a7 * b0;
  int t8 = a0 * b8 +
      a1 * b7 +
      a2 * b6 +
      a3 * b5 +
      a4 * b4 +
      a5 * b3 +
      a6 * b2 +
      a7 * b1 +
      a8 * b0;
  int t9 = a0 * b9 +
      a1 * b8 +
      a2 * b7 +
      a3 * b6 +
      a4 * b5 +
      a5 * b4 +
      a6 * b3 +
      a7 * b2 +
      a8 * b1 +
      a9 * b0;
  int t10 = a0 * b10 +
      a1 * b9 +
      a2 * b8 +
      a3 * b7 +
      a4 * b6 +
      a5 * b5 +
      a6 * b4 +
      a7 * b3 +
      a8 * b2 +
      a9 * b1 +
      a10 * b0;
  int t11 = a0 * b11 +
      a1 * b10 +
      a2 * b9 +
      a3 * b8 +
      a4 * b7 +
      a5 * b6 +
      a6 * b5 +
      a7 * b4 +
      a8 * b3 +
      a9 * b2 +
      a10 * b1 +
      a11 * b0;
  int t12 = a0 * b12 +
      a1 * b11 +
      a2 * b10 +
      a3 * b9 +
      a4 * b8 +
      a5 * b7 +
      a6 * b6 +
      a7 * b5 +
      a8 * b4 +
      a9 * b3 +
      a10 * b2 +
      a11 * b1 +
      a12 * b0;
  int t13 = a0 * b13 +
      a1 * b12 +
      a2 * b11 +
      a3 * b10 +
      a4 * b9 +
      a5 * b8 +
      a6 * b7 +
      a7 * b6 +
      a8 * b5 +
      a9 * b4 +
      a10 * b3 +
      a11 * b2 +
      a12 * b1 +
      a13 * b0;
  int t14 = a0 * b14 +
      a1 * b13 +
      a2 * b12 +
      a3 * b11 +
      a4 * b10 +
      a5 * b9 +
      a6 * b8 +
      a7 * b7 +
      a8 * b6 +
      a9 * b5 +
      a10 * b4 +
      a11 * b3 +
      a12 * b2 +
      a13 * b1 +
      a14 * b0;
  int t15 = a0 * b15 +
      a1 * b14 +
      a2 * b13 +
      a3 * b12 +
      a4 * b11 +
      a5 * b10 +
      a6 * b9 +
      a7 * b8 +
      a8 * b7 +
      a9 * b6 +
      a10 * b5 +
      a11 * b4 +
      a12 * b3 +
      a13 * b2 +
      a14 * b1 +
      a15 * b0;
  int t16 = a1 * b15 +
      a2 * b14 +
      a3 * b13 +
      a4 * b12 +
      a5 * b11 +
      a6 * b10 +
      a7 * b9 +
      a8 * b8 +
      a9 * b7 +
      a10 * b6 +
      a11 * b5 +
      a12 * b4 +
      a13 * b3 +
      a14 * b2 +
      a15 * b1;
  int t17 = a2 * b15 +
      a3 * b14 +
      a4 * b13 +
      a5 * b12 +
      a6 * b11 +
      a7 * b10 +
      a8 * b9 +
      a9 * b8 +
      a10 * b7 +
      a11 * b6 +
      a12 * b5 +
      a13 * b4 +
      a14 * b3 +
      a15 * b2;
  int t18 = a3 * b15 +
      a4 * b14 +
      a5 * b13 +
      a6 * b12 +
      a7 * b11 +
      a8 * b10 +
      a9 * b9 +
      a10 * b8 +
      a11 * b7 +
      a12 * b6 +
      a13 * b5 +
      a14 * b4 +
      a15 * b3;
  int t19 = a4 * b15 +
      a5 * b14 +
      a6 * b13 +
      a7 * b12 +
      a8 * b11 +
      a9 * b10 +
      a10 * b9 +
      a11 * b8 +
      a12 * b7 +
      a13 * b6 +
      a14 * b5 +
      a15 * b4;
  int t20 = a5 * b15 +
      a6 * b14 +
      a7 * b13 +
      a8 * b12 +
      a9 * b11 +
      a10 * b10 +
      a11 * b9 +
      a12 * b8 +
      a13 * b7 +
      a14 * b6 +
      a15 * b5;
  int t21 = a6 * b15 +
      a7 * b14 +
      a8 * b13 +
      a9 * b12 +
      a10 * b11 +
      a11 * b10 +
      a12 * b9 +
      a13 * b8 +
      a14 * b7 +
      a15 * b6;
  int t22 = a7 * b15 +
      a8 * b14 +
      a9 * b13 +
      a10 * b12 +
      a11 * b11 +
      a12 * b10 +
      a13 * b9 +
      a14 * b8 +
      a15 * b7;
  int t23 = a8 * b15 +
      a9 * b14 +
      a10 * b13 +
      a11 * b12 +
      a12 * b11 +
      a13 * b10 +
      a14 * b9 +
      a15 * b8;
  int t24 = a9 * b15 +
      a10 * b14 +
      a11 * b13 +
      a12 * b12 +
      a13 * b11 +
      a14 * b10 +
      a15 * b9;
  int t25 =
      a10 * b15 + a11 * b14 + a12 * b13 + a13 * b12 + a14 * b11 + a15 * b10;
  int t26 = a11 * b15 + a12 * b14 + a13 * b13 + a14 * b12 + a15 * b11;
  int t27 = a12 * b15 + a13 * b14 + a14 * b13 + a15 * b12;
  int t28 = a13 * b15 + a14 * b14 + a15 * b13;
  int t29 = a14 * b15 + a15 * b14;
  int t30 = a15 * b15;
  t0 += 38 * t16;
  t1 += 38 * t17;
  t2 += 38 * t18;
  t3 += 38 * t19;
  t4 += 38 * t20;
  t5 += 38 * t21;
  t6 += 38 * t22;
  t7 += 38 * t23;
  t8 += 38 * t24;
  t9 += 38 * t25;
  t10 += 38 * t26;
  t11 += 38 * t27;
  t12 += 38 * t28;
  t13 += 38 * t29;
  t14 += 38 * t30;
  int c, v;
  c = 1;
  v = t0 + c + 65535;
  c = (v / 65536).floor();
  t0 = v - c * 65536;
  v = t1 + c + 65535;
  c = (v / 65536).floor();
  t1 = v - c * 65536;
  v = t2 + c + 65535;
  c = (v / 65536).floor();
  t2 = v - c * 65536;
  v = t3 + c + 65535;
  c = (v / 65536).floor();
  t3 = v - c * 65536;
  v = t4 + c + 65535;
  c = (v / 65536).floor();
  t4 = v - c * 65536;
  v = t5 + c + 65535;
  c = (v / 65536).floor();
  t5 = v - c * 65536;
  v = t6 + c + 65535;
  c = (v / 65536).floor();
  t6 = v - c * 65536;
  v = t7 + c + 65535;
  c = (v / 65536).floor();
  t7 = v - c * 65536;
  v = t8 + c + 65535;
  c = (v / 65536).floor();
  t8 = v - c * 65536;
  v = t9 + c + 65535;
  c = (v / 65536).floor();
  t9 = v - c * 65536;
  v = t10 + c + 65535;
  c = (v / 65536).floor();
  t10 = v - c * 65536;
  v = t11 + c + 65535;
  c = (v / 65536).floor();
  t11 = v - c * 65536;
  v = t12 + c + 65535;
  c = (v / 65536).floor();
  t12 = v - c * 65536;
  v = t13 + c + 65535;
  c = (v / 65536).floor();
  t13 = v - c * 65536;
  v = t14 + c + 65535;
  c = (v / 65536).floor();
  t14 = v - c * 65536;
  v = t15 + c + 65535;
  c = (v / 65536).floor();
  t15 = v - c * 65536;
  t0 += 38 * (c - 1);
  c = 1;
  v = t0 + c + 65535;
  c = (v / 65536).floor();
  t0 = v - c * 65536;
  v = t1 + c + 65535;
  c = (v / 65536).floor();
  t1 = v - c * 65536;
  v = t2 + c + 65535;
  c = (v / 65536).floor();
  t2 = v - c * 65536;
  v = t3 + c + 65535;
  c = (v / 65536).floor();
  t3 = v - c * 65536;
  v = t4 + c + 65535;
  c = (v / 65536).floor();
  t4 = v - c * 65536;
  v = t5 + c + 65535;
  c = (v / 65536).floor();
  t5 = v - c * 65536;
  v = t6 + c + 65535;
  c = (v / 65536).floor();
  t6 = v - c * 65536;
  v = t7 + c + 65535;
  c = (v / 65536).floor();
  t7 = v - c * 65536;
  v = t8 + c + 65535;
  c = (v / 65536).floor();
  t8 = v - c * 65536;
  v = t9 + c + 65535;
  c = (v / 65536).floor();
  t9 = v - c * 65536;
  v = t10 + c + 65535;
  c = (v / 65536).floor();
  t10 = v - c * 65536;
  v = t11 + c + 65535;
  c = (v / 65536).floor();
  t11 = v - c * 65536;
  v = t12 + c + 65535;
  c = (v / 65536).floor();
  t12 = v - c * 65536;
  v = t13 + c + 65535;
  c = (v / 65536).floor();
  t13 = v - c * 65536;
  v = t14 + c + 65535;
  c = (v / 65536).floor();
  t14 = v - c * 65536;
  v = t15 + c + 65535;
  c = (v / 65536).floor();
  t15 = v - c * 65536;
  t0 += 38 * (c - 1);
  o[0] = t0;
  o[1] = t1;
  o[2] = t2;
  o[3] = t3;
  o[4] = t4;
  o[5] = t5;
  o[6] = t6;
  o[7] = t7;
  o[8] = t8;
  o[9] = t9;
  o[10] = t10;
  o[11] = t11;
  o[12] = t12;
  o[13] = t13;
  o[14] = t14;
  o[15] = t15;
}

/// o = a * a, as [_mul] does it, with each cross product computed once.
void _sq(Int32List o, Int32List a) {
  final int a0 = a[0],
      a1 = a[1],
      a2 = a[2],
      a3 = a[3],
      a4 = a[4],
      a5 = a[5],
      a6 = a[6],
      a7 = a[7],
      a8 = a[8],
      a9 = a[9],
      a10 = a[10],
      a11 = a[11],
      a12 = a[12],
      a13 = a[13],
      a14 = a[14],
      a15 = a[15];
  int t0 = a0 * a0;
  int t1 = 2 * a0 * a1;
  int t2 = 2 * a0 * a2 + a1 * a1;
  int t3 = 2 * a0 * a3 + 2 * a1 * a2;
  int t4 = 2 * a0 * a4 + 2 * a1 * a3 + a2 * a2;
  int t5 = 2 * a0 * a5 + 2 * a1 * a4 + 2 * a2 * a3;
  int t6 = 2 * a0 * a6 + 2 * a1 * a5 + 2 * a2 * a4 + a3 * a3;
  int t7 = 2 * a0 * a7 + 2 * a1 * a6 + 2 * a2 * a5 + 2 * a3 * a4;
  int t8 = 2 * a0 * a8 + 2 * a1 * a7 + 2 * a2 * a6 + 2 * a3 * a5 + a4 * a4;
  int t9 = 2 * a0 * a9 + 2 * a1 * a8 + 2 * a2 * a7 + 2 * a3 * a6 + 2 * a4 * a5;
  int t10 = 2 * a0 * a10 +
      2 * a1 * a9 +
      2 * a2 * a8 +
      2 * a3 * a7 +
      2 * a4 * a6 +
      a5 * a5;
  int t11 = 2 * a0 * a11 +
      2 * a1 * a10 +
      2 * a2 * a9 +
      2 * a3 * a8 +
      2 * a4 * a7 +
      2 * a5 * a6;
  int t12 = 2 * a0 * a12 +
      2 * a1 * a11 +
      2 * a2 * a10 +
      2 * a3 * a9 +
      2 * a4 * a8 +
      2 * a5 * a7 +
      a6 * a6;
  int t13 = 2 * a0 * a13 +
      2 * a1 * a12 +
      2 * a2 * a11 +
      2 * a3 * a10 +
      2 * a4 * a9 +
      2 * a5 * a8 +
      2 * a6 * a7;
  int t14 = 2 * a0 * a14 +
      2 * a1 * a13 +
      2 * a2 * a12 +
      2 * a3 * a11 +
      2 * a4 * a10 +
      2 * a5 * a9 +
      2 * a6 * a8 +
      a7 * a7;
  int t15 = 2 * a0 * a15 +
      2 * a1 * a14 +
      2 * a2 * a13 +
      2 * a3 * a12 +
      2 * a4 * a11 +
      2 * a5 * a10 +
      2 * a6 * a9 +
      2 * a7 * a8;
  int t16 = 2 * a1 * a15 +
      2 * a2 * a14 +
      2 * a3 * a13 +
      2 * a4 * a12 +
      2 * a5 * a11 +
      2 * a6 * a10 +
      2 * a7 * a9 +
      a8 * a8;
  int t17 = 2 * a2 * a15 +
      2 * a3 * a14 +
      2 * a4 * a13 +
      2 * a5 * a12 +
      2 * a6 * a11 +
      2 * a7 * a10 +
      2 * a8 * a9;
  int t18 = 2 * a3 * a15 +
      2 * a4 * a14 +
      2 * a5 * a13 +
      2 * a6 * a12 +
      2 * a7 * a11 +
      2 * a8 * a10 +
      a9 * a9;
  int t19 = 2 * a4 * a15 +
      2 * a5 * a14 +
      2 * a6 * a13 +
      2 * a7 * a12 +
      2 * a8 * a11 +
      2 * a9 * a10;
  int t20 = 2 * a5 * a15 +
      2 * a6 * a14 +
      2 * a7 * a13 +
      2 * a8 * a12 +
      2 * a9 * a11 +
      a10 * a10;
  int t21 =
      2 * a6 * a15 + 2 * a7 * a14 + 2 * a8 * a13 + 2 * a9 * a12 + 2 * a10 * a11;
  int t22 =
      2 * a7 * a15 + 2 * a8 * a14 + 2 * a9 * a13 + 2 * a10 * a12 + a11 * a11;
  int t23 = 2 * a8 * a15 + 2 * a9 * a14 + 2 * a10 * a13 + 2 * a11 * a12;
  int t24 = 2 * a9 * a15 + 2 * a10 * a14 + 2 * a11 * a13 + a12 * a12;
  int t25 = 2 * a10 * a15 + 2 * a11 * a14 + 2 * a12 * a13;
  int t26 = 2 * a11 * a15 + 2 * a12 * a14 + a13 * a13;
  int t27 = 2 * a12 * a15 + 2 * a13 * a14;
  int t28 = 2 * a13 * a15 + a14 * a14;
  int t29 = 2 * a14 * a15;
  int t30 = a15 * a15;
  t0 += 38 * t16;
  t1 += 38 * t17;
  t2 += 38 * t18;
  t3 += 38 * t19;
  t4 += 38 * t20;
  t5 += 38 * t21;
  t6 += 38 * t22;
  t7 += 38 * t23;
  t8 += 38 * t24;
  t9 += 38 * t25;
  t10 += 38 * t26;
  t11 += 38 * t27;
  t12 += 38 * t28;
  t13 += 38 * t29;
  t14 += 38 * t30;
  int c, v;
  c = 1;
  v = t0 + c + 65535;
  c = (v / 65536).floor();
  t0 = v - c * 65536;
  v = t1 + c + 65535;
  c = (v / 65536).floor();
  t1 = v - c * 65536;
  v = t2 + c + 65535;
  c = (v / 65536).floor();
  t2 = v - c * 65536;
  v = t3 + c + 65535;
  c = (v / 65536).floor();
  t3 = v - c * 65536;
  v = t4 + c + 65535;
  c = (v / 65536).floor();
  t4 = v - c * 65536;
  v = t5 + c + 65535;
  c = (v / 65536).floor();
  t5 = v - c * 65536;
  v = t6 + c + 65535;
  c = (v / 65536).floor();
  t6 = v - c * 65536;
  v = t7 + c + 65535;
  c = (v / 65536).floor();
  t7 = v - c * 65536;
  v = t8 + c + 65535;
  c = (v / 65536).floor();
  t8 = v - c * 65536;
  v = t9 + c + 65535;
  c = (v / 65536).floor();
  t9 = v - c * 65536;
  v = t10 + c + 65535;
  c = (v / 65536).floor();
  t10 = v - c * 65536;
  v = t11 + c + 65535;
  c = (v / 65536).floor();
  t11 = v - c * 65536;
  v = t12 + c + 65535;
  c = (v / 65536).floor();
  t12 = v - c * 65536;
  v = t13 + c + 65535;
  c = (v / 65536).floor();
  t13 = v - c * 65536;
  v = t14 + c + 65535;
  c = (v / 65536).floor();
  t14 = v - c * 65536;
  v = t15 + c + 65535;
  c = (v / 65536).floor();
  t15 = v - c * 65536;
  t0 += 38 * (c - 1);
  c = 1;
  v = t0 + c + 65535;
  c = (v / 65536).floor();
  t0 = v - c * 65536;
  v = t1 + c + 65535;
  c = (v / 65536).floor();
  t1 = v - c * 65536;
  v = t2 + c + 65535;
  c = (v / 65536).floor();
  t2 = v - c * 65536;
  v = t3 + c + 65535;
  c = (v / 65536).floor();
  t3 = v - c * 65536;
  v = t4 + c + 65535;
  c = (v / 65536).floor();
  t4 = v - c * 65536;
  v = t5 + c + 65535;
  c = (v / 65536).floor();
  t5 = v - c * 65536;
  v = t6 + c + 65535;
  c = (v / 65536).floor();
  t6 = v - c * 65536;
  v = t7 + c + 65535;
  c = (v / 65536).floor();
  t7 = v - c * 65536;
  v = t8 + c + 65535;
  c = (v / 65536).floor();
  t8 = v - c * 65536;
  v = t9 + c + 65535;
  c = (v / 65536).floor();
  t9 = v - c * 65536;
  v = t10 + c + 65535;
  c = (v / 65536).floor();
  t10 = v - c * 65536;
  v = t11 + c + 65535;
  c = (v / 65536).floor();
  t11 = v - c * 65536;
  v = t12 + c + 65535;
  c = (v / 65536).floor();
  t12 = v - c * 65536;
  v = t13 + c + 65535;
  c = (v / 65536).floor();
  t13 = v - c * 65536;
  v = t14 + c + 65535;
  c = (v / 65536).floor();
  t14 = v - c * 65536;
  v = t15 + c + 65535;
  c = (v / 65536).floor();
  t15 = v - c * 65536;
  t0 += 38 * (c - 1);
  o[0] = t0;
  o[1] = t1;
  o[2] = t2;
  o[3] = t3;
  o[4] = t4;
  o[5] = t5;
  o[6] = t6;
  o[7] = t7;
  o[8] = t8;
  o[9] = t9;
  o[10] = t10;
  o[11] = t11;
  o[12] = t12;
  o[13] = t13;
  o[14] = t14;
  o[15] = t15;
}
