// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Arithmetic modulo the primes of the elliptic curves, for the VM: limbs of
// 32 bits in a 64-bit int. On the web, arith_32bit.dart takes its place.
// The two twins export the same names; the curve code in ec.dart reads only
// these, so each twin can change without the other.

import 'dart:typed_data';

/// Bits in a limb. A limb product plus two limbs is at most
/// (2^32 - 1)^2 + 2 (2^32 - 1) = 2^64 - 1: the 64-bit int wraps, so its bit
/// pattern is the unsigned value.
const int $w = 32;

/// The mask of a limb
const int $lm = 0xFFFFFFFF;

/// log2 of [$w]: a bit position shifted right by it is a limb index
const int $wb = 5;

/// Arithmetic modulo an odd [m], in Montgomery form: a value a is held as
/// aR mod m, where R = 2^(w L) for L limbs.
///
/// Values live in a work list as L limbs each, least significant first.
/// The first L + 2 words of the list are the scratch of [mul], [add] and
/// [csub], so no value may sit there. No branch or index depends on a
/// value, only on the public modulus and exponents.
///
/// For P-384's p, [mul], [add] and [sub] run the written-out versions
/// below, and so does [mul] for its n; [mul] of a value by itself squares
/// it.
final class $Mont {
  const $Mont(this.m, this.m0, this.r2);

  /// The modulus
  final List<int> m;

  /// -m^-1 mod 2^w
  final int m0;

  /// R^2 mod m: [mul] by it puts a value in Montgomery form
  final List<int> r2;

  /// s[o] = s[a] * s[b] / R mod m, for s[a] * s[b] below m R: the
  /// Montgomery product (CIOS). [o] may be [a] or [b].
  void mul(Uint32List s, int o, int a, int b) {
    final m = this.m;
    if (identical(m, $p384p)) {
      if (a == b) {
        _sqrP384(s, o, a);
      } else {
        _mulP384(s, o, a, b);
      }
      return;
    }
    if (identical(m, $p384n)) {
      if (a == b) {
        _sqrP384n(s, o, a);
      } else {
        _mulP384n(s, o, a, b);
      }
      return;
    }
    final n = m.length;
    final m0 = this.m0;
    for (int j = 0; j < n + 2; ++j) {
      s[j] = 0;
    }
    for (int i = 0; i < n; ++i) {
      final bi = s[b + i];
      int c = 0;
      int x;
      for (int j = 0; j < n; ++j) {
        x = s[j] + s[a + j] * bi + c;
        s[j] = x & $lm;
        c = x >>> $w;
      }
      x = s[n] + c;
      s[n] = x & $lm;
      s[n + 1] = x >>> $w;
      // add q m, with q chosen so that the lowest limb becomes 0, and drop
      // that limb
      final q = (s[0] * m0) & $lm;
      x = s[0] + q * m[0];
      c = x >>> $w;
      for (int j = 1; j < n; ++j) {
        x = s[j] + q * m[j] + c;
        s[j - 1] = x & $lm;
        c = x >>> $w;
      }
      x = s[n] + c;
      s[n - 1] = x & $lm;
      s[n] = s[n + 1] + (x >>> $w);
    }
    csub(s, o, s[n], m);
  }

  /// s[o] = s[a] + s[b] mod m, for both below m. [o] may be [a] or [b].
  void add(Uint32List s, int o, int a, int b) {
    if (identical(m, $p384p)) {
      _addP384(s, o, a, b);
      return;
    }
    final n = m.length;
    int c = 0;
    for (int j = 0; j < n; ++j) {
      final x = s[a + j] + s[b + j] + c;
      s[j] = x & $lm;
      c = x >>> $w;
    }
    csub(s, o, c, m);
  }

  /// s[o] = s[a] - s[b] mod m, for both below m. [o] may be [a] or [b].
  void sub(Uint32List s, int o, int a, int b) {
    final m = this.m;
    if (identical(m, $p384p)) {
      _subP384(s, o, a, b);
      return;
    }
    final n = m.length;
    int borrow = 0;
    for (int j = 0; j < n; ++j) {
      final x = s[a + j] - s[b + j] - borrow;
      s[o + j] = x & $lm;
      borrow = (x >> $w) & 1;
    }
    // add m back after a borrow
    final mask = -borrow & $lm;
    int c = 0;
    for (int j = 0; j < n; ++j) {
      final x = s[o + j] + (m[j] & mask) + c;
      s[o + j] = x & $lm;
      c = x >>> $w;
    }
  }

  /// s[o] = t mod [d], where t is the scratch s[0..L) plus [top] times R,
  /// and below 2 [d]: t - d, or t itself when that borrows past [top].
  static void csub(Uint32List s, int o, int top, List<int> d) {
    final n = d.length;
    int borrow = 0;
    for (int j = 0; j < n; ++j) {
      final x = s[j] - d[j] - borrow;
      s[o + j] = x & $lm;
      borrow = (x >> $w) & 1;
    }
    final keep = -(borrow & (top ^ 1)) & $lm;
    for (int j = 0; j < n; ++j) {
      final v = s[o + j];
      s[o + j] = v ^ ((s[j] ^ v) & keep);
    }
  }

  /// s[o] = s[a]^e, in Montgomery form, for the public exponent [e] in
  /// 32-bit words, least significant first, with 1 in Montgomery form
  /// (R mod m) at [o] already, and 8 values of scratch at [t]. [o], [a]
  /// and [t] do not overlap.
  ///
  /// A sliding window of up to 4 bits that ends in a 1: one product by one
  /// of s[a]^1, s[a]^3, ..., s[a]^15, made first at [t], for each window.
  void pow(Uint32List s, int o, int a, List<int> e, int t) {
    final l = m.length;
    // a^2 in the last value, then a^(2j + 1) in value j: the last one is
    // a^13 a^2 = a^15 at the end
    final t7 = t + 7 * l;
    mul(s, t7, a, a);
    s.setRange(t, t + l, s, a);
    for (int j = 1; j < 8; ++j) {
      mul(s, t + j * l, t + (j - 1) * l, t7);
    }
    int i = 32 * e.length - 1;
    while (i >= 0) {
      if ((e[i >>> 5] >>> (i & 31)) & 1 == 0) {
        mul(s, o, o, o);
        --i;
        continue;
      }
      // the window from bit i down to the lowest 1 of the 3 bits below it
      int j = i < 3 ? 0 : i - 3;
      while ((e[j >>> 5] >>> (j & 31)) & 1 == 0) {
        ++j;
      }
      int v = 0;
      for (; i >= j; --i) {
        mul(s, o, o, o);
        v = (v << 1) | ((e[i >>> 5] >>> (i & 31)) & 1);
      }
      mul(s, o, o, t + (v >>> 1) * l);
    }
  }

  /// Returns 1 if s[a] is below [d], 0 if not.
  static int less(Uint32List s, int a, List<int> d) {
    int borrow = 0;
    for (int j = 0; j < d.length; ++j) {
      borrow = ((s[a + j] - d[j] - borrow) >> $w) & 1;
    }
    return borrow;
  }

  /// Returns 0 if s[a] is zero, and not 0 otherwise.
  static int any(Uint32List s, int a, int n) {
    int v = 0;
    for (int j = 0; j < n; ++j) {
      v |= s[a + j];
    }
    return v;
  }
}

/// s[o] = the [size]-byte big-endian number at [bytes] from [i], in [n]
/// limbs; each element is read as its low 8 bits.
void $fromBytes(Uint32List s, int o, int n, List<int> bytes, int i, int size) {
  const per = $w >>> 3;
  for (int j = 0; j < n; ++j) {
    int v = 0;
    final at = i + size - 1 - j * per;
    for (int k = per - 1; k >= 0; --k) {
      v = (v << 8) | (bytes[at - k] & 0xFF);
    }
    s[o + j] = v;
  }
}

/// Writes s[a], [n] limbs, to [out] from [i] as [size] big-endian bytes.
void $toBytes(Uint8List out, int i, int size, Uint32List s, int a, int n) {
  const per = $w >>> 3;
  for (int j = 0; j < n; ++j) {
    final v = s[a + j];
    final at = i + size - 1 - j * per;
    for (int k = 0; k < per; ++k) {
      out[at - k] = (v >>> (8 * k)) & 0xFF;
    }
  }
}

// P-384 (secp384r1) of FIPS 186-5 and SEC 2: y^2 = x^3 - 3x + b over GF(p),
// in 32-bit limbs, least significant first. Generated by a script that
// takes G from pyca/cryptography, computes b from it, and checks p and n
// prime, n G the point at infinity, and cryptography taking n - 1 as a
// private key and refusing n.

/// p = 2^384 - 2^128 - 2^96 + 2^32 - 1
const $p384p = [
  0xffffffff, 0x00000000, 0x00000000, 0xffffffff, 0xfffffffe, 0xffffffff, //
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff
];

/// n, the order of G
const $p384n = [
  0xccc52973, 0xecec196a, 0x48b0a77a, 0x581a0db2, 0xf4372ddf, 0xc7634d81, //
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff
];

/// R^2 mod p, R = 2^384: into Montgomery form
const $p384pR2 = [
  0x00000001, 0xfffffffe, 0x00000000, 0x00000002, 0x00000000, 0xfffffffe, //
  0x00000000, 0x00000002, 0x00000001, 0x00000000, 0x00000000, 0x00000000
];

/// R^2 mod n
const $p384nR2 = [
  0x19b409a9, 0x2d319b24, 0xdf1aa419, 0xff3d81e5, 0xfcb82947, 0xbc3e483a, //
  0x4aab1cc5, 0xd40d4917, 0x28266895, 0x3fb05b7a, 0x2b39bf21, 0x0c84ee01
];

/// 1 in Montgomery form mod p: R mod p
const $p384pOne = [
  0x00000001, 0xffffffff, 0xffffffff, 0x00000000, 0x00000001, 0x00000000, //
  0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000
];

/// b in Montgomery form
const $p384b = [
  0x9d412dcc, 0x08118871, 0x7a4c32ec, 0xf729add8, 0x1920022e, 0x77f2209b, //
  0x94938ae2, 0xe3374bee, 0x1f022094, 0xb62b21f4, 0x604fbff9, 0xcd08114b
];

/// x of G in Montgomery form
const $p384gx = [
  0x49c0b528, 0x3dd07566, 0xa0d6ce38, 0x20e378e2, 0x541b4d6e, 0x879c3afc, //
  0x59a30eff, 0x64548684, 0x614ede2b, 0x812ff723, 0x299e1513, 0x4d3aadc2
];

/// y of G in Montgomery form
const $p384gy = [
  0x4b03a4fe, 0x23043dad, 0x7bb4a9ac, 0xa1bfa8bf, 0x2e83b050, 0x8bade756, //
  0x68f4ffd9, 0xc6c35219, 0x3969a840, 0xdd800226, 0x5a15c5e9, 0x2b78abc2
];

/// -p^-1 mod 2^32
const $p384p0 = 0x00000001;

/// -n^-1 mod 2^32
const $p384n0 = 0xe88fdc45;

// P-384's p, written out: the same values as the loops of $Mont, for p =
// 2^384 - 2^128 - 2^96 + 2^32 - 1 only. Generated by a script that also
// checks them against those loops.

/// s[o] = s[a] * s[b] / R mod p, for P-384's p: [$Mont.mul] written out.
///
/// As -p^-1 mod 2^32 is 1, the q of a column is its low 32 bits, and q p
/// 2^(32 k) adds -q to column k, q to k + 1, -q to k + 3 and k + 4, and q to
/// k + 12, with no multiply. Each product adds its low half to its column
/// and its high half to the next, so a column stays below 2^37 in
/// magnitude. [o] may be [a] or [b].
@pragma('vm:unsafe:no-bounds-checks')
void _mulP384(Uint32List s, int o, int a, int b) {
  // In range: o, a, b are from 0 to s.length - 12, and every index is one of them plus 0 to 11.
  final n = s.length - 12;
  if ((o | a | b) < 0 || o > n || a > n || b > n) _outside();
  final int a0 = s[a],
      a1 = s[a + 1],
      a2 = s[a + 2],
      a3 = s[a + 3],
      a4 = s[a + 4],
      a5 = s[a + 5],
      a6 = s[a + 6],
      a7 = s[a + 7],
      a8 = s[a + 8],
      a9 = s[a + 9],
      a10 = s[a + 10],
      a11 = s[a + 11];
  final int b0 = s[b],
      b1 = s[b + 1],
      b2 = s[b + 2],
      b3 = s[b + 3],
      b4 = s[b + 4],
      b5 = s[b + 5],
      b6 = s[b + 6],
      b7 = s[b + 7],
      b8 = s[b + 8],
      b9 = s[b + 9],
      b10 = s[b + 10],
      b11 = s[b + 11];
  int x, lo, hi, u, c = 0;
  // column 0
  final int q0 = (x = a0 * b0) & $lm;
  int hp = x >>> 32;
  // column 1
  lo = (x = a0 * b1) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b0) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q0;
  final int q1 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 2
  lo = (x = a0 * b2) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b0) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q1;
  final int q2 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 3
  lo = (x = a0 * b3) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b0) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q2 - q0;
  final int q3 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 4
  lo = (x = a0 * b4) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b0) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q3 - q1 - q0;
  final int q4 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 5
  lo = (x = a0 * b5) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b0) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q4 - q2 - q1;
  final int q5 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 6
  lo = (x = a0 * b6) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b0) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q5 - q3 - q2;
  final int q6 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 7
  lo = (x = a0 * b7) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b0) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q6 - q4 - q3;
  final int q7 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 8
  lo = (x = a0 * b8) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b0) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q7 - q5 - q4;
  final int q8 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 9
  lo = (x = a0 * b9) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b0) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q8 - q6 - q5;
  final int q9 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 10
  lo = (x = a0 * b10) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b0) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q9 - q7 - q6;
  final int q10 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 11
  lo = (x = a0 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b0) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q10 - q8 - q7;
  final int q11 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 12
  lo = (x = a1 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a2 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b1) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q11 - q9 - q8 + q0;
  final int r0 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 13
  lo = (x = a2 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a3 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b2) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q10 - q9 + q1;
  final int r1 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 14
  lo = (x = a3 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a4 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b3) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q11 - q10 + q2;
  final int r2 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 15
  lo = (x = a4 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a5 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b4) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q11 + q3;
  final int r3 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 16
  lo = (x = a5 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a6 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b5) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q4;
  final int r4 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 17
  lo = (x = a6 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a7 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b6) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q5;
  final int r5 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 18
  lo = (x = a7 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a8 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b7) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q6;
  final int r6 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 19
  lo = (x = a8 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a9 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b8) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q7;
  final int r7 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 20
  lo = (x = a9 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a10 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b9) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q8;
  final int r8 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 21
  lo = (x = a10 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a11 * b10) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q9;
  final int r9 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 22
  lo = (x = a11 * b11) & $lm;
  hi = x >>> 32;
  u = lo + hp + c + q10;
  final int r10 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 23
  u = hp + c + q11;
  final int r11 = u & $lm;
  c = u >> 32;
  // r - p, kept unless it borrows
  int v = r0 - 0xffffffff;
  final int d0 = v & $lm;
  v = (v >> 32) + r1;
  final int d1 = v & $lm;
  v = (v >> 32) + r2;
  final int d2 = v & $lm;
  v = (v >> 32) + r3 - 0xffffffff;
  final int d3 = v & $lm;
  v = (v >> 32) + r4 - 0xfffffffe;
  final int d4 = v & $lm;
  v = (v >> 32) + r5 - 0xffffffff;
  final int d5 = v & $lm;
  v = (v >> 32) + r6 - 0xffffffff;
  final int d6 = v & $lm;
  v = (v >> 32) + r7 - 0xffffffff;
  final int d7 = v & $lm;
  v = (v >> 32) + r8 - 0xffffffff;
  final int d8 = v & $lm;
  v = (v >> 32) + r9 - 0xffffffff;
  final int d9 = v & $lm;
  v = (v >> 32) + r10 - 0xffffffff;
  final int d10 = v & $lm;
  v = (v >> 32) + r11 - 0xffffffff;
  final int d11 = v & $lm;
  final int keep = (v >> 32) + c;
  s[o] = d0 ^ ((d0 ^ r0) & keep);
  s[o + 1] = d1 ^ ((d1 ^ r1) & keep);
  s[o + 2] = d2 ^ ((d2 ^ r2) & keep);
  s[o + 3] = d3 ^ ((d3 ^ r3) & keep);
  s[o + 4] = d4 ^ ((d4 ^ r4) & keep);
  s[o + 5] = d5 ^ ((d5 ^ r5) & keep);
  s[o + 6] = d6 ^ ((d6 ^ r6) & keep);
  s[o + 7] = d7 ^ ((d7 ^ r7) & keep);
  s[o + 8] = d8 ^ ((d8 ^ r8) & keep);
  s[o + 9] = d9 ^ ((d9 ^ r9) & keep);
  s[o + 10] = d10 ^ ((d10 ^ r10) & keep);
  s[o + 11] = d11 ^ ((d11 ^ r11) & keep);
}

/// s[o] = s[a]^2 / R mod p: [_mulP384] with each cross product computed
/// once and doubled. [o] may be [a].
@pragma('vm:unsafe:no-bounds-checks')
void _sqrP384(Uint32List s, int o, int a) {
  // In range: o, a are from 0 to s.length - 12, and every index is one of them plus 0 to 11.
  final n = s.length - 12;
  if ((o | a) < 0 || o > n || a > n) _outside();
  final int a0 = s[a],
      a1 = s[a + 1],
      a2 = s[a + 2],
      a3 = s[a + 3],
      a4 = s[a + 4],
      a5 = s[a + 5],
      a6 = s[a + 6],
      a7 = s[a + 7],
      a8 = s[a + 8],
      a9 = s[a + 9],
      a10 = s[a + 10],
      a11 = s[a + 11];
  int x, lo, hi, u, c = 0;
  // column 0
  final int q0 = (x = a0 * a0) & $lm;
  int hp = x >>> 32;
  // column 1
  lo = (x = a0 * a1) & $lm;
  hi = x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c + q0;
  final int q1 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 2
  lo = (x = a0 * a2) & $lm;
  hi = x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a1 * a1) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q1;
  final int q2 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 3
  lo = (x = a0 * a3) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a2) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c + q2 - q0;
  final int q3 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 4
  lo = (x = a0 * a4) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a3) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a2 * a2) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q3 - q1 - q0;
  final int q4 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 5
  lo = (x = a0 * a5) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a4) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a3) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c + q4 - q2 - q1;
  final int q5 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 6
  lo = (x = a0 * a6) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a5) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a4) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a3 * a3) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q5 - q3 - q2;
  final int q6 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 7
  lo = (x = a0 * a7) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a6) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a5) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a4) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c + q6 - q4 - q3;
  final int q7 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 8
  lo = (x = a0 * a8) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a7) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a6) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a5) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a4 * a4) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q7 - q5 - q4;
  final int q8 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 9
  lo = (x = a0 * a9) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a8) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a7) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a6) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * a5) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c + q8 - q6 - q5;
  final int q9 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 10
  lo = (x = a0 * a10) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a8) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a7) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * a6) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a5 * a5) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q9 - q7 - q6;
  final int q10 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 11
  lo = (x = a0 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a8) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * a7) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * a6) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c + q10 - q8 - q7;
  final int q11 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 12
  lo = (x = a1 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a2 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * a8) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * a7) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a6 * a6) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q11 - q9 - q8 + q0;
  final int r0 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 13
  lo = (x = a2 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a3 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * a8) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * a7) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c - q10 - q9 + q1;
  final int r1 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 14
  lo = (x = a3 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a4 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * a8) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a7 * a7) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q11 - q10 + q2;
  final int r2 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 15
  lo = (x = a4 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a5 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * a8) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c - q11 + q3;
  final int r3 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 16
  lo = (x = a5 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a6 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * a9) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a8 * a8) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q4;
  final int r4 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 17
  lo = (x = a6 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a7 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * a9) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c + q5;
  final int r5 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 18
  lo = (x = a7 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a8 * a10) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a9 * a9) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q6;
  final int r6 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 19
  lo = (x = a8 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a9 * a10) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c + q7;
  final int r7 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 20
  lo = (x = a9 * a11) & $lm;
  hi = x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a10 * a10) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q8;
  final int r8 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 21
  lo = (x = a10 * a11) & $lm;
  hi = x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c + q9;
  final int r9 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 22
  lo = (x = a11 * a11) & $lm;
  hi = x >>> 32;
  u = lo + hp + c + q10;
  final int r10 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 23
  u = hp + c + q11;
  final int r11 = u & $lm;
  c = u >> 32;
  // r - p, kept unless it borrows
  int v = r0 - 0xffffffff;
  final int d0 = v & $lm;
  v = (v >> 32) + r1;
  final int d1 = v & $lm;
  v = (v >> 32) + r2;
  final int d2 = v & $lm;
  v = (v >> 32) + r3 - 0xffffffff;
  final int d3 = v & $lm;
  v = (v >> 32) + r4 - 0xfffffffe;
  final int d4 = v & $lm;
  v = (v >> 32) + r5 - 0xffffffff;
  final int d5 = v & $lm;
  v = (v >> 32) + r6 - 0xffffffff;
  final int d6 = v & $lm;
  v = (v >> 32) + r7 - 0xffffffff;
  final int d7 = v & $lm;
  v = (v >> 32) + r8 - 0xffffffff;
  final int d8 = v & $lm;
  v = (v >> 32) + r9 - 0xffffffff;
  final int d9 = v & $lm;
  v = (v >> 32) + r10 - 0xffffffff;
  final int d10 = v & $lm;
  v = (v >> 32) + r11 - 0xffffffff;
  final int d11 = v & $lm;
  final int keep = (v >> 32) + c;
  s[o] = d0 ^ ((d0 ^ r0) & keep);
  s[o + 1] = d1 ^ ((d1 ^ r1) & keep);
  s[o + 2] = d2 ^ ((d2 ^ r2) & keep);
  s[o + 3] = d3 ^ ((d3 ^ r3) & keep);
  s[o + 4] = d4 ^ ((d4 ^ r4) & keep);
  s[o + 5] = d5 ^ ((d5 ^ r5) & keep);
  s[o + 6] = d6 ^ ((d6 ^ r6) & keep);
  s[o + 7] = d7 ^ ((d7 ^ r7) & keep);
  s[o + 8] = d8 ^ ((d8 ^ r8) & keep);
  s[o + 9] = d9 ^ ((d9 ^ r9) & keep);
  s[o + 10] = d10 ^ ((d10 ^ r10) & keep);
  s[o + 11] = d11 ^ ((d11 ^ r11) & keep);
}

/// s[o] = s[a] * s[b] / R mod n, for P-384's n: [$Mont.mul] written out.
///
/// The limbs 6 to 11 of n are all ones, so q n 2^(32 k) is q times the
/// limbs 0 to 5 of n at columns k to k + 5, -q at k + 6 and q at k + 12:
/// 72 products for the reduction instead of 144. [o] may be [a] or [b].
@pragma('vm:unsafe:no-bounds-checks')
void _mulP384n(Uint32List s, int o, int a, int b) {
  // In range: o, a, b are from 0 to s.length - 12, and every index is one of them plus 0 to 11.
  final n = s.length - 12;
  if ((o | a | b) < 0 || o > n || a > n || b > n) _outside();
  final int a0 = s[a],
      a1 = s[a + 1],
      a2 = s[a + 2],
      a3 = s[a + 3],
      a4 = s[a + 4],
      a5 = s[a + 5],
      a6 = s[a + 6],
      a7 = s[a + 7],
      a8 = s[a + 8],
      a9 = s[a + 9],
      a10 = s[a + 10],
      a11 = s[a + 11];
  final int b0 = s[b],
      b1 = s[b + 1],
      b2 = s[b + 2],
      b3 = s[b + 3],
      b4 = s[b + 4],
      b5 = s[b + 5],
      b6 = s[b + 6],
      b7 = s[b + 7],
      b8 = s[b + 8],
      b9 = s[b + 9],
      b10 = s[b + 10],
      b11 = s[b + 11];
  int x, lo, hi, u, c = 0, hp = 0;
  // column 0
  lo = (x = a0 * b0) & $lm;
  hi = x >>> 32;
  u = lo;
  final int q0 = (u * 0xe88fdc45) & $lm;
  u += (x = q0 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 1
  lo = (x = a0 * b1) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b0) & $lm;
  hi += x >>> 32;
  lo += (x = q0 * 0xecec196a) & $lm;
  hi += x >>> 32;
  u = lo + hp + c;
  final int q1 = (u * 0xe88fdc45) & $lm;
  u += (x = q1 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 2
  lo = (x = a0 * b2) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b0) & $lm;
  hi += x >>> 32;
  lo += (x = q1 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q0 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  u = lo + hp + c;
  final int q2 = (u * 0xe88fdc45) & $lm;
  u += (x = q2 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 3
  lo = (x = a0 * b3) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b0) & $lm;
  hi += x >>> 32;
  lo += (x = q2 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q1 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q0 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  u = lo + hp + c;
  final int q3 = (u * 0xe88fdc45) & $lm;
  u += (x = q3 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 4
  lo = (x = a0 * b4) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b0) & $lm;
  hi += x >>> 32;
  lo += (x = q3 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q2 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q1 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q0 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  u = lo + hp + c;
  final int q4 = (u * 0xe88fdc45) & $lm;
  u += (x = q4 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 5
  lo = (x = a0 * b5) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b0) & $lm;
  hi += x >>> 32;
  lo += (x = q4 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q3 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q2 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q1 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q0 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c;
  final int q5 = (u * 0xe88fdc45) & $lm;
  u += (x = q5 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 6
  lo = (x = a0 * b6) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b0) & $lm;
  hi += x >>> 32;
  lo += (x = q5 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q4 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q3 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q2 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q1 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q0;
  final int q6 = (u * 0xe88fdc45) & $lm;
  u += (x = q6 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 7
  lo = (x = a0 * b7) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b0) & $lm;
  hi += x >>> 32;
  lo += (x = q6 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q5 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q4 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q3 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q2 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q1;
  final int q7 = (u * 0xe88fdc45) & $lm;
  u += (x = q7 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 8
  lo = (x = a0 * b8) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b0) & $lm;
  hi += x >>> 32;
  lo += (x = q7 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q6 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q5 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q4 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q3 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q2;
  final int q8 = (u * 0xe88fdc45) & $lm;
  u += (x = q8 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 9
  lo = (x = a0 * b9) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b0) & $lm;
  hi += x >>> 32;
  lo += (x = q8 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q7 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q6 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q5 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q4 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q3;
  final int q9 = (u * 0xe88fdc45) & $lm;
  u += (x = q9 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 10
  lo = (x = a0 * b10) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b0) & $lm;
  hi += x >>> 32;
  lo += (x = q9 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q8 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q7 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q6 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q5 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q4;
  final int q10 = (u * 0xe88fdc45) & $lm;
  u += (x = q10 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 11
  lo = (x = a0 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b0) & $lm;
  hi += x >>> 32;
  lo += (x = q10 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q9 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q8 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q7 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q6 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q5;
  final int q11 = (u * 0xe88fdc45) & $lm;
  u += (x = q11 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 12
  lo = (x = a1 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a2 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b1) & $lm;
  hi += x >>> 32;
  lo += (x = q11 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q10 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q9 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q8 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q7 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q6 + q0;
  final int r0 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 13
  lo = (x = a2 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a3 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b2) & $lm;
  hi += x >>> 32;
  lo += (x = q11 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q10 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q9 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q8 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q7 + q1;
  final int r1 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 14
  lo = (x = a3 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a4 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b3) & $lm;
  hi += x >>> 32;
  lo += (x = q11 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q10 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q9 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q8 + q2;
  final int r2 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 15
  lo = (x = a4 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a5 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b4) & $lm;
  hi += x >>> 32;
  lo += (x = q11 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q10 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q9 + q3;
  final int r3 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 16
  lo = (x = a5 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a6 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b6) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b5) & $lm;
  hi += x >>> 32;
  lo += (x = q11 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q10 + q4;
  final int r4 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 17
  lo = (x = a6 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a7 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b7) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b6) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q11 + q5;
  final int r5 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 18
  lo = (x = a7 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a8 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a9 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b8) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b7) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q6;
  final int r6 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 19
  lo = (x = a8 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a9 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a10 * b9) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b8) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q7;
  final int r7 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 20
  lo = (x = a9 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a10 * b10) & $lm;
  hi += x >>> 32;
  lo += (x = a11 * b9) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q8;
  final int r8 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 21
  lo = (x = a10 * b11) & $lm;
  hi = x >>> 32;
  lo += (x = a11 * b10) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q9;
  final int r9 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 22
  lo = (x = a11 * b11) & $lm;
  hi = x >>> 32;
  u = lo + hp + c + q10;
  final int r10 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 23
  u = hp + c + q11;
  final int r11 = u & $lm;
  c = u >> 32;
  // r - n, kept unless it borrows
  int v = r0 - 0xccc52973;
  final int d0 = v & $lm;
  v = (v >> 32) + r1 - 0xecec196a;
  final int d1 = v & $lm;
  v = (v >> 32) + r2 - 0x48b0a77a;
  final int d2 = v & $lm;
  v = (v >> 32) + r3 - 0x581a0db2;
  final int d3 = v & $lm;
  v = (v >> 32) + r4 - 0xf4372ddf;
  final int d4 = v & $lm;
  v = (v >> 32) + r5 - 0xc7634d81;
  final int d5 = v & $lm;
  v = (v >> 32) + r6 - 0xffffffff;
  final int d6 = v & $lm;
  v = (v >> 32) + r7 - 0xffffffff;
  final int d7 = v & $lm;
  v = (v >> 32) + r8 - 0xffffffff;
  final int d8 = v & $lm;
  v = (v >> 32) + r9 - 0xffffffff;
  final int d9 = v & $lm;
  v = (v >> 32) + r10 - 0xffffffff;
  final int d10 = v & $lm;
  v = (v >> 32) + r11 - 0xffffffff;
  final int d11 = v & $lm;
  final int keep = (v >> 32) + c;
  s[o] = d0 ^ ((d0 ^ r0) & keep);
  s[o + 1] = d1 ^ ((d1 ^ r1) & keep);
  s[o + 2] = d2 ^ ((d2 ^ r2) & keep);
  s[o + 3] = d3 ^ ((d3 ^ r3) & keep);
  s[o + 4] = d4 ^ ((d4 ^ r4) & keep);
  s[o + 5] = d5 ^ ((d5 ^ r5) & keep);
  s[o + 6] = d6 ^ ((d6 ^ r6) & keep);
  s[o + 7] = d7 ^ ((d7 ^ r7) & keep);
  s[o + 8] = d8 ^ ((d8 ^ r8) & keep);
  s[o + 9] = d9 ^ ((d9 ^ r9) & keep);
  s[o + 10] = d10 ^ ((d10 ^ r10) & keep);
  s[o + 11] = d11 ^ ((d11 ^ r11) & keep);
}

/// s[o] = s[a]^2 / R mod n: [_mulP384n] with each cross product computed
/// once and doubled. [o] may be [a].
@pragma('vm:unsafe:no-bounds-checks')
void _sqrP384n(Uint32List s, int o, int a) {
  // In range: o, a are from 0 to s.length - 12, and every index is one of them plus 0 to 11.
  final n = s.length - 12;
  if ((o | a) < 0 || o > n || a > n) _outside();
  final int a0 = s[a],
      a1 = s[a + 1],
      a2 = s[a + 2],
      a3 = s[a + 3],
      a4 = s[a + 4],
      a5 = s[a + 5],
      a6 = s[a + 6],
      a7 = s[a + 7],
      a8 = s[a + 8],
      a9 = s[a + 9],
      a10 = s[a + 10],
      a11 = s[a + 11];
  int x, lo, hi, u, c = 0, hp = 0;
  // column 0
  lo = (x = a0 * a0) & $lm;
  hi = x >>> 32;
  u = lo;
  final int q0 = (u * 0xe88fdc45) & $lm;
  u += (x = q0 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 1
  lo = (x = a0 * a1) & $lm;
  hi = x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = q0 * 0xecec196a) & $lm;
  hi += x >>> 32;
  u = lo + hp + c;
  final int q1 = (u * 0xe88fdc45) & $lm;
  u += (x = q1 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 2
  lo = (x = a0 * a2) & $lm;
  hi = x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a1 * a1) & $lm;
  hi += x >>> 32;
  lo += (x = q1 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q0 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  u = lo + hp + c;
  final int q2 = (u * 0xe88fdc45) & $lm;
  u += (x = q2 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 3
  lo = (x = a0 * a3) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a2) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = q2 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q1 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q0 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  u = lo + hp + c;
  final int q3 = (u * 0xe88fdc45) & $lm;
  u += (x = q3 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 4
  lo = (x = a0 * a4) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a3) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a2 * a2) & $lm;
  hi += x >>> 32;
  lo += (x = q3 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q2 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q1 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q0 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  u = lo + hp + c;
  final int q4 = (u * 0xe88fdc45) & $lm;
  u += (x = q4 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 5
  lo = (x = a0 * a5) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a4) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a3) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = q4 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q3 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q2 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q1 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q0 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c;
  final int q5 = (u * 0xe88fdc45) & $lm;
  u += (x = q5 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 6
  lo = (x = a0 * a6) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a5) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a4) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a3 * a3) & $lm;
  hi += x >>> 32;
  lo += (x = q5 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q4 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q3 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q2 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q1 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q0;
  final int q6 = (u * 0xe88fdc45) & $lm;
  u += (x = q6 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 7
  lo = (x = a0 * a7) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a6) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a5) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a4) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = q6 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q5 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q4 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q3 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q2 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q1;
  final int q7 = (u * 0xe88fdc45) & $lm;
  u += (x = q7 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 8
  lo = (x = a0 * a8) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a7) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a6) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a5) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a4 * a4) & $lm;
  hi += x >>> 32;
  lo += (x = q7 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q6 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q5 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q4 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q3 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q2;
  final int q8 = (u * 0xe88fdc45) & $lm;
  u += (x = q8 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 9
  lo = (x = a0 * a9) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a8) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a7) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a6) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * a5) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = q8 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q7 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q6 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q5 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q4 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q3;
  final int q9 = (u * 0xe88fdc45) & $lm;
  u += (x = q9 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 10
  lo = (x = a0 * a10) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a8) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a7) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * a6) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a5 * a5) & $lm;
  hi += x >>> 32;
  lo += (x = q9 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q8 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q7 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q6 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q5 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q4;
  final int q10 = (u * 0xe88fdc45) & $lm;
  u += (x = q10 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 11
  lo = (x = a0 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a1 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a2 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a8) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * a7) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * a6) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = q10 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q9 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q8 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q7 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q6 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q5;
  final int q11 = (u * 0xe88fdc45) & $lm;
  u += (x = q11 * 0xccc52973) & $lm;
  hi += x >>> 32;
  c = u >> 32;
  hp = hi;
  // column 12
  lo = (x = a1 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a2 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a3 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * a8) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * a7) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a6 * a6) & $lm;
  hi += x >>> 32;
  lo += (x = q11 * 0xecec196a) & $lm;
  hi += x >>> 32;
  lo += (x = q10 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q9 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q8 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q7 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q6 + q0;
  final int r0 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 13
  lo = (x = a2 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a3 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a4 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * a8) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * a7) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = q11 * 0x48b0a77a) & $lm;
  hi += x >>> 32;
  lo += (x = q10 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q9 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q8 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q7 + q1;
  final int r1 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 14
  lo = (x = a3 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a4 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a5 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * a8) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a7 * a7) & $lm;
  hi += x >>> 32;
  lo += (x = q11 * 0x581a0db2) & $lm;
  hi += x >>> 32;
  lo += (x = q10 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q9 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q8 + q2;
  final int r2 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 15
  lo = (x = a4 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a5 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a6 * a9) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * a8) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = q11 * 0xf4372ddf) & $lm;
  hi += x >>> 32;
  lo += (x = q10 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q9 + q3;
  final int r3 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 16
  lo = (x = a5 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a6 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a7 * a9) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a8 * a8) & $lm;
  hi += x >>> 32;
  lo += (x = q11 * 0xc7634d81) & $lm;
  hi += x >>> 32;
  u = lo + hp + c - q10 + q4;
  final int r4 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 17
  lo = (x = a6 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a7 * a10) & $lm;
  hi += x >>> 32;
  lo += (x = a8 * a9) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c - q11 + q5;
  final int r5 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 18
  lo = (x = a7 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a8 * a10) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a9 * a9) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q6;
  final int r6 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 19
  lo = (x = a8 * a11) & $lm;
  hi = x >>> 32;
  lo += (x = a9 * a10) & $lm;
  hi += x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c + q7;
  final int r7 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 20
  lo = (x = a9 * a11) & $lm;
  hi = x >>> 32;
  lo += lo;
  hi += hi;
  lo += (x = a10 * a10) & $lm;
  hi += x >>> 32;
  u = lo + hp + c + q8;
  final int r8 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 21
  lo = (x = a10 * a11) & $lm;
  hi = x >>> 32;
  lo += lo;
  hi += hi;
  u = lo + hp + c + q9;
  final int r9 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 22
  lo = (x = a11 * a11) & $lm;
  hi = x >>> 32;
  u = lo + hp + c + q10;
  final int r10 = u & $lm;
  c = u >> 32;
  hp = hi;
  // column 23
  u = hp + c + q11;
  final int r11 = u & $lm;
  c = u >> 32;
  // r - n, kept unless it borrows
  int v = r0 - 0xccc52973;
  final int d0 = v & $lm;
  v = (v >> 32) + r1 - 0xecec196a;
  final int d1 = v & $lm;
  v = (v >> 32) + r2 - 0x48b0a77a;
  final int d2 = v & $lm;
  v = (v >> 32) + r3 - 0x581a0db2;
  final int d3 = v & $lm;
  v = (v >> 32) + r4 - 0xf4372ddf;
  final int d4 = v & $lm;
  v = (v >> 32) + r5 - 0xc7634d81;
  final int d5 = v & $lm;
  v = (v >> 32) + r6 - 0xffffffff;
  final int d6 = v & $lm;
  v = (v >> 32) + r7 - 0xffffffff;
  final int d7 = v & $lm;
  v = (v >> 32) + r8 - 0xffffffff;
  final int d8 = v & $lm;
  v = (v >> 32) + r9 - 0xffffffff;
  final int d9 = v & $lm;
  v = (v >> 32) + r10 - 0xffffffff;
  final int d10 = v & $lm;
  v = (v >> 32) + r11 - 0xffffffff;
  final int d11 = v & $lm;
  final int keep = (v >> 32) + c;
  s[o] = d0 ^ ((d0 ^ r0) & keep);
  s[o + 1] = d1 ^ ((d1 ^ r1) & keep);
  s[o + 2] = d2 ^ ((d2 ^ r2) & keep);
  s[o + 3] = d3 ^ ((d3 ^ r3) & keep);
  s[o + 4] = d4 ^ ((d4 ^ r4) & keep);
  s[o + 5] = d5 ^ ((d5 ^ r5) & keep);
  s[o + 6] = d6 ^ ((d6 ^ r6) & keep);
  s[o + 7] = d7 ^ ((d7 ^ r7) & keep);
  s[o + 8] = d8 ^ ((d8 ^ r8) & keep);
  s[o + 9] = d9 ^ ((d9 ^ r9) & keep);
  s[o + 10] = d10 ^ ((d10 ^ r10) & keep);
  s[o + 11] = d11 ^ ((d11 ^ r11) & keep);
}

/// s[o] = s[a] + s[b] mod p, for both below p: [$Mont.add] written out.
/// [o] may be [a] or [b].
@pragma('vm:unsafe:no-bounds-checks')
void _addP384(Uint32List s, int o, int a, int b) {
  // In range: o, a, b are from 0 to s.length - 12, and every index is one of them plus 0 to 11.
  final n = s.length - 12;
  if ((o | a | b) < 0 || o > n || a > n || b > n) _outside();
  int u = s[a] + s[b];
  final int r0 = u & $lm;
  u = (u >>> 32) + s[a + 1] + s[b + 1];
  final int r1 = u & $lm;
  u = (u >>> 32) + s[a + 2] + s[b + 2];
  final int r2 = u & $lm;
  u = (u >>> 32) + s[a + 3] + s[b + 3];
  final int r3 = u & $lm;
  u = (u >>> 32) + s[a + 4] + s[b + 4];
  final int r4 = u & $lm;
  u = (u >>> 32) + s[a + 5] + s[b + 5];
  final int r5 = u & $lm;
  u = (u >>> 32) + s[a + 6] + s[b + 6];
  final int r6 = u & $lm;
  u = (u >>> 32) + s[a + 7] + s[b + 7];
  final int r7 = u & $lm;
  u = (u >>> 32) + s[a + 8] + s[b + 8];
  final int r8 = u & $lm;
  u = (u >>> 32) + s[a + 9] + s[b + 9];
  final int r9 = u & $lm;
  u = (u >>> 32) + s[a + 10] + s[b + 10];
  final int r10 = u & $lm;
  u = (u >>> 32) + s[a + 11] + s[b + 11];
  final int r11 = u & $lm;
  // r - p, kept unless it borrows
  int v = r0 - 0xffffffff;
  final int d0 = v & $lm;
  v = (v >> 32) + r1;
  final int d1 = v & $lm;
  v = (v >> 32) + r2;
  final int d2 = v & $lm;
  v = (v >> 32) + r3 - 0xffffffff;
  final int d3 = v & $lm;
  v = (v >> 32) + r4 - 0xfffffffe;
  final int d4 = v & $lm;
  v = (v >> 32) + r5 - 0xffffffff;
  final int d5 = v & $lm;
  v = (v >> 32) + r6 - 0xffffffff;
  final int d6 = v & $lm;
  v = (v >> 32) + r7 - 0xffffffff;
  final int d7 = v & $lm;
  v = (v >> 32) + r8 - 0xffffffff;
  final int d8 = v & $lm;
  v = (v >> 32) + r9 - 0xffffffff;
  final int d9 = v & $lm;
  v = (v >> 32) + r10 - 0xffffffff;
  final int d10 = v & $lm;
  v = (v >> 32) + r11 - 0xffffffff;
  final int d11 = v & $lm;
  final int keep = (v >> 32) + (u >>> 32);
  s[o] = d0 ^ ((d0 ^ r0) & keep);
  s[o + 1] = d1 ^ ((d1 ^ r1) & keep);
  s[o + 2] = d2 ^ ((d2 ^ r2) & keep);
  s[o + 3] = d3 ^ ((d3 ^ r3) & keep);
  s[o + 4] = d4 ^ ((d4 ^ r4) & keep);
  s[o + 5] = d5 ^ ((d5 ^ r5) & keep);
  s[o + 6] = d6 ^ ((d6 ^ r6) & keep);
  s[o + 7] = d7 ^ ((d7 ^ r7) & keep);
  s[o + 8] = d8 ^ ((d8 ^ r8) & keep);
  s[o + 9] = d9 ^ ((d9 ^ r9) & keep);
  s[o + 10] = d10 ^ ((d10 ^ r10) & keep);
  s[o + 11] = d11 ^ ((d11 ^ r11) & keep);
}

/// s[o] = s[a] - s[b] mod p, for both below p: [$Mont.sub] written out.
/// [o] may be [a] or [b].
@pragma('vm:unsafe:no-bounds-checks')
void _subP384(Uint32List s, int o, int a, int b) {
  // In range: o, a, b are from 0 to s.length - 12, and every index is one of them plus 0 to 11.
  final n = s.length - 12;
  if ((o | a | b) < 0 || o > n || a > n || b > n) _outside();
  int u = s[a] - s[b];
  final int r0 = u & $lm;
  u = (u >> 32) + s[a + 1] - s[b + 1];
  final int r1 = u & $lm;
  u = (u >> 32) + s[a + 2] - s[b + 2];
  final int r2 = u & $lm;
  u = (u >> 32) + s[a + 3] - s[b + 3];
  final int r3 = u & $lm;
  u = (u >> 32) + s[a + 4] - s[b + 4];
  final int r4 = u & $lm;
  u = (u >> 32) + s[a + 5] - s[b + 5];
  final int r5 = u & $lm;
  u = (u >> 32) + s[a + 6] - s[b + 6];
  final int r6 = u & $lm;
  u = (u >> 32) + s[a + 7] - s[b + 7];
  final int r7 = u & $lm;
  u = (u >> 32) + s[a + 8] - s[b + 8];
  final int r8 = u & $lm;
  u = (u >> 32) + s[a + 9] - s[b + 9];
  final int r9 = u & $lm;
  u = (u >> 32) + s[a + 10] - s[b + 10];
  final int r10 = u & $lm;
  u = (u >> 32) + s[a + 11] - s[b + 11];
  final int r11 = u & $lm;
  // add p back after a borrow: m is all ones then, and 0 otherwise
  final int m = u >> 32;
  u = r0 + (m & $lm);
  s[o] = u;
  u = (u >>> 32) + r1;
  s[o + 1] = u;
  u = (u >>> 32) + r2;
  s[o + 2] = u;
  u = (u >>> 32) + r3 + (m & $lm);
  s[o + 3] = u;
  u = (u >>> 32) + r4 + (m & 0xfffffffe);
  s[o + 4] = u;
  u = (u >>> 32) + r5 + (m & $lm);
  s[o + 5] = u;
  u = (u >>> 32) + r6 + (m & $lm);
  s[o + 6] = u;
  u = (u >>> 32) + r7 + (m & $lm);
  s[o + 7] = u;
  u = (u >>> 32) + r8 + (m & $lm);
  s[o + 8] = u;
  u = (u >>> 32) + r9 + (m & $lm);
  s[o + 9] = u;
  u = (u >>> 32) + r10 + (m & $lm);
  s[o + 10] = u;
  u = (u >>> 32) + r11 + (m & $lm);
  s[o + 11] = u;
}

/// Throws the [RangeError] of an index outside the work list.
@pragma('vm:never-inline')
Never _outside() => throw RangeError('an index outside the work list');
