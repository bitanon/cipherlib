// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Arithmetic modulo the primes of the elliptic curves, for the web: limbs of
// 16 bits, as an int there is a double, exact below 2^53, whose bit
// operators see 32 bits. The VM takes arith_64bit.dart.
// The two twins export the same names; the curve code in ec.dart reads only
// these, so each twin can change without the other.

import 'dart:typed_data';

/// Bits in a limb. A limb product plus two limbs is at most
/// (2^16 - 1)^2 + 2 (2^16 - 1) = 2^32 - 1, which bit operators keep whole.
const int $w = 16;

/// The mask of a limb
const int $lm = 0xFFFF;

/// log2 of [$w]: a bit position shifted right by it is a limb index
const int $wb = 4;

/// Arithmetic modulo an odd [m], in Montgomery form: a value a is held as
/// aR mod m, where R = 2^(w L) for L limbs.
///
/// Values live in a work list as L limbs each, least significant first.
/// The first L + 2 words of the list are the scratch of [mul], [add] and
/// [csub], so no value may sit there. No branch or index depends on a
/// value, only on the public modulus and exponents.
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
    for (int j = 0; j < l; ++j) {
      s[t + j] = s[a + j];
    }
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
// in 16-bit limbs, least significant first. Generated by a script that
// takes G from pyca/cryptography, computes b from it, and checks p and n
// prime, n G the point at infinity, and cryptography taking n - 1 as a
// private key and refusing n.

/// p = 2^384 - 2^128 - 2^96 + 2^32 - 1
const $p384p = [
  0xffff, 0xffff, 0x0000, 0x0000, 0x0000, 0x0000, 0xffff, 0xffff, //
  0xfffe, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
  0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
];

/// n, the order of G
const $p384n = [
  0x2973, 0xccc5, 0x196a, 0xecec, 0xa77a, 0x48b0, 0x0db2, 0x581a, //
  0x2ddf, 0xf437, 0x4d81, 0xc763, 0xffff, 0xffff, 0xffff, 0xffff,
  0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
];

/// R^2 mod p, R = 2^384: into Montgomery form
const $p384pR2 = [
  0x0001, 0x0000, 0xfffe, 0xffff, 0x0000, 0x0000, 0x0002, 0x0000, //
  0x0000, 0x0000, 0xfffe, 0xffff, 0x0000, 0x0000, 0x0002, 0x0000,
  0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
];

/// R^2 mod n
const $p384nR2 = [
  0x09a9, 0x19b4, 0x9b24, 0x2d31, 0xa419, 0xdf1a, 0x81e5, 0xff3d, //
  0x2947, 0xfcb8, 0x483a, 0xbc3e, 0x1cc5, 0x4aab, 0x4917, 0xd40d,
  0x6895, 0x2826, 0x5b7a, 0x3fb0, 0xbf21, 0x2b39, 0xee01, 0x0c84
];

/// 1 in Montgomery form mod p: R mod p
const $p384pOne = [
  0x0001, 0x0000, 0xffff, 0xffff, 0xffff, 0xffff, 0x0000, 0x0000, //
  0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
  0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
];

/// b in Montgomery form
const $p384b = [
  0x2dcc, 0x9d41, 0x8871, 0x0811, 0x32ec, 0x7a4c, 0xadd8, 0xf729, //
  0x022e, 0x1920, 0x209b, 0x77f2, 0x8ae2, 0x9493, 0x4bee, 0xe337,
  0x2094, 0x1f02, 0x21f4, 0xb62b, 0xbff9, 0x604f, 0x114b, 0xcd08
];

/// x of G in Montgomery form
const $p384gx = [
  0xb528, 0x49c0, 0x7566, 0x3dd0, 0xce38, 0xa0d6, 0x78e2, 0x20e3, //
  0x4d6e, 0x541b, 0x3afc, 0x879c, 0x0eff, 0x59a3, 0x8684, 0x6454,
  0xde2b, 0x614e, 0xf723, 0x812f, 0x1513, 0x299e, 0xadc2, 0x4d3a
];

/// y of G in Montgomery form
const $p384gy = [
  0xa4fe, 0x4b03, 0x3dad, 0x2304, 0xa9ac, 0x7bb4, 0xa8bf, 0xa1bf, //
  0xb050, 0x2e83, 0xe756, 0x8bad, 0xffd9, 0x68f4, 0x5219, 0xc6c3,
  0xa840, 0x3969, 0x0226, 0xdd80, 0xc5e9, 0x5a15, 0xabc2, 0x2b78
];

/// -p^-1 mod 2^16
const $p384p0 = 0x0001;

/// -n^-1 mod 2^16
const $p384n0 = 0xdc45;
