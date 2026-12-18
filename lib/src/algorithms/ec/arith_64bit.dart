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
  /// (R mod m) at [o] already. [o] and [a] differ.
  void pow(Uint32List s, int o, int a, List<int> e) {
    for (int i = e.length - 1; i >= 0; --i) {
      final word = e[i];
      for (int k = 31; k >= 0; --k) {
        mul(s, o, o, o);
        if ((word >>> k) & 1 == 1) {
          mul(s, o, o, a);
        }
      }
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
