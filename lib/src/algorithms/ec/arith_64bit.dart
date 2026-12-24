// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Arithmetic modulo the primes of the elliptic curves, for the VM: limbs of
// 32 bits in a 64-bit int. On the web, arith_32bit.dart takes its place.
// The two twins export the same names; the curve code in ec.dart reads only
// these, so each twin can change without the other.

import 'dart:typed_data';

part 'k256_64bit.dart';
part 'p256_64bit.dart';
part 'p384_64bit.dart';
part 'p521_64bit.dart';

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
/// For the p of P-256, secp256k1, P-384 and P-521, [mul], [add] and [sub]
/// run the written-out versions, and so does [mul] for the n of each; [mul]
/// of a value by itself squares it.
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
    if (identical(m, $p256p)) {
      if (a == b) {
        _sqrP256(s, o, a);
      } else {
        _mulP256(s, o, a, b);
      }
      return;
    }
    if (identical(m, $k256p)) {
      if (a == b) {
        _sqrK256(s, o, a);
      } else {
        _mulK256(s, o, a, b);
      }
      return;
    }
    if (identical(m, $p384p)) {
      if (a == b) {
        _sqrP384(s, o, a);
      } else {
        _mulP384(s, o, a, b);
      }
      return;
    }
    if (identical(m, $p521p)) {
      if (a == b) {
        _sqrP521(s, o, a);
      } else {
        _mulP521(s, o, a, b);
      }
      return;
    }
    if (identical(m, $p256n)) {
      if (a == b) {
        _sqrP256n(s, o, a);
      } else {
        _mulP256n(s, o, a, b);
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
    if (identical(m, $p521n)) {
      if (a == b) {
        _sqrP521n(s, o, a);
      } else {
        _mulP521n(s, o, a, b);
      }
      return;
    }
    if (identical(m, $k256n)) {
      if (a == b) {
        _sqrK256n(s, o, a);
      } else {
        _mulK256n(s, o, a, b);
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
    final m = this.m;
    if (identical(m, $p256p)) {
      _addP256(s, o, a, b);
      return;
    }
    if (identical(m, $k256p)) {
      _addK256(s, o, a, b);
      return;
    }
    if (identical(m, $p384p)) {
      _addP384(s, o, a, b);
      return;
    }
    if (identical(m, $p521p)) {
      _addP521(s, o, a, b);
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
    if (identical(m, $p256p)) {
      _subP256(s, o, a, b);
      return;
    }
    if (identical(m, $k256p)) {
      _subK256(s, o, a, b);
      return;
    }
    if (identical(m, $p384p)) {
      _subP384(s, o, a, b);
      return;
    }
    if (identical(m, $p521p)) {
      _subP521(s, o, a, b);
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
/// limbs; each element is read as its low 8 bits. The limbs may hold more
/// bytes than [size]: the ones past the number are 0.
void $fromBytes(Uint32List s, int o, int n, List<int> bytes, int i, int size) {
  const per = $w >>> 3;
  for (int j = 0; j < n; ++j) {
    int v = 0;
    final at = i + size - 1 - j * per;
    for (int k = per - 1; k >= 0; --k) {
      if (at - k >= i) v = (v << 8) | (bytes[at - k] & 0xFF);
    }
    s[o + j] = v;
  }
}

/// Writes s[a], [n] limbs, to [out] from [i] as [size] big-endian bytes. The
/// limbs may hold more bytes than [size], for a value that fits in [size].
void $toBytes(Uint8List out, int i, int size, Uint32List s, int a, int n) {
  const per = $w >>> 3;
  for (int j = 0; j < n; ++j) {
    final v = s[a + j];
    final at = i + size - 1 - j * per;
    for (int k = 0; k < per; ++k) {
      if (at - k >= i) out[at - k] = (v >>> (8 * k)) & 0xFF;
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

// P-256 (secp256r1) of FIPS 186-5 and SEC 2: y^2 = x^3 - 3x + b over GF(p),
// in 32-bit limbs, least significant first. Generated by a script that
// takes G from pyca/cryptography, computes b from it, and checks p and n
// prime, n G the point at infinity, and cryptography taking n - 1 as a
// private key and refusing n.

/// p = 2^256 - 2^224 + 2^192 + 2^96 - 1
const $p256p = [
  0xffffffff, 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000, //
  0x00000001, 0xffffffff
];

/// n, the order of G
const $p256n = [
  0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, //
  0x00000000, 0xffffffff
];

/// R^2 mod p, R = 2^256: into Montgomery form
const $p256pR2 = [
  0x00000003, 0x00000000, 0xffffffff, 0xfffffffb, 0xfffffffe, 0xffffffff, //
  0xfffffffd, 0x00000004
];

/// R^2 mod n
const $p256nR2 = [
  0xbe79eea2, 0x83244c95, 0x49bd6fa6, 0x4699799c, 0x2b6bec59, 0x2845b239, //
  0xf3d95620, 0x66e12d94
];

/// 1 in Montgomery form mod p: R mod p
const $p256pOne = [
  0x00000001, 0x00000000, 0x00000000, 0xffffffff, 0xffffffff, 0xffffffff, //
  0xfffffffe, 0x00000000
];

/// b in Montgomery form
const $p256b = [
  0x29c4bddf, 0xd89cdf62, 0x78843090, 0xacf005cd, 0xf7212ed6, 0xe5a220ab, //
  0x04874834, 0xdc30061d
];

/// x of G in Montgomery form
const $p256gx = [
  0x18a9143c, 0x79e730d4, 0x5fedb601, 0x75ba95fc, 0x77622510, 0x79fb732b, //
  0xa53755c6, 0x18905f76
];

/// y of G in Montgomery form
const $p256gy = [
  0xce95560a, 0xddf25357, 0xba19e45c, 0x8b4ab8e4, 0xdd21f325, 0xd2e88688, //
  0x25885d85, 0x8571ff18
];

/// -p^-1 mod 2^32
const $p256p0 = 0x00000001;

/// -n^-1 mod 2^32
const $p256n0 = 0xee00bc4f;

// P-521 (secp521r1) of FIPS 186-5 and SEC 2: y^2 = x^3 - 3x + b over GF(p),
// in 32-bit limbs, least significant first. Generated by a script that
// takes G from pyca/cryptography, computes b from it, and checks p and n
// prime, n G the point at infinity, and cryptography taking n - 1 as a
// private key and refusing n.

/// p = 2^521 - 1
const $p521p = [
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, //
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x000001ff
];

/// n, the order of G
const $p521n = [
  0x91386409, 0xbb6fb71e, 0x899c47ae, 0x3bb5c9b8, 0xf709a5d0, 0x7fcc0148, //
  0xbf2f966b, 0x51868783, 0xfffffffa, 0xffffffff, 0xffffffff, 0xffffffff,
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x000001ff
];

/// R^2 mod p, R = 2^544: into Montgomery form
const $p521pR2 = [
  0x00000000, 0x00004000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, //
  0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
  0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000
];

/// R^2 mod n
const $p521nR2 = [
  0x61c64ca7, 0x1163115a, 0x4374a642, 0x18354a56, 0x0791d9dc, 0x5d4dd6d3, //
  0xd3402705, 0x4fb35b72, 0xb7756e3a, 0xcff3d142, 0xa8e567bc, 0x5bcc6d61,
  0x492d0d45, 0x2d8e03d1, 0x8c44383d, 0x5b5a3afe, 0x0000019a
];

/// 1 in Montgomery form mod p: R mod p
const $p521pOne = [
  0x00800000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, //
  0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
  0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000
];

/// b in Montgomery form
const $p521b = [
  0x8014654f, 0xea35a81f, 0x78f7a28f, 0xc41e961a, 0x839ab9ef, 0x5e9dd8df, //
  0xbd8b2960, 0xa8f63f49, 0xf0ab0c9c, 0xc8c77884, 0xf9dc5a44, 0x2dccd98a,
  0x77516d39, 0xd05b42a0, 0x0fc94d10, 0xb0c70e4d, 0x0000015c
];

/// x of G in Montgomery form
const $p521gx = [
  0xb331a163, 0x18e172de, 0x4dfcbf3f, 0xe0c2b521, 0x6f19a459, 0x93d17fd4, //
  0x947f0ee0, 0x3bf7f3ac, 0xdd50a5af, 0xb035a69e, 0x90fc1457, 0x9c829fda,
  0x214e3240, 0xb311cada, 0xe6cf1f65, 0x5b820274, 0x00000103
];

/// y of G in Montgomery form
const $p521gy = [
  0x28460e4a, 0x3b4fe8b3, 0x20445f4a, 0x43513961, 0xb09a9e38, 0x809fd683, //
  0x2062a85c, 0x4caf7a13, 0x164bf739, 0x8b939f33, 0x340bd7de, 0x24abcda2,
  0xeccc7aa2, 0xda163e8d, 0x022e452f, 0x3c4d1de0, 0x000000b5
];

/// -p^-1 mod 2^32
const $p521p0 = 0x00000001;

/// -n^-1 mod 2^32
const $p521n0 = 0x79a995c7;

// secp256k1 of SEC 2: y^2 = x^3 + 7 over GF(p), in 32-bit limbs, least
// significant first. Generated by a script that takes G from
// pyca/cryptography, computes b from it, and checks p and n prime, n G the
// point at infinity, and cryptography taking n - 1 as a private key and
// refusing n.

/// p = 2^256 - 2^32 - 977
const $k256p = [
  0xfffffc2f, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, //
  0xffffffff, 0xffffffff
];

/// n, the order of G
const $k256n = [
  0xd0364141, 0xbfd25e8c, 0xaf48a03b, 0xbaaedce6, 0xfffffffe, 0xffffffff, //
  0xffffffff, 0xffffffff
];

/// R^2 mod p, R = 2^256: into Montgomery form
const $k256pR2 = [
  0x000e90a1, 0x000007a2, 0x00000001, 0x00000000, 0x00000000, 0x00000000, //
  0x00000000, 0x00000000
];

/// R^2 mod n
const $k256nR2 = [
  0x67d7d140, 0x896cf214, 0x0e7cf878, 0x741496c2, 0x5bcd07c6, 0xe697f5e4, //
  0x81c69bc5, 0x9d671cd5
];

/// 1 in Montgomery form mod p: R mod p
const $k256pOne = [
  0x000003d1, 0x00000001, 0x00000000, 0x00000000, 0x00000000, 0x00000000, //
  0x00000000, 0x00000000
];

/// b = 7 in Montgomery form
const $k256b = [
  0x00001ab7, 0x00000007, 0x00000000, 0x00000000, 0x00000000, 0x00000000, //
  0x00000000, 0x00000000
];

/// 3 b = 21 in Montgomery form
const $k256b3 = [
  0x00005025, 0x00000015, 0x00000000, 0x00000000, 0x00000000, 0x00000000, //
  0x00000000, 0x00000000
];

/// x of G in Montgomery form
const $k256gx = [
  0x487e2097, 0xd7362e5a, 0x29bc66db, 0x231e2953, 0x33fd129c, 0x979f48c0, //
  0xe9089f48, 0x9981e643
];

/// y of G in Montgomery form
const $k256gy = [
  0xd3dbabe2, 0xb15ea6d2, 0x1f1dc64d, 0x8dfc5d5d, 0xac19c136, 0x70b6b59a, //
  0xd4a582d6, 0xcf3f851f
];

/// -p^-1 mod 2^32
const $k256p0 = 0xd2253531;

/// -n^-1 mod 2^32
const $k256n0 = 0x5588b13f;

/// Throws the [RangeError] of an index outside the work list.
@pragma('vm:never-inline')
Never _outside() => throw RangeError('an index outside the work list');
