// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Arithmetic modulo the primes of the elliptic curves, for the VM: limbs of
// 32 bits in a 64-bit int. On the web, arith_32bit.dart takes its place.
// The two twins export the same names; the curve code in ec.dart reads only
// these, so each twin can change without the other.

import 'dart:typed_data';

part 'bp256_64bit.dart';
part 'bp384_64bit.dart';
part 'bp512_64bit.dart';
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
/// For the p of P-256, secp256k1, P-384, P-521 and the three Brainpool
/// curves, [mul], [add] and [sub] run the written-out versions, and so does
/// [mul] for the n of each; [mul] of a value by itself squares it.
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
    if (identical(m, $bp256p)) {
      if (a == b) {
        _sqrBp256(s, o, a);
      } else {
        _mulBp256(s, o, a, b);
      }
      return;
    }
    if (identical(m, $bp256n)) {
      if (a == b) {
        _sqrBp256n(s, o, a);
      } else {
        _mulBp256n(s, o, a, b);
      }
      return;
    }
    if (identical(m, $bp384p)) {
      if (a == b) {
        _sqrBp384(s, o, a);
      } else {
        _mulBp384(s, o, a, b);
      }
      return;
    }
    if (identical(m, $bp384n)) {
      if (a == b) {
        _sqrBp384n(s, o, a);
      } else {
        _mulBp384n(s, o, a, b);
      }
      return;
    }
    if (identical(m, $bp512p)) {
      if (a == b) {
        _sqrBp512(s, o, a);
      } else {
        _wideBp512(s, o, a, b);
        _redBp512(s, o);
      }
      return;
    }
    if (identical(m, $bp512n)) {
      if (a == b) {
        _sqrBp512n(s, o, a);
      } else {
        _wideBp512(s, o, a, b);
        _redBp512n(s, o);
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
    if (identical(m, $bp256p)) {
      _addBp256(s, o, a, b);
      return;
    }
    if (identical(m, $bp384p)) {
      _addBp384(s, o, a, b);
      return;
    }
    if (identical(m, $bp512p)) {
      _addBp512(s, o, a, b);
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
    if (identical(m, $bp256p)) {
      _subBp256(s, o, a, b);
      return;
    }
    if (identical(m, $bp384p)) {
      _subBp384(s, o, a, b);
      return;
    }
    if (identical(m, $bp512p)) {
      _subBp512(s, o, a, b);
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

// brainpoolP256r1 of RFC 5639: y^2 = x^3 + a x + b over GF(p), in 32-bit limbs,
// least significant first, held as its twist y^2 = x^3 - 3x + b' of the
// same RFC: (x, y) goes to (x u^2, y u^3), for the u with a u^4 = -3.
// Generated by a script that takes the curve from python-ecdsa and G from
// pyca/cryptography, and checks p and n prime, G on the curve, its image
// on the twist, and cryptography taking n - 1 as a private key and
// refusing n.

/// p
const $bp256p = [
  0x1f6e5377, 0x2013481d, 0xd5262028, 0x6e3bf623, 0x9d838d72, 0x3e660a90, //
  0xa1eea9bc, 0xa9fb57db
];

/// n, the order of G
const $bp256n = [
  0x974856a7, 0x901e0e82, 0xb561a6f7, 0x8c397aa3, 0x9d838d71, 0x3e660a90, //
  0xa1eea9bc, 0xa9fb57db
];

/// R^2 mod p, R = 2^256
const $bp256pR2 = [
  0xa6465b6c, 0x8cfedf7b, 0x614d4f4d, 0x5cce4c26, 0x6b1ac807, 0xa1ecdacd, //
  0xe5957fa8, 0x4717aa21
];

/// R^2 mod n
const $bp256nR2 = [
  0x3312fca6, 0xe1d8d8de, 0x1134e4a0, 0xf35d176a, 0x6c815cb0, 0x9b7f25e7, //
  0xc3236762, 0x0b25f1b9
];

/// 1 in Montgomery form mod p: R mod p
const $bp256pOne = [
  0xe091ac89, 0xdfecb7e2, 0x2ad9dfd7, 0x91c409dc, 0x627c728d, 0xc199f56f, //
  0x5e115643, 0x5604a824
];

/// b' = b u^6 of the twist, in Montgomery form
const $bp256b = [
  0x3e842369, 0xec09f825, 0xc1d93e3d, 0x5378207c, 0x172a7c7a, 0xd36e5b31, //
  0x24b0c673, 0x1969294c
];

/// x of G on the twist, in Montgomery form
const $bp256gx = [
  0xd918b12c, 0x39769890, 0xb0d7666d, 0x5e24bdc5, 0x1bee1da0, 0xd5295b44, //
  0x68633fae, 0x2971dc40
];

/// y of G on the twist, in Montgomery form
const $bp256gy = [
  0xb96c41ca, 0x189d1ebb, 0x7b35abec, 0x0fee4bdd, 0x6a7e0bc0, 0x37e44867, //
  0x79f17e30, 0x8bb1e312
];

/// u^2 R^2 mod p: a product with it takes a plain x to the twist, in
/// Montgomery form
const $bp256in2 = [
  0x5c5b8f5a, 0xf4d90f96, 0x3381d5fc, 0x68010a61, 0x41fca338, 0xaa10a352, //
  0x7a69ec58, 0x80ded632
];

/// u^3 R^2 mod p: the same for a plain y
const $bp256in3 = [
  0xc087cf26, 0x326fd160, 0x318450a5, 0x7b09c877, 0x586eb3e2, 0xfa150e96, //
  0xb060dccb, 0x9ff2c3bf
];

/// u^-2 mod p, plain: a product with it takes an x of the twist in
/// Montgomery form back, plain
const $bp256out2 = [
  0xef12f826, 0x551ee52b, 0x17b6aaaf, 0xdfe10fcb, 0xf8826dc3, 0xf2e6cf56, //
  0xd2b8dc9a, 0x79838c22
];

/// u^-3 mod p, plain: the same for a y
const $bp256out3 = [
  0x492006a2, 0x32a41879, 0xdcec2274, 0x838bc0bf, 0x5740955a, 0x6259ebb6, //
  0xeb15e51d, 0x042cc378
];

/// -p^-1 mod 2^32
const $bp256p0 = 0xcefd89b9;

/// -n^-1 mod 2^32
const $bp256n0 = 0xcbb40ee9;

// brainpoolP384r1 of RFC 5639: y^2 = x^3 + a x + b over GF(p), in 32-bit limbs,
// least significant first, held as its twist y^2 = x^3 - 3x + b' of the
// same RFC: (x, y) goes to (x u^2, y u^3), for the u with a u^4 = -3.
// Generated by a script that takes the curve from python-ecdsa and G from
// pyca/cryptography, and checks p and n prime, G on the curve, its image
// on the twist, and cryptography taking n - 1 as a private key and
// refusing n.

/// p
const $bp384p = [
  0x3107ec53, 0x87470013, 0x901d1a71, 0xacd3a729, 0x7fb71123, 0x12b1da19, //
  0xed5456b4, 0x152f7109, 0x50e641df, 0x0f5d6f7e, 0xa3386d28, 0x8cb91e82
];

/// n, the order of G
const $bp384n = [
  0xe9046565, 0x3b883202, 0x6b7fc310, 0xcf3ab6af, 0xac0425a7, 0x1f166e6c, //
  0xed5456b3, 0x152f7109, 0x50e641df, 0x0f5d6f7e, 0xa3386d28, 0x8cb91e82
];

/// R^2 mod p, R = 2^384
const $bp384pR2 = [
  0x40b64bde, 0x087cefff, 0x3d7fd965, 0x53528334, 0xc9940899, 0x8e28f99c, //
  0x9918d5af, 0x62140191, 0xa57e052c, 0xd5c6ef3b, 0x178df842, 0x36bf6883
];

/// R^2 mod n
const $bp384nR2 = [
  0xde771c8e, 0xac4ed3a2, 0x2f2b6b6e, 0x37264e20, 0x9802688a, 0x2a927e3b, //
  0x52d748ff, 0x574a74cb, 0x65165fdb, 0x8f886dc9, 0x614e97c2, 0x0ce8941a
];

/// 1 in Montgomery form mod p: R mod p
const $bp384pOne = [
  0xcef813ad, 0x78b8ffec, 0x6fe2e58e, 0x532c58d6, 0x8048eedc, 0xed4e25e6, //
  0x12aba94b, 0xead08ef6, 0xaf19be20, 0xf0a29081, 0x5cc792d7, 0x7346e17d
];

/// b' = b u^6 of the twist, in Montgomery form
const $bp384b = [
  0xd5a65daf, 0x1e2135df, 0x05dc58c5, 0xc67f0288, 0x348aa1c9, 0x8388fba9, //
  0xfcee4563, 0xe8274aae, 0xb6fe4ab1, 0x5937313b, 0x856368b8, 0x36e0cfc6
];

/// x of G on the twist, in Montgomery form
const $bp384gx = [
  0x3de0b08b, 0xce88dfbc, 0x64ce6e29, 0x2bc03b28, 0x998db1b9, 0x69ef5593, //
  0xd6ca31c1, 0x8d4c0e46, 0xd97aa97d, 0x9468c5c5, 0x93862a17, 0x261906d7
];

/// y of G on the twist, in Montgomery form
const $bp384gy = [
  0x570260ee, 0xc0f65320, 0x6afb221a, 0x392a96b7, 0x9c71b0a9, 0xe7ddc746, //
  0x79b715ad, 0xc9d614da, 0x150def13, 0xf1d2e291, 0xdb014219, 0x10cd2001
];

/// u^2 R^2 mod p: a product with it takes a plain x to the twist, in
/// Montgomery form
const $bp384in2 = [
  0xe3fb4901, 0x720d6fda, 0x2aee3691, 0xba6f4c24, 0x872a07f3, 0x9e6313d0, //
  0x214134fe, 0x8d3c5695, 0x068e9214, 0xe805118b, 0xb1aebd44, 0x8a37f9be
];

/// u^3 R^2 mod p: the same for a plain y
const $bp384in3 = [
  0xcf63cc2e, 0x1b64c195, 0xae6d5b18, 0x26d6a205, 0x6df3dca5, 0x9e9862c9, //
  0xf4373424, 0x28a6bcb1, 0xe94bb329, 0x0e752e74, 0x0d870e79, 0x2538b90b
];

/// u^-2 mod p, plain: a product with it takes an x of the twist in
/// Montgomery form back, plain
const $bp384out2 = [
  0xf93b40a8, 0x3ab689c5, 0x67356ae9, 0x5e3cab6a, 0xf673c091, 0xf3dfadab, //
  0x42032cf7, 0xea37a660, 0xcef3ba2c, 0x153cc51c, 0xc8ff083c, 0x1b60d9fe
];

/// u^-3 mod p, plain: the same for a y
const $bp384out3 = [
  0xdfd00d26, 0x58dc927c, 0x6ff20e47, 0x782f532b, 0xd225dfbb, 0x877b2750, //
  0xcf438c2f, 0x459889fa, 0xbac699de, 0x8f799d6e, 0xd917c4a6, 0x7e38cf40
];

/// -p^-1 mod 2^32
const $bp384p0 = 0xea9ec825;

/// -n^-1 mod 2^32
const $bp384n0 = 0x5cb5bb93;

// brainpoolP512r1 of RFC 5639: y^2 = x^3 + a x + b over GF(p), in 32-bit limbs,
// least significant first, held as its twist y^2 = x^3 - 3x + b' of the
// same RFC: (x, y) goes to (x u^2, y u^3), for the u with a u^4 = -3.
// Generated by a script that takes the curve from python-ecdsa and G from
// pyca/cryptography, and checks p and n prime, G on the curve, its image
// on the twist, and cryptography taking n - 1 as a private key and
// refusing n.

/// p
const $bp512p = [
  0x583a48f3, 0x28aa6056, 0x2d82c685, 0x2881ff2f, 0xe6a380e6, 0xaecda12a, //
  0x9bc66842, 0x7d4d9b00, 0x70330871, 0xd6639cca, 0xb3c9d20e, 0xcb308db3,
  0x33c9fc07, 0x3fd4e6ae, 0xdbe9c48b, 0xaadd9db8
];

/// n, the order of G
const $bp512n = [
  0x9ca90069, 0xb5879682, 0x085ddadd, 0x1db1d381, 0x7fac1047, 0x41866119, //
  0x4ca92619, 0x553e5c41, 0x70330870, 0xd6639cca, 0xb3c9d20e, 0xcb308db3,
  0x33c9fc07, 0x3fd4e6ae, 0xdbe9c48b, 0xaadd9db8
];

/// R^2 mod p, R = 2^512
const $bp512pR2 = [
  0x6158f205, 0x49ad144a, 0x27157905, 0x793fb130, 0x905affd3, 0x53b7f9bc, //
  0x83514a25, 0xe0c19a77, 0xd5898057, 0x19486fd8, 0xd42bff83, 0xa16daa5f,
  0x2056eecc, 0x202e1940, 0xa9ff6450, 0x3c4c9d05
];

/// R^2 mod n
const $bp512nR2 = [
  0xcda81671, 0xd2a3681e, 0x95283ddd, 0x0886b758, 0x33b7627f, 0x3ec64bd0, //
  0x2f0207e8, 0xa6f230c7, 0x3b790de3, 0xd7f9cc26, 0x2f16bbdf, 0x723c37a2,
  0x194b2e56, 0x95df1b4c, 0x718407b0, 0xa794586a
];

/// 1 in Montgomery form mod p: R mod p
const $bp512pOne = [
  0xa7c5b70d, 0xd7559fa9, 0xd27d397a, 0xd77e00d0, 0x195c7f19, 0x51325ed5, //
  0x643997bd, 0x82b264ff, 0x8fccf78e, 0x299c6335, 0x4c362df1, 0x34cf724c,
  0xcc3603f8, 0xc02b1951, 0x24163b74, 0x55226247
];

/// b' = b u^6 of the twist, in Montgomery form
const $bp512b = [
  0x03b6d155, 0xc7c0d84b, 0x1a251c87, 0x57827b89, 0xae6c8ba5, 0xae3c6c59, //
  0xedf66553, 0x8613cba9, 0xa009cee9, 0xca8a2ab6, 0xff16cc9f, 0xb42e6975,
  0xa3a9d8a5, 0xb5b14d01, 0xe0549b5b, 0x355016b2
];

/// x of G on the twist, in Montgomery form
const $bp512gx = [
  0xb232b5a4, 0x8ed65743, 0xac58271e, 0x9fd730c8, 0x61bb0d99, 0xf5adb86a, //
  0x03786475, 0x8126e250, 0xa8c6172d, 0x758b15ca, 0xe7829cf3, 0x13eae9f0,
  0x9f782221, 0x028a7e0e, 0xbd3f1d32, 0x8a904453
];

/// y of G on the twist, in Montgomery form
const $bp512gy = [
  0xf44bb245, 0x4875ebdd, 0x27af00ed, 0x930ea0fb, 0xe730f651, 0x8f1a9fc4, //
  0x734b44dc, 0xe6fca4c6, 0xda79a289, 0x145cbeaf, 0x975fd7a8, 0xf9aa9b5a,
  0x17f8d745, 0x58b16575, 0x6dc5f1ef, 0x76a0a40a
];

/// u^2 R^2 mod p: a product with it takes a plain x to the twist, in
/// Montgomery form
const $bp512in2 = [
  0xd2b87533, 0x2a4d7ca6, 0xfad23fbd, 0x14cee2c2, 0x46338026, 0xe1380308, //
  0x4b5754cd, 0x2539617b, 0xc3235f00, 0xafeb8a60, 0x26cf6fae, 0x3d37bf27,
  0xa6721799, 0x8a8dc135, 0xaaa2cbd2, 0x1aa58fd4
];

/// u^3 R^2 mod p: the same for a plain y
const $bp512in3 = [
  0x2e8e7c94, 0xb822cb29, 0x7f16596c, 0x2e00de3f, 0xe788e9fd, 0x5559d43b, //
  0xc1e8cfa0, 0xa3e4cfce, 0x1ea2eae0, 0xa4b54444, 0xa81ea285, 0x344155f1,
  0x0d38ff33, 0x9c6b1c7b, 0xb5f09519, 0x2c327886
];

/// u^-2 mod p, plain: a product with it takes an x of the twist in
/// Montgomery form back, plain
const $bp512out2 = [
  0xc6468574, 0xaa5aead7, 0x459dc6c1, 0x5091da99, 0xc5833a4b, 0x213ef2a7, //
  0xd8aa0c71, 0x9679e37a, 0x5fd1ddcf, 0xfaedaedd, 0x820cc174, 0xc69b89f1,
  0x98a6afdd, 0xa87dd605, 0x14b2efcb, 0x323bb83b
];

/// u^-3 mod p, plain: the same for a y
const $bp512out3 = [
  0x66561510, 0x19a08f2d, 0x01d50266, 0x89fc0e30, 0xe72ffb94, 0xb6fd5835, //
  0x3b42aec7, 0x08b48b1e, 0x8990e741, 0x0d38940c, 0x85917e84, 0xf20b4eac,
  0xea34d816, 0x04a92fd4, 0xdd2be98a, 0x478be7d4
];

/// -p^-1 mod 2^32
const $bp512p0 = 0x7d89efc5;

/// -n^-1 mod 2^32
const $bp512n0 = 0x0f1b7027;

/// The product of two limbs, or of a limb and a constant, for the written-out
/// kernels. On the JIT, a product in a function starts as one of small
/// integers and is compiled again the first time it overflows, and a function
/// that does so 16 times is never optimized: the hundreds of products of a
/// kernel would each count. Here they are one product, which overflows once.
/// Compiled ahead of time, it is inlined, and the code is the same.
@pragma('vm:prefer-inline')
int _m(int a, int b) => a * b;

/// Throws the [RangeError] of an index outside the work list.
@pragma('vm:never-inline')
Never _outside() => throw RangeError('an index outside the work list');
