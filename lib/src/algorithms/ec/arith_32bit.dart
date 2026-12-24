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

// P-256 (secp256r1) of FIPS 186-5 and SEC 2: y^2 = x^3 - 3x + b over GF(p),
// in 16-bit limbs, least significant first. Generated by a script that
// takes G from pyca/cryptography, computes b from it, and checks p and n
// prime, n G the point at infinity, and cryptography taking n - 1 as a
// private key and refusing n.

/// p = 2^256 - 2^224 + 2^192 + 2^96 - 1
const $p256p = [
  0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x0000, 0x0000, //
  0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0xffff, 0xffff
];

/// n, the order of G
const $p256n = [
  0x2551, 0xfc63, 0xcac2, 0xf3b9, 0x9e84, 0xa717, 0xfaad, 0xbce6, //
  0xffff, 0xffff, 0xffff, 0xffff, 0x0000, 0x0000, 0xffff, 0xffff
];

/// R^2 mod p, R = 2^256: into Montgomery form
const $p256pR2 = [
  0x0003, 0x0000, 0x0000, 0x0000, 0xffff, 0xffff, 0xfffb, 0xffff, //
  0xfffe, 0xffff, 0xffff, 0xffff, 0xfffd, 0xffff, 0x0004, 0x0000
];

/// R^2 mod n
const $p256nR2 = [
  0xeea2, 0xbe79, 0x4c95, 0x8324, 0x6fa6, 0x49bd, 0x799c, 0x4699, //
  0xec59, 0x2b6b, 0xb239, 0x2845, 0x5620, 0xf3d9, 0x2d94, 0x66e1
];

/// 1 in Montgomery form mod p: R mod p
const $p256pOne = [
  0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0xffff, 0xffff, //
  0xffff, 0xffff, 0xffff, 0xffff, 0xfffe, 0xffff, 0x0000, 0x0000
];

/// b in Montgomery form
const $p256b = [
  0xbddf, 0x29c4, 0xdf62, 0xd89c, 0x3090, 0x7884, 0x05cd, 0xacf0, //
  0x2ed6, 0xf721, 0x20ab, 0xe5a2, 0x4834, 0x0487, 0x061d, 0xdc30
];

/// x of G in Montgomery form
const $p256gx = [
  0x143c, 0x18a9, 0x30d4, 0x79e7, 0xb601, 0x5fed, 0x95fc, 0x75ba, //
  0x2510, 0x7762, 0x732b, 0x79fb, 0x55c6, 0xa537, 0x5f76, 0x1890
];

/// y of G in Montgomery form
const $p256gy = [
  0x560a, 0xce95, 0x5357, 0xddf2, 0xe45c, 0xba19, 0xb8e4, 0x8b4a, //
  0xf325, 0xdd21, 0x8688, 0xd2e8, 0x5d85, 0x2588, 0xff18, 0x8571
];

/// -p^-1 mod 2^16
const $p256p0 = 0x0001;

/// -n^-1 mod 2^16
const $p256n0 = 0xbc4f;

// P-521 (secp521r1) of FIPS 186-5 and SEC 2: y^2 = x^3 - 3x + b over GF(p),
// in 16-bit limbs, least significant first. Generated by a script that
// takes G from pyca/cryptography, computes b from it, and checks p and n
// prime, n G the point at infinity, and cryptography taking n - 1 as a
// private key and refusing n.

/// p = 2^521 - 1
const $p521p = [
  0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, //
  0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
  0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
  0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
  0x01ff
];

/// n, the order of G
const $p521n = [
  0x6409, 0x9138, 0xb71e, 0xbb6f, 0x47ae, 0x899c, 0xc9b8, 0x3bb5, //
  0xa5d0, 0xf709, 0x0148, 0x7fcc, 0x966b, 0xbf2f, 0x8783, 0x5186,
  0xfffa, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
  0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
  0x01ff
];

/// R^2 mod p, R = 2^528: into Montgomery form
const $p521pR2 = [
  0x4000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, //
  0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
  0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
  0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
  0x0000
];

/// R^2 mod n
const $p521nR2 = [
  0xfbb8, 0x56c0, 0x5408, 0x351c, 0x3fb7, 0x42a2, 0x1d46, 0x2ef2, //
  0x171e, 0xe991, 0xada6, 0x8e57, 0x3583, 0x95e3, 0x0a7f, 0x4771,
  0xd13d, 0xcff3, 0x67bc, 0xa8e5, 0x6d61, 0x5bcc, 0x0d45, 0x492d,
  0x03d1, 0x2d8e, 0x383d, 0x8c44, 0x3afe, 0x5b5a, 0xa39a, 0x0391,
  0x01ea
];

/// 1 in Montgomery form mod p: R mod p
const $p521pOne = [
  0x0080, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, //
  0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
  0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
  0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
  0x0000
];

/// b in Montgomery form
const $p521b = [
  0x8014, 0xa81f, 0xea35, 0xa28f, 0x78f7, 0x961a, 0xc41e, 0xb9ef, //
  0x839a, 0xd8df, 0x5e9d, 0x2960, 0xbd8b, 0x3f49, 0xa8f6, 0x0c9c,
  0xf0ab, 0x7884, 0xc8c7, 0x5a44, 0xf9dc, 0xd98a, 0x2dcc, 0x6d39,
  0x7751, 0x42a0, 0xd05b, 0x4d10, 0x0fc9, 0x0e4d, 0xb0c7, 0x9f5c,
  0x00ca
];

/// x of G in Montgomery form
const $p521gx = [
  0xb331, 0x72de, 0x18e1, 0xbf3f, 0x4dfc, 0xb521, 0xe0c2, 0xa459, //
  0x6f19, 0x7fd4, 0x93d1, 0x0ee0, 0x947f, 0xf3ac, 0x3bf7, 0xa5af,
  0xdd50, 0xa69e, 0xb035, 0x1457, 0x90fc, 0x9fda, 0x9c82, 0x3240,
  0x214e, 0xcada, 0xb311, 0x1f65, 0xe6cf, 0x0274, 0x5b82, 0xc703,
  0x0142
];

/// y of G in Montgomery form
const $p521gy = [
  0x2846, 0xe8b3, 0x3b4f, 0x5f4a, 0x2044, 0x3961, 0x4351, 0x9e38, //
  0xb09a, 0xd683, 0x809f, 0xa85c, 0x2062, 0x7a13, 0x4caf, 0xf739,
  0x164b, 0x9f33, 0x8b93, 0xd7de, 0x340b, 0xcda2, 0x24ab, 0x7aa2,
  0xeccc, 0x3e8d, 0xda16, 0x452f, 0x022e, 0x1de0, 0x3c4d, 0x94b5,
  0x001c
];

/// -p^-1 mod 2^16
const $p521p0 = 0x0001;

/// -n^-1 mod 2^16
const $p521n0 = 0x95c7;

// secp256k1 of SEC 2: y^2 = x^3 + 7 over GF(p), in 16-bit limbs, least
// significant first. Generated by a script that takes G from
// pyca/cryptography, computes b from it, and checks p and n prime, n G the
// point at infinity, and cryptography taking n - 1 as a private key and
// refusing n.

/// p = 2^256 - 2^32 - 977
const $k256p = [
  0xfc2f, 0xffff, 0xfffe, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, //
  0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
];

/// n, the order of G
const $k256n = [
  0x4141, 0xd036, 0x5e8c, 0xbfd2, 0xa03b, 0xaf48, 0xdce6, 0xbaae, //
  0xfffe, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
];

/// R^2 mod p, R = 2^256: into Montgomery form
const $k256pR2 = [
  0x90a1, 0x000e, 0x07a2, 0x0000, 0x0001, 0x0000, 0x0000, 0x0000, //
  0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
];

/// R^2 mod n
const $k256nR2 = [
  0xd140, 0x67d7, 0xf214, 0x896c, 0xf878, 0x0e7c, 0x96c2, 0x7414, //
  0x07c6, 0x5bcd, 0xf5e4, 0xe697, 0x9bc5, 0x81c6, 0x1cd5, 0x9d67
];

/// 1 in Montgomery form mod p: R mod p
const $k256pOne = [
  0x03d1, 0x0000, 0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, //
  0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
];

/// b = 7 in Montgomery form
const $k256b = [
  0x1ab7, 0x0000, 0x0007, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, //
  0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
];

/// 3 b = 21 in Montgomery form
const $k256b3 = [
  0x5025, 0x0000, 0x0015, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, //
  0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000
];

/// x of G in Montgomery form
const $k256gx = [
  0x2097, 0x487e, 0x2e5a, 0xd736, 0x66db, 0x29bc, 0x2953, 0x231e, //
  0x129c, 0x33fd, 0x48c0, 0x979f, 0x9f48, 0xe908, 0xe643, 0x9981
];

/// y of G in Montgomery form
const $k256gy = [
  0xabe2, 0xd3db, 0xa6d2, 0xb15e, 0xc64d, 0x1f1d, 0x5d5d, 0x8dfc, //
  0xc136, 0xac19, 0xb59a, 0x70b6, 0x82d6, 0xd4a5, 0x851f, 0xcf3f
];

/// -p^-1 mod 2^16
const $k256p0 = 0x3531;

/// -n^-1 mod 2^16
const $k256n0 = 0xb13f;
