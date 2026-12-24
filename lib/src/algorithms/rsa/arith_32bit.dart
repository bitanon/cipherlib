// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The Montgomery product of RSA, for the web: limbs of 20 bits, as an int
// there is a double, exact below 2^53, whose bit operators see 32 bits. The
// VM takes arith_64bit.dart. The two twins export the same names; the code
// in rsa.dart reads only these, so each twin can change without the other.

import 'dart:typed_data';

/// Bits in a limb. A product of two limbs is below 2^40, so a sum of 2^13
/// of them is exact.
const int $w = 20;

/// The mask of a limb
const int $lm = 0xFFFFF;

/// 2^w, and 2^-w: a product with it is exact
const double _up = 1048576;
const double _down = 1 / 1048576;

/// The Montgomery product modulo an odd [m] of [n] limbs, least significant
/// first: [mul] gives a b / R mod m, for R = 2^(w n).
///
/// No branch or index depends on a value, only on [n]. The products run on
/// copies of the limbs as doubles: a list of doubles is read with no
/// conversion, which halves the time of a product. The scratch holds those
/// copies and what the last product left: [wipe] zeroes it.
final class $Mod {
  $Mod._(this.m, this.n, this.m0, this._t, this._a, this._b, this._m);

  /// Takes the odd modulus [m], which it keeps and does not copy.
  factory $Mod(Uint32List m) {
    // -m^-1 mod 2^w by Newton's iteration: each step doubles the bits that
    // are right, from the 3 that x = m has for any odd m. The products stay
    // below 2^32 on 16 bits, which the last step widens to 20.
    final m0 = m[0];
    final low = m0 & 0xFFFF;
    int x = low;
    for (int i = 0; i < 3; ++i) {
      x = (x * ((2 - low * x) & 0xFFFF)) & 0xFFFF;
    }
    // x (2 - m0 x) mod 2^20, by the halves of 10 bits of each factor
    final y = (2 - _low(m0, x)) & $lm;
    x = _low(x, y);
    final n = m.length;
    return $Mod._(
      m,
      n,
      -x & $lm,
      Float64List(2 * n),
      Float64List(n),
      Float64List(n),
      Float64List(n),
    );
  }

  /// The VM twin leaves out its last subtraction of m while this is set;
  /// this twin always subtracts, which is within what that allows.
  bool lazy = false;

  /// The modulus
  final Uint32List m;

  /// The number of limbs
  final int n;

  /// -m^-1 mod 2^w
  final int m0;

  /// The q of each column, then the limbs of the result before the last
  /// subtraction
  final Float64List _t;

  /// The limbs of the two factors and of the modulus, as doubles
  final Float64List _a, _b, _m;

  /// Returns a b mod 2^20, for [a] and [b] below 2^20.
  static int _low(int a, int b) {
    final al = a & 0x3FF, ah = a >>> 10;
    final bl = b & 0x3FF, bh = b >>> 10;
    return (al * bl + (((al * bh + ah * bl) & 0x3FF) << 10)) & $lm;
  }

  /// o = a * b / R mod m, for a below R and b below m; [o] may be [a] or
  /// [b]. Each list holds at least [n] limbs.
  ///
  /// Column k sums the products of limb i of a and limb k - i of b, and of
  /// the q of column i and limb k - i of m, where its own q makes the sum a
  /// multiple of 2^w, and its carry goes to column k + 1. A
  /// column has at most 2 n products below 2^40, so its sum is exact.
  void mul(Uint32List o, Uint32List a, Uint32List b) {
    final n = this.n;
    final im = this.m;
    final t = _t, fa = _a, fb = _b, m = _m;
    for (int j = 0; j < n; ++j) {
      fa[j] = a[j].toDouble();
      fb[j] = b[j].toDouble();
      m[j] = im[j].toDouble();
    }
    final m0 = this.m0.toDouble();
    final mm0 = m[0];
    final b0 = fb[0];
    double acc = 0;
    for (int k = 0; k < n; ++k) {
      int j = k;
      for (int i = 0; i < k; ++i, --j) {
        acc += fa[i] * fb[j] + t[i] * m[j];
      }
      acc += fa[k] * b0;
      // the low limb of the sum, then the low limb of its product by m0
      final x = (acc - (acc * _down).floorToDouble() * _up) * m0;
      final q = x - (x * _down).floorToDouble() * _up;
      t[k] = q;
      acc = ((acc + q * mm0) * _down).floorToDouble();
    }
    for (int k = n; k < 2 * n; ++k) {
      int j = n - 1;
      for (int i = k - n + 1; i < n; ++i, --j) {
        acc += fa[i] * fb[j] + t[i] * m[j];
      }
      final high = (acc * _down).floorToDouble();
      t[k] = acc - high * _up;
      acc = high;
    }
    _last(o, acc.toInt());
  }

  /// o = a * a / R mod m, for a below m, or below 2 m where 4 m is below
  /// R: [mul] of a by itself, with each product of two different limbs
  /// made once and counted twice. [o] may be [a].
  void sqr(Uint32List o, Uint32List a) {
    final n = this.n;
    final im = this.m;
    final t = _t, fa = _a, m = _m;
    for (int j = 0; j < n; ++j) {
      fa[j] = a[j].toDouble();
      m[j] = im[j].toDouble();
    }
    final m0 = this.m0.toDouble();
    final mm0 = m[0];
    double acc = 0;
    for (int k = 0; k < n; ++k) {
      // the limbs i below j = k - i, then the rest of the q
      final mid = (k + 1) >> 1;
      int i = 0, j = k;
      for (; i < mid; ++i, --j) {
        acc += 2 * fa[i] * fa[j] + t[i] * m[j];
      }
      for (; i < k; ++i, --j) {
        acc += t[i] * m[j];
      }
      if (k & 1 == 0) {
        final v = fa[k >> 1];
        acc += v * v;
      }
      final x = (acc - (acc * _down).floorToDouble() * _up) * m0;
      final q = x - (x * _down).floorToDouble() * _up;
      t[k] = q;
      acc = ((acc + q * mm0) * _down).floorToDouble();
    }
    for (int k = n; k < 2 * n; ++k) {
      final mid = (k + 1) >> 1;
      int i = k - n + 1, j = n - 1;
      for (; i < mid; ++i, --j) {
        acc += 2 * fa[i] * fa[j] + t[i] * m[j];
      }
      for (; i < n; ++i, --j) {
        acc += t[i] * m[j];
      }
      if (k & 1 == 0) {
        final v = fa[k >> 1];
        acc += v * v;
      }
      final high = (acc * _down).floorToDouble();
      t[k] = acc - high * _up;
      acc = high;
    }
    _last(o, acc.toInt());
  }

  /// o = the value in the scratch from n on, with [top] above it, less m
  /// unless that borrows.
  void _last(Uint32List o, int top) {
    final n = this.n;
    final m = this.m;
    final t = _t;
    int borrow = 0;
    for (int j = 0; j < n; ++j) {
      final x = t[n + j].toInt() - m[j] - borrow;
      o[j] = x & $lm;
      borrow = (x >> $w) & 1;
    }
    final keep = -(borrow & (top ^ 1)) & $lm;
    for (int j = 0; j < n; ++j) {
      final v = o[j];
      o[j] = v ^ ((t[n + j].toInt() ^ v) & keep);
    }
  }

  /// Zeroes the scratch.
  void wipe() {
    final n = this.n;
    final t = _t, a = _a, b = _b, m = _m;
    for (int j = 0; j < n; ++j) {
      t[j] = 0;
      t[n + j] = 0;
      a[j] = 0;
      b[j] = 0;
      m[j] = 0;
    }
  }
}

/// The limbs of a list as [$select] reads them: one in a word here, as a
/// word of 64 bits is not an int on the web.
typedef $Words = Uint32List;

/// The words of [limbs]: the limbs themselves.
$Words $words(Uint32List limbs) => limbs;

/// The bits of a window of the power of any exponent: 16 entries, which
/// [$select] reads. [$select32] is for the VM twin's window of 5.
const int $window = 4;

/// o = entry [index] of the 32 entries of [n] words in [table]: every
/// entry is read, and a mask keeps the one.
void $select32($Words o, $Words table, int n, int index) {
  for (int j = 0; j < n; ++j) {
    int v = 0;
    for (int k = 0; k < 32; ++k) {
      // -1 where k is the index, 0 elsewhere: k ^ index is below 2^16
      v |= table[k * n + j] & (((k ^ index) - 1) >> 16);
    }
    o[j] = v;
  }
}

/// o = entry [index] of the 16 entries of [n] words in [table]: every
/// entry is read, and a mask keeps the one.
///
/// A word at a time, with one write for the sixteen reads.
void $select($Words o, $Words table, int n, int index) {
  // In range: the table holds 16 n words and o holds n, and the last index
  // read is 15 n + n - 1.
  // -1 where k is the index, 0 elsewhere: k ^ index is below 2^16
  final m0 = (index - 1) >> 16, m1 = ((1 ^ index) - 1) >> 16;
  final m2 = ((2 ^ index) - 1) >> 16, m3 = ((3 ^ index) - 1) >> 16;
  final m4 = ((4 ^ index) - 1) >> 16, m5 = ((5 ^ index) - 1) >> 16;
  final m6 = ((6 ^ index) - 1) >> 16, m7 = ((7 ^ index) - 1) >> 16;
  final m8 = ((8 ^ index) - 1) >> 16, m9 = ((9 ^ index) - 1) >> 16;
  final m10 = ((10 ^ index) - 1) >> 16, m11 = ((11 ^ index) - 1) >> 16;
  final m12 = ((12 ^ index) - 1) >> 16, m13 = ((13 ^ index) - 1) >> 16;
  final m14 = ((14 ^ index) - 1) >> 16, m15 = ((15 ^ index) - 1) >> 16;
  for (int j = 0; j < n; ++j) {
    int at = j;
    int v = table[at] & m0;
    at += n;
    v |= table[at] & m1;
    at += n;
    v |= table[at] & m2;
    at += n;
    v |= table[at] & m3;
    at += n;
    v |= table[at] & m4;
    at += n;
    v |= table[at] & m5;
    at += n;
    v |= table[at] & m6;
    at += n;
    v |= table[at] & m7;
    at += n;
    v |= table[at] & m8;
    at += n;
    v |= table[at] & m9;
    at += n;
    v |= table[at] & m10;
    at += n;
    v |= table[at] & m11;
    at += n;
    v |= table[at] & m12;
    at += n;
    v |= table[at] & m13;
    at += n;
    v |= table[at] & m14;
    at += n;
    v |= table[at] & m15;
    o[j] = v;
  }
}

/// p = the prime of [count] words of 32 bits that a group of DH cuts from
/// the [words] of its constant, most significant first: two words of ones,
/// the first count - 4 words plus [x] - 1, and two words of ones. A word
/// goes into the limbs a byte at a time, as the bit operators see 32 bits.
void $prime(Uint32List p, int n, List<int> words, int count, int x) {
  int acc = 0, bits = 0, j = 0, c = x - 1;
  for (int i = 0; i < count; ++i) {
    int v = 0xFFFFFFFF;
    if (i >= 2 && i < count - 2) {
      c += words[count - 3 - i];
      v = c & 0xFFFFFFFF;
      c = c > 0xFFFFFFFF ? 1 : 0;
    }
    for (int s = 0; s < 32; s += 8) {
      acc |= ((v >>> s) & 0xFF) << bits;
      bits += 8;
      if (bits >= $w) {
        p[j++] = acc & $lm;
        acc >>>= $w;
        bits -= $w;
      }
    }
  }
  for (; j < n; ++j) {
    p[j] = acc;
    acc = 0;
  }
}
