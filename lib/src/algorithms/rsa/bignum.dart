// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../rsa.dart';

// Numbers as limbs of `$w` bits in a Uint32List, least significant first,
// over the Montgomery product of a twin. A step is a limb, a product of two
// limbs and a carry at most, which fits an int on the VM and stays exact on
// the web. No branch or index depends on a value, only on the lengths,
// except where a comment says the value is public.

/// 2^w: a sum divided by it is its carry, on the web too, where a shift
/// sees only 32 bits
const int _base = $lm + 1;

/// The limbs that [bits] bits take
int _limbs(int bits) => (bits + $w - 1) ~/ $w;

/// o = the big-endian number of the [len] bytes of [b] from [start], in [n]
/// limbs, which hold at least that many bytes.
void _load(Uint32List o, int n, Uint8List b, int start, int len) {
  int acc = 0, bits = 0, j = 0;
  for (int i = start + len - 1; i >= start; --i) {
    acc |= b[i] << bits;
    bits += 8;
    if (bits >= $w) {
      o[j++] = acc & $lm;
      acc >>>= $w;
      bits -= $w;
    }
  }
  for (; j < n; ++j) {
    o[j] = acc;
    acc = 0;
  }
}

/// Returns the [n] limbs of [a] as [len] big-endian bytes, for a value that
/// fits in them.
Uint8List _store(Uint32List a, int n, int len) {
  final out = Uint8List(len);
  int acc = 0, bits = 0, j = 0;
  for (int i = len - 1; i >= 0; --i) {
    if (bits < 8 && j < n) {
      acc |= a[j++] << bits;
      bits += $w;
    }
    out[i] = acc & 0xFF;
    acc >>>= 8;
    bits -= 8;
  }
  return out;
}

/// The bits of [a] without its leading zeros. It stops at the first limb
/// that is not zero, so it is for a value whose size is public.
int _bitLength(Uint32List a, int n) {
  int i = n - 1;
  while (i > 0 && a[i] == 0) {
    --i;
  }
  return i * $w + a[i].bitLength;
}

/// o = a + b, and returns the carry.
int _add(Uint32List o, Uint32List a, Uint32List b, int n) {
  int c = 0;
  for (int j = 0; j < n; ++j) {
    final x = a[j] + b[j] + c;
    o[j] = x & $lm;
    c = x >>> $w;
  }
  return c;
}

/// o = a - b, and returns the borrow.
int _sub(Uint32List o, Uint32List a, Uint32List b, int n) {
  int borrow = 0;
  for (int j = 0; j < n; ++j) {
    final x = a[j] - b[j] - borrow;
    o[j] = x & $lm;
    borrow = (x >> $w) & 1;
  }
  return borrow;
}

/// o = o + b if [bit] is 1, and o if it is 0.
void _addIf(Uint32List o, Uint32List b, int n, int bit) {
  final mask = -bit & $lm;
  int c = 0;
  for (int j = 0; j < n; ++j) {
    final x = o[j] + (b[j] & mask) + c;
    o[j] = x & $lm;
    c = x >>> $w;
  }
}

/// o = o - b if [bit] is 1, and o if it is 0.
void _subIf(Uint32List o, Uint32List b, int n, int bit) {
  final mask = -bit & $lm;
  int borrow = 0;
  for (int j = 0; j < n; ++j) {
    final x = o[j] - (b[j] & mask) - borrow;
    o[j] = x & $lm;
    borrow = (x >> $w) & 1;
  }
}

/// Returns 1 if a is below b, and 0 if not.
int _less(Uint32List a, Uint32List b, int n) {
  int borrow = 0;
  for (int j = 0; j < n; ++j) {
    borrow = ((a[j] - b[j] - borrow) >> $w) & 1;
  }
  return borrow;
}

/// Returns 0 if a equals b, and another number if not.
int _differ(Uint32List a, Uint32List b, int n) {
  int v = 0;
  for (int j = 0; j < n; ++j) {
    v |= a[j] ^ b[j];
  }
  return v;
}

/// Returns 0 if a is [v], a number below 2^w, and another number if not.
int _differs(Uint32List a, int n, int v) {
  int x = a[0] ^ v;
  for (int j = 1; j < n; ++j) {
    x |= a[j];
  }
  return x;
}

/// o = a + b mod m, for both below m. [o] may be [a] or [b].
void _modAdd(Uint32List o, Uint32List a, Uint32List b, Uint32List m, int n) {
  final c = _add(o, a, b, n);
  _subIf(o, m, n, c | (1 ^ _less(o, m, n)));
}

/// o = a - b mod m, for both below m. [o] may be [a] or [b].
void _modSub(Uint32List o, Uint32List a, Uint32List b, Uint32List m, int n) {
  _addIf(o, m, n, _sub(o, a, b, n));
}

/// o = a >> 1.
void _halve(Uint32List o, Uint32List a, int n) {
  for (int j = 0; j < n - 1; ++j) {
    o[j] = (a[j] >>> 1) | ((a[j + 1] & 1) << ($w - 1));
  }
  o[n - 1] = a[n - 1] >>> 1;
}

/// o = a >> 1 if [bit] is 1, and a if it is 0.
void _halveIf(Uint32List a, int n, int bit) {
  final mask = -bit & $lm;
  for (int j = 0; j < n - 1; ++j) {
    final v = a[j];
    a[j] = v ^ ((v ^ ((v >>> 1) | ((a[j + 1] & 1) << ($w - 1)))) & mask);
  }
  final v = a[n - 1];
  a[n - 1] = v ^ ((v ^ (v >>> 1)) & mask);
}

/// o = a * b, in an + bn limbs, for [a] of [an] limbs and [b] of [bn].
/// [o] is neither [a] nor [b].
void _mulWide(Uint32List o, Uint32List a, int an, Uint32List b, int bn) {
  for (int j = 0; j < an + bn; ++j) {
    o[j] = 0;
  }
  for (int i = 0; i < bn; ++i) {
    final bi = b[i];
    int c = 0;
    for (int j = 0; j < an; ++j) {
      // a shift would cut the sum at 32 bits on the web
      final x = o[i + j] + a[j] * bi + c;
      o[i + j] = x & $lm;
      c = x ~/ _base;
    }
    o[i + an] = c;
  }
}

/// r = x mod m, and q = x / m when [q] is given, for [x] of [xn] limbs and
/// [m] of [n] limbs, which is not zero. [q] holds [xn] limbs.
///
/// One bit of x a step, from the top: r doubles, takes the bit, and loses m
/// if it reached it. That is slow, and its time depends only on the
/// lengths; it runs when a key is made or read, not when it is used.
void _divide(
  Uint32List r,
  Uint32List x,
  int xn,
  Uint32List m,
  int n, [
  Uint32List? q,
]) {
  for (int j = 0; j < n; ++j) {
    r[j] = 0;
  }
  for (int i = xn - 1; i >= 0; --i) {
    final xi = x[i];
    int qi = 0;
    for (int s = $w - 1; s >= 0; --s) {
      // r = 2 r + the bit; the bit that leaves its top limb is the carry
      int c = (xi >>> s) & 1;
      for (int j = 0; j < n; ++j) {
        final v = (r[j] << 1) | c;
        r[j] = v & $lm;
        c = v >>> $w;
      }
      final ge = c | (1 ^ _less(r, m, n));
      _subIf(r, m, n, ge);
      qi = (qi << 1) | ge;
    }
    if (q != null) q[i] = qi;
  }
}

/// Returns a mod [d], for a [d] below 2^26.
///
/// The `%` here is the processor's division, whose time may depend on its
/// operands, as it does where FF1 divides its message.
int _modSmall(Uint32List a, int n, int d) {
  int r = 0;
  for (int j = n - 1; j >= 0; --j) {
    r = (r * _base + a[j]) % d;
  }
  return r;
}

/// g = gcd(a, b), for [a] and [b] of which at least one is odd; both are
/// overwritten, and [g] is neither.
///
/// The binary algorithm in a fixed number of steps: where both are odd the
/// larger loses the smaller, then each even one is halved. One of them is
/// odd at every step, so no common factor of 2 is ever taken out.
void _gcd(Uint32List g, Uint32List a, Uint32List b, int n) {
  for (int i = 2 * $w * n; i > 0; --i) {
    final both = a[0] & b[0] & 1;
    final lt = _less(a, b, n);
    _subIf(a, b, n, both & (lt ^ 1));
    _subIf(b, a, n, both & lt);
    _halveIf(a, n, 1 ^ (a[0] & 1));
    _halveIf(b, n, 1 ^ (b[0] & 1));
  }
  // one of them is 0 now, and the other is the gcd
  for (int j = 0; j < n; ++j) {
    g[j] = a[j] | b[j];
  }
}

/// o = entry [index] of the 16 entries of [n] limbs in [table]: every
/// entry is read, and a mask keeps the one.
///
/// A limb at a time, with one write for the sixteen reads: a quarter of
/// the time of an entry at a time.
@pragma('vm:align-loops')
@pragma('vm:unsafe:no-interrupts')
@pragma('vm:unsafe:no-bounds-checks')
void _select(Uint32List o, Uint32List table, int n, int index) {
  // In range: power makes the table of 16 n limbs and o of n, and the
  // last index read is 15 n + n - 1.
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

/// An odd modulus with what its Montgomery form needs: 1 and R^2 in it.
final class _Ring {
  _Ring._(this.mod, this.n, this.bits, this.one, this.r2, this._unit);

  /// Takes the odd modulus [m], which it keeps and does not copy. Its time
  /// depends on the length of [m] in bits, and on nothing else of it.
  /// Without [square] it leaves R^2 empty, for a use that only needs
  /// [one], [leave] and [powerOfTwo].
  factory _Ring(Uint32List m, [bool square = true]) {
    final n = m.length;
    final mod = $Mod(m);
    final bits = _bitLength(m, n);
    // 2^(bits - 1) is below m; doubled up to 2^(w n) it is R mod m
    final one = Uint32List(n);
    one[(bits - 1) ~/ $w] = 1 << ((bits - 1) % $w);
    for (int i = $w * n - bits + 1; i > 0; --i) {
      _modAdd(one, one, one, m, n);
    }
    // 2^k R squares to 2^(2k) R and doubles to 2^(k + 1) R: square and
    // double along the bits of w n, from 2 R, to reach 2^(w n) R = R^2
    final r2 = Uint32List(square ? n : 0);
    if (square) {
      _modAdd(r2, one, one, m, n);
      final e = $w * n;
      for (int i = e.bitLength - 2; i >= 0; --i) {
        mod.sqr(r2, r2);
        if ((e >>> i) & 1 == 1) _modAdd(r2, r2, r2, m, n);
      }
    }
    final unit = Uint32List(n);
    unit[0] = 1;
    return _Ring._(mod, n, bits, one, r2, unit);
  }

  /// The Montgomery product of the modulus
  final $Mod mod;

  /// The number of limbs
  final int n;

  /// The bits of the modulus
  final int bits;

  /// R mod m: 1 in Montgomery form
  final Uint32List one;

  /// R^2 mod m: the product with it puts a value in Montgomery form
  final Uint32List r2;

  /// The number 1
  final Uint32List _unit;

  /// The modulus
  Uint32List get m => mod.m;

  /// o = a R mod m, for a below R.
  void enter(Uint32List o, Uint32List a) => mod.mul(o, a, r2);

  /// o = a / R mod m: a value out of Montgomery form.
  void leave(Uint32List o, Uint32List a) => mod.mul(o, a, _unit);

  /// o = x mod m in Montgomery form, for an [x] of 2 n limbs: its low half
  /// plus R times its high half. [o] and [t] hold n limbs each.
  void reduce(Uint32List o, Uint32List x, Uint32List t) {
    final n = this.n;
    final mod = this.mod;
    final r2 = this.r2;
    for (int j = 0; j < n; ++j) {
      o[j] = x[j];
      t[j] = x[n + j];
    }
    mod.mul(o, o, r2);
    mod.mul(t, t, r2);
    mod.mul(t, t, r2);
    _modAdd(o, o, t, mod.m, n);
  }

  /// o = a^e in Montgomery form, for the secret exponent [e] of n limbs,
  /// or of the [bits] given, a public number. [o] is not [a].
  ///
  /// A fixed window of 4 bits: four squares, then a product by one of the
  /// 16 powers a^0 to a^15, picked by [_select], for every window, a zero
  /// one too.
  void power(Uint32List o, Uint32List a, Uint32List e, [int? bits]) {
    final n = this.n;
    final mod = this.mod;
    final table = Uint32List(16 * n);
    final t = Uint32List(n);
    table.setRange(0, n, one);
    table.setRange(n, 2 * n, a);
    for (int k = 2; k < 16; ++k) {
      t.setRange(0, n, table, (k - 1) * n);
      mod.mul(t, t, a);
      table.setRange(k * n, k * n + n, t);
    }
    o.setRange(0, n, one);
    // a limb holds whole windows, as $w is a multiple of 4
    for (int i = (((bits ?? $w * n) + 3) & ~3) - 4; i >= 0; i -= 4) {
      mod.sqr(o, o);
      mod.sqr(o, o);
      mod.sqr(o, o);
      mod.sqr(o, o);
      _select(t, table, n, (e[i ~/ $w] >>> (i % $w)) & 15);
      mod.mul(o, o, t);
    }
    wipe(table);
    wipe(t);
  }

  /// o = 2^e in Montgomery form, below 2 m, for the secret exponent [e] of
  /// [bits] bits, a public number, and a modulus below R / 4.
  ///
  /// A square for every bit, then o + o with its second term masked by the
  /// bit. The sum is below 2 m and is not reduced: its square is below
  /// 4 m^2, which the Montgomery square brings below m again, as
  /// (4 m^2 + R m) / R is below 2 m where 4 m is below R. [leave] reduces
  /// the last one.
  void powerOfTwo(Uint32List o, Uint32List e, int bits) {
    final n = this.n;
    final mod = this.mod;
    o.setRange(0, n, one);
    for (int i = bits - 1; i >= 0; --i) {
      mod.sqr(o, o);
      final mask = -((e[i ~/ $w] >>> (i % $w)) & 1) & $lm;
      int c = 0;
      for (int j = 0; j < n; ++j) {
        final v = o[j];
        final x = v + (v & mask) + c;
        o[j] = x & $lm;
        c = x >>> $w;
      }
    }
  }

  /// o = a^e in Montgomery form, for the public exponent [e], big-endian
  /// bytes that start with one that is not zero. [o] is not [a].
  void powerPublic(Uint32List o, Uint32List a, Uint8List e) {
    final mod = this.mod;
    o.setRange(0, n, a);
    for (int i = 8 * e.length - 8 + e[0].bitLength - 2; i >= 0; --i) {
      mod.sqr(o, o);
      if ((e[e.length - 1 - (i >>> 3)] >>> (i & 7)) & 1 == 1) mod.mul(o, o, a);
    }
  }

  /// Zeroes the modulus and all that came from it.
  void erase() {
    mod.wipe();
    wipe(mod.m);
    wipe(one);
    wipe(r2);
  }
}
