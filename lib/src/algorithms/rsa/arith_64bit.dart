// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The Montgomery product of RSA, for the VM: limbs of 28 bits, whose
// products add up in a 64-bit int. On the web, arith_32bit.dart takes its
// place. The two twins export the same names; the code in rsa.dart reads
// only these, so each twin can change without the other.

import 'dart:typed_data';

/// Bits in a limb. A product of two limbs is below 2^56, so one 64-bit slot
/// holds the sum of 254 of them, read as an unsigned value.
const int $w = 28;

/// The mask of a limb
const int $lm = 0xFFFFFFF;

/// The Montgomery product modulo an odd [m] of [n] limbs, least significant
/// first: [mul] gives a b / R mod m, for R = 2^(w n).
///
/// No branch or index depends on a value, only on [n]. The scratch holds
/// what the last product left: [wipe] zeroes it.
final class $Mod {
  $Mod._(this.m, this.n, this.m0, this._t);

  /// Takes the odd modulus [m], which it keeps and does not copy.
  factory $Mod(Uint32List m) {
    // -m^-1 mod 2^w by Newton's iteration: each step doubles the bits that
    // are right, from the 3 that x = m has for any odd m
    final m0 = m[0];
    int x = m0;
    for (int i = 0; i < 4; ++i) {
      x = (x * (2 - m0 * x)) & $lm;
    }
    return $Mod._(m, m.length, -x & $lm, Uint64List(2 * m.length + 1));
  }

  /// The modulus
  final Uint32List m;

  /// The number of limbs
  final int n;

  /// -m^-1 mod 2^w
  final int m0;

  /// The slots of [mul]: the sums of the columns of a b + q m
  final Uint64List _t;

  /// Whether [mul] and [sqr] leave out their last subtraction of m. Their
  /// result is then below 2 m for a and b below 2 m, where 4 m is below R:
  /// (4 m^2 + R m) / R is below 2 m. A power takes every step this way and
  /// subtracts once at its end. It depends on lengths only.
  bool lazy = false;

  /// o = a * b / R mod m, for a below R and b below m; [o] may be [a] or
  /// [b]. Each list holds at least [n] limbs.
  ///
  /// Row i adds a times limb i of b, and q m, to the slots from i on, where
  /// q makes slot i a multiple of 2^w, whose carry goes to slot i + 1. Four
  /// rows go in one pass, then two, then one, which cuts the writes: the q
  /// of each later row is taken once the rows before it have added to its
  /// slot. A slot takes two products below 2^56 from each row, and at most
  /// 64 rows pass before its carries move on, so it stays below 2^64.
  ///
  /// The loops are aligned and have no interrupt check: a call runs for
  /// microseconds and allocates nothing.
  @pragma('vm:align-loops')
  @pragma('vm:unsafe:no-interrupts')
  @pragma('vm:unsafe:no-bounds-checks')
  void mul(Uint32List o, Uint32List a, Uint32List b) {
    // In range: every index of o, a, b and m is below n, which the check
    // below holds them to, and every index of t is at most 2 n, its last.
    final n = this.n;
    final m = this.m;
    final t = _t;
    if (o.length < n || a.length < n || b.length < n || m.length != n) {
      _outside();
    }
    final m0 = this.m0;
    for (int j = 0; j <= 2 * n; ++j) {
      t[j] = 0;
    }
    final a0 = a[0], mm0 = m[0];
    final al = a[n - 1], ml = m[n - 1];
    int i = 0;
    if (n > 3) {
      // four rows a pass, which halves the writes again
      final a1 = a[1], a2 = a[2], a3 = a[3];
      final m1 = m[1], m2 = m[2], m3 = m[3];
      for (; i + 3 < n; i += 4) {
        final b0 = b[i], b1 = b[i + 1], b2 = b[i + 2], b3 = b[i + 3];
        int x = t[i] + a0 * b0;
        final q0 = (x * m0) & $lm;
        x += q0 * mm0;
        x = (x >>> $w) + t[i + 1] + a1 * b0 + m1 * q0 + a0 * b1;
        final q1 = (x * m0) & $lm;
        x += q1 * mm0;
        x = (x >>> $w) +
            t[i + 2] +
            a2 * b0 +
            m2 * q0 +
            a1 * b1 +
            m1 * q1 +
            a0 * b2;
        final q2 = (x * m0) & $lm;
        x += q2 * mm0;
        x = (x >>> $w) +
            t[i + 3] +
            a3 * b0 +
            m3 * q0 +
            a2 * b1 +
            m2 * q1 +
            a1 * b2 +
            m1 * q2 +
            a0 * b3;
        final q3 = (x * m0) & $lm;
        x += q3 * mm0;
        t[i + 4] += x >>> $w;
        int k = i + 4;
        for (int j = 4; j < n; ++j, ++k) {
          t[k] += a[j] * b0 +
              m[j] * q0 +
              a[j - 1] * b1 +
              m[j - 1] * q1 +
              a[j - 2] * b2 +
              m[j - 2] * q2 +
              a[j - 3] * b3 +
              m[j - 3] * q3;
        }
        final am = a[n - 2], mk = m[n - 2];
        t[k] += al * b1 +
            ml * q1 +
            am * b2 +
            mk * q2 +
            a[n - 3] * b3 +
            m[n - 3] * q3;
        t[k + 1] += al * b2 + ml * q2 + am * b3 + mk * q3;
        t[k + 2] += al * b3 + ml * q3;
        if ((i & 63) == 60) _carry(t, i + 4, i + n + 2);
      }
    }
    if (n > 1) {
      final a1 = a[1], m1 = m[1];
      for (; i + 1 < n; i += 2) {
        final b0 = b[i], b1 = b[i + 1];
        int x = t[i] + a0 * b0;
        final q0 = (x * m0) & $lm;
        x += q0 * mm0;
        x = (x >>> $w) + t[i + 1] + a1 * b0 + m1 * q0 + a0 * b1;
        final q1 = (x * m0) & $lm;
        x += q1 * mm0;
        t[i + 2] += x >>> $w;
        int j = 2, k = i + 2;
        for (; j + 1 < n; j += 2, k += 2) {
          final aj = a[j], mj = m[j];
          t[k] += aj * b0 + mj * q0 + a[j - 1] * b1 + m[j - 1] * q1;
          t[k + 1] += a[j + 1] * b0 + m[j + 1] * q0 + aj * b1 + mj * q1;
        }
        if (j < n) {
          t[k] += a[j] * b0 + m[j] * q0 + a[j - 1] * b1 + m[j - 1] * q1;
        }
        t[i + n] += al * b1 + ml * q1;
        if ((i & 63) == 62) _carry(t, i + 2, i + n);
      }
    }
    if (i < n) {
      // the last row of an odd number
      final bi = b[i];
      int x = t[i] + a0 * bi;
      final q = (x * m0) & $lm;
      x += q * mm0;
      t[i + 1] += x >>> $w;
      for (int j = 1, k = i + 1; j < n; ++j, ++k) {
        t[k] += a[j] * bi + m[j] * q;
      }
    }
    if (lazy) {
      _carries(t, o, n);
    } else {
      _last(t, o, m, n);
    }
  }

  /// o = a * a / R mod m, for a below m, or below 2 m where 4 m is below
  /// R: [mul] of a by itself, with each product of two different limbs
  /// made once and counted twice. [o] may be [a].
  ///
  /// Row i adds q m to the slots from i on, and to those from 2 i + 1 on
  /// the products of limb i, doubled, by the limbs above it; its square
  /// goes to slot 2 i before the q of that slot is taken. Four rows go in
  /// one pass, then two, then one, as in [mul]. A slot takes a product
  /// below 2^56 and one below 2^57 from a row, so 64 rows stay below 2^64.
  @pragma('vm:align-loops')
  @pragma('vm:unsafe:no-interrupts')
  @pragma('vm:unsafe:no-bounds-checks')
  void sqr(Uint32List o, Uint32List a) {
    // In range: as in mul.
    final n = this.n;
    final m = this.m;
    final t = _t;
    if (o.length < n || a.length < n || m.length != n) _outside();
    final m0 = this.m0;
    for (int j = 0; j <= 2 * n; ++j) {
      t[j] = 0;
    }
    final mm0 = m[0];
    final al = a[n - 1], ml = m[n - 1];
    int i = 0;
    if (n > 3) {
      final m1 = m[1], m2 = m[2], m3 = m[3];
      final mk = m[n - 2], mj = m[n - 3];
      final ak = a[n - 2], aj = a[n - 3];
      for (; i + 3 < n; i += 4) {
        final a0 = a[i], a1 = a[i + 1], a2 = a[i + 2], a3 = a[i + 3];
        final d0 = a0 << 1, d1 = a1 << 1, d2 = a2 << 1, d3 = a3 << 1;
        // the products of these four with each other and with the three
        // limbs after them, which the loop below does not reach
        final full = i + 7 <= n;
        int k = 2 * i;
        if (full) {
          final a4 = a[i + 4], a5 = a[i + 5], a6 = a[i + 6];
          t[k] += a0 * a0;
          t[k + 1] += d0 * a1;
          t[k + 2] += d0 * a2 + a1 * a1;
          t[k + 3] += d0 * a3 + d1 * a2;
          t[k + 4] += d0 * a4 + d1 * a3 + a2 * a2;
          t[k + 5] += d0 * a5 + d1 * a4 + d2 * a3;
          t[k + 6] += d0 * a6 + d1 * a5 + d2 * a4 + a3 * a3;
        } else {
          // the last passes: every product of the four, a row at a time
          for (int r = i; r < i + 4; ++r) {
            final ar = a[r];
            final dr = ar << 1;
            int s = 2 * r;
            t[s] += ar * ar;
            for (int x = r + 1; x < n; ++x) {
              ++s;
              t[s] += dr * a[x];
            }
          }
        }
        int x = t[i];
        final q0 = (x * m0) & $lm;
        x += q0 * mm0;
        x = (x >>> $w) + t[i + 1] + m1 * q0;
        final q1 = (x * m0) & $lm;
        x += q1 * mm0;
        x = (x >>> $w) + t[i + 2] + m2 * q0 + m1 * q1;
        final q2 = (x * m0) & $lm;
        x += q2 * mm0;
        x = (x >>> $w) + t[i + 3] + m3 * q0 + m2 * q1 + m1 * q2;
        final q3 = (x * m0) & $lm;
        x += q3 * mm0;
        t[i + 4] += x >>> $w;
        k = i + 4;
        int j = 4;
        final stop = full ? i + 7 : n;
        for (; j < stop; ++j, ++k) {
          t[k] += m[j] * q0 + m[j - 1] * q1 + m[j - 2] * q2 + m[j - 3] * q3;
        }
        for (; j < n; ++j, ++k) {
          t[k] += m[j] * q0 +
              m[j - 1] * q1 +
              m[j - 2] * q2 +
              m[j - 3] * q3 +
              a[j] * d0 +
              a[j - 1] * d1 +
              a[j - 2] * d2 +
              a[j - 3] * d3;
        }
        if (full) {
          t[k] += ml * q1 + mk * q2 + mj * q3 + al * d1 + ak * d2 + aj * d3;
          t[k + 1] += ml * q2 + mk * q3 + al * d2 + ak * d3;
          t[k + 2] += ml * q3 + al * d3;
        } else {
          t[k] += ml * q1 + mk * q2 + mj * q3;
          t[k + 1] += ml * q2 + mk * q3;
          t[k + 2] += ml * q3;
        }
        if ((i & 63) == 60) _carry(t, i + 4, i + n + 2);
      }
    }
    if (n > 1) {
      final m1 = m[1];
      for (; i + 1 < n; i += 2) {
        final a0 = a[i], a1 = a[i + 1];
        final d0 = a0 << 1, d1 = a1 << 1;
        t[2 * i] += a0 * a0;
        t[2 * i + 1] += d0 * a1;
        t[2 * i + 2] += a1 * a1;
        int x = t[i];
        final q0 = (x * m0) & $lm;
        x += q0 * mm0;
        x = (x >>> $w) + t[i + 1] + m1 * q0;
        final q1 = (x * m0) & $lm;
        x += q1 * mm0;
        t[i + 2] += x >>> $w;
        // limbs up to i + 1 have their products with these two already
        int j = 2, k = i + 2;
        for (; j <= i + 1; ++j, ++k) {
          t[k] += m[j] * q0 + m[j - 1] * q1;
        }
        if (j < n) {
          // at most three rows are left here, so one limb is above the two
          t[k] += m[j] * q0 + m[j - 1] * q1 + a[j] * d0;
          t[i + n] += ml * q1 + al * d1;
        } else {
          t[i + n] += ml * q1;
        }
        if ((i & 63) == 62) _carry(t, i + 2, i + n);
      }
    }
    if (i < n) {
      // the last row of an odd number: no limb is above it
      final ai = a[i];
      int x = t[i] + (i == 0 ? ai * ai : 0);
      if (i > 0) t[2 * i] += ai * ai;
      final q = (x * m0) & $lm;
      x += q * mm0;
      t[i + 1] += x >>> $w;
      for (int j = 1, k = i + 1; j < n; ++j, ++k) {
        t[k] += m[j] * q;
      }
    }
    if (lazy) {
      _carries(t, o, n);
    } else {
      _last(t, o, m, n);
    }
  }

  /// Moves the carries of the slots from [from] to [to] up, the last one
  /// into the slot after [to].
  @pragma('vm:align-loops')
  @pragma('vm:unsafe:no-interrupts')
  @pragma('vm:unsafe:no-bounds-checks')
  static void _carry(Uint64List t, int from, int to) {
    // In range: mul and sqr call it with to + 1 at most 2 n.
    int x = 0;
    for (int k = from; k <= to; ++k) {
      x += t[k];
      t[k] = x & $lm;
      x >>>= $w;
    }
    t[to + 1] += x;
  }

  /// o = the value in the slots from n to 2 n, which is below R.
  @pragma('vm:align-loops')
  @pragma('vm:unsafe:no-interrupts')
  @pragma('vm:unsafe:no-bounds-checks')
  static void _carries(Uint64List t, Uint32List o, int n) {
    // In range: mul and sqr checked o, and t holds 2 n + 1 slots.
    int c = 0;
    for (int j = 0; j < n; ++j) {
      c += t[n + j];
      o[j] = c & $lm;
      c >>>= $w;
    }
  }

  /// o = the value in the slots from n to 2 n, less m unless that borrows.
  @pragma('vm:align-loops')
  @pragma('vm:unsafe:no-interrupts')
  @pragma('vm:unsafe:no-bounds-checks')
  static void _last(Uint64List t, Uint32List o, Uint32List m, int n) {
    // In range: mul and sqr checked o and m, and t holds 2 n + 1 slots.
    int c = 0, borrow = 0;
    for (int j = 0; j < n; ++j) {
      c += t[n + j];
      final v = c & $lm;
      t[j] = v;
      c >>>= $w;
      final x = v - m[j] - borrow;
      o[j] = x & $lm;
      borrow = (x >> $w) & 1;
    }
    final keep = -(borrow & (c ^ 1)) & $lm;
    for (int j = 0; j < n; ++j) {
      final v = o[j];
      o[j] = v ^ ((t[j] ^ v) & keep);
    }
  }

  /// Zeroes the scratch.
  void wipe() {
    final t = _t;
    for (int j = 0; j < t.length; ++j) {
      t[j] = 0;
    }
  }
}

/// The limbs of a list as [$select] reads them: two in a word of 64 bits,
/// which halves its reads.
typedef $Words = Uint64List;

/// The words of [limbs], an even number of them, on the same memory.
$Words $words(Uint32List limbs) =>
    limbs.buffer.asUint64List(limbs.offsetInBytes, limbs.length >> 1);

/// The bits of a window of the power of a long exponent: 32 entries,
/// which [$select32] reads. A short one keeps 4 bits and [$select].
const int $window = 5;

/// o = entry [index] of the 16 entries of [n] words in [table]: every
/// entry is read, and a mask keeps the one.
///
/// A word at a time, with one write for the sixteen reads: a quarter of
/// the time of an entry at a time.
@pragma('vm:align-loops')
@pragma('vm:unsafe:no-interrupts')
@pragma('vm:unsafe:no-bounds-checks')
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

/// o = entry [index] of the 32 entries of [n] words in [table]: every
/// entry is read, and masks keep the one.
///
/// A word at a time, with one write for the 32 reads: the low 4 bits of
/// the index mask 16 pairs of entries, and its top bit one of each pair.
@pragma('vm:align-loops')
@pragma('vm:unsafe:no-interrupts')
@pragma('vm:unsafe:no-bounds-checks')
void $select32($Words o, $Words table, int n, int index) {
  // In range: the table holds 32 n words and o holds n, and the last index
  // read is 31 n + n - 1.
  final half = 16 * n;
  // -1 for the half the index is in, 0 for the other
  final h0 = ((index >> 4) - 1) >> 16, h1 = ~h0;
  index &= 15;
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
    int v = (table[at] & h0 | table[at + half] & h1) & m0;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m1;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m2;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m3;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m4;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m5;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m6;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m7;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m8;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m9;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m10;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m11;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m12;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m13;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m14;
    at += n;
    v |= (table[at] & h0 | table[at + half] & h1) & m15;
    o[j] = v;
  }
}

/// p = the prime of [count] words of 32 bits that a group of DH cuts from
/// the [words] of its constant, most significant first: two words of ones,
/// the first count - 4 words plus [x] - 1, and two words of ones. A word
/// goes into the limbs whole.
void $prime(Uint32List p, int n, List<int> words, int count, int x) {
  int acc = 0, bits = 0, j = 0, c = x - 1;
  for (int i = 0; i < count; ++i) {
    int v = 0xFFFFFFFF;
    if (i >= 2 && i < count - 2) {
      c += words[count - 3 - i];
      v = c & 0xFFFFFFFF;
      c >>>= 32;
    }
    acc |= v << bits;
    bits += 32;
    while (bits >= $w) {
      p[j++] = acc & $lm;
      acc >>>= $w;
      bits -= $w;
    }
  }
  for (; j < n; ++j) {
    p[j] = acc;
    acc = 0;
  }
}

/// Throws the [RangeError] of a list shorter than the modulus.
@pragma('vm:never-inline')
Never _outside() => throw RangeError('a list shorter than the modulus');
