// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// FF1 format-preserving encryption, made by [AES.ff1]: encrypts a string
/// of numerals into another of the same length and [radix], such as a card
/// number into another card number.
///
/// It is deterministic: the same message under the same key and tweak
/// always gives the same output, and there is no tag, so a change to the
/// output goes unnoticed. Vary the tweak where the data allows, for example
/// with the name of the field, or the digits that stay in the clear.
///
/// {@category Block ciphers}
final class AESFF1 {
  const AESFF1._(
      this._aes, this._radix, this._minLength, this._alphabet, this._index);

  /// The [AES] object that holds the round keys.
  final AES _aes;

  /// The number of numerals, 2 to 256.
  final int _radix;

  /// The fewest numerals a message takes.
  final int _minLength;

  /// The character of each numeral, or null for a radix above 10 given
  /// without an alphabet.
  final String? _alphabet;

  /// For each code unit up to the largest of [_alphabet], its numeral plus
  /// one, or 0 for a code unit not in it; null with [_alphabet].
  final Uint16List? _index;

  /// The name of the algorithm.
  String get name => 'AES/FF1';

  /// The number of numerals: the length of the alphabet.
  int get radix => _radix;

  /// The fewest numerals a message takes: the smallest length with at
  /// least 1000000 possible values, as SP 800-38G Rev. 1 requires, and at
  /// least 2.
  int get minLength => _minLength;

  /// The most numerals a message takes: 4096.
  int get maxLength => 4096;

  /// Returns the [message] encrypted under the [tweak]: as many numerals,
  /// each a byte below [radix]. Each element of the [tweak] is taken as its
  /// low 8 bits; none is the same as an empty one.
  ///
  /// Throws [ArgumentError] if the [message] is not [minLength] to
  /// [maxLength] numerals or holds one that is not below [radix], or if the
  /// [tweak] is 2^32 bytes or more, or on the web longer than a call takes
  /// there; and [StateError] after [AES.dispose].
  Uint8List encrypt(List<int> message, {List<int>? tweak}) =>
      _numerals(message, 'message', tweak, false);

  /// Returns the [cipherText] decrypted under the [tweak], which [encrypt]
  /// describes.
  ///
  /// Throws [ArgumentError] if the [cipherText] is not [minLength] to
  /// [maxLength] numerals or holds one that is not below [radix], or if the
  /// [tweak] is 2^32 bytes or more, or on the web longer than a call takes
  /// there; and [StateError] after [AES.dispose].
  Uint8List decrypt(List<int> cipherText, {List<int>? tweak}) =>
      _numerals(cipherText, 'cipherText', tweak, true);

  /// Returns the [text] encrypted under the [tweak], as text of the same
  /// length in the same alphabet: each character of [text] is the numeral
  /// of its place in the alphabet.
  ///
  /// Throws [StateError] for a [radix] above 10 given without an alphabet,
  /// and after [AES.dispose]; [ArgumentError] if the [text] is not
  /// [minLength] to [maxLength] characters or holds one that is not in the
  /// alphabet, or for a [tweak] that [encrypt] refuses.
  String encryptString(String text, {List<int>? tweak}) =>
      _text(text, 'text', tweak, false);

  /// Returns the [cipherText] decrypted under the [tweak], which
  /// [encryptString] describes.
  ///
  /// Throws [StateError] for a [radix] above 10 given without an alphabet,
  /// and after [AES.dispose]; [ArgumentError] if the [cipherText] is not
  /// [minLength] to [maxLength] characters or holds one that is not in the
  /// alphabet, or for a [tweak] that [encrypt] refuses.
  String decryptString(String cipherText, {List<int>? tweak}) =>
      _text(cipherText, 'cipherText', tweak, true);

  /// Checks [n], the length of the input [name], and the length of the
  /// [tweak], which it returns.
  int _check(int n, String name, List<int>? tweak) {
    if (n < _minLength || n > 4096) {
      throw ArgumentError.value(
          n, name, 'length must be from $_minLength to 4096 numerals');
    }
    final t = tweak == null ? 0 : tweak.length;
    checkWebLength(t, 'tweak');
    // P holds its length in 4 bytes
    if (t > 0xFFFFFFFF) {
      throw ArgumentError.value(
          t, 'tweak', 'length must be below 4294967296 bytes');
    }
    return t;
  }

  /// Runs [encrypt] or, if [back], [decrypt].
  Uint8List _numerals(
      List<int> input, String name, List<int>? tweak, bool back) {
    final rk = _aes._encryption();
    final n = input.length;
    final t = _check(n, name, tweak);
    final r = _radix;
    final x = Uint8List(n);
    bool bad = false;
    for (int i = 0; i < n; ++i) {
      final c = input[i];
      bad |= c < 0 || c >= r;
      x[i] = c;
    }
    if (bad) {
      wipe(x);
      throw ArgumentError('holds a numeral not below the radix $r', name);
    }
    _crypt(rk, x, tweak, t, back);
    return x;
  }

  /// Runs [encryptString] or, if [back], [decryptString].
  String _text(String input, String name, List<int>? tweak, bool back) {
    final rk = _aes._encryption();
    final alphabet = _alphabet;
    final index = _index;
    if (alphabet == null || index == null) {
      throw StateError('A radix above 10 needs an alphabet for text');
    }
    final n = input.length;
    final t = _check(n, name, tweak);
    final x = Uint8List(n);
    final last = index.length;
    bool bad = false;
    for (int i = 0; i < n; ++i) {
      final c = input.codeUnitAt(i);
      final k = c < last ? index[c] : 0;
      bad |= k == 0;
      x[i] = k - 1;
    }
    if (bad) {
      wipe(x);
      throw ArgumentError('holds a character not in the alphabet', name);
    }
    _crypt(rk, x, tweak, t, back);
    // String.fromCharCodes copies a Uint8List fastest
    final List<int> out = last <= 256 ? Uint8List(n) : Uint16List(n);
    for (int i = 0; i < n; ++i) {
      out[i] = alphabet.codeUnitAt(x[i]);
    }
    wipe(x);
    return String.fromCharCodes(out);
  }

  /// Runs the ten rounds of FF1 on the numerals [x] in place, under the
  /// round keys [rk] and the [t] bytes of [tweak]: Algorithm 7 of SP
  /// 800-38G, or Algorithm 8 if [back].
  ///
  /// The halves stay where they are, A first and B after it, and the
  /// rounds take turns changing one: the first on even rounds, the second
  /// on odd ones. So [x] ends as A || B in both directions.
  @pragma('vm:unsafe:no-bounds-checks')
  void _crypt(Uint32List rk, Uint8List x, List<int>? tweak, int t, bool back) {
    // In range: every index below comes from lengths read once. x is the
    // caller's copy of n numerals: the int halves read and write 0 to n - 1,
    // and otherwise each round reads xs to xe - 1 and writes m numerals,
    // from ys + m - 1 down to ys, all below n. q is
    // at + 1 + b bytes, a multiple of 16, so qw holds its words in fours,
    // and the tweak goes in through setRange, which checks the caller's
    // list. s is zs + lv words: the block in 0 to 3, then S of d bytes, at
    // most 16 * blocks, up to zs, then lv limbs, as many as lu or more.
    final r = _radix;
    final n = x.length;
    final u = n >>> 1;
    final v = n - u;
    // Numerals per step of the two conversions: r1 = r^k1 <= 2^22 and
    // r2 = r^k2 <= 2^14 keep every value below 2^31, exact on the web.
    int r1 = r, k1 = 1;
    while (r1 * r <= 0x400000) {
      r1 *= r;
      ++k1;
    }
    int r2 = r, k2 = 1;
    while (r2 * r <= 0x4000) {
      r2 *= r;
      ++k2;
    }
    // Division by a multiply and a shift: for a below 2^N, l the bits of
    // d - 1 and m = ceil(2^(N + l) / d), (a * m) >>> (N + l) is a ~/ d.
    // A limb is below 2^14, so a ~/ r takes products below 2^29 anywhere;
    // a step of y is below 2^31, so a ~/ r2 takes them below 2^63, which
    // only 64-bit integers hold, so the web divides.
    final sr = 14 + (r - 1).bitLength;
    final mr = ((1 << sr) + r - 1) ~/ r;
    final s2 = _isJS ? 0 : 31 + (r2 - 1).bitLength;
    final m2 = _isJS ? 0 : ((1 << s2) + r2 - 1) ~/ r2;

    // While r^v <= 2^31, as for a card number, each half fits in an int:
    // h0 the first, below r^u, and h1 the second, below r^v. The rounds then
    // add y to it, and the numerals go back into x at the end.
    int mv = 1;
    for (int i = 0; i < v && mv <= 0x80000000; ++i) {
      mv *= r;
    }
    final small = mv <= 0x80000000;
    final mu = u == v ? mv : mv ~/ r;
    int h0 = 0, h1 = 0;
    if (small) {
      for (int i = 0; i < u; ++i) {
        h0 = h0 * r + x[i];
      }
      for (int i = u; i < n; ++i) {
        h1 = h1 * r + x[i];
      }
    }

    final b = small ? ((mv - 1).bitLength + 7) >>> 3 : _bytes(r, v, r1, k1);
    final d = ((b + 3) & ~3) + 4;
    final blocks = (d + 15) >>> 4;
    // The numerals NUM takes before its first step, for each half
    final fu = u % k1 == 0 ? k1 : u % k1;
    final fv = v % k1 == 0 ? k1 : v % k1;

    // Q: the tweak, zeros, the round at [at], then NUM of a half in b bytes
    final at = t + ((-t - b - 1) & 15);
    final q = Uint8List(at + 1 + b);
    if (t > 0) {
      q.setRange(0, t, tweak!);
    }
    final qw = Uint32List.view(q.buffer);

    // Limbs of k2 numerals of y, enough for m = u and for m = v
    final lu = (u + k2 - 1) ~/ k2;
    final lv = (v + k2 - 1) ~/ k2;

    // s: the block being encrypted in words 0 to 3, then S, then the
    // limbs of y; each word big-endian
    final zs = 4 + (blocks << 2);
    final s = Uint32List(zs + lv);

    // The CBC-MAC of P, then of the blocks of Q that hold only the tweak
    // and zeros: the same in every round
    s[0] = 0x01020100;
    s[1] = (r << 16) | 0x0A00 | (u & 0xFF);
    s[2] = n;
    s[3] = t;
    AESCore.$encrypt(s, rk);
    final fixed = (at & ~15) >>> 2;
    for (int j = 0; j < fixed; j += 4) {
      s[0] ^= AESCore.$swap32(qw[j]);
      s[1] ^= AESCore.$swap32(qw[j + 1]);
      s[2] ^= AESCore.$swap32(qw[j + 2]);
      s[3] ^= AESCore.$swap32(qw[j + 3]);
      AESCore.$encrypt(s, rk);
    }
    final y0 = s[0], y1 = s[1], y2 = s[2], y3 = s[3];
    final qn = qw.length;
    final se = 4 + (d >>> 2);
    final end = q.length;

    for (int round = 0; round < 10; ++round) {
      final i = back ? 9 - round : round;
      final odd = i & 1;
      // The half that changes holds m numerals from ys; the other, from
      // xs to xe, goes into the PRF.
      final m = odd == 0 ? u : v;
      final ys = odd == 0 ? 0 : u;
      final xs = odd == 0 ? u : 0;
      final xe = xs + n - m;

      // NUM_radix of the other half into the last b bytes of Q: from its
      // int, or by Horner's rule, whose value stays below r^v <= 2^(8b), so
      // the carry out of each step is 0.
      q[at] = i;
      if (small) {
        int w = odd == 0 ? h1 : h0;
        for (int p = end - 1; p > at; --p) {
          q[p] = w & 0xFF;
          w >>>= 8;
        }
      } else {
        for (int p = at + 1; p < end; ++p) {
          q[p] = 0;
        }
        int c = 0;
        int j = xs;
        int e = xs + (odd == 0 ? fv : fu);
        while (true) {
          for (; j < e; ++j) {
            c = c * r + x[j];
          }
          for (int p = end - 1; p > at; --p) {
            final w = q[p] * r1 + c;
            q[p] = w & 0xFF;
            c = w >>> 8;
          }
          if (j == xe) {
            break;
          }
          e = j + k1;
        }
      }

      // R: the CBC-MAC of P || Q, from the blocks that change
      s[0] = y0;
      s[1] = y1;
      s[2] = y2;
      s[3] = y3;
      for (int j = fixed; j < qn; j += 4) {
        s[0] ^= AESCore.$swap32(qw[j]);
        s[1] ^= AESCore.$swap32(qw[j + 1]);
        s[2] ^= AESCore.$swap32(qw[j + 2]);
        s[3] ^= AESCore.$swap32(qw[j + 3]);
        AESCore.$encrypt(s, rk);
      }

      // S: R, then R xor [1], R xor [2], ... encrypted, from word 4
      s[4] = s[0];
      s[5] = s[1];
      s[6] = s[2];
      s[7] = s[3];
      for (int k = 1; k < blocks; ++k) {
        s[0] = s[4];
        s[1] = s[5];
        s[2] = s[6];
        s[3] = s[7] ^ k;
        AESCore.$encrypt(s, rk);
        final o = 4 + (k << 2);
        s[o] = s[0];
        s[o + 1] = s[1];
        s[o + 2] = s[2];
        s[o + 3] = s[3];
      }

      if (small) {
        // y = NUM(S) mod r^m, with S the 8 bytes of words 4 and 5, as b is
        // at most 4; the web takes 16 bits a step to stay below 2^53
        final mm = odd == 0 ? mu : mv;
        int y;
        if (_isJS) {
          // coverage:ignore-start
          y = s[4] % mm;
          y = (y * 65536 + (s[5] >>> 16)) % mm;
          y = (y * 65536 + (s[5] & 0xFFFF)) % mm;
          // coverage:ignore-end
        } else {
          y = (((s[4] % mm) << 32) | s[5]) % mm;
        }
        // The half plus or minus y, mod r^m: h is from -r^m to r^m - 1,
        // and adds r^m back while it is negative
        int h = odd == 0 ? h0 : h1;
        h = back ? h - y : h + y - mm;
        h += mm & (h >> 31);
        if (odd == 0) {
          h0 = h;
        } else {
          h1 = h;
        }
        continue;
      }

      // NUM(S) mod r2^L, by Horner's rule on 16 bits a step, in the L limbs
      // of k2 numerals that hold m, least significant first. r^m divides
      // r2^L, so its last m numerals are those of y = NUM(S) mod r^m.
      final top = zs + (odd == 0 ? lu : lv) - 1;
      for (int p = zs; p <= top; ++p) {
        s[p] = 0;
      }
      for (int k = 4; k < se; ++k) {
        final w = s[k];
        for (int h = 16; h >= 0; h -= 16) {
          int c = (w >>> h) & 0xFFFF;
          for (int p = zs; p <= top; ++p) {
            final a = s[p] * 65536 + c;
            c = _isJS ? a ~/ r2 : (a * m2) >>> s2;
            s[p] = a - c * r2;
          }
        }
      }

      // The changing half plus y mod r^m, from its last numeral; to
      // decrypt, minus y: plus the complement of y, plus 1.
      int carry = back ? 1 : 0;
      int pos = ys + m - 1;
      for (int p = zs; p <= top; ++p) {
        int limb = s[p];
        for (int k = p < top ? k2 : m - (top - zs) * k2; k > 0; --k) {
          final next = (limb * mr) >>> sr;
          int digit = limb - next * r;
          limb = next;
          if (back) {
            digit = r - 1 - digit;
          }
          final a = x[pos] + digit + carry;
          // -1 once a reaches r
          final mask = (r - 1 - a) >> 31;
          x[pos--] = a - (r & mask);
          carry = mask & 1;
        }
      }
    }
    if (small) {
      for (int i = u - 1; i >= 0; --i) {
        final next = h0 ~/ r;
        x[i] = h0 - next * r;
        h0 = next;
      }
      for (int i = n - 1; i >= u; --i) {
        final next = h1 ~/ r;
        x[i] = h1 - next * r;
        h1 = next;
      }
    }
    wipe(q);
    wipe(s);
  }

  /// Returns b of SP 800-38G for v numerals of the radix [r], the bytes of
  /// r^v - 1, counted without floating point, as Rev. 1 requires, by
  /// Horner's rule on v numerals r - 1, k1 a step. [r1] is r^k1.
  static int _bytes(int r, int v, int r1, int k1) {
    final n = (v * r.bitLength + 7) >>> 3;
    final q = Uint8List(n);
    final steps = (v + k1 - 1) ~/ k1;
    int c = 1;
    for (int i = v - (steps - 1) * k1; i > 0; --i) {
      c *= r;
    }
    --c;
    for (int i = 0; i < steps; ++i) {
      for (int p = n - 1; p >= 0; --p) {
        final w = q[p] * r1 + c;
        q[p] = w & 0xFF;
        c = w >>> 8;
      }
      c = r1 - 1;
    }
    int b = n;
    for (int p = 0; q[p] == 0; ++p) {
      --b;
    }
    return b;
  }
}

/// AES-FF1 under the key of [aes] with the [radix] and no lower bound on
/// the length but the spec's 2: a hook for known-answer tests below the
/// floor of SP 800-38G Rev. 1. Applications call [AES.ff1], which keeps it.
AESFF1 $ff1AnyLength(AES aes, int radix) {
  final ff1 = aes.ff1(radix: radix);
  return AESFF1._(aes, radix, 2, ff1._alphabet, ff1._index);
}
