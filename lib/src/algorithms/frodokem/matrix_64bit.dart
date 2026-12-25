// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The two products of FrodoKEM with its n by n matrix A, for the VM, where
// an `int` has 64 bits. The web twin is `matrix_32bit.dart`; for samples
// of the scheme, at most 12 either way, both give the same numbers.
//
// - A row of A is kept as 64-bit words, four numbers a word from the
//   lowest: an AES block is two words, and a SHAKE128 block the first 21
//   words of the sponge's state. hashlib's 64-bit Keccak keeps its 200-byte
//   state in the sink's buffer, which `$update()` permutes, so absorbing the
//   18 bytes of a row is writing three words with the padding, and
//   squeezing is reading the buffer.
// - One multiplication serves two rows of S. Rows 2q and 2q + 1 go into one
//   multiplier, s0 + s1 * 2^32, so a sum of products T is L0 + L1 * 2^32
//   for the two sums L0 and L1. A number of A is below 2^16, a sample at
//   most 12 either way and a row has at most 1344 numbers, so each sum is
//   below 2^31 either way with an error term added: T does not overflow,
//   its low 32 bits are L0 as a signed word, and `T >> 32` is L1, less one
//   when L0 is negative, which bit 31 of T says. Only the low 16 bits of
//   each are kept.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Shake128;

import '../../core/aes.dart' show AESCore;
import '../../utils/wipe.dart';

/// The rows of the matrix A = Gen(seedA) of one key, one at a time: the n
/// by n matrix is 3.6 MB at n = 1344, and each product needs a row once.
final class _Rows {
  /// The rows of the matrix of the 16 bytes of [seedA] from [start], by
  /// AES-128 if [aes], else by SHAKE128 (draft, sections 6.7.1 and 6.7.2).
  /// [n] is a multiple of 8, at most 2^16.
  _Rows(this.n, bool aes, Uint8List seedA, int start)
      : row = Uint64List(n >>> 2),
        _rk = aes ? AESCore.$expandEncryptionKeyOf(seedA, start, 16) : null,
        _f = Uint32List(aes ? ((n + 255) >>> 8) << 2 : 0),
        _g = Uint32List(aes ? 128 : 0) {
    int i, t, lo = 0, hi = 0;
    final rk = _rk;
    if (rk == null) {
      for (i = 7; i >= 0; --i) {
        lo = (lo << 8) | seedA[start + i];
        hi = (hi << 8) | seedA[start + 8 + i];
      }
      // i || seedA, then the padding byte 0x1F of SHAKE, as three words
      _w0 = lo << 16;
      _w1 = (lo >>> 48) | (hi << 16);
      _w2 = (hi >>> 48) | 0x1F0000;
      return;
    }
    // The block of row i and column j is i || j || 0..., so after the first
    // round key its second to fourth words are those of the key, and its
    // first word has j in its two low bytes. One word of round 1 reads the
    // high byte of j, one the low byte, and two neither, so the state after
    // round 2 is the XOR of a part for the row, one for the high byte of
    // j, here [_f], and one for the low byte, here [_g]: each is what the
    // word of round 1 gives round 2, less what it gives at j = 0.
    final f = _f, g = _g;
    final k0 = rk[0], k1 = rk[1], k2 = rk[2], k3 = rk[3];
    final t1 = AESCore.$byteMix(k1, k2, k3, k0) ^ rk[5];
    final t2 = AESCore.$byteMix(k2, k3, k0, k1) ^ rk[6];
    _t1 = t1;
    _t2 = t2;
    for (i = 0; i < f.length; i += 4) {
      t = AESCore.$byteMix(k1, k2, k3, k0 ^ (i >>> 2)) ^ rk[5];
      f[i] = AESCore.$byteMix(0, t, 0, 0) ^ AESCore.$byteMix(0, t1, 0, 0);
      f[i + 1] = AESCore.$byteMix(t, 0, 0, 0) ^ AESCore.$byteMix(t1, 0, 0, 0);
      f[i + 2] = AESCore.$byteMix(0, 0, 0, t) ^ AESCore.$byteMix(0, 0, 0, t1);
      f[i + 3] = AESCore.$byteMix(0, 0, t, 0) ^ AESCore.$byteMix(0, 0, t1, 0);
    }
    // column j = 8 u has its low byte at bits 8 to 15 of the first word
    for (i = 0; i < 128; i += 4) {
      t = AESCore.$byteMix(k2, k3, k0 ^ (i << 9), k1) ^ rk[6];
      g[i] = AESCore.$byteMix(0, 0, t, 0) ^ AESCore.$byteMix(0, 0, t2, 0);
      g[i + 1] = AESCore.$byteMix(0, t, 0, 0) ^ AESCore.$byteMix(0, t2, 0, 0);
      g[i + 2] = AESCore.$byteMix(t, 0, 0, 0) ^ AESCore.$byteMix(t2, 0, 0, 0);
      g[i + 3] = AESCore.$byteMix(0, 0, 0, t) ^ AESCore.$byteMix(0, 0, 0, t2);
    }
  }

  /// The side of the matrix
  final int n;

  /// The row [fill] made last, four numbers a word from the lowest
  final Uint64List row;

  /// The round keys of AES-128 under seedA, with AES
  final Uint32List? _rk;

  /// With AES, what the high byte of a column gives the state after round
  /// 2, four words for each, and what its low byte gives, for the 32
  /// columns that start a block
  final Uint32List _f, _g;

  /// With AES, the two words of round 1 that read a byte of the column, at
  /// column 0
  int _t1 = 0, _t2 = 0;

  /// One block of AES as words, a plain list as the core asks
  final _block = Uint32List(4);

  /// The sponge, made at the first row with SHAKE128, and its 25 words
  late final _xof = const Shake128(0).createSink();
  late final _state = Uint64List.view(_xof.buffer.buffer, 0, 25);

  /// The first three words SHAKE128 absorbs for row 0
  int _w0 = 0, _w1 = 0, _w2 = 0;

  /// Makes [row] the row [i] of A.
  ///
  /// With AES, the 8 numbers from column j are the block AES128(seedA,
  /// i || j || 0...), with i and j as 16 bits, each number two bytes, the
  /// low one first. With SHAKE128, the row is the first 2n bytes of
  /// SHAKE128(i || seedA).
  ///
  /// No bounds checks: [i] is below n, which [_checkSizes] holds below
  /// 2^16, so each word given to the AES tables has 32 bits. [row] has
  /// n / 4 words. With AES, p is j / 4 for a j
  /// below n in steps of 8, so p + 1 is below n / 4; the block has 4 words
  /// and the round keys 44; [_f] has 4 words for each high byte of a j
  /// below n, and [_g] 128, read at half the low byte of j, a multiple of
  /// 4 up to 124, and the three after it. With SHAKE128, the state is a
  /// view of 25 words, k stays below 21, and p + k below the words of
  /// [row].
  @pragma('vm:unsafe:no-bounds-checks')
  void fill(int i) {
    int j, k, p, q, s0, t0, t3, c0, c1, c2, c3;
    final n = this.n, row = this.row;
    final rk = _rk;
    if (rk != null) {
      final b = _block, f = _f, g = _g, t1 = _t1, t2 = _t2;
      // the two words of round 1 that read the row, then round 2 at j = 0
      s0 = (((i & 0xFF) << 24) | ((i >>> 8) << 16)) ^ rk[0];
      t0 = AESCore.$byteMix(s0, rk[1], rk[2], rk[3]) ^ rk[4];
      t3 = AESCore.$byteMix(rk[3], s0, rk[1], rk[2]) ^ rk[7];
      c0 = AESCore.$byteMix(t0, t1, t2, t3) ^ rk[8];
      c1 = AESCore.$byteMix(t1, t2, t3, t0) ^ rk[9];
      c2 = AESCore.$byteMix(t2, t3, t0, t1) ^ rk[10];
      c3 = AESCore.$byteMix(t3, t0, t1, t2) ^ rk[11];
      p = 0;
      for (j = 0; j < n; j += 8, p += 2) {
        q = (j >>> 8) << 2;
        k = (j & 0xFF) >>> 1;
        b[0] = c0 ^ f[q] ^ g[k];
        b[1] = c1 ^ f[q + 1] ^ g[k + 1];
        b[2] = c2 ^ f[q + 2] ^ g[k + 2];
        b[3] = c3 ^ f[q + 3] ^ g[k + 3];
        AESCore.$encryptFromRound2(b, 0, rk);
        row[p] = b[0] | (b[1] << 32);
        row[p + 1] = b[2] | (b[3] << 32);
      }
      return;
    }
    final xof = _xof, s = _state, words = row.length;
    s[0] = i | _w0;
    s[1] = _w1;
    s[2] = _w2;
    for (j = 3; j < 25; ++j) {
      s[j] = 0;
    }
    // the last padding bit, at byte 167, the end of a 168-byte block
    s[20] = 1 << 63;
    xof.$update();
    p = 0;
    while (words - p > 21) {
      for (k = 0; k < 21; ++k) {
        row[p + k] = s[k];
      }
      p += 21;
      xof.$update();
    }
    for (k = 0; p < words; ++k, ++p) {
      row[p] = s[k];
    }
  }

  /// Zeroes the round keys and tables, or the sponge. seedA is public, but
  /// nothing of a call stays behind.
  void dispose() {
    final rk = _rk;
    if (rk != null) {
      wipe(rk);
      wipe(_f);
      wipe(_g);
      wipe(_block);
    } else {
      _xof.dispose();
    }
  }
}

/// The 8 rows of n numbers of [s] as pairs: word 4 j + q holds number j of
/// row 2 q, plus that of row 2 q + 1 times 2^32.
Int64List _pairs(Int16List s, int n) {
  int j, o = 0;
  final r2 = n << 1, r3 = r2 + n, r4 = n << 2;
  final r5 = r4 + n, r6 = r4 + r2, r7 = r6 + n;
  final p = Int64List(r4);
  for (j = 0; j < n; ++j, o += 4) {
    p[o] = s[j] + (s[n + j] << 32);
    p[o + 1] = s[r2 + j] + (s[r3 + j] << 32);
    p[o + 2] = s[r4 + j] + (s[r5 + j] << 32);
    p[o + 3] = s[r6 + j] + (s[r7 + j] << 32);
  }
  return p;
}

/// Throws unless the three matrices have 8 [n] numbers each, and [n] is a
/// multiple of 8 below 2^16: the products read and write them without a
/// check, and a row or column index is 16 bits of a block.
@pragma('vm:prefer-inline')
void _checkSizes(Uint16List out, Int16List s, Int16List e, int n) {
  final n8 = n << 3;
  if (n <= 0 ||
      n > 0xFFF8 ||
      n & 7 != 0 ||
      out.length != n8 ||
      s.length != n8 ||
      e.length != n8) {
    _sizeError(n);
  }
}

@pragma('vm:never-inline')
Never _sizeError(int n) =>
    throw ArgumentError.value(n, 'n', 'the matrices must have 8 n numbers');

/// Sets [out], [n] rows of 8, to A S + E mod 2^16: key generation's B, with
/// the 8 rows of n samples of [s], the n rows of 8 of [e], and A from the 16
/// bytes of [seedA] from [start], by AES-128 if [aes], else by SHAKE128.
///
/// No bounds checks: [_checkSizes] holds the three lists to 8 n numbers,
/// which o = 8 i reaches for an i below n. The row has n / 4 words and the
/// pairs 4 n, read at 16 j to 16 j + 15 for a j below n / 4.
@pragma('vm:unsafe:no-bounds-checks')
void $frodoMulAS(Uint16List out, Int16List s, Int16List e, int n, bool aes,
    Uint8List seedA, int start) {
  _checkSizes(out, s, e, n);
  int i, j, o, q, w, a, t0, t1, t2, t3;
  final rows = _Rows(n, aes, seedA, start);
  final row = rows.row, words = row.length;
  final p = _pairs(s, n);
  for (i = 0; i < n; ++i) {
    rows.fill(i);
    t0 = t1 = t2 = t3 = 0;
    q = 0;
    for (j = 0; j < words; ++j, q += 16) {
      w = row[j];
      a = w & 0xFFFF;
      t0 += a * p[q];
      t1 += a * p[q + 1];
      t2 += a * p[q + 2];
      t3 += a * p[q + 3];
      a = (w >>> 16) & 0xFFFF;
      t0 += a * p[q + 4];
      t1 += a * p[q + 5];
      t2 += a * p[q + 6];
      t3 += a * p[q + 7];
      a = (w >>> 32) & 0xFFFF;
      t0 += a * p[q + 8];
      t1 += a * p[q + 9];
      t2 += a * p[q + 10];
      t3 += a * p[q + 11];
      a = w >>> 48;
      t0 += a * p[q + 12];
      t1 += a * p[q + 13];
      t2 += a * p[q + 14];
      t3 += a * p[q + 15];
    }
    o = i << 3;
    out[o] = e[o] + t0;
    out[o + 1] = e[o + 1] + (t0 >> 32) + ((t0 >>> 31) & 1);
    out[o + 2] = e[o + 2] + t1;
    out[o + 3] = e[o + 3] + (t1 >> 32) + ((t1 >>> 31) & 1);
    out[o + 4] = e[o + 4] + t2;
    out[o + 5] = e[o + 5] + (t2 >> 32) + ((t2 >>> 31) & 1);
    out[o + 6] = e[o + 6] + t3;
    out[o + 7] = e[o + 7] + (t3 >> 32) + ((t3 >>> 31) & 1);
  }
  rows.dispose();
  wipe(p);
}

/// Sets [out], 8 rows of [n], to S' A + E' mod 2^16: encapsulation's B',
/// with the 8 rows of n samples of [s], the 8 rows of n of [e], and A from
/// the 16 bytes of [seedA] from [start], by AES-128 if [aes], else by
/// SHAKE128.
///
/// The sums are kept as pairs, as the samples are: E' at the start, then
/// each row of A times its four multipliers.
///
/// No bounds checks: [_checkSizes] holds the three lists to 8 n numbers.
/// The pairs of S' and of the sums have 4 n words each: those of S' are
/// read at 4 j to 4 j + 3 for a j below n, and the sums at 16 i to
/// 16 i + 15 for an i below n / 4, the words of the row, then at 4 i + q
/// for an i below n. A row of [out] starts at a multiple of n below 8 n.
@pragma('vm:unsafe:no-bounds-checks')
void $frodoMulSA(Uint16List out, Int16List s, Int16List e, int n, bool aes,
    Uint8List seedA, int start) {
  _checkSizes(out, s, e, n);
  int i, j, o, q, w, a, f0, f1, f2, f3, t;
  final rows = _Rows(n, aes, seedA, start);
  final row = rows.row, words = row.length;
  final p = _pairs(s, n);
  final acc = _pairs(e, n);
  for (j = 0; j < n; ++j) {
    rows.fill(j);
    q = j << 2;
    f0 = p[q];
    f1 = p[q + 1];
    f2 = p[q + 2];
    f3 = p[q + 3];
    q = 0;
    for (i = 0; i < words; ++i, q += 16) {
      w = row[i];
      a = w & 0xFFFF;
      acc[q] += a * f0;
      acc[q + 1] += a * f1;
      acc[q + 2] += a * f2;
      acc[q + 3] += a * f3;
      a = (w >>> 16) & 0xFFFF;
      acc[q + 4] += a * f0;
      acc[q + 5] += a * f1;
      acc[q + 6] += a * f2;
      acc[q + 7] += a * f3;
      a = (w >>> 32) & 0xFFFF;
      acc[q + 8] += a * f0;
      acc[q + 9] += a * f1;
      acc[q + 10] += a * f2;
      acc[q + 11] += a * f3;
      a = w >>> 48;
      acc[q + 12] += a * f0;
      acc[q + 13] += a * f1;
      acc[q + 14] += a * f2;
      acc[q + 15] += a * f3;
    }
  }
  final n2 = n << 1, n8 = n << 3;
  q = 0;
  for (i = 0; i < n; ++i) {
    for (o = i; o < n8; o += n2, ++q) {
      t = acc[q];
      out[o] = t;
      out[o + n] = (t >> 32) + ((t >>> 31) & 1);
    }
  }
  rows.dispose();
  wipe(p);
  wipe(acc);
}
