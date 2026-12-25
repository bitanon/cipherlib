// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The two products of FrodoKEM with its n by n matrix A, for the web, where
// an `int` is an IEEE-754 double and a bitwise operator keeps 32 bits. The
// VM twin is `matrix_64bit.dart`; for samples of the scheme, at most 12
// either way, both give the same numbers.
//
// A sum stays below 2^31 either way: a number of A is below 2^16, a sample
// at most 12 either way, and a row has at most 1344 numbers. A store into
// a `Uint16List` keeps its low 16 bits, on every platform.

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
      : row = Uint16List(n),
        _rk = aes ? AESCore.$expandEncryptionKeyOf(seedA, start, 16) : null,
        _f = Uint32List(aes ? ((n + 255) >>> 8) << 2 : 0),
        _g = Uint32List(aes ? 128 : 0) {
    int i, t;
    final rk = _rk;
    if (rk == null) {
      _in.setRange(2, 18, seedA, start);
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

  /// The row [fill] made last
  final Uint16List row;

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

  /// The sponge, made at the first row with SHAKE128. `reset()` starts it
  /// again for each row, and each `$update()` squeezes the next
  /// `blockLength` (168) bytes into the start of its `buffer`.
  late final _xof = const Shake128(0).createSink();

  /// What SHAKE128 absorbs for a row: its index, then seedA
  final _in = Uint8List(18);

  /// Makes [row] the row [i] of A.
  ///
  /// With AES, the 8 numbers from column j are the block AES128(seedA,
  /// i || j || 0...), with i and j as 16 bits, each number two bytes, the
  /// low one first. With SHAKE128, the row is the first 2n bytes of
  /// SHAKE128(i || seedA).
  void fill(int i) {
    int j, k, w, p, q, s0, t0, t3, c0, c1, c2, c3;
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
      for (j = 0; j < n; j += 8) {
        q = (j >>> 8) << 2;
        k = (j & 0xFF) >>> 1;
        b[0] = c0 ^ f[q] ^ g[k];
        b[1] = c1 ^ f[q + 1] ^ g[k + 1];
        b[2] = c2 ^ f[q + 2] ^ g[k + 2];
        b[3] = c3 ^ f[q + 3] ^ g[k + 3];
        AESCore.$encryptFromRound2(b, 0, rk);
        w = b[0];
        row[j] = w;
        row[j + 1] = w >>> 16;
        w = b[1];
        row[j + 2] = w;
        row[j + 3] = w >>> 16;
        w = b[2];
        row[j + 4] = w;
        row[j + 5] = w >>> 16;
        w = b[3];
        row[j + 6] = w;
        row[j + 7] = w >>> 16;
      }
      return;
    }
    final xof = _xof;
    final buffer = xof.buffer, rate = xof.blockLength;
    _in[0] = i;
    _in[1] = i >>> 8;
    xof.reset();
    xof.add(_in);
    xof.$finalize();
    p = 0;
    for (j = 0; j < n; ++j, p += 2) {
      if (p == rate) {
        xof.$update();
        p = 0;
      }
      row[j] = buffer[p] | (buffer[p + 1] << 8);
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

/// Throws unless the three matrices have 8 [n] numbers each, and [n] is a
/// multiple of 8 below 2^16, as the VM twin does.
void _checkSizes(Uint16List out, Int16List s, Int16List e, int n) {
  final n8 = n << 3;
  if (n <= 0 ||
      n > 0xFFF8 ||
      n & 7 != 0 ||
      out.length != n8 ||
      s.length != n8 ||
      e.length != n8) {
    throw ArgumentError.value(n, 'n', 'the matrices must have 8 n numbers');
  }
}

/// Sets [out], [n] rows of 8, to A S + E mod 2^16: key generation's B, with
/// the 8 rows of n samples of [s], the n rows of 8 of [e], and A from the 16
/// bytes of [seedA] from [start], by AES-128 if [aes], else by SHAKE128.
void $frodoMulAS(Uint16List out, Int16List s, Int16List e, int n, bool aes,
    Uint8List seedA, int start) {
  _checkSizes(out, s, e, n);
  int i, j, k, o, sum;
  final rows = _Rows(n, aes, seedA, start);
  final row = rows.row;
  for (i = 0; i < n; ++i) {
    rows.fill(i);
    o = 0;
    for (k = 0; k < 8; ++k, o += n) {
      sum = e[(i << 3) + k];
      for (j = 0; j < n; ++j) {
        sum += row[j] * s[o + j];
      }
      out[(i << 3) + k] = sum;
    }
  }
  rows.dispose();
}

/// Sets [out], 8 rows of [n], to S' A + E' mod 2^16: encapsulation's B',
/// with the 8 rows of n samples of [s], the 8 rows of n of [e], and A from
/// the 16 bytes of [seedA] from [start], by AES-128 if [aes], else by
/// SHAKE128.
void $frodoMulSA(Uint16List out, Int16List s, Int16List e, int n, bool aes,
    Uint8List seedA, int start) {
  _checkSizes(out, s, e, n);
  int i, j, o, f;
  final rows = _Rows(n, aes, seedA, start);
  final row = rows.row, end = n << 3;
  for (i = 0; i < end; ++i) {
    out[i] = e[i];
  }
  for (j = 0; j < n; ++j) {
    rows.fill(j);
    for (o = 0; o < end; o += n) {
      f = s[o + j];
      for (i = 0; i < n; ++i) {
        out[o + i] += f * row[i];
      }
    }
  }
  rows.dispose();
}
