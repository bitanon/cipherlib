// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The ML-DSA kernels for the Dart VM, where `int` is a 64-bit integer: the
// NTT, the products in the NTT domain with their inverse NTT, the samplers
// and the packing of z. The web twin is `arith_32bit.dart`. The core reads
// only what [$matVec] and [$polyMul] return, the centered residues, which
// both twins give the same; the NTT domain values differ between them by
// multiples of q. The samplers and the packing give the same values in both.
//
// Every value stays in the normal domain, except the sums of products:
// - A product by a known zeta z takes Shoup's form:
//   `x * z - ((x * zs) >> 32) * q`, with `zs = z * 2^32 ~/ q` from [_tw].
//   As zs is within 1 of z * 2^32 / q, the shift is x * z / q, within
//   |x| / 2^32 of it, rounded down; so the result is congruent to x * z, and
//   between `-|x| * q / 2^32` and `q + |x| * q / 2^32`: within 0.02q of [0,
//   q] for |x| < 10q, within 0.34q for |x| < 172q. Rounding to the nearest
//   instead would halve the range, for one more addition of a constant that
//   does not fit an instruction: 5% slower.
// - A dot product sums its products in 64 bits and reduces once, with
//   Montgomery's reduction by 2^32: `t` is the low 32 bits of `x * qinv`,
//   sign-extended, and `(x - t * q) >> 32` is congruent to `x * 2^-32`,
//   below `|x| / 2^32 + q / 2`. The inverse NTT then multiplies by
//   `2^24 = 2^32 / 256 mod q` instead of `256^-1`, which takes the factor
//   back out.
// - The samplers write the sponge's state words and read its output words,
//   as ML-KEM's twin does: hashlib's 64-bit Keccak keeps its 200-byte state
//   in the sink's buffer, which `$update()` permutes, so absorbing a seed of
//   one block is writing it with its padding, and squeezing is reading the
//   buffer.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Shake128, Shake256;

import '../../utils/wipe.dart';

/// The modulus q = 2^23 - 2^13 + 1
const int _q = 8380417;

/// `(q - 1) / 2`, the largest centered residue
const int _hq = 4190208;

/// The powers of the root of unity 1753 in bit-reversed order,
/// `1753^BitRev8(i) mod q`, centered (FIPS 204, Appendix B), then from 256
/// Shoup's constant of each, `zeta * 2^32 ~/ q`. Entry 0 is never read.
///
/// Built on first use: a `const` list holds tagged integers, which are boxed
/// past 2^30 where pointers are compressed, as in Flutter's 64-bit builds,
/// and the Shoup constants reach 2^31.
final Int32List _tw = _twiddles();

/// Builds [_tw]: the powers of 1753 mod q in order, then each at the
/// bit-reversed index of its exponent.
Int32List _twiddles() {
  int i, j, r, v = 1;
  final t = Int32List(512);
  final p = Int32List(256);
  for (i = 0; i < 256; i++) {
    p[i] = v;
    v = (v * 1753) % _q;
  }
  for (i = 0; i < 256; i++) {
    r = 0;
    for (j = 0; j < 8; j++) {
      r |= ((i >> j) & 1) << (7 - j);
    }
    v = p[r];
    if (v > _hq) v -= _q;
    t[i] = v;
    t[256 + i] = (v << 32) ~/ _q;
  }
  return t;
}

/// In-place forward NTT of every polynomial in [r] (FIPS 204, Algorithm
/// 41); input in standard order with |x| <= q, output in bit-reversed
/// order, congruent and below 9.2q.
///
/// Layers 128, 64 and 32 go together on 8 values 32 apart, with zeta 1,
/// then 2 and 3, then 4 to 7; layers 16, 8 and 4 on 8 values 4 apart, in
/// each block of 32 `b`, with zetas `8 + b`, then `16 + 2b` and `17 + 2b`,
/// then `32 + 4b` to `35 + 4b`: 5% faster than two layers at a time. Layers
/// 2 and 1 go on each block of four, with zeta `z = 64 + b`, then `2z` and
/// `2z + 1`. Each layer adds less than 1.02q to a coefficient, so they stay
/// below q + 8 * 1.02q.
///
/// No bounds checks: every caller passes a list it allocated with a length
/// that is a multiple of 256, so every index stays below `off + 256`, and
/// `z` below 128, `2z + 1` below 256.
@pragma('vm:unsafe:no-bounds-checks')
void $ntt(Int32List r) {
  int off, b, j, z, t, za, zb, zc, sa, sb, sc;
  int x0, x1, x2, x3, x4, x5, x6, x7;
  int z0, z1, z2, z3, s0, s1, s2, s3, y0, y1, w0, w1, v0, v1;
  final tw = _tw;
  for (off = 0; off < r.length; off += 256) {
    v0 = tw[1];
    v1 = tw[256 + 1];
    y0 = tw[2];
    y1 = tw[3];
    w0 = tw[256 + 2];
    w1 = tw[256 + 3];
    z0 = tw[4];
    z1 = tw[5];
    z2 = tw[6];
    z3 = tw[7];
    s0 = tw[256 + 4];
    s1 = tw[256 + 5];
    s2 = tw[256 + 6];
    s3 = tw[256 + 7];
    for (j = off; j < off + 32; j++) {
      x0 = r[j];
      x1 = r[j + 32];
      x2 = r[j + 64];
      x3 = r[j + 96];
      x4 = r[j + 128];
      x5 = r[j + 160];
      x6 = r[j + 192];
      x7 = r[j + 224];
      t = x4 * v0 - ((x4 * v1) >> 32) * _q;
      x4 = x0 - t;
      x0 += t;
      t = x5 * v0 - ((x5 * v1) >> 32) * _q;
      x5 = x1 - t;
      x1 += t;
      t = x6 * v0 - ((x6 * v1) >> 32) * _q;
      x6 = x2 - t;
      x2 += t;
      t = x7 * v0 - ((x7 * v1) >> 32) * _q;
      x7 = x3 - t;
      x3 += t;
      t = x2 * y0 - ((x2 * w0) >> 32) * _q;
      x2 = x0 - t;
      x0 += t;
      t = x3 * y0 - ((x3 * w0) >> 32) * _q;
      x3 = x1 - t;
      x1 += t;
      t = x6 * y1 - ((x6 * w1) >> 32) * _q;
      x6 = x4 - t;
      x4 += t;
      t = x7 * y1 - ((x7 * w1) >> 32) * _q;
      x7 = x5 - t;
      x5 += t;
      t = x1 * z0 - ((x1 * s0) >> 32) * _q;
      r[j + 32] = x0 - t;
      r[j] = x0 + t;
      t = x3 * z1 - ((x3 * s1) >> 32) * _q;
      r[j + 96] = x2 - t;
      r[j + 64] = x2 + t;
      t = x5 * z2 - ((x5 * s2) >> 32) * _q;
      r[j + 160] = x4 - t;
      r[j + 128] = x4 + t;
      t = x7 * z3 - ((x7 * s3) >> 32) * _q;
      r[j + 224] = x6 - t;
      r[j + 192] = x6 + t;
    }
    for (b = 0; b < 8; b++) {
      v0 = tw[8 + b];
      v1 = tw[256 + 8 + b];
      z = 16 + 2 * b;
      y0 = tw[z];
      y1 = tw[z + 1];
      w0 = tw[256 + z];
      w1 = tw[256 + z + 1];
      z = 32 + 4 * b;
      z0 = tw[z];
      z1 = tw[z + 1];
      z2 = tw[z + 2];
      z3 = tw[z + 3];
      s0 = tw[256 + z];
      s1 = tw[256 + z + 1];
      s2 = tw[256 + z + 2];
      s3 = tw[256 + z + 3];
      for (j = off + 32 * b; j < off + 32 * b + 4; j++) {
        x0 = r[j];
        x1 = r[j + 4];
        x2 = r[j + 8];
        x3 = r[j + 12];
        x4 = r[j + 16];
        x5 = r[j + 20];
        x6 = r[j + 24];
        x7 = r[j + 28];
        t = x4 * v0 - ((x4 * v1) >> 32) * _q;
        x4 = x0 - t;
        x0 += t;
        t = x5 * v0 - ((x5 * v1) >> 32) * _q;
        x5 = x1 - t;
        x1 += t;
        t = x6 * v0 - ((x6 * v1) >> 32) * _q;
        x6 = x2 - t;
        x2 += t;
        t = x7 * v0 - ((x7 * v1) >> 32) * _q;
        x7 = x3 - t;
        x3 += t;
        t = x2 * y0 - ((x2 * w0) >> 32) * _q;
        x2 = x0 - t;
        x0 += t;
        t = x3 * y0 - ((x3 * w0) >> 32) * _q;
        x3 = x1 - t;
        x1 += t;
        t = x6 * y1 - ((x6 * w1) >> 32) * _q;
        x6 = x4 - t;
        x4 += t;
        t = x7 * y1 - ((x7 * w1) >> 32) * _q;
        x7 = x5 - t;
        x5 += t;
        t = x1 * z0 - ((x1 * s0) >> 32) * _q;
        r[j + 4] = x0 - t;
        r[j] = x0 + t;
        t = x3 * z1 - ((x3 * s1) >> 32) * _q;
        r[j + 12] = x2 - t;
        r[j + 8] = x2 + t;
        t = x5 * z2 - ((x5 * s2) >> 32) * _q;
        r[j + 20] = x4 - t;
        r[j + 16] = x4 + t;
        t = x7 * z3 - ((x7 * s3) >> 32) * _q;
        r[j + 28] = x6 - t;
        r[j + 24] = x6 + t;
      }
    }
    z = 64;
    for (j = off; j < off + 256; j += 4, z++) {
      za = tw[z];
      zb = tw[z << 1];
      zc = tw[(z << 1) + 1];
      sa = tw[256 + z];
      sb = tw[256 + (z << 1)];
      sc = tw[256 + (z << 1) + 1];
      x0 = r[j];
      x1 = r[j + 1];
      x2 = r[j + 2];
      x3 = r[j + 3];
      t = x2 * za - ((x2 * sa) >> 32) * _q;
      x2 = x0 - t;
      x0 += t;
      t = x3 * za - ((x3 * sa) >> 32) * _q;
      x3 = x1 - t;
      x1 += t;
      t = x1 * zb - ((x1 * sb) >> 32) * _q;
      x1 = x0 - t;
      x0 += t;
      t = x3 * zc - ((x3 * sc) >> 32) * _q;
      x3 = x2 - t;
      x2 += t;
      r[j] = x0;
      r[j + 1] = x1;
      r[j + 2] = x2;
      r[j + 3] = x3;
    }
  }
}

/// Layers 4 to 128 of the inverse NTT of the polynomial at [off] in [r]
/// (FIPS 204, Algorithm 42), times `2^32`; [$matVec] and [$polyMul] run
/// layers 1 and 2 on each block of four as they make it. Output in standard
/// order, the centered residue.
///
/// Layers 4, 8 and 16 go together on 8 values 4 apart, in each block of 32
/// `b`, with zetas `63 - 4b` to `60 - 4b`, then `31 - 2b` and `30 - 2b`,
/// then `15 - b`; layers 32, 64 and 128 on 8 values 32 apart, with zetas 7
/// to 4, then 3 and 2, then 1: 11% faster than two layers at a time.
/// Nothing is reduced on the way: a sum at most doubles a value, and a
/// product is below 1.34q, so from inputs below 0.67q no value passes `2^8 *
/// 0.67q < 172q`, inside the int32 store and the 64-bit Shoup product. The
/// last layer multiplies its sums by `2^24 mod q = 16382`, and its
/// differences by that times zeta 1, then takes q from a value above `(q -
/// 1) / 2` to center: a product of a value below 172q is at least -0.34q,
/// so none needs q added.
///
/// No bounds checks, by the proof on [$ntt]; callers pass [off] at a
/// polynomial of [r].
@pragma('vm:unsafe:no-bounds-checks')
void _invntt(Int32List r, int off) {
  int b, j, z, t, u, x0, x1, x2, x3, x4, x5, x6, x7;
  int z0, z1, z2, z3, s0, s1, s2, s3, y0, y1, w0, w1, v0, v1;
  final tw = _tw;
  for (b = 0; b < 8; b++) {
    z = 63 - 4 * b;
    z0 = tw[z];
    z1 = tw[z - 1];
    z2 = tw[z - 2];
    z3 = tw[z - 3];
    s0 = tw[256 + z];
    s1 = tw[256 + z - 1];
    s2 = tw[256 + z - 2];
    s3 = tw[256 + z - 3];
    z = 31 - 2 * b;
    y0 = tw[z];
    y1 = tw[z - 1];
    w0 = tw[256 + z];
    w1 = tw[256 + z - 1];
    v0 = tw[15 - b];
    v1 = tw[256 + 15 - b];
    for (j = off + 32 * b; j < off + 32 * b + 4; j++) {
      x0 = r[j];
      x1 = r[j + 4];
      x2 = r[j + 8];
      x3 = r[j + 12];
      x4 = r[j + 16];
      x5 = r[j + 20];
      x6 = r[j + 24];
      x7 = r[j + 28];
      t = x1 - x0;
      x0 += x1;
      x1 = t * z0 - ((t * s0) >> 32) * _q;
      t = x3 - x2;
      x2 += x3;
      x3 = t * z1 - ((t * s1) >> 32) * _q;
      t = x5 - x4;
      x4 += x5;
      x5 = t * z2 - ((t * s2) >> 32) * _q;
      t = x7 - x6;
      x6 += x7;
      x7 = t * z3 - ((t * s3) >> 32) * _q;
      t = x2 - x0;
      x0 += x2;
      x2 = t * y0 - ((t * w0) >> 32) * _q;
      t = x3 - x1;
      x1 += x3;
      x3 = t * y0 - ((t * w0) >> 32) * _q;
      t = x6 - x4;
      x4 += x6;
      x6 = t * y1 - ((t * w1) >> 32) * _q;
      t = x7 - x5;
      x5 += x7;
      x7 = t * y1 - ((t * w1) >> 32) * _q;
      t = x4 - x0;
      r[j] = x0 + x4;
      r[j + 16] = t * v0 - ((t * v1) >> 32) * _q;
      t = x5 - x1;
      r[j + 4] = x1 + x5;
      r[j + 20] = t * v0 - ((t * v1) >> 32) * _q;
      t = x6 - x2;
      r[j + 8] = x2 + x6;
      r[j + 24] = t * v0 - ((t * v1) >> 32) * _q;
      t = x7 - x3;
      r[j + 12] = x3 + x7;
      r[j + 28] = t * v0 - ((t * v1) >> 32) * _q;
    }
  }
  // 294725 is 16382 times zeta 1, mod q
  z0 = tw[7];
  z1 = tw[6];
  z2 = tw[5];
  z3 = tw[4];
  s0 = tw[256 + 7];
  s1 = tw[256 + 6];
  s2 = tw[256 + 5];
  s3 = tw[256 + 4];
  y0 = tw[3];
  y1 = tw[2];
  w0 = tw[256 + 3];
  w1 = tw[256 + 2];
  for (j = off; j < off + 32; j++) {
    x0 = r[j];
    x1 = r[j + 32];
    x2 = r[j + 64];
    x3 = r[j + 96];
    x4 = r[j + 128];
    x5 = r[j + 160];
    x6 = r[j + 192];
    x7 = r[j + 224];
    t = x1 - x0;
    x0 += x1;
    x1 = t * z0 - ((t * s0) >> 32) * _q;
    t = x3 - x2;
    x2 += x3;
    x3 = t * z1 - ((t * s1) >> 32) * _q;
    t = x5 - x4;
    x4 += x5;
    x5 = t * z2 - ((t * s2) >> 32) * _q;
    t = x7 - x6;
    x6 += x7;
    x7 = t * z3 - ((t * s3) >> 32) * _q;
    t = x2 - x0;
    x0 += x2;
    x2 = t * y0 - ((t * w0) >> 32) * _q;
    t = x3 - x1;
    x1 += x3;
    x3 = t * y0 - ((t * w0) >> 32) * _q;
    t = x6 - x4;
    x4 += x6;
    x6 = t * y1 - ((t * w1) >> 32) * _q;
    t = x7 - x5;
    x5 += x7;
    x7 = t * y1 - ((t * w1) >> 32) * _q;
    u = x0 + x4;
    u = u * 16382 - ((u * 8395782) >> 32) * _q;
    u -= _q & ((_hq - u) >> 63);
    r[j] = u;
    t = x4 - x0;
    t = t * 294725 - ((t * 151046688) >> 32) * _q;
    t -= _q & ((_hq - t) >> 63);
    r[j + 128] = t;
    u = x1 + x5;
    u = u * 16382 - ((u * 8395782) >> 32) * _q;
    u -= _q & ((_hq - u) >> 63);
    r[j + 32] = u;
    t = x5 - x1;
    t = t * 294725 - ((t * 151046688) >> 32) * _q;
    t -= _q & ((_hq - t) >> 63);
    r[j + 160] = t;
    u = x2 + x6;
    u = u * 16382 - ((u * 8395782) >> 32) * _q;
    u -= _q & ((_hq - u) >> 63);
    r[j + 64] = u;
    t = x6 - x2;
    t = t * 294725 - ((t * 151046688) >> 32) * _q;
    t -= _q & ((_hq - t) >> 63);
    r[j + 192] = t;
    u = x3 + x7;
    u = u * 16382 - ((u * 8395782) >> 32) * _q;
    u -= _q & ((_hq - u) >> 63);
    r[j + 96] = u;
    t = x7 - x3;
    t = t * 294725 - ((t * 151046688) >> 32) * _q;
    t -= _q & ((_hq - t) >> 63);
    r[j + 224] = t;
  }
}

/// The product of the `m x n` matrix [a] and the vector [b] of `n`
/// polynomials, both in the NTT domain, back in the normal domain: writes
/// `NTT^-1(sum over j of a[i][j] * b[j])`, the centered residue, as the
/// polynomial `i` of [r], for `m` the polynomials of [r]. Row `i` of [a] is
/// its polynomials `i * n` to `i * n + n - 1`.
///
/// `n` is 4, 5 or 7, the `l` of the three sets, and each sum is written out
/// for them, with no loop over the columns: 10% faster than the loop.
/// [a] holds values from 0 to q - 1 (ExpandA's), [b] values below 9.2q (an
/// NTT's output), so each sum of `n <= 7` products stays below `7 * 9.2 *
/// q^2 < 2^52`, and its Montgomery reduction below 0.63q. Each block of four
/// sums goes through layers 1 and 2 of the inverse NTT, with zetas `z` and
/// `z - 1`, then `z >> 1`, before it is stored.
///
/// No bounds checks: callers pass [b] with 4, 5 or 7 polynomials, and [a]
/// with `m * n` polynomials, where [r] holds `m`; a sum reads only the
/// polynomials of its row that `n` has.
@pragma('vm:unsafe:no-bounds-checks')
void $matVec(Int32List r, Int32List a, Int32List b) {
  int ro, ao = 0, i, j, z, t, x0, x1, x2, x3, zc, sc;
  final n = b.length, tw = _tw;
  for (ro = 0; ro < r.length; ro += 256, ao += n) {
    z = 255;
    for (i = 0; i < 256; i += 4, z -= 2) {
      j = ao + i;
      x0 = a[j] * b[i] + a[j + 256] * b[i + 256];
      x1 = a[j + 1] * b[i + 1] + a[j + 257] * b[i + 257];
      x2 = a[j + 2] * b[i + 2] + a[j + 258] * b[i + 258];
      x3 = a[j + 3] * b[i + 3] + a[j + 259] * b[i + 259];
      x0 += a[j + 512] * b[i + 512] + a[j + 768] * b[i + 768];
      x1 += a[j + 513] * b[i + 513] + a[j + 769] * b[i + 769];
      x2 += a[j + 514] * b[i + 514] + a[j + 770] * b[i + 770];
      x3 += a[j + 515] * b[i + 515] + a[j + 771] * b[i + 771];
      if (n > 1024) {
        x0 += a[j + 1024] * b[i + 1024];
        x1 += a[j + 1025] * b[i + 1025];
        x2 += a[j + 1026] * b[i + 1026];
        x3 += a[j + 1027] * b[i + 1027];
        if (n > 1280) {
          x0 += a[j + 1280] * b[i + 1280] + a[j + 1536] * b[i + 1536];
          x1 += a[j + 1281] * b[i + 1281] + a[j + 1537] * b[i + 1537];
          x2 += a[j + 1282] * b[i + 1282] + a[j + 1538] * b[i + 1538];
          x3 += a[j + 1283] * b[i + 1283] + a[j + 1539] * b[i + 1539];
        }
      }
      t = ((x0 * 58728449) << 32) >> 32;
      x0 = (x0 - t * _q) >> 32;
      t = ((x1 * 58728449) << 32) >> 32;
      x1 = (x1 - t * _q) >> 32;
      t = ((x2 * 58728449) << 32) >> 32;
      x2 = (x2 - t * _q) >> 32;
      t = ((x3 * 58728449) << 32) >> 32;
      x3 = (x3 - t * _q) >> 32;
      t = x1 - x0;
      x0 += x1;
      x1 = t * tw[z] - ((t * tw[256 + z]) >> 32) * _q;
      t = x3 - x2;
      x2 += x3;
      x3 = t * tw[z - 1] - ((t * tw[256 + z - 1]) >> 32) * _q;
      zc = tw[z >> 1];
      sc = tw[256 + (z >> 1)];
      j = ro + i;
      t = x2 - x0;
      r[j] = x0 + x2;
      r[j + 2] = t * zc - ((t * sc) >> 32) * _q;
      t = x3 - x1;
      r[j + 1] = x1 + x3;
      r[j + 3] = t * zc - ((t * sc) >> 32) * _q;
    }
    _invntt(r, ro);
  }
}

/// The product of the polynomial [c] and the polynomial at [ro] in [b], both
/// in the NTT domain, back in the normal domain: writes `NTT^-1(c * b)`, the
/// centered residue, at [ro] in [r], which may be [b]. One polynomial a
/// call, so that signing checks each as it comes.
///
/// [c] and [b] hold values below 9.2q (an NTT's output), so each product
/// stays below `85 * q^2 < 2^53`, and its Montgomery reduction below 0.67q.
/// Each block of four goes through layers 1 and 2 of the inverse NTT as in
/// [$matVec], reading its four values of [b] before it writes [r].
///
/// No bounds checks: [c] holds 256 values, and callers pass [ro] at a
/// polynomial of both [r] and [b].
@pragma('vm:unsafe:no-bounds-checks')
void $polyMul(Int32List r, Int32List c, Int32List b, int ro) {
  int i, j, z = 255, t, x0, x1, x2, x3, zc, sc;
  final tw = _tw;
  for (i = 0; i < 256; i += 4, z -= 2) {
    j = ro + i;
    x0 = c[i] * b[j];
    x1 = c[i + 1] * b[j + 1];
    x2 = c[i + 2] * b[j + 2];
    x3 = c[i + 3] * b[j + 3];
    t = ((x0 * 58728449) << 32) >> 32;
    x0 = (x0 - t * _q) >> 32;
    t = ((x1 * 58728449) << 32) >> 32;
    x1 = (x1 - t * _q) >> 32;
    t = ((x2 * 58728449) << 32) >> 32;
    x2 = (x2 - t * _q) >> 32;
    t = ((x3 * 58728449) << 32) >> 32;
    x3 = (x3 - t * _q) >> 32;
    t = x1 - x0;
    x0 += x1;
    x1 = t * tw[z] - ((t * tw[256 + z]) >> 32) * _q;
    t = x3 - x2;
    x2 += x3;
    x3 = t * tw[z - 1] - ((t * tw[256 + z - 1]) >> 32) * _q;
    zc = tw[z >> 1];
    sc = tw[256 + (z >> 1)];
    t = x2 - x0;
    r[j] = x0 + x2;
    r[j + 2] = t * zc - ((t * sc) >> 32) * _q;
    t = x3 - x1;
    r[j + 1] = x1 + x3;
    r[j + 3] = t * zc - ((t * sc) >> 32) * _q;
  }
  _invntt(r, ro);
}

/// ExpandA (FIPS 204, Algorithm 32): the `k x l` matrix A in the NTT domain,
/// entry `(i, j)` as RejNTTPoly(rho || j || i) (Algorithm 30) in its
/// polynomial `i * l + j`, rho being bytes 0..31 of [rho], a list the caller
/// allocated, so its words are aligned.
///
/// Absorbs by writing the sponge's state: rho's four words, the two index
/// bytes, the padding byte 0x1F of SHAKE and the last padding bit at byte
/// 167, the end of a 168-byte block.
///
/// No bounds checks: [rho] is read through a view of 4 words and the state
/// through one of 25, at constant indices below them.
@pragma('vm:unsafe:no-bounds-checks')
Int32List $expandA(Uint8List rho, int k, int l) {
  int i, j, n, off;
  final a = Int32List((k * l) << 8);
  final xof = const Shake128(0).createSink();
  final s = Uint64List.view(xof.buffer.buffer, 0, 25);
  final w = Uint64List.view(rho.buffer, rho.offsetInBytes, 4);
  final w0 = w[0], w1 = w[1], w2 = w[2], w3 = w[3];
  for (i = 0; i < k; i++) {
    for (j = 0; j < l; j++) {
      s[0] = w0;
      s[1] = w1;
      s[2] = w2;
      s[3] = w3;
      s[4] = j | (i << 8) | 0x1F0000;
      s[5] = 0;
      s[6] = 0;
      s[7] = 0;
      s[8] = 0;
      s[9] = 0;
      s[10] = 0;
      s[11] = 0;
      s[12] = 0;
      s[13] = 0;
      s[14] = 0;
      s[15] = 0;
      s[16] = 0;
      s[17] = 0;
      s[18] = 0;
      s[19] = 0;
      s[20] = 1 << 63;
      s[21] = 0;
      s[22] = 0;
      s[23] = 0;
      s[24] = 0;
      xof.$update();
      off = (i * l + j) << 8;
      n = _rejNTT(a, off, 0, s);
      while (n < 256) {
        xof.$update();
        n = _rejNTT(a, off, n, s);
      }
    }
  }
  return a;
}

/// The rejection sampling of RejNTTPoly (FIPS 204, Algorithm 30) on the 21
/// words, 168 bytes, of one SHAKE128 block in [w]: fills the polynomial at
/// [off] in [r] from coefficient [ctr] with the low 23 bits of each 3 bytes
/// that are below q, and returns the new count, at most 256.
///
/// While 8 slots are free, each 3 words give 8 candidates, and every
/// candidate is stored: the count moves past it only when it is below q,
/// which `(v - q) >>> 63` gives as 1, so a later one overwrites a rejected
/// one, with no branch. The rest go one at a time from their bit position.
///
/// No bounds checks: the fast path stores at most 8 coefficients from
/// `off + 248`, the rest only below `off + 256`; it reads words below 21,
/// and a candidate crosses into the next word only within a group of 3.
@pragma('vm:unsafe:no-bounds-checks')
int _rejNTT(Int32List r, int off, int ctr, Uint64List w) {
  int i, v, w0, w1, w2, b, sh, p = off + ctr;
  final end = off + 248;
  for (i = 0; i < 21 && p <= end; i += 3) {
    w0 = w[i];
    w1 = w[i + 1];
    w2 = w[i + 2];
    v = w0 & 0x7FFFFF;
    r[p] = v;
    p += (v - _q) >>> 63;
    v = (w0 >>> 24) & 0x7FFFFF;
    r[p] = v;
    p += (v - _q) >>> 63;
    v = (w0 >>> 48) | ((w1 & 0x7F) << 16);
    r[p] = v;
    p += (v - _q) >>> 63;
    v = (w1 >>> 8) & 0x7FFFFF;
    r[p] = v;
    p += (v - _q) >>> 63;
    v = (w1 >>> 32) & 0x7FFFFF;
    r[p] = v;
    p += (v - _q) >>> 63;
    v = (w1 >>> 56) | ((w2 & 0x7FFF) << 8);
    r[p] = v;
    p += (v - _q) >>> 63;
    v = (w2 >>> 16) & 0x7FFFFF;
    r[p] = v;
    p += (v - _q) >>> 63;
    v = (w2 >>> 40) & 0x7FFFFF;
    r[p] = v;
    p += (v - _q) >>> 63;
  }
  ctr = p - off;
  for (b = i << 6; ctr < 256 && b < 1344; b += 24) {
    i = b >> 6;
    sh = b & 63;
    v = w[i] >>> sh;
    if (sh > 40) v |= w[i + 1] << (64 - sh);
    v &= 0x7FFFFF;
    if (v < _q) r[off + ctr++] = v;
  }
  return ctr;
}

/// ExpandS (FIPS 204, Algorithm 33): every polynomial of [s] with
/// coefficients in [-eta, eta], the `i`-th as RejBoundedPoly(rho' || n)
/// (Algorithm 31) for the 2-byte `n = nonce + i`, rho' being bytes 0..63 of
/// [seed], a list the caller allocated, so its words are aligned.
///
/// Absorbs by writing the sponge's state, as [$expandA] does, with the last
/// padding bit at byte 135, the end of a 136-byte block. The state is
/// zeroed at the end.
///
/// No bounds checks: [seed] is read through a view of 8 words and the state
/// through one of 25, at constant indices below them.
@pragma('vm:unsafe:no-bounds-checks')
void $expandS(Int32List s, Uint8List seed, int nonce, int eta) {
  int off, n;
  final prf = const Shake256(0).createSink();
  final st = Uint64List.view(prf.buffer.buffer, 0, 25);
  final w = Uint64List.view(seed.buffer, seed.offsetInBytes, 8);
  final w0 = w[0], w1 = w[1], w2 = w[2], w3 = w[3];
  final w4 = w[4], w5 = w[5], w6 = w[6], w7 = w[7];
  for (off = 0; off < s.length; off += 256, nonce++) {
    st[0] = w0;
    st[1] = w1;
    st[2] = w2;
    st[3] = w3;
    st[4] = w4;
    st[5] = w5;
    st[6] = w6;
    st[7] = w7;
    st[8] = nonce | 0x1F0000;
    st[9] = 0;
    st[10] = 0;
    st[11] = 0;
    st[12] = 0;
    st[13] = 0;
    st[14] = 0;
    st[15] = 0;
    st[16] = 1 << 63;
    st[17] = 0;
    st[18] = 0;
    st[19] = 0;
    st[20] = 0;
    st[21] = 0;
    st[22] = 0;
    st[23] = 0;
    st[24] = 0;
    prf.$update();
    n = _rejEta(s, off, 0, st, eta);
    while (n < 256) {
      prf.$update();
      n = _rejEta(s, off, n, st, eta);
    }
  }
  wipe(st);
}

/// The rejection sampling of RejBoundedPoly (FIPS 204, Algorithm 31) on the
/// 17 words, 136 bytes, of one SHAKE256 block in [w]: fills the polynomial
/// at [off] in [r] from coefficient [ctr], and returns the new count, at
/// most 256. Each half-byte z, low first, gives `2 - (z mod 5)` when below
/// 15 for [eta] 2, and `4 - z` when below 9 for eta 4. Ported from `rej_eta`
/// (poly.c).
///
/// Every candidate is stored, and the count moves past it only when it is
/// accepted, as in [_rejNTT], so no branch depends on a secret half-byte;
/// how many half-bytes a polynomial takes shows, as in the reference
/// implementation. While 16 slots are free a word goes whole, its 16
/// half-bytes written out, the rest one half-byte at a time.
///
/// No bounds checks: a whole word stores at most 16 coefficients from
/// `off + 240`, the rest only below `off + 256`; it reads words below 17.
@pragma('vm:unsafe:no-bounds-checks')
int _rejEta(Int32List r, int off, int ctr, Uint64List w, int eta) {
  int i, k, d, z, p = off + ctr;
  final end = off + 256;
  for (i = 0; i < 17 && p <= end - 16; i++) {
    d = w[i];
    if (eta == 2) {
      z = d & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 4) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 8) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 12) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 16) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 20) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 24) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 28) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 32) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 36) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 40) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 44) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 48) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 52) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = (d >>> 56) & 15;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
      z = d >>> 60;
      r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
      p += (z - 15) >>> 63;
    } else {
      z = d & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 4) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 8) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 12) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 16) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 20) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 24) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 28) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 32) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 36) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 40) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 44) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 48) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 52) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = (d >>> 56) & 15;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
      z = d >>> 60;
      r[p] = 4 - z;
      p += (z - 9) >>> 63;
    }
  }
  for (; i < 17 && p < end; i++) {
    d = w[i];
    for (k = 0; k < 16 && p < end; k++, d >>>= 4) {
      z = d & 15;
      if (eta == 2) {
        r[p] = 2 - (z - ((205 * z) >>> 10) * 5);
        p += (z - 15) >>> 63;
      } else {
        r[p] = 4 - z;
        p += (z - 9) >>> 63;
      }
    }
  }
  return p - off;
}

/// ExpandMask (FIPS 204, Algorithm 34): every polynomial of [y] with
/// coefficients in (-gamma1, gamma1], the `i`-th as BitUnpack of the first
/// `32 * bits` bytes of H(rho'' || n) for the 2-byte `n = kappa + i`, rho''
/// being bytes 0..63 of [seed], a list the caller allocated, so its words
/// are aligned, and gamma1 `2^(bits - 1)`.
///
/// Absorbs as [$expandS] does, then copies five blocks of 17 words, 680
/// bytes, which cover the 576 or 640 that a polynomial takes. The state and
/// the copy are zeroed at the end.
///
/// No bounds checks: [seed] is read through a view of 8 words, the state
/// through one of 25, at constant indices below them, and the copy of 85
/// words at `b + 16` for `b <= 68`.
@pragma('vm:unsafe:no-bounds-checks')
void $expandMask(Int32List y, Uint8List seed, int kappa, int bits) {
  int off, b;
  final prf = const Shake256(0).createSink();
  final st = Uint64List.view(prf.buffer.buffer, 0, 25);
  final w = Uint64List.view(seed.buffer, seed.offsetInBytes, 8);
  final out = Uint64List(85);
  final d = out.buffer.asByteData();
  final w0 = w[0], w1 = w[1], w2 = w[2], w3 = w[3];
  final w4 = w[4], w5 = w[5], w6 = w[6], w7 = w[7];
  for (off = 0; off < y.length; off += 256, kappa++) {
    st[0] = w0;
    st[1] = w1;
    st[2] = w2;
    st[3] = w3;
    st[4] = w4;
    st[5] = w5;
    st[6] = w6;
    st[7] = w7;
    st[8] = (kappa & 0xFFFF) | 0x1F0000;
    st[9] = 0;
    st[10] = 0;
    st[11] = 0;
    st[12] = 0;
    st[13] = 0;
    st[14] = 0;
    st[15] = 0;
    st[16] = 1 << 63;
    st[17] = 0;
    st[18] = 0;
    st[19] = 0;
    st[20] = 0;
    st[21] = 0;
    st[22] = 0;
    st[23] = 0;
    st[24] = 0;
    for (b = 0; b < 85; b += 17) {
      prf.$update();
      out[b] = st[0];
      out[b + 1] = st[1];
      out[b + 2] = st[2];
      out[b + 3] = st[3];
      out[b + 4] = st[4];
      out[b + 5] = st[5];
      out[b + 6] = st[6];
      out[b + 7] = st[7];
      out[b + 8] = st[8];
      out[b + 9] = st[9];
      out[b + 10] = st[10];
      out[b + 11] = st[11];
      out[b + 12] = st[12];
      out[b + 13] = st[13];
      out[b + 14] = st[14];
      out[b + 15] = st[15];
      out[b + 16] = st[16];
    }
    _unpackZ(y, off, d, 0, bits);
  }
  wipe(st);
  wipe(out);
}

/// BitUnpack(v, gamma1 - 1, gamma1) (FIPS 204, Algorithm 19) of every
/// polynomial of [z], each from `32 * bits` bytes of [a] on from [p], the
/// next after the last: `gamma1 - x` for each [bits]-bit x, gamma1 being
/// `2^(bits - 1)`.
void $unpackZ(Int32List z, Uint8List a, int p, int bits) {
  final d = a.buffer.asByteData(a.offsetInBytes, a.length);
  for (int i = 0; i < z.length; i += 256, p += bits << 5) {
    _unpackZ(z, i, d, p, bits);
  }
}

/// [$unpackZ] of the polynomial at [ro] in [r] from the `32 * bits` bytes at
/// [p] in [d]. Four values take 9 bytes at 18 bits and 10 at 20: one 8-byte
/// read gives the first three, and a second, 1 or 2 bytes on, ends at the
/// last byte and gives the fourth from its top bits.
///
/// No bounds checks: callers pass [p] with `32 * bits` bytes from it in
/// [d], and every read ends within them; [ro] is a polynomial of [r].
@pragma('vm:unsafe:no-bounds-checks')
void _unpackZ(Int32List r, int ro, ByteData d, int p, int bits) {
  int i, v;
  final g = 1 << (bits - 1);
  if (bits == 18) {
    for (i = ro; i < ro + 256; i += 4, p += 9) {
      v = d.getUint64(p, Endian.little);
      r[i] = g - (v & 0x3FFFF);
      r[i + 1] = g - ((v >>> 18) & 0x3FFFF);
      r[i + 2] = g - ((v >>> 36) & 0x3FFFF);
      r[i + 3] = g - (d.getUint64(p + 1, Endian.little) >>> 46);
    }
  } else {
    for (i = ro; i < ro + 256; i += 4, p += 10) {
      v = d.getUint64(p, Endian.little);
      r[i] = g - (v & 0xFFFFF);
      r[i + 1] = g - ((v >>> 20) & 0xFFFFF);
      r[i + 2] = g - ((v >>> 40) & 0xFFFFF);
      r[i + 3] = g - (d.getUint64(p + 2, Endian.little) >>> 44);
    }
  }
}

/// BitPack(z, gamma1 - 1, gamma1) (FIPS 204, Algorithm 17) of every
/// polynomial of [z] into `32 * bits` bytes each of [out] on from [p]:
/// `gamma1 - x` in [bits] bits for each x, gamma1 being `2^(bits - 1)`;
/// callers pass values in (-gamma1, gamma1]. Each four values go in one
/// 8-byte write, then the 1 or 2 bytes of the fourth past it.
///
/// No bounds checks: callers pass [out] with the bytes of every polynomial
/// of [z] from [p].
@pragma('vm:unsafe:no-bounds-checks')
void $packZ(Uint8List out, int p, Int32List z, int bits) {
  int i, c0, c1, c2, c3;
  final g = 1 << (bits - 1);
  final d = out.buffer.asByteData(out.offsetInBytes, out.length);
  if (bits == 18) {
    for (i = 0; i < z.length; i += 4, p += 9) {
      c0 = g - z[i];
      c1 = g - z[i + 1];
      c2 = g - z[i + 2];
      c3 = g - z[i + 3];
      d.setUint64(p, c0 | (c1 << 18) | (c2 << 36) | (c3 << 54), Endian.little);
      out[p + 8] = c3 >>> 10;
    }
  } else {
    for (i = 0; i < z.length; i += 4, p += 10) {
      c0 = g - z[i];
      c1 = g - z[i + 1];
      c2 = g - z[i + 2];
      c3 = g - z[i + 3];
      d.setUint64(p, c0 | (c1 << 20) | (c2 << 40) | (c3 << 60), Endian.little);
      out[p + 8] = c3 >>> 4;
      out[p + 9] = c3 >>> 12;
    }
  }
}
