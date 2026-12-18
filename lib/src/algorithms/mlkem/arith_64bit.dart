// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The ML-KEM kernels for the Dart VM, where `int` is a 64-bit integer: the
// NTTs, the products in the NTT domain and the samplers. The web twin is
// `arith_32bit.dart`; for every input both give the same bytes out of
// ML-KEM, and the same values out of every function the K-PKE layer reads
// as they are: [$ntt] reduced, and the samplers.
//
// Unlike the reference implementation and the web twin, this one keeps every
// value in the normal domain, with no Montgomery factor:
// - A product by a known zeta z, centered, takes Shoup's form:
//   `x * z - ((x * zs + 2^31) >> 32) * 3329`, with `zs = z * 2^32 ~/ 3329`.
//   The shift rounds x * z / q to the nearest integer, or to the other
//   neighbour when x * z / q is within |x| / 2^32 of a half, so for
//   |x| < 2^15 the result is congruent to x * z and at most 1665 from zero.
//   It takes three multiplications, as Montgomery's form does, but two fewer
//   shifts, and the two products of x do not wait on each other.
// - A dot product sums its products in 64 bits and reduces once, with the
//   wide Barrett reduction `x - ((x * 330282856 + 2^39) >> 40) * 3329`:
//   330282856 is 2^40 / 3329 rounded, 0.046 off, so the shift rounds x / q
//   exactly while |x| * 0.046 / 2^40 < 1 / 6658, for |x| below 3.6e9. As q
//   is odd, x / q is never a half, and the result is the centered residue.
// - The samplers write the sponge's state words and read its output words.
//   hashlib's 64-bit Keccak keeps its 200-byte state in the sink's buffer,
//   which `$update()` permutes, so absorbing a seed of one block is writing
//   it with its padding, and squeezing is reading the buffer.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Shake128, Shake256;

import '../../utils/wipe.dart';

/// The powers of the primitive root of unity 17 in bit-reversed order,
/// `17^BitRev7(i) mod 3329`, centered (FIPS 203, Appendix A): the `zetas`
/// of the reference implementation (ntt.c) times 2^-16.
const List<int> _zetas = <int>[
  1, -1600, -749, -40, -687, 630, -1432, 848, //
  1062, -1410, 193, 797, -543, -69, 569, -1583,
  296, -882, 1339, 1476, -283, 56, -1089, 1333,
  1426, -1235, 535, -447, -936, -450, -1355, 821,
  289, 331, -76, -1573, 1197, -1025, -1052, -1274,
  650, -1352, -816, 632, -464, 33, 1320, -1414,
  -1010, 1435, 807, 452, 1438, -461, 1534, -927,
  -682, -712, 1481, 648, -855, -219, 1227, 910,
  17, -568, 583, -680, 1637, 723, -1041, 1100,
  1409, -667, -48, 233, 756, -1173, -314, -279,
  -1626, 1651, -540, -1540, -1482, 952, 1461, -642,
  939, -1021, -892, -941, 733, -992, 268, 641,
  1584, -1031, -1292, -109, 375, -780, -1239, 1645,
  1063, 319, -556, 757, -1230, 561, -863, -735,
  -525, 1092, 403, 1026, 1143, -1179, -554, 886,
  -1607, 1212, -1455, 1029, -1219, -394, 885, -1175,
];

/// Barrett reduction: for |a| <= 32768, returns the centered representative
/// congruent to `a mod 3329` in [-1664, 1664].
///
/// Ported from `barrett_reduce` (reduce.c); `20159 = round(2^26 / 3329)`.
@pragma('vm:prefer-inline')
int $barrett(int a) {
  int t = (20159 * a + (1 << 25)) >> 26;
  return a - t * 3329;
}

/// The division-free 10-bit compression step: `round(u * 2^10 / 3329) & 0x3FF`
/// for `u` in `[0, 3329)`. The product stays below 2^43, safely inside a
/// 64-bit int. Ported from `polyvec_compress` (polyvec.c).
@pragma('vm:prefer-inline')
int $compress10(int u) => (((u << 10) + 1665) * 1290167 >> 32) & 0x3FF;

/// The division-free 11-bit compression step: `round(u * 2^11 / 3329) & 0x7FF`
/// for `u` in `[0, 3329)`. Ported from `polyvec_compress` (polyvec.c).
@pragma('vm:prefer-inline')
int $compress11(int u) => (((u << 11) + 1664) * 645084 >> 31) & 0x7FF;

/// In-place forward NTT of every polynomial in [r] (FIPS 203, Algorithm 9);
/// input in standard order with |x| < 3329, output in bit-reversed order.
/// With [reduce], the output is the centered residue, the values of
/// `poly_ntt` (poly.c); without, it is congruent and below 15 000, for
/// [$mulCache] and the dot products, which need no more.
///
/// Layers 128 and 64, 32 and 16, 8 and 4 go two at a time, on four
/// coefficients in locals: the second layer of a pair splits each block of
/// the first in two, with zetas `2z` and `2z + 1`. Each layer adds at most
/// 1665 to a coefficient, so they stay below 3329 + 7 * 1665 < 2^15, inside
/// the bounds of the int16 store and of the Shoup product.
///
/// No bounds checks: every caller passes a list it allocated with a length
/// that is a multiple of 256, so `j + len + h` stays below `off + 256`, and
/// `z` stays within the 128 [_zetas].
@pragma('vm:unsafe:no-bounds-checks')
void $ntt(Int16List r, bool reduce) {
  int off, len, h, s, start, j, z, t, za, zb, zc, sa, sb, sc;
  int x0, x1, x2, x3;
  for (off = 0; off < r.length; off += 256) {
    s = 1;
    for (len = 128; len >= 8; len >>= 2, s <<= 2) {
      h = len >> 1;
      z = s;
      for (start = off; start < off + 256; start += len << 1, z++) {
        za = _zetas[z];
        zb = _zetas[z << 1];
        zc = _zetas[(z << 1) + 1];
        sa = (za << 32) ~/ 3329;
        sb = (zb << 32) ~/ 3329;
        sc = (zc << 32) ~/ 3329;
        for (j = start; j < start + h; j++) {
          x0 = r[j];
          x1 = r[j + h];
          x2 = r[j + len];
          x3 = r[j + len + h];
          t = x2 * za - ((x2 * sa + 0x80000000) >> 32) * 3329;
          x2 = x0 - t;
          x0 += t;
          t = x3 * za - ((x3 * sa + 0x80000000) >> 32) * 3329;
          x3 = x1 - t;
          x1 += t;
          t = x1 * zb - ((x1 * sb + 0x80000000) >> 32) * 3329;
          x1 = x0 - t;
          x0 += t;
          t = x3 * zc - ((x3 * sc + 0x80000000) >> 32) * 3329;
          x3 = x2 - t;
          x2 += t;
          r[j] = x0;
          r[j + h] = x1;
          r[j + len] = x2;
          r[j + len + h] = x3;
        }
      }
    }
    z = 64;
    if (reduce) {
      for (j = off; j < off + 256; j += 4, z++) {
        za = _zetas[z];
        sa = (za << 32) ~/ 3329;
        x0 = r[j];
        x1 = r[j + 1];
        x2 = r[j + 2];
        x3 = r[j + 3];
        t = x2 * za - ((x2 * sa + 0x80000000) >> 32) * 3329;
        r[j] = $barrett(x0 + t);
        r[j + 2] = $barrett(x0 - t);
        t = x3 * za - ((x3 * sa + 0x80000000) >> 32) * 3329;
        r[j + 1] = $barrett(x1 + t);
        r[j + 3] = $barrett(x1 - t);
      }
    } else {
      for (j = off; j < off + 256; j += 4, z++) {
        za = _zetas[z];
        sa = (za << 32) ~/ 3329;
        x0 = r[j];
        x1 = r[j + 1];
        x2 = r[j + 2];
        x3 = r[j + 3];
        t = x2 * za - ((x2 * sa + 0x80000000) >> 32) * 3329;
        r[j] = x0 + t;
        r[j + 2] = x0 - t;
        t = x3 * za - ((x3 * sa + 0x80000000) >> 32) * 3329;
        r[j + 1] = x1 + t;
        r[j + 3] = x1 - t;
      }
    }
  }
}

/// In-place inverse NTT of every polynomial in [r] (FIPS 203, Algorithm
/// 10); input in bit-reversed order with |x| <= 1664, output in standard
/// order with |x| <= 1665.
///
/// Layers 2 and 4, 8 and 16, 32 and 64 go two at a time, the first of a
/// pair on blocks with zetas `z` and `z - 1`, the second on their union with
/// zeta `z >> 1`. A pair reduces only its sum of sums, so its outputs are
/// below 1665, 2 * 1666, 1666 and 1666 by position: the sums of a pair stay
/// below 8 * 1666, and its differences go through Shoup products. Layer 128
/// multiplies by `128^-1 = -26 mod 3329`: its sum by -26, its difference by
/// `1652 = -26 * zetas[1] mod 3329`.
///
/// No bounds checks, by the proof on [$ntt].
@pragma('vm:unsafe:no-bounds-checks')
void $invntt(Int16List r) {
  int off, len, l2, start, j, z, t, za, zb, zc, sa, sb, sc;
  int x0, x1, x2, x3;
  for (off = 0; off < r.length; off += 256) {
    for (len = 2; len <= 32; len <<= 2) {
      l2 = len << 1;
      z = 256 ~/ len - 1;
      for (start = off; start < off + 256; start += l2 << 1, z -= 2) {
        za = _zetas[z];
        zb = _zetas[z - 1];
        zc = _zetas[z >> 1];
        sa = (za << 32) ~/ 3329;
        sb = (zb << 32) ~/ 3329;
        sc = (zc << 32) ~/ 3329;
        for (j = start; j < start + len; j++) {
          x0 = r[j];
          x1 = r[j + len];
          x2 = r[j + l2];
          x3 = r[j + l2 + len];
          t = x1 - x0;
          x0 += x1;
          x1 = t * za - ((t * sa + 0x80000000) >> 32) * 3329;
          t = x3 - x2;
          x2 += x3;
          x3 = t * zb - ((t * sb + 0x80000000) >> 32) * 3329;
          t = x2 - x0;
          r[j] = $barrett(x0 + x2);
          r[j + l2] = t * zc - ((t * sc + 0x80000000) >> 32) * 3329;
          t = x3 - x1;
          r[j + len] = x1 + x3;
          r[j + l2 + len] = t * zc - ((t * sc + 0x80000000) >> 32) * 3329;
        }
      }
    }
    // -33544352 = -26 * 2^32 ~/ 3329, 2131356555 = 1652 * 2^32 ~/ 3329
    for (j = off; j < off + 128; j++) {
      x0 = r[j];
      x1 = r[j + 128];
      t = x0 + x1;
      r[j] = t * -26 - ((t * -33544352 + 0x80000000) >> 32) * 3329;
      t = x1 - x0;
      r[j + 128] = t * 1652 - ((t * 2131356555 + 0x80000000) >> 32) * 3329;
    }
  }
}

/// The products of every polynomial of [b], in the NTT domain, with the
/// zetas of the base multiplication (FIPS 203, Algorithm 11): for pair `i`
/// of a polynomial, `b[4i + 1] * zetas[64 + i]` and `b[4i + 3] *
/// -zetas[64 + i]`, each at most 1665 from zero, for [b] below 2^15. Writes
/// 128 per polynomial to [c], which the dot products read once per row
/// instead of multiplying again.
///
/// No bounds checks: [c] holds 128 values per polynomial of [b].
@pragma('vm:unsafe:no-bounds-checks')
void $mulCache(Int16List c, Int16List b) {
  int j, h = 0, z, s, x;
  for (j = 0; j < b.length; j += 4, h += 2) {
    z = _zetas[64 + ((j & 255) >> 2)];
    s = (z << 32) ~/ 3329;
    x = b[j + 1];
    c[h] = x * z - ((x * s + 0x80000000) >> 32) * 3329;
    x = b[j + 3];
    c[h + 1] = ((x * s + 0x80000000) >> 32) * 3329 - x * z;
  }
}

/// Dot product of the vector [b], with its [$mulCache] in [c], and the
/// vector at [ao] in [a], both in the NTT domain (FIPS 203, Algorithms 11
/// and 12, summed): writes the centered residue as the polynomial at [ro] in
/// [r].
///
/// [a] holds values from 0 to 4095 (a matrix, or a key's ByteDecode_12),
/// [b] values below 15 000 (an NTT's output) and [c] values below 1666, so
/// each sum of `2k <= 8` products stays below `4 * 4095 * 2 * 15 000`, well
/// inside the wide Barrett reduction.
///
/// No bounds checks: [r], [a] and [b] hold whole polynomials, [c] 128 values
/// per polynomial of [b], and callers pass `ro` and `ao` at a polynomial of
/// [r] and the start of `k` polynomials of [a].
@pragma('vm:unsafe:no-bounds-checks')
void $basemulAcc(
    Int16List r, int ro, Int16List a, int ao, Int16List b, Int16List c) {
  int v, i, j, h, r0, r1, r2, r3, a0, a1, a2, a3, b0, b2;
  final n = b.length;
  for (i = 0; i < 256; i += 4) {
    r0 = r1 = r2 = r3 = 0;
    h = i >> 1;
    for (v = i; v < n; v += 256, h += 128) {
      j = ao + v;
      a0 = a[j];
      a1 = a[j + 1];
      a2 = a[j + 2];
      a3 = a[j + 3];
      b0 = b[v];
      b2 = b[v + 2];
      r0 += a0 * b0 + a1 * c[h];
      r1 += a0 * b[v + 1] + a1 * b0;
      r2 += a2 * b2 + a3 * c[h + 1];
      r3 += a2 * b[v + 3] + a3 * b2;
    }
    j = ro + i;
    r[j] = r0 - ((r0 * 330282856 + 0x8000000000) >> 40) * 3329;
    r[j + 1] = r1 - ((r1 * 330282856 + 0x8000000000) >> 40) * 3329;
    r[j + 2] = r2 - ((r2 * 330282856 + 0x8000000000) >> 40) * 3329;
    r[j + 3] = r3 - ((r3 * 330282856 + 0x8000000000) >> 40) * 3329;
  }
}

/// [$basemulAcc] plus the polynomial at [ro] in [e], below 15 000: key
/// generation's `t = A s + e` (FIPS 203, Algorithm 13), reduced once.
///
/// No bounds checks: [e] has the length of [r]; otherwise as [$basemulAcc].
@pragma('vm:unsafe:no-bounds-checks')
void $basemulAccAdd(Int16List r, int ro, Int16List a, int ao, Int16List b,
    Int16List c, Int16List e) {
  int v, i, j, h, r0, r1, r2, r3, a0, a1, a2, a3, b0, b2;
  final n = b.length;
  for (i = 0; i < 256; i += 4) {
    j = ro + i;
    r0 = e[j];
    r1 = e[j + 1];
    r2 = e[j + 2];
    r3 = e[j + 3];
    h = i >> 1;
    for (v = i; v < n; v += 256, h += 128) {
      j = ao + v;
      a0 = a[j];
      a1 = a[j + 1];
      a2 = a[j + 2];
      a3 = a[j + 3];
      b0 = b[v];
      b2 = b[v + 2];
      r0 += a0 * b0 + a1 * c[h];
      r1 += a0 * b[v + 1] + a1 * b0;
      r2 += a2 * b2 + a3 * c[h + 1];
      r3 += a2 * b[v + 3] + a3 * b2;
    }
    j = ro + i;
    r[j] = r0 - ((r0 * 330282856 + 0x8000000000) >> 40) * 3329;
    r[j + 1] = r1 - ((r1 * 330282856 + 0x8000000000) >> 40) * 3329;
    r[j + 2] = r2 - ((r2 * 330282856 + 0x8000000000) >> 40) * 3329;
    r[j + 3] = r3 - ((r3 * 330282856 + 0x8000000000) >> 40) * 3329;
  }
}

/// Expands `rho`, bytes 0..31 of [seed], into the `k x k` matrix A, or its
/// transpose, by rejection sampling on SHAKE128 output: `SampleNTT` of FIPS
/// 203 Algorithm 7 for every entry, ported from `gen_matrix` (indcpa.c).
///
/// Absorbs `rho || j || i` by writing the sponge's state: rho's four words,
/// then the two index bytes, the padding byte 0x1F of SHAKE and the last
/// padding bit at byte 167, the end of a 168-byte block. [seed] is a list
/// the caller allocated, so its words are aligned.
void $sampleMatrix(Int16List a, Uint8List seed, int k, bool transposed) {
  int i, j, n, off;
  final xof = const Shake128(0).createSink();
  final s = Uint64List.view(xof.buffer.buffer, 0, 25);
  final w = Uint64List.view(seed.buffer, seed.offsetInBytes, 4);
  final w0 = w[0], w1 = w[1], w2 = w[2], w3 = w[3];
  for (i = 0; i < k; ++i) {
    for (j = 0; j < k; ++j) {
      s[0] = w0;
      s[1] = w1;
      s[2] = w2;
      s[3] = w3;
      s[4] = (transposed ? i | (j << 8) : j | (i << 8)) | 0x1F0000;
      for (n = 5; n < 25; ++n) {
        s[n] = 0;
      }
      s[20] = 1 << 63;
      xof.$update();
      off = (i * k + j) << 8;
      n = _rejUniform(a, off, 0, s);
      while (n < 256) {
        xof.$update();
        n = _rejUniform(a, off, n, s);
      }
    }
  }
}

/// Rejection sampling of coefficients below 3329 from the 21 words, 168
/// bytes, of one SHAKE128 block in [w] (FIPS 203, Algorithm 7), filling the
/// polynomial at [off] in [r] from coefficient [ctr]. Returns the new count,
/// at most 256. Ported from `rej_uniform` (indcpa.c).
///
/// While 16 slots are free, each 3 words give 16 candidates of 12 bits, and
/// every candidate is stored: the count moves past it only when it is below
/// 3329, which `(v - 3329) >>> 63` gives as 1, so a later one overwrites a
/// rejected one, and the rejection, which public data decides, costs no
/// branch. The rest go one at a time from their bit position.
///
/// No bounds checks: the fast path stores at most 16 coefficients from
/// `off + 240`, the rest only below `off + 256`; it reads words below 21,
/// and a candidate crosses into the next word only within a group of 3.
@pragma('vm:unsafe:no-bounds-checks')
int _rejUniform(Int16List r, int off, int ctr, Uint64List w) {
  int i, v, w0, w1, w2, b, sh, p = off + ctr;
  final end = off + 240;
  for (i = 0; i < 21 && p <= end; i += 3) {
    w0 = w[i];
    w1 = w[i + 1];
    w2 = w[i + 2];
    v = w0 & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w0 >>> 12) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w0 >>> 24) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w0 >>> 36) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w0 >>> 48) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w0 >>> 60) | ((w1 & 0xFF) << 4);
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w1 >>> 8) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w1 >>> 20) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w1 >>> 32) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w1 >>> 44) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w1 >>> 56) | ((w2 & 0xF) << 8);
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w2 >>> 4) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w2 >>> 16) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w2 >>> 28) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = (w2 >>> 40) & 0xFFF;
    r[p] = v;
    p += (v - 3329) >>> 63;
    v = w2 >>> 52;
    r[p] = v;
    p += (v - 3329) >>> 63;
  }
  ctr = p - off;
  for (b = i << 6; ctr < 256 && b < 1344; b += 12) {
    i = b >> 6;
    sh = b & 63;
    v = w[i] >>> sh;
    if (sh > 52) v |= w[i + 1] << (64 - sh);
    v &= 0xFFF;
    if (v < 3329) r[off + ctr++] = v;
  }
  return ctr;
}

/// [_rejUniform] on a copy of the first 168 bytes of [buf], one SHAKE128
/// block: a hook for tests, with the parameters of the web twin's, which
/// they call with a [buflen] of 168.
int $rejUniform(Int16List r, int off, int ctr, Uint8List buf, int buflen) {
  final w = Uint64List(21);
  Uint8List.view(w.buffer).setRange(0, 168, buf);
  return _rejUniform(r, off, ctr, w);
}

/// Samples every polynomial of [r] from the centered binomial distribution
/// with parameter [eta], the `i`-th from `PRF(sigma, nonce + i)`:
/// `SamplePolyCBD` of FIPS 203 Algorithm 8, with `sigma` in bytes 0..31 of
/// [seed], a list the caller allocated, so its words are aligned.
///
/// The PRF is SHAKE256 with `64 * eta` output bytes. It absorbs `sigma ||
/// nonce` by writing the sponge's state, as [$sampleMatrix] does, with the
/// last padding bit at byte 135, the end of a 136-byte block. The 128 bytes
/// of eta 2 are its first 16 words; the 192 of eta 3 take 17 words, then 7
/// of a second block. The state and output are zeroed at the end.
void $sampleNoise(Int16List r, Uint8List seed, int nonce, int eta) {
  int n, off;
  final prf = const Shake256(0).createSink();
  final s = Uint64List.view(prf.buffer.buffer, 0, 25);
  final w = Uint64List.view(seed.buffer, seed.offsetInBytes, 4);
  final out = eta == 3 ? Uint64List(24) : s;
  for (off = 0; off < r.length; off += 256) {
    s[0] = w[0];
    s[1] = w[1];
    s[2] = w[2];
    s[3] = w[3];
    s[4] = nonce++ | 0x1F00;
    for (n = 5; n < 25; ++n) {
      s[n] = 0;
    }
    s[16] = 1 << 63;
    prf.$update();
    if (eta == 3) {
      for (n = 0; n < 17; ++n) {
        out[n] = s[n];
      }
      prf.$update();
      for (n = 0; n < 7; ++n) {
        out[17 + n] = s[n];
      }
      _cbd3(r, off, out);
    } else {
      _cbd2(r, off, s);
    }
  }
  wipe(s);
  wipe(out);
}

/// `SamplePolyCBD` with eta 2 of the 16 words in [w] into the polynomial at
/// [off] in [r]: each word gives 16 coefficients, from 4 bits each, the
/// first two bits counted against the next two. Ported from `cbd2` (cbd.c).
///
/// No bounds checks: [w] holds at least 16 words, and callers pass `off` at
/// a polynomial of [r].
@pragma('vm:unsafe:no-bounds-checks')
void _cbd2(Int16List r, int off, Uint64List w) {
  int i, d, p = off;
  for (i = 0; i < 16; ++i, p += 16) {
    d = w[i];
    d = (d & 0x5555555555555555) + ((d >>> 1) & 0x5555555555555555);
    r[p] = (d & 3) - ((d >>> 2) & 3);
    r[p + 1] = ((d >>> 4) & 3) - ((d >>> 6) & 3);
    r[p + 2] = ((d >>> 8) & 3) - ((d >>> 10) & 3);
    r[p + 3] = ((d >>> 12) & 3) - ((d >>> 14) & 3);
    r[p + 4] = ((d >>> 16) & 3) - ((d >>> 18) & 3);
    r[p + 5] = ((d >>> 20) & 3) - ((d >>> 22) & 3);
    r[p + 6] = ((d >>> 24) & 3) - ((d >>> 26) & 3);
    r[p + 7] = ((d >>> 28) & 3) - ((d >>> 30) & 3);
    r[p + 8] = ((d >>> 32) & 3) - ((d >>> 34) & 3);
    r[p + 9] = ((d >>> 36) & 3) - ((d >>> 38) & 3);
    r[p + 10] = ((d >>> 40) & 3) - ((d >>> 42) & 3);
    r[p + 11] = ((d >>> 44) & 3) - ((d >>> 46) & 3);
    r[p + 12] = ((d >>> 48) & 3) - ((d >>> 50) & 3);
    r[p + 13] = ((d >>> 52) & 3) - ((d >>> 54) & 3);
    r[p + 14] = ((d >>> 56) & 3) - ((d >>> 58) & 3);
    r[p + 15] = ((d >>> 60) & 3) - (d >>> 62);
  }
}

/// `SamplePolyCBD` with eta 3 of the 24 words in [w] into the polynomial at
/// [off] in [r]: each 3 words are four runs of 48 bits, and each run gives 8
/// coefficients, from 6 bits each, the first three bits counted against the
/// next three. Ported from `cbd3` (cbd.c).
///
/// No bounds checks: [w] holds 24 words, and callers pass `off` at a
/// polynomial of [r].
@pragma('vm:unsafe:no-bounds-checks')
void _cbd3(Int16List r, int off, Uint64List w) {
  int i, k, d, p = off, w0, w1, w2;
  for (i = 0; i < 24; i += 3) {
    w0 = w[i];
    w1 = w[i + 1];
    w2 = w[i + 2];
    for (k = 0; k < 4; ++k, p += 8) {
      d = k == 0
          ? w0 & 0xFFFFFFFFFFFF
          : k == 1
              ? (w0 >>> 48) | ((w1 & 0xFFFFFFFF) << 16)
              : k == 2
                  ? (w1 >>> 32) | ((w2 & 0xFFFF) << 32)
                  : w2 >>> 16;
      d = (d & 0x249249249249) +
          ((d >>> 1) & 0x249249249249) +
          ((d >>> 2) & 0x249249249249);
      r[p] = (d & 7) - ((d >>> 3) & 7);
      r[p + 1] = ((d >>> 6) & 7) - ((d >>> 9) & 7);
      r[p + 2] = ((d >>> 12) & 7) - ((d >>> 15) & 7);
      r[p + 3] = ((d >>> 18) & 7) - ((d >>> 21) & 7);
      r[p + 4] = ((d >>> 24) & 7) - ((d >>> 27) & 7);
      r[p + 5] = ((d >>> 30) & 7) - ((d >>> 33) & 7);
      r[p + 6] = ((d >>> 36) & 7) - ((d >>> 39) & 7);
      r[p + 7] = ((d >>> 42) & 7) - ((d >>> 45) & 7);
    }
  }
}
