// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The ML-KEM kernels for the web, where `int` is an IEEE-754 double (exact up
// to 2^53) and all bitwise shifts are 32-bit operations: the NTTs, the
// products in the NTT domain and the samplers. The VM twin is
// `arith_64bit.dart`; for every input both give the same bytes out of
// ML-KEM, and the same values out of every function the K-PKE layer reads
// as they are: [$ntt] reduced, and the samplers.
//
// This one follows the reference implementation: products in the Montgomery
// domain through [$fqmul], whose every product stays below 2^53.
//
// dart2js pitfall this file is built around: `>>` on a NEGATIVE receiver may
// return the unsigned 32-bit reinterpretation of the result depending on
// call-site inference. No expression here shifts a possibly-negative value.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Shake128, Shake256;

import '../../utils/wipe.dart';

/// Precomputed powers of the primitive root of unity 17, in Montgomery form
/// and bit-reversed order. Copied verbatim from `zetas[128]` (ntt.c).
const List<int> _zetas = <int>[
  -1044, -758, -359, -1517, 1493, 1422, 287, 202, //
  -171, 622, 1577, 182, 962, -1202, -1474, 1468,
  573, -1325, 264, 383, -829, 1458, -1602, -130,
  -681, 1017, 732, 608, -1542, 411, -205, -1571,
  1223, 652, -552, 1015, -1293, 1491, -282, -1544,
  516, -8, -320, -666, -1618, -1162, 126, 1469,
  -853, -90, -271, 830, 107, -1421, -247, -951,
  -398, 961, -1508, -725, 448, -1065, 677, -1275,
  -1103, 430, 555, 843, -1251, 871, 1550, 105,
  422, 587, 177, -235, -291, -460, 1574, 1653,
  -246, 778, 1159, -147, -777, 1483, -602, 1119,
  -1590, 644, -872, 349, 418, 329, -156, -75,
  817, 1097, 603, 610, 1322, -1285, -1465, 384,
  -1215, -136, 1218, -1335, -874, 220, -1187, -1659,
  -1185, -1530, -1278, 794, -1510, -854, -870, 478,
  -108, -308, 996, 991, 958, -1460, 1522, 1628,
];

/// Montgomery reduction: given `a` with |a| < 3329 * 2^15, returns a value
/// congruent to `a * 2^-16 mod 3329` in (-3329, 3329).
///
/// `|a * -3327|` stays below 2^39, exact in a double; the low 16 bits are
/// sign-extended with the xor trick because 64-bit shifts are unavailable
/// under dart2js. `a - t * 3329` is exactly divisible by 2^16 by the
/// Montgomery construction, so `~/` equals the arithmetic shift without
/// shifting a negative value.
@pragma('dart2js:prefer-inline')
int $montgomeryReduce(int a) {
  int t = (a * -3327) & 0xFFFF;
  t = (t ^ 0x8000) - 0x8000;
  return (a - t * 3329) ~/ 65536;
}

/// Barrett reduction: for |a| <= 65534, returns the centered representative
/// congruent to `a mod 3329` in [-1664, 1664].
///
/// `20159 = round(2^26 / 3329)`. The bias `2^31` (a multiple of 2^26,
/// removed again as 32 after the division) keeps the numerator positive, so
/// the floor division is portable; it stays below 2^32, exact in a double.
@pragma('dart2js:prefer-inline')
int $barrett(int a) {
  int t = (20159 * a + 2181038080) ~/ 67108864 - 32;
  return a - t * 3329;
}

/// Multiplication followed by Montgomery reduction: `a * b * 2^-16 mod 3329`
@pragma('dart2js:prefer-inline')
int $fqmul(int a, int b) => $montgomeryReduce(a * b);

/// The division-free 10-bit compression step: `round(u * 2^10 / 3329) & 0x3FF`
/// for `u` in `[0, 3329)`. The product stays below 2^43, exact in a double,
/// but too wide for a dart2js shift, hence the division by 2^32.
@pragma('dart2js:prefer-inline')
int $compress10(int u) => (((u << 10) + 1665) * 1290167 ~/ 0x100000000) & 0x3FF;

/// The division-free 11-bit compression step: `round(u * 2^11 / 3329) & 0x7FF`
/// for `u` in `[0, 3329)`.
@pragma('dart2js:prefer-inline')
int $compress11(int u) => (((u << 11) + 1664) * 645084 ~/ 0x80000000) & 0x7FF;

/// In-place forward NTT of every polynomial in [r]; input in standard order
/// with |x| < 3329, output in bit-reversed order with coefficients
/// Barrett-reduced, whatever [reduce] says: the products of [$basemulAcc]
/// need reduced input here. Mirrors `poly_ntt` (poly.c), i.e. `ntt` (ntt.c)
/// followed by `poly_reduce`, with the same values.
///
/// Layers 128 and 64, 32 and 16, 8 and 4 go two at a time, on four
/// coefficients in locals: the second layer of a pair splits each block of
/// the first in two, with zetas `2z` and `2z + 1`. Layer 2 reduces as it
/// stores. Each layer adds less than 3329 to a coefficient, so they stay
/// below 8 * 3329 = 26632, inside the int16 range, as in the reference.
void $ntt(Int16List r, bool reduce) {
  int off, len, h, s, start, j, z, t, za, zb, zc, x0, x1, x2, x3;
  for (off = 0; off < r.length; off += 256) {
    s = 1;
    for (len = 128; len >= 8; len >>= 2, s <<= 2) {
      h = len >> 1;
      z = s;
      for (start = off; start < off + 256; start += len << 1, z++) {
        za = _zetas[z];
        zb = _zetas[z << 1];
        zc = _zetas[(z << 1) + 1];
        for (j = start; j < start + h; j++) {
          x0 = r[j];
          x1 = r[j + h];
          x2 = r[j + len];
          x3 = r[j + len + h];
          t = $fqmul(za, x2);
          x2 = x0 - t;
          x0 += t;
          t = $fqmul(za, x3);
          x3 = x1 - t;
          x1 += t;
          t = $fqmul(zb, x1);
          x1 = x0 - t;
          x0 += t;
          t = $fqmul(zc, x3);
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
    for (j = off; j < off + 256; j += 4, z++) {
      za = _zetas[z];
      x0 = r[j];
      x1 = r[j + 1];
      t = $fqmul(za, r[j + 2]);
      r[j] = $barrett(x0 + t);
      r[j + 2] = $barrett(x0 - t);
      t = $fqmul(za, r[j + 3]);
      r[j + 1] = $barrett(x1 + t);
      r[j + 3] = $barrett(x1 - t);
    }
  }
}

/// In-place inverse NTT of every polynomial in [r], multiplied by the
/// Montgomery factor 2^16; input in bit-reversed order with |x| < 3329,
/// output in standard order with |x| < 3329. Congruent to `invntt` (ntt.c),
/// which ends with every coefficient times `1441 = 2^32 / 128 mod 3329`.
///
/// Layers 2 and 4, 8 and 16, 32 and 64 go two at a time, the first of a
/// pair on blocks with zetas `z` and `z - 1`, the second on their union with
/// zeta `z >> 1`. A pair Barretts only its sum of sums, so its outputs are
/// below 1665, 2 * 3329, 3329 and 3329 by position, all below 2 * 3329: the
/// sums of a pair stay below 8 * 3329, and its differences go through
/// [$fqmul]. Layer 128 folds in the factor 1441: its sum takes it, and its
/// difference takes `1397 = 1441 * zetas[1] * 2^-16 mod 3329` in place of
/// `zetas[1]` and 1441 one after the other.
void $invntt(Int16List r) {
  int off, len, l2, start, j, z, t, za, zb, zc, x0, x1, x2, x3;
  for (off = 0; off < r.length; off += 256) {
    for (len = 2; len <= 32; len <<= 2) {
      l2 = len << 1;
      z = 256 ~/ len - 1;
      for (start = off; start < off + 256; start += l2 << 1, z -= 2) {
        za = _zetas[z];
        zb = _zetas[z - 1];
        zc = _zetas[z >> 1];
        for (j = start; j < start + len; j++) {
          x0 = r[j];
          x1 = r[j + len];
          x2 = r[j + l2];
          x3 = r[j + l2 + len];
          t = x0;
          x0 += x1;
          x1 = $fqmul(za, x1 - t);
          t = x2;
          x2 += x3;
          x3 = $fqmul(zb, x3 - t);
          r[j] = $barrett(x0 + x2);
          r[j + l2] = $fqmul(zc, x2 - x0);
          r[j + len] = x1 + x3;
          r[j + l2 + len] = $fqmul(zc, x3 - x1);
        }
      }
    }
    for (j = off; j < off + 128; j++) {
      x0 = r[j];
      x1 = r[j + 128];
      r[j] = $fqmul(x0 + x1, 1441);
      r[j + 128] = $fqmul(x1 - x0, 1397);
    }
  }
}

/// The products of every polynomial of [b], in the NTT domain, with the
/// zetas of the base multiplication: for pair `i` of a polynomial,
/// `b[4i + 1] * zetas[64 + i]` and `b[4i + 3] * -zetas[64 + i]`, times
/// 2^-16. Writes 128 per polynomial to [c], which the dot products read once
/// per row instead of multiplying again.
void $mulCache(Int16List c, Int16List b) {
  int j, h = 0, zeta;
  for (j = 0; j < b.length; j += 4, h += 2) {
    zeta = _zetas[64 + ((j & 255) >> 2)];
    c[h] = $fqmul(b[j + 1], zeta);
    c[h + 1] = $fqmul(b[j + 3], -zeta);
  }
}

/// Dot product of the vector [b], with its [$mulCache] in [c], and the
/// vector at [ao] in [a], both in the NTT domain: writes
/// `sum(a[v] o b[v]) * 2^-16`, below 3329, as the polynomial at [ro] in [r].
///
/// Fuses `basemul` (ntt.c) with `polyvec_basemul_acc_montgomery`
/// (polyvec.c), and reduces once per output: [a] holds values from 0 to
/// 4095 (a matrix, or a key's ByteDecode_12), [b] reduced ones (an NTT's
/// output) and [c] values below 3329, so each sum of `2k <= 8` products
/// stays below `4 * 4095 * (1664 + 3328) < 3329 * 2^15`, exact in a double.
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
    r[j] = $montgomeryReduce(r0);
    r[j + 1] = $montgomeryReduce(r1);
    r[j + 2] = $montgomeryReduce(r2);
    r[j + 3] = $montgomeryReduce(r3);
  }
}

/// [$basemulAcc] taken out of the Montgomery domain, as `poly_tomont` does,
/// by `1353 = 2^32 mod 3329`, plus the polynomial at [ro] in [e], reduced:
/// key generation's `t = A s + e` (FIPS 203, Algorithm 13).
void $basemulAccAdd(Int16List r, int ro, Int16List a, int ao, Int16List b,
    Int16List c, Int16List e) {
  $basemulAcc(r, ro, a, ao, b, c);
  for (int j = ro; j < ro + 256; ++j) {
    r[j] = $barrett($fqmul(r[j], 1353) + e[j]);
  }
}

/// Expands `rho`, bytes 0..31 of [seed], into the `k x k` matrix A, or its
/// transpose, by rejection sampling on SHAKE128 output: `SampleNTT` of FIPS
/// 203 Algorithm 7 for every entry, ported from `gen_matrix` (indcpa.c).
///
/// [seed] holds 34 bytes, the last two set per entry. One sink serves
/// every entry through `reset()`; each `$update()` squeezes the next
/// `blockLength` (168) bytes into the start of its `buffer`.
void $sampleMatrix(Int16List a, Uint8List seed, int k, bool transposed) {
  int i, j, n, off;
  final xof = const Shake128(0).createSink();
  for (i = 0; i < k; ++i) {
    for (j = 0; j < k; ++j) {
      seed[32] = transposed ? i : j;
      seed[33] = transposed ? j : i;
      xof.reset();
      xof.add(seed);
      xof.$finalize();
      off = (i * k + j) << 8;
      n = $rejUniform(a, off, 0, xof.buffer, xof.blockLength);
      while (n < 256) {
        xof.$update();
        n = $rejUniform(a, off, n, xof.buffer, xof.blockLength);
      }
    }
  }
}

/// Rejection sampling of uniform coefficients mod 3329 from [buflen] bytes
/// of [buf], filling the polynomial at [off] starting at coefficient [ctr].
///
/// Returns the new coefficient count (at most 256). Ported from
/// `rej_uniform` (indcpa.c).
int $rejUniform(Int16List r, int off, int ctr, Uint8List buf, int buflen) {
  int pos = 0, val0, val1;
  while (ctr < 256 && pos + 3 <= buflen) {
    val0 = (buf[pos] | (buf[pos + 1] << 8)) & 0xFFF;
    val1 = ((buf[pos + 1] >> 4) | (buf[pos + 2] << 4)) & 0xFFF;
    pos += 3;
    if (val0 < 3329) {
      r[off + ctr++] = val0;
    }
    if (ctr < 256 && val1 < 3329) {
      r[off + ctr++] = val1;
    }
  }
  return ctr;
}

/// Samples every polynomial of [r] from the centered binomial distribution
/// with parameter [eta], the `i`-th from `PRF(sigma, nonce + i)`:
/// `SamplePolyCBD` of FIPS 203 Algorithm 8. [seed] holds `sigma` in bytes
/// 0..31; byte 32 is overwritten with each nonce.
///
/// The PRF is SHAKE256 with `64 * eta` output bytes. One sink serves every
/// polynomial through `reset()`, as in [$sampleMatrix]. The 128 bytes of
/// eta 2 fit in the first 136-byte block of its `buffer`; the 192 bytes of
/// eta 3 take a second block. Its state and output are zeroed at the end.
void $sampleNoise(Int16List r, Uint8List seed, int nonce, int eta) {
  final prf = const Shake256(0).createSink();
  final out = eta == 3 ? Uint8List(192) : prf.buffer;
  for (int off = 0; off < r.length; off += 256) {
    seed[32] = nonce++;
    prf.reset();
    prf.add(seed, 0, 33);
    prf.$finalize();
    if (eta == 3) {
      out.setRange(0, 136, prf.buffer);
      prf.$update();
      out.setRange(136, 192, prf.buffer);
    }
    _cbd(r, off, out, eta);
  }
  prf.dispose();
  wipe(out);
}

/// Samples the polynomial at [off] from the centered binomial distribution
/// with parameter [eta] (2 or 3), reading `64 * eta` bytes of [buf].
///
/// Ported from `cbd2`/`cbd3` (cbd.c). After the 32-bit little-endian load
/// only `>>>` and `&` touch the word: the load can set bit 31, which an
/// arithmetic shift would smear under dart2js.
void _cbd(Int16List r, int off, Uint8List buf, int eta) {
  int i, t, d, p;
  if (eta == 3) {
    for (i = 0; i < 64; ++i) {
      p = 3 * i;
      t = buf[p] | (buf[p + 1] << 8) | (buf[p + 2] << 16);
      d = (t & 0x249249) + ((t >>> 1) & 0x249249) + ((t >>> 2) & 0x249249);
      p = off + (i << 2);
      r[p] = (d & 7) - ((d >>> 3) & 7);
      r[p + 1] = ((d >>> 6) & 7) - ((d >>> 9) & 7);
      r[p + 2] = ((d >>> 12) & 7) - ((d >>> 15) & 7);
      r[p + 3] = ((d >>> 18) & 7) - ((d >>> 21) & 7);
    }
  } else {
    for (i = 0; i < 32; ++i) {
      p = i << 2;
      t = buf[p] | (buf[p + 1] << 8) | (buf[p + 2] << 16) | (buf[p + 3] << 24);
      d = (t & 0x55555555) + ((t >>> 1) & 0x55555555);
      p = off + (i << 3);
      r[p] = (d & 3) - ((d >>> 2) & 3);
      r[p + 1] = ((d >>> 4) & 3) - ((d >>> 6) & 3);
      r[p + 2] = ((d >>> 8) & 3) - ((d >>> 10) & 3);
      r[p + 3] = ((d >>> 12) & 3) - ((d >>> 14) & 3);
      r[p + 4] = ((d >>> 16) & 3) - ((d >>> 18) & 3);
      r[p + 5] = ((d >>> 20) & 3) - ((d >>> 22) & 3);
      r[p + 6] = ((d >>> 24) & 3) - ((d >>> 26) & 3);
      r[p + 7] = ((d >>> 28) & 3) - ((d >>> 30) & 3);
    }
  }
}
