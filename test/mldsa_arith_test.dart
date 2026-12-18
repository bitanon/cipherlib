// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Both twins of the ML-DSA kernels, against the definitions of FIPS 204
// (Algorithms 17, 19 and 30 to 34, 41 and 42, computed here from 1753 and q)
// and against each other. The web twin is exact on the VM too, so both run
// here; the rest of ML-DSA runs on the VM twin in the VM tests and on the web
// twin on node and wasm.
@TestOn('vm')
library;

import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:cipherlib/hashlib.dart' show Shake128, Shake256;
import 'package:cipherlib/src/algorithms/mldsa/arith_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/mldsa/arith_64bit.dart' as vm;
import 'package:test/test.dart';

const q = 8380417;

/// `(q - 1) / 2`, the largest centered residue
const hq = 4190208;

/// `b^e mod q`
int power(int b, int e) {
  int r = 1;
  for (; e > 0; e >>= 1, b = b * b % q) {
    if (e & 1 == 1) r = r * b % q;
  }
  return r;
}

/// BitRev8 of FIPS 204, section 7.5
int bitRev8(int i) {
  int r = 0;
  for (int k = 0; k < 8; ++k) {
    r |= ((i >> k) & 1) << (7 - k);
  }
  return r;
}

/// `1753^BitRev8(i) mod q`, the zetas of Algorithms 41 and 42
final zetas = List.generate(256, (i) => power(1753, bitRev8(i)));

/// The residue of [x] in [-hq, hq]
int center(int x) {
  x %= q;
  return x > hq ? x - q : x;
}

/// NTT, FIPS 204 Algorithm 41, of every polynomial of [f], in [0, q)
List<int> ntt(List<int> f) {
  final r = [for (final x in f) x % q];
  for (int off = 0; off < r.length; off += 256) {
    int m = 0;
    for (int len = 128; len >= 1; len >>= 1) {
      for (int start = off; start < off + 256; start += 2 * len) {
        final z = zetas[++m];
        for (int j = start; j < start + len; ++j) {
          final t = z * r[j + len] % q;
          r[j + len] = (r[j] - t) % q;
          r[j] = (r[j] + t) % q;
        }
      }
    }
  }
  return r;
}

/// NTT^-1, FIPS 204 Algorithm 42, of every polynomial of [f], centered
List<int> invntt(List<int> f) {
  final r = [for (final x in f) x % q];
  for (int off = 0; off < r.length; off += 256) {
    int m = 256;
    for (int len = 1; len < 256; len <<= 1) {
      for (int start = off; start < off + 256; start += 2 * len) {
        final z = q - zetas[--m];
        for (int j = start; j < start + len; ++j) {
          final t = r[j];
          r[j] = (t + r[j + len]) % q;
          r[j + len] = z * ((t - r[j + len]) % q) % q;
        }
      }
    }
    // 8347681 = 256^-1 mod q
    for (int j = off; j < off + 256; ++j) {
      r[j] = r[j] * 8347681 % q;
    }
  }
  return [for (final x in r) center(x)];
}

/// `NTT^-1(A * b)` for the matrix [a] of `m x n` polynomials, row `i` being
/// its polynomials `i * n` to `i * n + n - 1`, and the vector [b] of `n`,
/// both in the NTT domain: the products of Algorithm 45 summed, centered
List<int> matVec(List<int> a, List<int> b, int m) {
  final n = b.length >> 8;
  final r = <int>[];
  for (int i = 0; i < m; ++i) {
    final acc = List.filled(256, 0);
    for (int j = 0; j < n; ++j) {
      for (int c = 0; c < 256; ++c) {
        acc[c] =
            (acc[c] + a[((i * n + j) << 8) + c] % q * (b[(j << 8) + c] % q)) %
                q;
      }
    }
    r.addAll(invntt(acc));
  }
  return r;
}

/// `NTT^-1(c * b[i])` for every polynomial of [b], centered
List<int> polyVec(List<int> c, List<int> b) => invntt([
      for (int i = 0; i < b.length; ++i) c[i & 255] % q * (b[i] % q) % q,
    ]);

/// A twin's `$polyMul` on every polynomial of [b], into [r]
void polyMulAll(void Function(Int32List, Int32List, Int32List, int) polyMul,
    Int32List r, Int32List c, Int32List b) {
  for (int o = 0; o < b.length; o += 256) {
    polyMul(r, c, b, o);
  }
}

/// IntegerToBytes(x, 2) of FIPS 204, Algorithm 11
List<int> twoBytes(int x) => [x & 255, (x >> 8) & 255];

/// RejNTTPoly(seed), FIPS 204 Algorithm 30
List<int> rejNttPoly(List<int> seed) {
  final c = const Shake128(168 * 12).convert(seed).bytes;
  final a = <int>[];
  for (int p = 0; a.length < 256; p += 3) {
    final v = c[p] | (c[p + 1] << 8) | ((c[p + 2] & 0x7F) << 16);
    if (v < q) a.add(v);
  }
  return a;
}

/// RejBoundedPoly(seed), FIPS 204 Algorithm 31, with CoeffFromHalfByte
/// (Algorithm 15)
List<int> rejBoundedPoly(List<int> seed, int eta) {
  final z = const Shake256(136 * 8).convert(seed).bytes;
  int? coefficient(int b) => eta == 2
      ? (b < 15 ? 2 - b % 5 : null)
      : b < 9
          ? 4 - b
          : null;
  final a = <int>[];
  for (int p = 0; a.length < 256; ++p) {
    final x0 = coefficient(z[p] & 15);
    final x1 = coefficient(z[p] >> 4);
    if (x0 != null) a.add(x0);
    if (x1 != null && a.length < 256) a.add(x1);
  }
  return a;
}

/// The [c]-bit value at bit [start] of [v], least significant bit first
int bitsAt(List<int> v, int start, int c) {
  int x = 0;
  for (int k = 0; k < c; ++k) {
    x |= ((v[(start + k) >> 3] >> ((start + k) & 7)) & 1) << k;
  }
  return x;
}

/// BitPack(w, gamma1 - 1, gamma1), FIPS 204 Algorithm 17, of [bits] bits a
/// value
List<int> bitPack(List<int> w, int bits) {
  final g = 1 << (bits - 1);
  final out = List.filled((w.length * bits) >> 3, 0);
  for (int i = 0; i < w.length; ++i) {
    for (int k = 0; k < bits; ++k) {
      final bit = i * bits + k;
      out[bit >> 3] |= (((g - w[i]) >> k) & 1) << (bit & 7);
    }
  }
  return out;
}

/// BitUnpack(v, gamma1 - 1, gamma1), FIPS 204 Algorithm 19, of [n] values
List<int> bitUnpack(List<int> v, int n, int bits) {
  final g = 1 << (bits - 1);
  return [for (int i = 0; i < n; ++i) g - bitsAt(v, i * bits, bits)];
}

/// ExpandMask(seed, kappa), FIPS 204 Algorithm 34, of [l] polynomials
List<int> expandMask(List<int> seed, int kappa, int l, int bits) => [
      for (int r = 0; r < l; ++r)
        ...bitUnpack(
            Shake256(32 * bits)
                .convert([...seed, ...twoBytes(kappa + r)]).bytes,
            256,
            bits),
    ];

/// One twin's kernels
class Twin {
  const Twin(this.name, this.ntt, this.matVec, this.polyMul, this.expandA,
      this.expandS, this.expandMask, this.unpackZ, this.packZ,
      {required this.nttBound});

  final String name;
  final void Function(Int32List) ntt;
  final void Function(Int32List, Int32List, Int32List) matVec;
  final void Function(Int32List, Int32List, Int32List, int) polyMul;
  final Int32List Function(Uint8List, int, int) expandA;
  final void Function(Int32List, Uint8List, int, int) expandS;
  final void Function(Int32List, Uint8List, int, int) expandMask;
  final void Function(Int32List, Uint8List, int, int) unpackZ;
  final void Function(Uint8List, int, Int32List, int) packZ;

  /// The bound of the NTT's output, as its doc comment states it
  final double nttBound;
}

const twins = [
  Twin('VM', vm.$ntt, vm.$matVec, vm.$polyMul, vm.$expandA, vm.$expandS,
      vm.$expandMask, vm.$unpackZ, vm.$packZ,
      nttBound: 9.2 * q),
  Twin('web', web.$ntt, web.$matVec, web.$polyMul, web.$expandA, web.$expandS,
      web.$expandMask, web.$unpackZ, web.$packZ,
      nttBound: q - 1.0),
];

/// The (k, l) of the three parameter sets
const shapes = [(4, 4), (6, 5), (8, 7)];

/// Inputs for the NTT, [n] polynomials of values at most q in magnitude:
/// random, then the extremes
List<Int32List> nttInputs(Random random, int n) => [
      for (int i = 0; i < 4; ++i)
        Int32List.fromList(
            List.generate(n << 8, (_) => random.nextInt(2 * q + 1) - q)),
      for (final x in [q, -q, hq, -hq])
        Int32List(n << 8)..fillRange(0, n << 8, x),
      Int32List.fromList(List.generate(n << 8, (i) => i.isEven ? q : -q)),
      Int32List.fromList(List.generate(n << 8, (i) => i & 4 == 0 ? q : -q)),
    ];

/// Matrices as ExpandA makes them, `k * l` polynomials of values from 0 to
/// q - 1: random, all q - 1, then all 0 but the last
List<Int32List> matrixInputs(Random random, int n) => [
      for (int i = 0; i < 2; ++i)
        Int32List.fromList(List.generate(n << 8, (_) => random.nextInt(q))),
      Int32List(n << 8)..fillRange(0, n << 8, q - 1),
      Int32List(n << 8)..[(n << 8) - 1] = q - 1,
    ];

Uint8List randomSeed(Random random, int n) =>
    Uint8List.fromList(List.generate(n, (_) => random.nextInt(256)));

/// [actual] and [expected] are congruent mod q at every index, and [actual]
/// is below [bound] in magnitude
void expectCongruent(
    List<int> actual, List<int> expected, double bound, String what) {
  expect(actual.length, expected.length, reason: what);
  for (int i = 0; i < actual.length; ++i) {
    final x = actual[i];
    if (x.abs() > bound || (x - expected[i]) % q != 0) {
      fail('$what: [$i] = $x, expected ${expected[i]} mod q, |x| <= $bound');
    }
  }
}

void main() {
  for (final twin in twins) {
    group('ML-DSA kernels, ${twin.name} twin', () {
      test('the NTT is Algorithm 41 within its bound', () {
        final random = Random(1);
        for (final n in [1, 4, 7]) {
          for (final x in nttInputs(random, n)) {
            final r = Int32List.fromList(x);
            twin.ntt(r);
            expectCongruent(r, ntt(x), twin.nttBound, 'n = $n');
          }
        }
      });

      test('the matrix product is Algorithm 45 then 42, centered', () {
        final random = Random(2);
        for (final (k, l) in shapes) {
          for (final a in matrixInputs(random, k * l)) {
            for (final x in nttInputs(random, l)) {
              final b = Int32List.fromList(x);
              twin.ntt(b);
              final r = Int32List(k << 8);
              twin.matVec(r, a, b);
              expect(r, matVec(a, b, k), reason: 'k = $k, l = $l');
            }
          }
        }
      });

      test('the vector product is Algorithm 45 then 42, centered', () {
        final random = Random(3);
        for (final (k, _) in shapes) {
          final inputs = nttInputs(random, k);
          for (final x in inputs) {
            for (final y in nttInputs(random, 1)) {
              final b = Int32List.fromList(x);
              final c = Int32List.fromList(y);
              twin.ntt(b);
              twin.ntt(c);
              final expected = polyVec(c, b);
              final r = Int32List(k << 8);
              polyMulAll(twin.polyMul, r, c, b);
              expect(r, expected, reason: 'k = $k');
              // into the vector itself, as verification does
              polyMulAll(twin.polyMul, b, c, b);
              expect(b, expected, reason: 'k = $k, in place');
            }
          }
        }
      });

      test('ExpandA is Algorithm 32', () {
        final random = Random(4);
        for (final (k, l) in shapes) {
          final rho = randomSeed(random, 32);
          final a = twin.expandA(rho, k, l);
          expect(a, hasLength((k * l) << 8));
          for (int i = 0; i < k; ++i) {
            for (int j = 0; j < l; ++j) {
              final off = (i * l + j) << 8;
              expect(a.sublist(off, off + 256), rejNttPoly([...rho, j, i]),
                  reason: 'k = $k, l = $l, A[$i][$j]');
            }
          }
        }
      });

      // The VM twin takes a candidate one at a time once more than 248
      // are kept, so a q there needs a rho found by search: 488026, as 32
      // little-endian bytes, puts q at candidate 256 of A[6][2], after a
      // rejection among the first 256
      test('ExpandA rejects q, also among its last candidates', () {
        final rho = Uint8List(32)
          ..[0] = 0x5A
          ..[1] = 0x72
          ..[2] = 0x07;
        final c = const Shake128(168 * 5).convert([...rho, 2, 6]).bytes;
        int kept = 0;
        for (int p = 0; p < 768; p += 3) {
          if ((c[p] | (c[p + 1] << 8) | ((c[p + 2] & 0x7F) << 16)) < q) kept++;
        }
        expect(kept, lessThan(256));
        expect(c[768] | (c[769] << 8) | ((c[770] & 0x7F) << 16), q);
        final a = twin.expandA(rho, 8, 7);
        final off = (6 * 7 + 2) << 8;
        expect(a.sublist(off, off + 256), rejNttPoly([...rho, 2, 6]));
      });

      test('ExpandS is Algorithm 33', () {
        final random = Random(5);
        for (final eta in [2, 4]) {
          for (final n in [1, 4, 8]) {
            // nonces past one byte too, as IntegerToBytes(r, 2) takes two
            for (final nonce in [0, 7, 254, 300]) {
              final seed = randomSeed(random, 66);
              final rho = seed.sublist(0, 64);
              final s = Int32List(n << 8);
              twin.expandS(s, seed, nonce, eta);
              for (int i = 0; i < n; ++i) {
                expect(s.sublist(i << 8, (i + 1) << 8),
                    rejBoundedPoly([...rho, ...twoBytes(nonce + i)], eta),
                    reason: 'eta = $eta, nonce = ${nonce + i}');
              }
            }
          }
        }
      });

      test('ExpandMask is Algorithm 34', () {
        final random = Random(6);
        for (final bits in [18, 20]) {
          for (final l in [4, 5, 7]) {
            // kappa + r past 2^16 wraps, as IntegerToBytes(kappa + r, 2) does
            for (final kappa in [0, 5, 251, 65533]) {
              final seed = randomSeed(random, 66);
              final rho = seed.sublist(0, 64);
              final y = Int32List(l << 8);
              twin.expandMask(y, seed, kappa, bits);
              expect(y, expandMask(rho, kappa, l, bits),
                  reason: 'bits = $bits, l = $l, kappa = $kappa');
            }
          }
        }
      });

      test('z is packed by Algorithm 17 and unpacked by Algorithm 19', () {
        final random = Random(7);
        for (final bits in [18, 20]) {
          final g = 1 << (bits - 1);
          // every value in (-gamma1, gamma1], then random ones
          final values = [
            for (int x = 1 - g; x <= g; ++x) x,
            for (int i = 0; i < 4096; ++i) random.nextInt(2 * g) + 1 - g,
          ];
          for (int p = 0, n; p < values.length; p += n << 8) {
            n = (values.length - p) >> 8 < 7 ? (values.length - p) >> 8 : 7;
            final z = Int32List.fromList(values.sublist(p, p + (n << 8)));
            final size = 32 * bits * n;
            // after a c~ of 48 bytes, as in a signature
            final out = Uint8List(48 + size);
            twin.packZ(out, 48, z, bits);
            expect(out.sublist(0, 48), everyElement(0), reason: 'from $p');
            expect(out.sublist(48), bitPack(z, bits), reason: 'from $p');
            final back = Int32List(n << 8);
            twin.unpackZ(back, out, 48, bits);
            expect(back, z, reason: 'from $p');
          }
        }
      });

      test('any bytes unpack by Algorithm 19, from a view too', () {
        final random = Random(8);
        for (final bits in [18, 20]) {
          for (final fill in [-1, 0, 0xFF]) {
            final size = 32 * bits * 5;
            final bytes = Uint8List.fromList(List.generate(
                size, (_) => fill < 0 ? random.nextInt(256) : fill));
            for (final offset in [0, 3]) {
              final buffer = Uint8List(size + 16)..setAll(offset + 5, bytes);
              final view = Uint8List.view(buffer.buffer, offset, size + 5);
              final z = Int32List(5 << 8);
              twin.unpackZ(z, view, 5, bits);
              expect(z, bitUnpack(bytes, 5 << 8, bits),
                  reason: 'bits = $bits, fill = $fill, offset = $offset');
            }
          }
        }
      });
    });
  }

  group('ML-DSA kernels, twins agree', () {
    test('on the products and the samplers', () {
      final random = Random(9);
      for (final (k, l) in shapes) {
        final rho = randomSeed(random, 66);
        final a = vm.$expandA(rho, k, l);
        expect(web.$expandA(rho, k, l), a, reason: 'ExpandA, k = $k');
        for (final x in nttInputs(random, l)) {
          final b1 = Int32List.fromList(x), b2 = Int32List.fromList(x);
          vm.$ntt(b1);
          web.$ntt(b2);
          final r1 = Int32List(k << 8), r2 = Int32List(k << 8);
          vm.$matVec(r1, a, b1);
          web.$matVec(r2, a, b2);
          expect(r1, r2, reason: 'matVec, k = $k');
          // r has the length of b
          final p1 = Int32List(l << 8), p2 = Int32List(l << 8);
          polyMulAll(vm.$polyMul, p1, b1.sublist(0, 256), b1);
          polyMulAll(web.$polyMul, p2, b2.sublist(0, 256), b2);
          expect(p1, p2, reason: 'polyMul, l = $l');
        }
        for (final eta in [2, 4]) {
          final s1 = Int32List(k << 8), s2 = Int32List(k << 8);
          vm.$expandS(s1, rho, l, eta);
          web.$expandS(s2, Uint8List.fromList(rho), l, eta);
          expect(s1, s2, reason: 'ExpandS, eta = $eta, k = $k');
        }
        for (final bits in [18, 20]) {
          final y1 = Int32List(l << 8), y2 = Int32List(l << 8);
          vm.$expandMask(y1, rho, k * 100, bits);
          web.$expandMask(y2, Uint8List.fromList(rho), k * 100, bits);
          expect(y1, y2, reason: 'ExpandMask, bits = $bits, l = $l');
          final o1 = Uint8List(32 * bits * l), o2 = Uint8List(32 * bits * l);
          vm.$packZ(o1, 0, y1, bits);
          web.$packZ(o2, 0, y2, bits);
          expect(o1, o2, reason: 'packZ, bits = $bits, l = $l');
        }
      }
    });
  });
}
