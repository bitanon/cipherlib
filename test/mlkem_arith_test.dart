// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Both twins of the ML-KEM kernels, against the definitions of FIPS 203
// (Algorithms 7 to 11, computed here from 17 and q) and against each other.
// The web twin is exact on the VM too, so both run here; the rest of ML-KEM
// runs on the VM twin in the VM tests and on the web twin on node and wasm.
@TestOn('vm')
library;

import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:cipherlib/hashlib.dart' show Shake128, Shake256;
import 'package:cipherlib/src/algorithms/mlkem/arith_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/mlkem/arith_64bit.dart' as vm;
import 'package:test/test.dart';

const q = 3329;

/// 2^-16 mod q
const rInverse = 169;

/// 2^16 mod q
const montgomery = 2285;

/// The largest input of the Montgomery reduction: |a| < q * 2^15
const montgomeryBound = q * 32768 - 1;

/// `b^e mod q`
int power(int b, int e) {
  int r = 1;
  for (; e > 0; e >>= 1, b = b * b % q) {
    if (e & 1 == 1) r = r * b % q;
  }
  return r;
}

/// BitRev7 of FIPS 203, section 4.3
int bitRev7(int i) {
  int r = 0;
  for (int k = 0; k < 7; ++k) {
    r |= ((i >> k) & 1) << (6 - k);
  }
  return r;
}

/// `17^BitRev7(i) mod q`, the zetas of Algorithms 9 and 10
final zetas = List.generate(128, (i) => power(17, bitRev7(i)));

/// `17^(2 BitRev7(i) + 1) mod q`, the gammas of Algorithm 11
final gammas = List.generate(128, (i) => power(17, 2 * bitRev7(i) + 1));

/// NTT, FIPS 203 Algorithm 9, of every polynomial of [f], in [0, q)
List<int> ntt(List<int> f) {
  final r = [for (final x in f) x % q];
  for (int off = 0; off < r.length; off += 256) {
    int i = 1;
    for (int len = 128; len >= 2; len >>= 1) {
      for (int start = off; start < off + 256; start += 2 * len) {
        final zeta = zetas[i++];
        for (int j = start; j < start + len; ++j) {
          final t = zeta * r[j + len] % q;
          r[j + len] = (r[j] - t) % q;
          r[j] = (r[j] + t) % q;
        }
      }
    }
  }
  return r;
}

/// NTT^-1, FIPS 203 Algorithm 10, of every polynomial of [f], in [0, q)
List<int> invntt(List<int> f) {
  final r = [for (final x in f) x % q];
  for (int off = 0; off < r.length; off += 256) {
    int i = 127;
    for (int len = 2; len <= 128; len <<= 1) {
      for (int start = off; start < off + 256; start += 2 * len) {
        final zeta = zetas[i--];
        for (int j = start; j < start + len; ++j) {
          final t = r[j];
          r[j] = (t + r[j + len]) % q;
          r[j + len] = zeta * (r[j + len] - t) % q;
        }
      }
    }
    for (int j = off; j < off + 256; ++j) {
      r[j] = r[j] * 3303 % q;
    }
  }
  return r;
}

/// The sum over `v` of MultiplyNTTs (FIPS 203 Algorithm 11) of polynomial `v`
/// of [a] from [ao] and of [b], in [0, q)
List<int> dot(List<int> a, int ao, List<int> b) {
  final r = List.filled(256, 0);
  for (int v = 0; v < b.length; v += 256) {
    for (int i = 0; i < 128; ++i) {
      final a0 = a[ao + v + 2 * i], a1 = a[ao + v + 2 * i + 1];
      final b0 = b[v + 2 * i], b1 = b[v + 2 * i + 1];
      r[2 * i] = (r[2 * i] + a0 * b0 + a1 * b1 % q * gammas[i]) % q;
      r[2 * i + 1] = (r[2 * i + 1] + a0 * b1 + a1 * b0) % q;
    }
  }
  return r;
}

/// SampleNTT, FIPS 203 Algorithm 7, from `rho || j || i`, in [0, q)
List<int> sampleNtt(List<int> rho, int j, int i) {
  final c = const Shake128(840).convert([...rho, j, i]).bytes;
  final a = <int>[];
  for (int p = 0; a.length < 256; p += 3) {
    final d1 = c[p] | ((c[p + 1] & 15) << 8);
    final d2 = (c[p + 1] >> 4) | (c[p + 2] << 4);
    if (d1 < q) a.add(d1);
    if (d2 < q && a.length < 256) a.add(d2);
  }
  return a;
}

/// SamplePolyCBD of PRF(sigma, nonce), FIPS 203 Algorithms 8 and section
/// 4.1, in [-eta, eta]
List<int> samplePolyCbd(List<int> sigma, int nonce, int eta) {
  final b = Shake256(64 * eta).convert([...sigma, nonce]).bytes;
  int bit(int k) => (b[k >> 3] >> (k & 7)) & 1;
  return List.generate(256, (i) {
    int x = 0, y = 0;
    for (int j = 0; j < eta; ++j) {
      x += bit(2 * i * eta + j);
      y += bit(2 * i * eta + eta + j);
    }
    return x - y;
  });
}

/// One twin's kernels
class Twin {
  const Twin(
      this.name,
      this.barrett,
      this.compress10,
      this.compress11,
      this.ntt,
      this.invntt,
      this.mulCache,
      this.basemulAcc,
      this.basemulAccAdd,
      this.sampleMatrix,
      this.sampleNoise,
      this.rejUniform,
      {required this.invnttFactor});

  final String name;
  final int Function(int) barrett;
  final int Function(int) compress10;
  final int Function(int) compress11;
  final void Function(Int16List, bool) ntt;
  final void Function(Int16List) invntt;
  final void Function(Int16List, Int16List) mulCache;
  final void Function(Int16List, int, Int16List, int, Int16List, Int16List)
      basemulAcc;
  final void Function(
          Int16List, int, Int16List, int, Int16List, Int16List, Int16List)
      basemulAccAdd;
  final void Function(Int16List, Uint8List, int, bool) sampleMatrix;
  final void Function(Int16List, Uint8List, int, int) sampleNoise;
  final int Function(Int16List, int, int, Uint8List, int) rejUniform;

  /// The factor [invntt] applies besides NTT^-1: 1 on the VM, the
  /// Montgomery factor 2^16 on the web, which [basemulAcc]'s 2^-16 cancels
  final int invnttFactor;
}

const twins = [
  Twin(
      'VM',
      vm.$barrett,
      vm.$compress10,
      vm.$compress11,
      vm.$ntt,
      vm.$invntt,
      vm.$mulCache,
      vm.$basemulAcc,
      vm.$basemulAccAdd,
      vm.$sampleMatrix,
      vm.$sampleNoise,
      vm.$rejUniform,
      invnttFactor: 1),
  Twin(
      'web',
      web.$barrett,
      web.$compress10,
      web.$compress11,
      web.$ntt,
      web.$invntt,
      web.$mulCache,
      web.$basemulAcc,
      web.$basemulAccAdd,
      web.$sampleMatrix,
      web.$sampleNoise,
      web.$rejUniform,
      invnttFactor: montgomery),
];

/// `Compress_d(x)` of FIPS 203 (section 4.2.1): `x * 2^d / q` rounded to the
/// nearest integer, mod 2^d. q is odd, so `x * 2^(d+1)` is never an odd
/// multiple of q and there are no ties.
int compress(int x, int d) => ((x << (d + 1)) + q) ~/ (2 * q) % (1 << d);

/// Inputs for the reductions: every value near zero and near both ends of
/// [bound], and every 997th value between.
Iterable<int> sweep(int bound) sync* {
  for (int a = -65536; a <= 65536; ++a) {
    if (a.abs() <= bound) yield a;
  }
  for (int a = -bound; a <= bound; a += 997) {
    yield a;
  }
  for (int a = 0; a < 65536; ++a) {
    yield bound - a;
    yield a - bound;
  }
}

/// Inputs for the NTT, [k] polynomials of values below q in magnitude:
/// random, then the extremes
List<Int16List> nttInputs(Random random, int k) => [
      for (int n = 0; n < 8; ++n)
        Int16List.fromList(
            List.generate(k << 8, (_) => random.nextInt(2 * q - 1) - q + 1)),
      for (final x in [q - 1, 1 - q, 1664, -1664])
        Int16List(k << 8)..fillRange(0, k << 8, x),
      Int16List.fromList(
          List.generate(k << 8, (i) => i.isEven ? q - 1 : 1 - q)),
      Int16List.fromList(
          List.generate(k << 8, (i) => i & 4 == 0 ? q - 1 : 1 - q)),
    ];

/// Matrix rows or key polynomials: [k] polynomials of values from 0 to 4095,
/// random, then all 4095, then all 0 but the last
List<Int16List> rowInputs(Random random, int k) => [
      for (int n = 0; n < 4; ++n)
        Int16List.fromList(List.generate(k << 8, (_) => random.nextInt(4096))),
      Int16List(k << 8)..fillRange(0, k << 8, 4095),
      Int16List(k << 8)..[(k << 8) - 1] = 4095,
    ];

/// [expected] and [actual] are congruent mod q at every index, and [actual]
/// is at most [bound] from zero
void expectCongruent(
    List<int> actual, List<int> expected, int bound, String what) {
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
    group('ML-KEM kernels, ${twin.name} twin', () {
      test('Barrett reduction is the centered residue', () {
        for (int a = -32768; a < 32768; ++a) {
          final r = twin.barrett(a);
          if (r < -1664 || r > 1664 || (r - a) % q != 0) {
            fail('barrett($a) = $r');
          }
        }
      });

      test('Compress_10 and Compress_11 of every residue', () {
        for (int x = 0; x < q; ++x) {
          expect(twin.compress10(x), compress(x, 10), reason: 'x = $x');
          expect(twin.compress11(x), compress(x, 11), reason: 'x = $x');
        }
      });

      test('NTT, reduced, is Algorithm 9 centered', () {
        final random = Random(1);
        for (int k = 1; k <= 4; ++k) {
          for (final x in nttInputs(random, k)) {
            final r = Int16List.fromList(x);
            twin.ntt(r, true);
            expectCongruent(r, ntt(x), 1664, 'k = $k');
          }
        }
      });

      test('NTT, not reduced, is Algorithm 9 below 15 000', () {
        final random = Random(2);
        for (int k = 1; k <= 4; ++k) {
          for (final x in nttInputs(random, k)) {
            final r = Int16List.fromList(x);
            twin.ntt(r, false);
            expectCongruent(r, ntt(x), 14999, 'k = $k');
          }
        }
      });

      test('inverse NTT is Algorithm 10', () {
        final random = Random(3);
        for (int k = 1; k <= 4; ++k) {
          // the inputs it gets: dot products, centered
          for (final x in nttInputs(random, k)) {
            for (int i = 0; i < x.length; ++i) {
              x[i] = twin.barrett(x[i]);
            }
            final r = Int16List.fromList(x);
            twin.invntt(r);
            final expected = [
              for (final y in invntt(x)) y * twin.invnttFactor % q
            ];
            expectCongruent(r, expected, q - 1, 'k = $k');
          }
        }
      });

      test('dot products are Algorithm 11 summed', () {
        final random = Random(4);
        for (int k = 2; k <= 4; ++k) {
          for (final a in rowInputs(random, k)) {
            for (final b in nttInputs(random, k)) {
              // a row of a matrix of k rows, at row 1
              final m = Int16List(k * k << 8)..setRange(k << 8, k << 9, a);
              final bh = Int16List.fromList(b);
              twin.ntt(bh, false);
              final c = Int16List(k << 7);
              twin.mulCache(c, bh);
              final r = Int16List(k << 8);
              twin.basemulAcc(r, 256, m, k << 8, bh, c);
              // the web's dot product is times 2^-16
              final f = twin.invnttFactor == 1 ? 1 : rInverse;
              final expected = [for (final y in dot(a, 0, ntt(b))) y * f % q];
              expectCongruent(Int16List.sublistView(r, 256, 512), expected,
                  q - 1, 'k = $k');
              // then back from the NTT domain, as encryption does
              final p = Int16List.sublistView(r, 256, 512);
              twin.invntt(p);
              expectCongruent(p, invntt(dot(a, 0, ntt(b))), q - 1, 'k = $k');
            }
          }
        }
      });

      test('dot products plus e are reduced, as key generation needs', () {
        final random = Random(5);
        for (int k = 2; k <= 4; ++k) {
          for (final a in rowInputs(random, k)) {
            final s = nttInputs(random, k)[0];
            final e = nttInputs(random, k)[1];
            final m = Int16List(k * k << 8)..setRange(0, k << 8, a);
            final sh = Int16List.fromList(s);
            final eh = Int16List.fromList(e);
            twin.ntt(sh, true);
            twin.ntt(eh, false);
            final c = Int16List(k << 7);
            twin.mulCache(c, sh);
            final t = Int16List(k << 8);
            twin.basemulAccAdd(t, 0, m, 0, sh, c, eh);
            final ne = ntt(e);
            final d = dot(a, 0, ntt(s));
            final expected = [for (int i = 0; i < 256; ++i) d[i] + ne[i]];
            expectCongruent(
                Int16List.sublistView(t, 0, 256), expected, 1664, 'k = $k');
          }
        }
      });

      test('SampleNTT is Algorithm 7', () {
        final random = Random(6);
        for (int k = 2; k <= 4; ++k) {
          for (final transposed in [false, true]) {
            final seed = Uint8List(34);
            for (int i = 0; i < 32; ++i) {
              seed[i] = random.nextInt(256);
            }
            final rho = seed.sublist(0, 32);
            final a = Int16List(k * k << 8);
            twin.sampleMatrix(a, seed, k, transposed);
            for (int i = 0; i < k; ++i) {
              for (int j = 0; j < k; ++j) {
                final off = (i * k + j) << 8;
                expect(a.sublist(off, off + 256),
                    transposed ? sampleNtt(rho, i, j) : sampleNtt(rho, j, i),
                    reason: 'k = $k, A[$i][$j], transposed: $transposed');
              }
            }
          }
        }
      });

      test('SampleNTT keeps 3328 and drops 3329 at every position', () {
        // Algorithm 7 keeps a 12-bit value d when d < q: a block of 112
        // values of 3328 fills 112 coefficients, and one of 3329 none, from
        // coefficient 0 and from 200, near the end of the polynomial
        Uint8List block(int d) => Uint8List.fromList([
              for (int p = 0; p < 56; ++p) ...[
                d & 0xFF,
                (d >> 8) | ((d & 0xF) << 4),
                d >> 4,
              ]
            ]);
        for (final start in [0, 200]) {
          final r = Int16List(256);
          expect(twin.rejUniform(r, 0, start, block(3329), 168), start);
          final end = start + 112 < 256 ? start + 112 : 256;
          expect(twin.rejUniform(r, 0, start, block(3328), 168), end);
          expect(r.sublist(start, end), everyElement(3328));
        }
      });

      test('SamplePolyCBD is Algorithm 8', () {
        final random = Random(7);
        for (final eta in [2, 3]) {
          for (int k = 1; k <= 4; ++k) {
            final seed = Uint8List(34);
            for (int i = 0; i < 32; ++i) {
              seed[i] = random.nextInt(256);
            }
            final sigma = seed.sublist(0, 32);
            final nonce = random.nextInt(256 - k);
            final r = Int16List(k << 8);
            twin.sampleNoise(r, seed, nonce, eta);
            for (int i = 0; i < k; ++i) {
              expect(r.sublist(i << 8, (i + 1) << 8),
                  samplePolyCbd(sigma, nonce + i, eta),
                  reason: 'eta = $eta, k = $k, nonce = ${nonce + i}');
            }
          }
        }
      });
    });
  }

  group('ML-KEM kernels, web twin', () {
    test('Montgomery reduction is a * 2^-16 mod q, below q', () {
      for (final a in sweep(montgomeryBound)) {
        final r = web.$montgomeryReduce(a);
        if (r.abs() >= q || (r - a * rInverse) % q != 0) {
          fail('montgomeryReduce($a) = $r');
        }
      }
    });

    test('fqmul is a * b * 2^-16 mod q, below q', () {
      for (int a = -q + 1; a < q; a += 7) {
        for (int b = -9839; b <= 9839; b += 31) {
          final r = web.$fqmul(a, b);
          if (r.abs() >= q || (r - a * b * rInverse) % q != 0) {
            fail('fqmul($a, $b) = $r');
          }
        }
      }
    });
  });

  group('ML-KEM kernels, VM twin', () {
    // the bounds the VM twin's doc comments prove
    test("Shoup's product is within 1665 for every factor and int16", () {
      // the centered zetas, their negatives, and the inverse NTT's 128^-1
      // and 128^-1 * zetas[1]
      final factors = <int>{-26, 1652};
      for (final z in zetas) {
        final c = z > q ~/ 2 ? z - q : z;
        factors
          ..add(c)
          ..add(-c);
      }
      for (final w in factors) {
        final s = (w << 32) ~/ q;
        for (int x = -32768; x < 32768; ++x) {
          final r = x * w - ((x * s + 0x80000000) >> 32) * q;
          if (r.abs() > 1665 || (r - x * w) % q != 0) {
            fail('$x * $w = $r');
          }
        }
      }
    });

    test('the wide Barrett reduction is the centered residue below 3.6e9', () {
      final random = Random(8);
      final xs = [
        for (int x = -100000; x <= 100000; ++x) x,
        for (int n = 0; n < 1000000; ++n) random.nextInt(1 << 32) - (1 << 31),
        for (int x = 0; x < 100000; ++x) ...[3600000000 - x, x - 3600000000],
      ];
      for (final x in xs) {
        final r = x - ((x * 330282856 + 0x8000000000) >> 40) * q;
        if (r.abs() > 1664 || (r - x) % q != 0) {
          fail('wide Barrett of $x = $r');
        }
      }
    });

    test('dot products of the largest values', () {
      for (final bv in [14999, -14999]) {
        for (final av in [4095, 0]) {
          const k = 4;
          final a = Int16List(k << 8)..fillRange(0, k << 8, 4095);
          for (int i = 0; i < a.length; i += 2) {
            a[i] = av;
          }
          final b = Int16List(k << 8)..fillRange(0, k << 8, bv);
          final c = Int16List(k << 7);
          vm.$mulCache(c, b);
          final r = Int16List(256);
          vm.$basemulAcc(r, 0, a, 0, b, c);
          expectCongruent(r, dot(a, 0, b), 1664, 'a = $av, b = $bv');
          final e = Int16List(256)..fillRange(0, 256, bv);
          vm.$basemulAccAdd(r, 0, a, 0, b, c, e);
          final d = dot(a, 0, b);
          expectCongruent(
              r, [for (int i = 0; i < 256; ++i) d[i] + bv], 1664, 'plus e');
        }
      }
    });
  });

  group('ML-KEM kernels, twins agree', () {
    test('on the Barrett reduction', () {
      for (int a = -32768; a < 32768; ++a) {
        expect(web.$barrett(a), vm.$barrett(a), reason: 'barrett($a)');
      }
    });

    test('on the reduced NTT', () {
      final random = Random(9);
      for (int k = 1; k <= 4; ++k) {
        for (final x in nttInputs(random, k)) {
          final a = Int16List.fromList(x);
          final b = Int16List.fromList(x);
          vm.$ntt(a, true);
          web.$ntt(b, true);
          expect(a, b, reason: 'k = $k');
        }
      }
    });

    test('on the samplers', () {
      final random = Random(10);
      for (int n = 0; n < 20; ++n) {
        final seed = Uint8List(34);
        for (int i = 0; i < 32; ++i) {
          seed[i] = random.nextInt(256);
        }
        final k = 2 + n % 3;
        final a = Int16List(k * k << 8), b = Int16List(k * k << 8);
        vm.$sampleMatrix(a, seed, k, n.isEven);
        web.$sampleMatrix(b, seed, k, n.isEven);
        expect(a, b, reason: 'matrix, k = $k');
        for (final eta in [2, 3]) {
          final a = Int16List(k << 8), b = Int16List(k << 8);
          vm.$sampleNoise(a, seed, n, eta);
          web.$sampleNoise(b, seed, n, eta);
          expect(a, b, reason: 'noise, eta = $eta, k = $k');
        }
      }
    });
  });
}
