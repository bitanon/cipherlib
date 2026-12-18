// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Both twins of the elliptic-curve arithmetic, against BigInt. The web twin
// is exact on the VM too, so both run here; the curve code above them runs
// on the VM twin in the VM tests and on the web twin on node and wasm.
@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/algorithms/ec/arith_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/ec/arith_64bit.dart' as vm;
import 'package:test/test.dart';

import 'fixtures/ecdh_p384_vectors.dart';
import 'p384_helpers.dart';

typedef Op = void Function(Uint32List s, int o, int a, int b);
typedef Pow = void Function(Uint32List s, int o, int a, List<int> e, int t);

/// One twin's P-384 arithmetic
class Twin {
  Twin(
    this.name,
    this.w,
    this.m0,
    this.n0, {
    required this.pmul,
    required this.padd,
    required this.psub,
    required this.ppow,
    required this.nmul,
    required this.nadd,
    required this.nsub,
    required this.mulFor,
    required this.fromBytes,
    required this.toBytes,
    required this.less,
    required this.any,
    required this.csub,
    required this.consts,
  });

  final String name;
  final int w, m0, n0;
  final Op pmul, padd, psub, nmul, nadd, nsub;
  final Pow ppow;

  /// The product of the twin's Montgomery arithmetic for any modulus
  final Op Function(List<int> m, int m0, List<int> r2) mulFor;
  final void Function(Uint32List s, int o, int n, List<int> b, int i, int z)
      fromBytes;
  final void Function(Uint8List out, int i, int z, Uint32List s, int a, int n)
      toBytes;
  final int Function(Uint32List s, int a, List<int> d) less;
  final int Function(Uint32List s, int a, int n) any;
  final void Function(Uint32List s, int o, int top, List<int> d) csub;

  /// p, n, R^2 mod p, R^2 mod n, R mod p, b, x of G, y of G
  final Map<String, List<int>> consts;

  int get l => 384 ~/ w;

  /// The index of slot [k] in a work list
  int at(int k) => l + 2 + k * l;

  Uint32List work() => Uint32List(l + 2 + 12 * l);

  void put(Uint32List s, int o, BigInt v) =>
      fromBytes(s, o, l, bytes(v, 48), 0, 48);

  BigInt get(Uint32List s, int o) {
    final out = Uint8List(48);
    toBytes(out, 0, 48, s, o, l);
    return big(out);
  }

  /// A limb list as a number
  BigInt value(List<int> limbs) {
    var v = BigInt.zero;
    for (int i = limbs.length - 1; i >= 0; --i) {
      v = (v << w) | BigInt.from(limbs[i]);
    }
    return v;
  }
}

BigInt big(List<int> b) => BigInt.parse('0${toHex(b)}', radix: 16);

Uint8List bytes(BigInt v, int size) =>
    fromHex(v.toRadixString(16).padLeft(2 * size, '0'));

/// [e] as 32-bit words, least significant first
List<int> words(BigInt e) => [
      for (int i = 0; i < 12; i++)
        ((e >> (32 * i)) & BigInt.from(0xFFFFFFFF)).toInt(),
    ];

/// [x]^[k] mod [m], by squares and products. Not [BigInt.modPow]: on Dart
/// 3.0 it gives wrong powers mod p, (p - 1)^(p - 2) among them.
BigInt power(BigInt x, BigInt k, BigInt m) {
  var r = BigInt.one;
  for (int i = k.bitLength - 1; i >= 0; --i) {
    r = r * r % m;
    if ((k >> i).isOdd) r = r * x % m;
  }
  return r;
}

final twins = [
  Twin(
    '64-bit',
    vm.$w,
    vm.$p384p0,
    vm.$p384n0,
    pmul: const vm.$Mont(vm.$p384p, vm.$p384p0, vm.$p384pR2).mul,
    padd: const vm.$Mont(vm.$p384p, vm.$p384p0, vm.$p384pR2).add,
    psub: const vm.$Mont(vm.$p384p, vm.$p384p0, vm.$p384pR2).sub,
    ppow: const vm.$Mont(vm.$p384p, vm.$p384p0, vm.$p384pR2).pow,
    nmul: const vm.$Mont(vm.$p384n, vm.$p384n0, vm.$p384nR2).mul,
    nadd: const vm.$Mont(vm.$p384n, vm.$p384n0, vm.$p384nR2).add,
    nsub: const vm.$Mont(vm.$p384n, vm.$p384n0, vm.$p384nR2).sub,
    mulFor: (m, m0, r2) => vm.$Mont(m, m0, r2).mul,
    fromBytes: vm.$fromBytes,
    toBytes: vm.$toBytes,
    less: vm.$Mont.less,
    any: vm.$Mont.any,
    csub: vm.$Mont.csub,
    consts: {
      'p': vm.$p384p,
      'n': vm.$p384n,
      'pR2': vm.$p384pR2,
      'nR2': vm.$p384nR2,
      'pOne': vm.$p384pOne,
      'b': vm.$p384b,
      'gx': vm.$p384gx,
      'gy': vm.$p384gy,
    },
  ),
  Twin(
    '32-bit',
    web.$w,
    web.$p384p0,
    web.$p384n0,
    pmul: const web.$Mont(web.$p384p, web.$p384p0, web.$p384pR2).mul,
    padd: const web.$Mont(web.$p384p, web.$p384p0, web.$p384pR2).add,
    psub: const web.$Mont(web.$p384p, web.$p384p0, web.$p384pR2).sub,
    ppow: const web.$Mont(web.$p384p, web.$p384p0, web.$p384pR2).pow,
    nmul: const web.$Mont(web.$p384n, web.$p384n0, web.$p384nR2).mul,
    nadd: const web.$Mont(web.$p384n, web.$p384n0, web.$p384nR2).add,
    nsub: const web.$Mont(web.$p384n, web.$p384n0, web.$p384nR2).sub,
    mulFor: (m, m0, r2) => web.$Mont(m, m0, r2).mul,
    fromBytes: web.$fromBytes,
    toBytes: web.$toBytes,
    less: web.$Mont.less,
    any: web.$Mont.any,
    csub: web.$Mont.csub,
    consts: {
      'p': web.$p384p,
      'n': web.$p384n,
      'pR2': web.$p384pR2,
      'nR2': web.$p384nR2,
      'pOne': web.$p384pOne,
      'b': web.$p384b,
      'gx': web.$p384gx,
      'gy': web.$p384gy,
    },
  ),
];

void main() {
  final p = big(p384p), n = big(p384n);
  final r = BigInt.one << 384;
  // G is the public key of the private key 1: the seed 0 gives it
  final g = fromHex(p384KeygenReferenceVectors[0]['public']!);
  final gx = big(g.sublist(1, 49)), gy = big(g.sublist(49));

  /// Random values below [m], with 0, 1, 2 and m - 1
  List<BigInt> values(BigInt m, int count) => [
        BigInt.zero,
        BigInt.one,
        BigInt.two,
        m - BigInt.one,
        for (int i = 0; i < count; i++) big(randomBytes(56)) % m,
      ];

  for (final t in twins) {
    group('P-384 ${t.name} twin', () {
      test('the constants', () {
        expect(p384KeygenReferenceVectors[0]['seed'], '00' * 56);
        final c = t.consts;
        final b = (gy * gy - gx * gx * gx + BigInt.from(3) * gx) % p;
        expect(t.value(c['p']!), p);
        expect(t.value(c['n']!), n);
        expect(t.value(c['pR2']!), r * r % p);
        expect(t.value(c['nR2']!), r * r % n);
        expect(t.value(c['pOne']!), r % p);
        expect(t.value(c['b']!), b * r % p);
        expect(t.value(c['gx']!), gx * r % p);
        expect(t.value(c['gy']!), gy * r % p);
        final mask = (1 << t.w) - 1;
        expect((c['p']![0] * t.m0 + 1) & mask, 0, reason: 'p0');
        expect((c['n']![0] * t.n0 + 1) & mask, 0, reason: 'n0');
      });

      test('bytes to limbs and back', () {
        final s = t.work();
        for (int i = 0; i < 50; i++) {
          final b = randomBytes(48);
          t.fromBytes(s, t.at(0), t.l, b, 0, 48);
          final out = Uint8List(50);
          t.toBytes(out, 1, 48, s, t.at(0), t.l);
          expect(out.sublist(1, 49), equals(b));
          expect(t.get(s, t.at(0)), big(b));
        }
        // each element is read as its low 8 bits
        t.fromBytes(s, t.at(0), t.l, List.filled(48, 0x1FF), 0, 48);
        expect(t.get(s, t.at(0)), r - BigInt.one);
      });

      test('Montgomery products mod p and n', () {
        final s = t.work();
        final a = t.at(0), b = t.at(1), c = t.at(2), r2 = t.at(3);
        final one = t.at(4);
        s[one] = 1;
        for (final (m, mul, r2m) in [
          (p, t.pmul, t.consts['pR2']!),
          (n, t.nmul, t.consts['nR2']!),
        ]) {
          for (int j = 0; j < t.l; ++j) {
            s[r2 + j] = r2m[j];
          }
          final xs = values(m, 100);
          for (int i = 0; i < xs.length; i++) {
            final x = xs[i], y = xs[(i * 7 + 3) % xs.length];
            t.put(s, a, x);
            t.put(s, b, y);
            mul(s, a, a, r2);
            mul(s, b, b, r2);
            mul(s, c, a, b);
            mul(s, c, c, one);
            expect(t.get(s, c), x * y % m, reason: '$x * $y mod $m');
            // a square: the same value as both factors
            mul(s, c, a, a);
            mul(s, c, c, one);
            expect(t.get(s, c), x * x % m, reason: '$x ^ 2 mod $m');
          }
          // a plain value up to R - 1 times R^2 is in range too
          t.put(s, a, r - BigInt.one);
          mul(s, a, a, r2);
          mul(s, a, a, one);
          expect(t.get(s, a), (r - BigInt.one) % m);
        }
      });

      test('the loops, for a modulus with no written-out code', () {
        // P-256's p, whose curve will run on them
        final m = (BigInt.one << 256) -
            (BigInt.one << 224) +
            (BigInt.one << 192) +
            (BigInt.one << 96) -
            BigInt.one;
        final l = 256 ~/ t.w, r = BigInt.one << 256, w = BigInt.one << t.w;
        List<int> limbs(BigInt v) => [
              for (int i = 0; i < l; ++i) ((v >> (t.w * i)) % w).toInt(),
            ];
        final mul = t.mulFor(
            limbs(m), ((-m.modInverse(w)) % w).toInt(), limbs(r * r % m));
        final s = Uint32List(l + 2 + 5 * l);
        final a = l + 2, b = a + l, c = b + l, r2 = c + l, one = r2 + l;
        s.setAll(r2, limbs(r * r % m));
        s[one] = 1;
        BigInt get(int o) {
          final out = Uint8List(32);
          t.toBytes(out, 0, 32, s, o, l);
          return big(out);
        }

        final xs = values(m, 100);
        for (int i = 0; i < xs.length; i++) {
          final x = xs[i], y = xs[(i * 7 + 3) % xs.length];
          t.fromBytes(s, a, l, bytes(x, 32), 0, 32);
          t.fromBytes(s, b, l, bytes(y, 32), 0, 32);
          mul(s, a, a, r2);
          mul(s, b, b, r2);
          mul(s, c, a, b);
          mul(s, c, c, one);
          expect(get(c), x * y % m, reason: '$x * $y mod $m');
          mul(s, c, a, a);
          mul(s, c, c, one);
          expect(get(c), x * x % m, reason: '$x ^ 2 mod $m');
        }
      });

      test('sums and differences mod p and n', () {
        final s = t.work();
        final a = t.at(0), b = t.at(1);
        for (final (m, add, sub) in [
          (p, t.padd, t.psub),
          (n, t.nadd, t.nsub)
        ]) {
          final xs = values(m, 100);
          for (int i = 0; i < xs.length; i++) {
            final x = xs[i], y = xs[(i * 5 + 1) % xs.length];
            t.put(s, a, x);
            t.put(s, b, y);
            add(s, a, a, b);
            expect(t.get(s, a), (x + y) % m, reason: '$x + $y mod $m');
            t.put(s, a, x);
            sub(s, b, a, b);
            expect(t.get(s, b), (x - y) % m, reason: '$x - $y mod $m');
          }
        }
      });

      test('an index outside the work list throws', () {
        final s = t.work();
        final ok = t.at(0), past = s.length - t.l + 1;
        for (final (name, op) in [
          ('mul', t.pmul),
          ('add', t.padd),
          ('sub', t.psub),
          ('mul mod n', t.nmul),
        ]) {
          for (final (o, a, b) in [
            (past, ok, ok + t.l),
            (ok, past, ok + t.l),
            (ok, ok + t.l, past),
            (-1, ok, ok + t.l),
            (ok, -1, ok + t.l),
            (ok, ok + t.l, -1),
          ]) {
            expect(() => op(s, o, a, b), throwsRangeError,
                reason: '$name($o, $a, $b)');
          }
        }
        // a square: a and b the same
        for (final (o, a) in [(past, ok), (ok, past), (-1, ok), (ok, -1)]) {
          expect(() => t.pmul(s, o, a, a), throwsRangeError,
              reason: 'square($o, $a)');
          expect(() => t.nmul(s, o, a, a), throwsRangeError,
              reason: 'square mod n($o, $a)');
        }
      });

      test('powers mod p', () {
        final s = t.work();
        final a = t.at(0), o = t.at(1), r2 = t.at(2), one = t.at(3);
        final odd = t.at(4);
        s[one] = 1;
        for (int j = 0; j < t.l; ++j) {
          s[r2 + j] = t.consts['pR2']![j];
        }
        final e = [
          p - BigInt.two,
          (p + BigInt.one) >> 2,
          n - BigInt.two,
          // short ones, windows across a word, long runs of 0 and of 1
          for (final k in [0, 1, 2, 3, 15, 16, 17, 255, 65537]) BigInt.from(k),
          (BigInt.one << 32) + BigInt.one,
          BigInt.from(0xF) << 30,
          BigInt.from(0x9) << 62,
          (BigInt.one << 383) + BigInt.one,
          (BigInt.one << 384) - BigInt.one,
        ];
        for (final x in values(p, 20)) {
          for (final k in e) {
            t.put(s, a, x);
            t.pmul(s, a, a, r2);
            for (int j = 0; j < t.l; ++j) {
              s[o + j] = t.consts['pOne']![j];
            }
            t.ppow(s, o, a, words(k), odd);
            t.pmul(s, o, o, one);
            expect(t.get(s, o), power(x, k, p), reason: '$x ^ $k');
          }
        }
      });

      test('comparisons and the conditional subtraction', () {
        final s = t.work();
        final a = t.at(0);
        final pl = t.consts['p']!;
        for (final (x, below) in [
          (BigInt.zero, 1),
          (p - BigInt.one, 1),
          (p, 0),
          (p + BigInt.one, 0),
          (r - BigInt.one, 0),
        ]) {
          t.put(s, a, x);
          expect(t.less(s, a, pl), below, reason: '$x');
          expect(t.any(s, a, t.l) != 0, x != BigInt.zero, reason: '$x');
        }
        // t - p for t in [p, 2p), with the top limb past R as 1
        for (final x in [
          p,
          p + BigInt.one,
          r - BigInt.one,
          r,
          p * BigInt.two - BigInt.one
        ]) {
          final top = (x >> 384).toInt();
          t.put(s, 0, x % r);
          t.csub(s, a, top, pl);
          expect(t.get(s, a), x % p, reason: '$x');
        }
        // t itself below p
        t.put(s, 0, p - BigInt.two);
        t.csub(s, a, 0, pl);
        expect(t.get(s, a), p - BigInt.two);
      });
    });
  }
}
