// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Both twins of RSA's Montgomery product, against BigInt. The web twin is
// exact on the VM too, so both run here; the code above them runs on the VM
// twin in the VM tests and on the web twin on node and wasm.
@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:cipherlib/src/algorithms/rsa/arith_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/rsa/arith_64bit.dart' as vm;
import 'package:test/test.dart';

import 'fixtures/dh_vectors.dart';
import 'rsa_utils.dart';

typedef Mul = void Function(Uint32List o, Uint32List a, Uint32List b);
typedef Sqr = void Function(Uint32List o, Uint32List a);

/// One twin: the bits of a limb, and the product, -m^-1 mod 2^w and the
/// wipe of a modulus
class Twin {
  Twin(this.name, this.w, this.make);

  final String name;
  final int w;
  final (Mul, Sqr, int, void Function()) Function(Uint32List m) make;

  Uint32List limbs(BigInt v, int n) {
    final mask = (one << w) - one;
    return Uint32List.fromList(
        [for (int i = 0; i < n; ++i) ((v >> (w * i)) & mask).toInt()]);
  }

  BigInt value(Uint32List a, int n) {
    BigInt v = BigInt.zero;
    for (int i = n - 1; i >= 0; --i) {
      v = (v << w) | BigInt.from(a[i]);
    }
    return v;
  }
}

final twins = [
  Twin('the VM twin', vm.$w, (m) {
    final mod = vm.$Mod(m);
    return (mod.mul, mod.sqr, mod.m0, mod.wipe);
  }),
  Twin('the web twin', web.$w, (m) {
    final mod = web.$Mod(m);
    return (mod.mul, mod.sqr, mod.m0, mod.wipe);
  }),
];

void main() {
  test('the limbs of the twins', () {
    expect(vm.$w, 28);
    expect(vm.$lm, (1 << 28) - 1);
    expect(web.$w, 20);
    expect(web.$lm, 0xFFFFF);
  });

  for (final twin in twins) {
    final w = twin.w;
    group('RSA arithmetic, ${twin.name}', () {
      // limb counts around the 64 rows after which the VM twin moves its
      // carries, and up to a modulus of 8192 bits
      for (final n in [
        1,
        2,
        3,
        5,
        37,
        63,
        64,
        65,
        74,
        127,
        128,
        129,
        147,
        293
      ]) {
        test('the product of $n limbs', () {
          final random = seeded(n);
          final r = one << (w * n);
          BigInt draw() => big(random((w * n + 7) >> 3)) % r;
          final full = r - one;
          final moduli = [
            full,
            (one << (w * n - 1)) | one,
            one << (w * (n - 1)) | one,
            BigInt.from(3),
            draw() | one,
            draw() | one | (one << (w * n - 1)),
            (draw() >> (w * n ~/ 2)) | one,
          ];
          for (final m in moduli) {
            if (m == one) continue;
            final (mul, sqr, m0, wipe) = twin.make(twin.limbs(m, n));
            expect(
              (BigInt.from(m0) * m + one) % (one << w),
              BigInt.zero,
              reason: 'm0',
            );
            final inverse = r.modInverse(m);
            final values = [
              BigInt.zero,
              one,
              m - one,
              m >> 1,
              draw() % m,
              draw() % m,
            ];
            // a may be any number below R; b is below m
            for (final a in [...values, full, draw(), r >> 1]) {
              for (final b in values) {
                final al = twin.limbs(a, n), bl = twin.limbs(b, n);
                final o = Uint32List(n);
                mul(o, al, bl);
                final want = a * b * inverse % m;
                expect(twin.value(o, n), want);
                expect(twin.value(al, n), a);
                expect(twin.value(bl, n), b);
                // the result over an operand
                final x = Uint32List.fromList(al);
                mul(x, x, bl);
                expect(twin.value(x, n), want);
                final y = Uint32List.fromList(bl);
                mul(y, al, y);
                expect(twin.value(y, n), want);
              }
            }
            // a square in place, and lists longer than the modulus
            final s = draw() % m;
            final sl = Uint32List(n + 3)..setRange(0, n, twin.limbs(s, n));
            sl[n] = 7;
            mul(sl, sl, sl);
            expect(twin.value(sl, n), s * s * inverse % m);
            expect(sl[n], 7);
            // the square of every value, in place and not
            for (final a in values) {
              final al = twin.limbs(a, n), o = Uint32List(n);
              sqr(o, al);
              expect(twin.value(o, n), a * a * inverse % m);
              expect(twin.value(al, n), a);
              sqr(al, al);
              expect(twin.value(al, n), a * a * inverse % m);
            }
            wipe();
          }
        });
      }
    });
  }

  // The primes of RFC 7919 and RFC 3526 from the words between their ones,
  // with the lowest word less by 7 and X = 8, so the sum crosses words
  // where the word is small.
  test('the primes of DH from words of 32 bits, on both twins', () {
    final makers = [vm.$prime, web.$prime];
    final word = (one << 32) - one, ones = (one << 64) - one;
    for (int t = 0; t < 2; ++t) {
      final twin = twins[t], make = makers[t];
      for (final hex in dhPrimes.values) {
        final p = bigHex(hex);
        final count = hex.length ~/ 8;
        final n = (4 * hex.length + twin.w - 1) ~/ twin.w;
        final middle = (p >> 64) - BigInt.from(7);
        final words = [
          for (int i = count - 5; i >= 0; --i)
            ((middle >> (32 * i)) & word).toInt()
        ];
        final o = Uint32List(n);
        make(o, n, words, count, 8);
        expect(twin.value(o, n), p, reason: twin.name);
        // a carry through every word, which is dropped at the top
        o.fillRange(0, n, 5);
        make(o, n, List.filled(count - 4, 0xFFFFFFFF), count, 2);
        expect(twin.value(o, n), (ones << (4 * hex.length - 64)) | ones);
      }
    }
  });

  test('the VM twin refuses a list shorter than the modulus', () {
    final mod = vm.$Mod(Uint32List.fromList([5, 1, 1]));
    final a = Uint32List(3), short = Uint32List(2);
    expect(() => mod.mul(short, a, a), throwsRangeError);
    expect(() => mod.mul(a, short, a), throwsRangeError);
    expect(() => mod.mul(a, a, short), throwsRangeError);
    expect(() => mod.sqr(short, a), throwsRangeError);
    expect(() => mod.sqr(a, short), throwsRangeError);
    mod.mul(a, a, a);
    mod.sqr(a, a);
  });
}
