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

import 'ec_curves.dart' show curves;

typedef Op = void Function(Uint32List s, int o, int a, int b);
typedef Pow = void Function(Uint32List s, int o, int a, List<int> e, int t);

/// The arithmetic of one twin modulo p or n
class Field {
  Field(this.mul, this.add, this.sub, this.pow);

  Field.vm(vm.$Mont f) : this(f.mul, f.add, f.sub, f.pow);

  Field.web(web.$Mont f) : this(f.mul, f.add, f.sub, f.pow);

  final Op mul, add, sub;
  final Pow pow;
}

/// One curve of one twin
class TwinCurve {
  TwinCurve(this.name, this.w, this.m0, this.n0, this.fp, this.fn, this.consts);

  /// The name of the curve, such as P-256
  final String name;

  /// The bits of a limb
  final int w;

  /// -p^-1 and -n^-1 mod 2^w
  final int m0, n0;

  final Field fp, fn;

  /// p, n, R^2 mod p, R^2 mod n, R mod p, b, x of G, y of G, and 3 b on a
  /// curve whose a is 0, or the four constants of the twist on a Brainpool
  /// curve
  final Map<String, List<int>> consts;

  /// The limbs of a value
  int get l => consts['p']!.length;

  /// The bytes that the limbs of a value hold
  int get wide => l * w ~/ 8;

  /// The index of slot [k] in a work list
  int at(int k) => l + 2 + k * l;

  Uint32List work() => Uint32List(l + 2 + 12 * l);

  /// A limb list as a number
  BigInt value(List<int> limbs) {
    var v = BigInt.zero;
    for (int i = limbs.length - 1; i >= 0; --i) {
      v = (v << w) | BigInt.from(limbs[i]);
    }
    return v;
  }
}

/// One twin
class Twin {
  Twin(
    this.name,
    this.w,
    this.curves, {
    required this.mulFor,
    required this.fromBytes,
    required this.toBytes,
    required this.less,
    required this.any,
    required this.csub,
  });

  final String name;
  final int w;
  final List<TwinCurve> curves;

  /// The product of the twin's Montgomery arithmetic for any modulus
  final Op Function(List<int> m, int m0, List<int> r2) mulFor;
  final void Function(Uint32List s, int o, int n, List<int> b, int i, int z)
      fromBytes;
  final void Function(Uint8List out, int i, int z, Uint32List s, int a, int n)
      toBytes;
  final int Function(Uint32List s, int a, List<int> d) less;
  final int Function(Uint32List s, int a, int n) any;
  final void Function(Uint32List s, int o, int top, List<int> d) csub;
}

BigInt big(List<int> b) => BigInt.parse('0${toHex(b)}', radix: 16);

Uint8List bytes(BigInt v, int size) =>
    fromHex(v.toRadixString(16).padLeft(2 * size, '0'));

/// [e] as [count] 32-bit words, least significant first
List<int> words(BigInt e, int count) => [
      for (int i = 0; i < count; i++)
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
    [
      TwinCurve(
        'P-256',
        vm.$w,
        vm.$p256p0,
        vm.$p256n0,
        Field.vm(const vm.$Mont(vm.$p256p, vm.$p256p0, vm.$p256pR2)),
        Field.vm(const vm.$Mont(vm.$p256n, vm.$p256n0, vm.$p256nR2)),
        {
          'p': vm.$p256p,
          'n': vm.$p256n,
          'pR2': vm.$p256pR2,
          'nR2': vm.$p256nR2,
          'pOne': vm.$p256pOne,
          'b': vm.$p256b,
          'gx': vm.$p256gx,
          'gy': vm.$p256gy,
        },
      ),
      TwinCurve(
        'P-384',
        vm.$w,
        vm.$p384p0,
        vm.$p384n0,
        Field.vm(const vm.$Mont(vm.$p384p, vm.$p384p0, vm.$p384pR2)),
        Field.vm(const vm.$Mont(vm.$p384n, vm.$p384n0, vm.$p384nR2)),
        {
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
      TwinCurve(
        'P-521',
        vm.$w,
        vm.$p521p0,
        vm.$p521n0,
        Field.vm(const vm.$Mont(vm.$p521p, vm.$p521p0, vm.$p521pR2)),
        Field.vm(const vm.$Mont(vm.$p521n, vm.$p521n0, vm.$p521nR2)),
        {
          'p': vm.$p521p,
          'n': vm.$p521n,
          'pR2': vm.$p521pR2,
          'nR2': vm.$p521nR2,
          'pOne': vm.$p521pOne,
          'b': vm.$p521b,
          'gx': vm.$p521gx,
          'gy': vm.$p521gy,
        },
      ),
      TwinCurve(
        'secp256k1',
        vm.$w,
        vm.$k256p0,
        vm.$k256n0,
        Field.vm(const vm.$Mont(vm.$k256p, vm.$k256p0, vm.$k256pR2)),
        Field.vm(const vm.$Mont(vm.$k256n, vm.$k256n0, vm.$k256nR2)),
        {
          'p': vm.$k256p,
          'n': vm.$k256n,
          'pR2': vm.$k256pR2,
          'nR2': vm.$k256nR2,
          'pOne': vm.$k256pOne,
          'b': vm.$k256b,
          'gx': vm.$k256gx,
          'gy': vm.$k256gy,
          'b3': vm.$k256b3,
        },
      ),
      TwinCurve(
        'brainpoolP256r1',
        vm.$w,
        vm.$bp256p0,
        vm.$bp256n0,
        Field.vm(const vm.$Mont(vm.$bp256p, vm.$bp256p0, vm.$bp256pR2)),
        Field.vm(const vm.$Mont(vm.$bp256n, vm.$bp256n0, vm.$bp256nR2)),
        {
          'p': vm.$bp256p,
          'n': vm.$bp256n,
          'pR2': vm.$bp256pR2,
          'nR2': vm.$bp256nR2,
          'pOne': vm.$bp256pOne,
          'b': vm.$bp256b,
          'gx': vm.$bp256gx,
          'gy': vm.$bp256gy,
          'in2': vm.$bp256in2,
          'in3': vm.$bp256in3,
          'out2': vm.$bp256out2,
          'out3': vm.$bp256out3,
        },
      ),
      TwinCurve(
        'brainpoolP384r1',
        vm.$w,
        vm.$bp384p0,
        vm.$bp384n0,
        Field.vm(const vm.$Mont(vm.$bp384p, vm.$bp384p0, vm.$bp384pR2)),
        Field.vm(const vm.$Mont(vm.$bp384n, vm.$bp384n0, vm.$bp384nR2)),
        {
          'p': vm.$bp384p,
          'n': vm.$bp384n,
          'pR2': vm.$bp384pR2,
          'nR2': vm.$bp384nR2,
          'pOne': vm.$bp384pOne,
          'b': vm.$bp384b,
          'gx': vm.$bp384gx,
          'gy': vm.$bp384gy,
          'in2': vm.$bp384in2,
          'in3': vm.$bp384in3,
          'out2': vm.$bp384out2,
          'out3': vm.$bp384out3,
        },
      ),
      TwinCurve(
        'brainpoolP512r1',
        vm.$w,
        vm.$bp512p0,
        vm.$bp512n0,
        Field.vm(const vm.$Mont(vm.$bp512p, vm.$bp512p0, vm.$bp512pR2)),
        Field.vm(const vm.$Mont(vm.$bp512n, vm.$bp512n0, vm.$bp512nR2)),
        {
          'p': vm.$bp512p,
          'n': vm.$bp512n,
          'pR2': vm.$bp512pR2,
          'nR2': vm.$bp512nR2,
          'pOne': vm.$bp512pOne,
          'b': vm.$bp512b,
          'gx': vm.$bp512gx,
          'gy': vm.$bp512gy,
          'in2': vm.$bp512in2,
          'in3': vm.$bp512in3,
          'out2': vm.$bp512out2,
          'out3': vm.$bp512out3,
        },
      ),
    ],
    mulFor: (m, m0, r2) => vm.$Mont(m, m0, r2).mul,
    fromBytes: vm.$fromBytes,
    toBytes: vm.$toBytes,
    less: vm.$Mont.less,
    any: vm.$Mont.any,
    csub: vm.$Mont.csub,
  ),
  Twin(
    '32-bit',
    web.$w,
    [
      TwinCurve(
        'P-256',
        web.$w,
        web.$p256p0,
        web.$p256n0,
        Field.web(const web.$Mont(web.$p256p, web.$p256p0, web.$p256pR2)),
        Field.web(const web.$Mont(web.$p256n, web.$p256n0, web.$p256nR2)),
        {
          'p': web.$p256p,
          'n': web.$p256n,
          'pR2': web.$p256pR2,
          'nR2': web.$p256nR2,
          'pOne': web.$p256pOne,
          'b': web.$p256b,
          'gx': web.$p256gx,
          'gy': web.$p256gy,
        },
      ),
      TwinCurve(
        'P-384',
        web.$w,
        web.$p384p0,
        web.$p384n0,
        Field.web(const web.$Mont(web.$p384p, web.$p384p0, web.$p384pR2)),
        Field.web(const web.$Mont(web.$p384n, web.$p384n0, web.$p384nR2)),
        {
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
      TwinCurve(
        'P-521',
        web.$w,
        web.$p521p0,
        web.$p521n0,
        Field.web(const web.$Mont(web.$p521p, web.$p521p0, web.$p521pR2)),
        Field.web(const web.$Mont(web.$p521n, web.$p521n0, web.$p521nR2)),
        {
          'p': web.$p521p,
          'n': web.$p521n,
          'pR2': web.$p521pR2,
          'nR2': web.$p521nR2,
          'pOne': web.$p521pOne,
          'b': web.$p521b,
          'gx': web.$p521gx,
          'gy': web.$p521gy,
        },
      ),
      TwinCurve(
        'secp256k1',
        web.$w,
        web.$k256p0,
        web.$k256n0,
        Field.web(const web.$Mont(web.$k256p, web.$k256p0, web.$k256pR2)),
        Field.web(const web.$Mont(web.$k256n, web.$k256n0, web.$k256nR2)),
        {
          'p': web.$k256p,
          'n': web.$k256n,
          'pR2': web.$k256pR2,
          'nR2': web.$k256nR2,
          'pOne': web.$k256pOne,
          'b': web.$k256b,
          'gx': web.$k256gx,
          'gy': web.$k256gy,
          'b3': web.$k256b3,
        },
      ),
      TwinCurve(
        'brainpoolP256r1',
        web.$w,
        web.$bp256p0,
        web.$bp256n0,
        Field.web(const web.$Mont(web.$bp256p, web.$bp256p0, web.$bp256pR2)),
        Field.web(const web.$Mont(web.$bp256n, web.$bp256n0, web.$bp256nR2)),
        {
          'p': web.$bp256p,
          'n': web.$bp256n,
          'pR2': web.$bp256pR2,
          'nR2': web.$bp256nR2,
          'pOne': web.$bp256pOne,
          'b': web.$bp256b,
          'gx': web.$bp256gx,
          'gy': web.$bp256gy,
          'in2': web.$bp256in2,
          'in3': web.$bp256in3,
          'out2': web.$bp256out2,
          'out3': web.$bp256out3,
        },
      ),
      TwinCurve(
        'brainpoolP384r1',
        web.$w,
        web.$bp384p0,
        web.$bp384n0,
        Field.web(const web.$Mont(web.$bp384p, web.$bp384p0, web.$bp384pR2)),
        Field.web(const web.$Mont(web.$bp384n, web.$bp384n0, web.$bp384nR2)),
        {
          'p': web.$bp384p,
          'n': web.$bp384n,
          'pR2': web.$bp384pR2,
          'nR2': web.$bp384nR2,
          'pOne': web.$bp384pOne,
          'b': web.$bp384b,
          'gx': web.$bp384gx,
          'gy': web.$bp384gy,
          'in2': web.$bp384in2,
          'in3': web.$bp384in3,
          'out2': web.$bp384out2,
          'out3': web.$bp384out3,
        },
      ),
      TwinCurve(
        'brainpoolP512r1',
        web.$w,
        web.$bp512p0,
        web.$bp512n0,
        Field.web(const web.$Mont(web.$bp512p, web.$bp512p0, web.$bp512pR2)),
        Field.web(const web.$Mont(web.$bp512n, web.$bp512n0, web.$bp512nR2)),
        {
          'p': web.$bp512p,
          'n': web.$bp512n,
          'pR2': web.$bp512pR2,
          'nR2': web.$bp512nR2,
          'pOne': web.$bp512pOne,
          'b': web.$bp512b,
          'gx': web.$bp512gx,
          'gy': web.$bp512gy,
          'in2': web.$bp512in2,
          'in3': web.$bp512in3,
          'out2': web.$bp512out2,
          'out3': web.$bp512out3,
        },
      ),
    ],
    mulFor: (m, m0, r2) => web.$Mont(m, m0, r2).mul,
    fromBytes: web.$fromBytes,
    toBytes: web.$toBytes,
    less: web.$Mont.less,
    any: web.$Mont.any,
    csub: web.$Mont.csub,
  ),
];

void main() {
  for (final t in twins) {
    for (final c in t.curves) {
      final curve = curves.firstWhere((e) => e.name == c.name);
      final size = curve.size, wide = c.wide;
      final p = big(curve.p), n = big(curve.n);
      final r = BigInt.one << (c.w * c.l);
      // G is the public key of the private key 1: the seed 0 gives it
      final g = fromHex(curve.keygenReference[0]['public']!);
      final gx = big(g.sublist(1, 1 + size)), gy = big(g.sublist(1 + size));

      void put(Uint32List s, int o, BigInt v) =>
          t.fromBytes(s, o, c.l, bytes(v, wide), 0, wide);

      BigInt get(Uint32List s, int o) {
        final out = Uint8List(wide);
        t.toBytes(out, 0, wide, s, o, c.l);
        return big(out);
      }

      /// Random values below [m], with 0, 1, 2 and m - 1
      List<BigInt> values(BigInt m, int count) => [
            BigInt.zero,
            BigInt.one,
            BigInt.two,
            m - BigInt.one,
            for (int i = 0; i < count; i++) big(randomBytes(wide + 8)) % m,
          ];

      group('${c.name} ${t.name} twin', () {
        test('the constants', () {
          expect(curve.keygenReference[0]['seed'], '00' * (size + 8));
          expect(c.w, t.w);
          expect(c.l, (curve.size * 8 + c.w - 1) ~/ c.w);
          final k = c.consts;
          final ta = curve.twistA, tu = curve.twistU;
          final a = ta == null ? BigInt.from(curve.a) : big(fromHex(ta));
          // on the twist of a Brainpool curve, x is x u^2 and y is y u^3,
          // so b is b u^6
          final u = tu == null ? BigInt.one : big(fromHex(tu));
          final u2 = u * u % p, u3 = u2 * u % p;
          final b = (gy * gy - gx * gx * gx - a * gx) % p;
          expect(c.value(k['p']!), p);
          expect(c.value(k['n']!), n);
          expect(c.value(k['pR2']!), r * r % p);
          expect(c.value(k['nR2']!), r * r % n);
          expect(c.value(k['pOne']!), r % p);
          expect(c.value(k['b']!), b * u3 % p * u3 % p * r % p);
          expect(c.value(k['gx']!), gx * u2 % p * r % p);
          expect(c.value(k['gy']!), gy * u3 % p * r % p);
          expect(k.containsKey('in2'), tu != null);
          if (tu != null) {
            // the twist has a = -3: a u^4 = -3
            expect((a * u2 % p * u2 + BigInt.from(3)) % p, BigInt.zero);
            expect(c.value(k['in2']!), u2 * r % p * r % p);
            expect(c.value(k['in3']!), u3 * r % p * r % p);
            expect(c.value(k['out2']!) * u2 % p, BigInt.one);
            expect(c.value(k['out3']!) * u3 % p, BigInt.one);
          }
          expect(k.containsKey('b3'), curve.a == 0);
          if (curve.a == 0) {
            expect(b, BigInt.from(7));
            expect(c.value(k['b3']!), BigInt.from(21) * r % p);
          }
          for (final v in k.values) {
            expect(v, hasLength(c.l));
          }
          final mask = (1 << c.w) - 1;
          expect((k['p']![0] * c.m0 + 1) & mask, 0, reason: 'p0');
          expect((k['n']![0] * c.n0 + 1) & mask, 0, reason: 'n0');
        });

        test('bytes to limbs and back', () {
          final s = c.work();
          // as many bytes as the limbs hold, as a key has (for P-521, fewer
          // than its limbs of 32 bits hold), and one fewer, as the seed's
          // reduction reads: an odd count, which ends inside a 16-bit limb
          for (final z in {wide, size, size - 1}) {
            final top = BigInt.one << (8 * z);
            for (int i = 0; i < 50; i++) {
              final b = randomBytes(z);
              final input = [9, 9, 9, ...b, 9];
              s.fillRange(0, s.length, 0xFFFFFFFF);
              t.fromBytes(s, c.at(0), c.l, input, 3, z);
              expect(get(s, c.at(0)), big(b), reason: '$z bytes');
              final out = Uint8List(z + 4)..fillRange(0, z + 4, 7);
              t.toBytes(out, 3, z, s, c.at(0), c.l);
              expect(out, equals([7, 7, 7, ...b, 7]), reason: '$z bytes');
            }
            // each element is read as its low 8 bits
            t.fromBytes(s, c.at(0), c.l, List.filled(z, 0x1FF), 0, z);
            expect(get(s, c.at(0)), top - BigInt.one);
          }
        });

        test('Montgomery products mod p and n', () {
          final s = c.work();
          final a = c.at(0), b = c.at(1), o = c.at(2), r2 = c.at(3);
          final one = c.at(4);
          s[one] = 1;
          for (final (m, mul, r2m) in [
            (p, c.fp.mul, c.consts['pR2']!),
            (n, c.fn.mul, c.consts['nR2']!),
          ]) {
            for (int j = 0; j < c.l; ++j) {
              s[r2 + j] = r2m[j];
            }
            final xs = values(m, 100);
            for (int i = 0; i < xs.length; i++) {
              final x = xs[i], y = xs[(i * 7 + 3) % xs.length];
              put(s, a, x);
              put(s, b, y);
              mul(s, a, a, r2);
              mul(s, b, b, r2);
              mul(s, o, a, b);
              mul(s, o, o, one);
              expect(get(s, o), x * y % m, reason: '$x * $y mod $m');
              // a square: the same value as both factors
              mul(s, o, a, a);
              mul(s, o, o, one);
              expect(get(s, o), x * x % m, reason: '$x ^ 2 mod $m');
            }
            // a plain value up to R - 1 times R^2 is in range too
            put(s, a, r - BigInt.one);
            mul(s, a, a, r2);
            mul(s, a, a, one);
            expect(get(s, a), (r - BigInt.one) % m);
          }
        });

        test('the loops, for a copy of the moduli', () {
          // a list that is not the constant runs the loops, whatever
          // written-out code the constant has
          final s = c.work();
          final a = c.at(0), b = c.at(1), o = c.at(2), r2 = c.at(3);
          final one = c.at(4);
          s[one] = 1;
          for (final (m, m0, lm, r2m) in [
            (p, c.m0, c.consts['p']!, c.consts['pR2']!),
            (n, c.n0, c.consts['n']!, c.consts['nR2']!),
          ]) {
            final mul = t.mulFor(List.of(lm), m0, r2m);
            for (int j = 0; j < c.l; ++j) {
              s[r2 + j] = r2m[j];
            }
            final xs = values(m, 50);
            for (int i = 0; i < xs.length; i++) {
              final x = xs[i], y = xs[(i * 7 + 3) % xs.length];
              put(s, a, x);
              put(s, b, y);
              mul(s, a, a, r2);
              mul(s, b, b, r2);
              mul(s, o, a, b);
              mul(s, o, o, one);
              expect(get(s, o), x * y % m, reason: '$x * $y mod $m');
              mul(s, o, a, a);
              mul(s, o, o, one);
              expect(get(s, o), x * x % m, reason: '$x ^ 2 mod $m');
            }
          }
        });

        test('sums and differences mod p and n', () {
          final s = c.work();
          final a = c.at(0), b = c.at(1);
          for (final (m, add, sub) in [
            (p, c.fp.add, c.fp.sub),
            (n, c.fn.add, c.fn.sub)
          ]) {
            final xs = values(m, 100);
            for (int i = 0; i < xs.length; i++) {
              final x = xs[i], y = xs[(i * 5 + 1) % xs.length];
              put(s, a, x);
              put(s, b, y);
              add(s, a, a, b);
              expect(get(s, a), (x + y) % m, reason: '$x + $y mod $m');
              put(s, a, x);
              sub(s, b, a, b);
              expect(get(s, b), (x - y) % m, reason: '$x - $y mod $m');
            }
          }
        });

        test('an index outside the work list throws', () {
          final s = c.work();
          final ok = c.at(0), past = s.length - c.l + 1;
          for (final (name, op) in [
            ('mul', c.fp.mul),
            ('add', c.fp.add),
            ('sub', c.fp.sub),
            ('mul mod n', c.fn.mul),
            ('add mod n', c.fn.add),
            ('sub mod n', c.fn.sub),
          ]) {
            for (final (o, a, b) in [
              (past, ok, ok + c.l),
              (ok, past, ok + c.l),
              (ok, ok + c.l, past),
              (-1, ok, ok + c.l),
              (ok, -1, ok + c.l),
              (ok, ok + c.l, -1),
            ]) {
              expect(() => op(s, o, a, b), throwsRangeError,
                  reason: '$name($o, $a, $b)');
            }
          }
          // a square: a and b the same
          for (final (o, a) in [(past, ok), (ok, past), (-1, ok), (ok, -1)]) {
            expect(() => c.fp.mul(s, o, a, a), throwsRangeError,
                reason: 'square($o, $a)');
            expect(() => c.fn.mul(s, o, a, a), throwsRangeError,
                reason: 'square mod n($o, $a)');
          }
        });

        test('powers mod p and n', () {
          final s = c.work();
          final a = c.at(0), o = c.at(1), r2 = c.at(2), one = c.at(3);
          final odd = c.at(4);
          final count = (c.l * c.w + 31) ~/ 32;
          s[one] = 1;
          for (final (m, f, r2m) in [
            (p, c.fp, c.consts['pR2']!),
            (n, c.fn, c.consts['nR2']!),
          ]) {
            for (int j = 0; j < c.l; ++j) {
              s[r2 + j] = r2m[j];
            }
            final e = [
              m - BigInt.two,
              (p + BigInt.one) >> 2,
              // short ones, windows across a word, long runs of 0 and of 1
              for (final k in [0, 1, 2, 3, 15, 16, 17, 255, 65537])
                BigInt.from(k),
              (BigInt.one << 32) + BigInt.one,
              BigInt.from(0xF) << 30,
              BigInt.from(0x9) << 62,
              (BigInt.one << (curve.size * 8 - 9)) + BigInt.one,
              (BigInt.one << (curve.size * 8 - 8)) - BigInt.one,
            ];
            for (final x in values(m, 6)) {
              for (final k in e) {
                put(s, a, x);
                f.mul(s, a, a, r2);
                // 1 in Montgomery form
                put(s, o, r % m);
                f.pow(s, o, a, words(k, count), odd);
                f.mul(s, o, o, one);
                expect(get(s, o), power(x, k, m), reason: '$x ^ $k mod $m');
              }
            }
          }
        });

        test('comparisons and the conditional subtraction', () {
          final s = c.work();
          final a = c.at(0);
          final pl = c.consts['p']!;
          for (final (x, below) in [
            (BigInt.zero, 1),
            (p - BigInt.one, 1),
            (p, 0),
            (p + BigInt.one, 0),
            (r - BigInt.one, 0),
          ]) {
            put(s, a, x);
            expect(t.less(s, a, pl), below, reason: '$x');
            expect(t.any(s, a, c.l) != 0, x != BigInt.zero, reason: '$x');
          }
          // t - p for t in [p, 2p), with the top limb past R as 1
          for (final x in [
            p,
            p + BigInt.one,
            if (r < p * BigInt.two) ...[r - BigInt.one, r],
            p * BigInt.two - BigInt.one
          ]) {
            final top = (x >> (c.w * c.l)).toInt();
            put(s, 0, x % r);
            t.csub(s, a, top, pl);
            expect(get(s, a), x % p, reason: '$x');
          }
          // t itself below p
          put(s, 0, p - BigInt.two);
          t.csub(s, a, 0, pl);
          expect(get(s, a), p - BigInt.two);
        });
      });
    }
  }
}
