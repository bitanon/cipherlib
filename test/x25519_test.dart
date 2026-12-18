// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/algorithms/x25519/arith_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/x25519/arith_64bit.dart' as vm;
import 'package:cipherlib/src/x25519.dart' show $x25519;
import 'package:test/test.dart';

import 'fixtures/x25519_vectors.dart';
import 'utils.dart';

const x25519 = X25519();

/// The u-coordinate 9 of the base point
final basePoint = Uint8List(32)..[0] = 9;

/// A copy of [k] clamped as RFC 7748's decodeScalar25519 does, which is
/// what each twin takes
Uint8List clamp(List<int> k) {
  final c = Uint8List.fromList(k);
  c[0] &= 248;
  c[31] = (c[31] & 127) | 64;
  return c;
}

/// A twin's ladder
typedef ScalarMult = int Function(Uint8List out, Uint8List k, Uint8List? u);

/// X25519(k, u) through a twin's ladder, of the base point if [u] is null
String ladder(ScalarMult scalarMult, List<int> k, List<int>? u) {
  final out = Uint8List(32);
  scalarMult(out, clamp(k), u == null ? null : Uint8List.fromList(u));
  return toHex(out);
}

void main() {
  group('X25519 parameters', () {
    test('name and sizes', () {
      expect(x25519.name, 'X25519');
      expect(x25519.privateKeySize, 32);
      expect(x25519.publicKeySize, 32);
      expect(x25519.sharedSecretSize, 32);
    });

    test('keygen without a seed makes random key pairs', () {
      final a = x25519.keygen();
      final b = x25519.keygen();
      expect(a.privateKey, hasLength(32));
      expect(a.publicKey, hasLength(32));
      expect(a.privateKey, isNot(equals(b.privateKey)));
      expect(a.publicKey, isNot(equals(b.publicKey)));
      expect(a.publicKey, equals(x25519.publicKey(a.privateKey)));
    });

    test('keygen keeps a copy of the seed as the private key', () {
      final seed = List<int>.generate(32, (i) => i * 7 + 1);
      final keys = x25519.keygen(seed: seed);
      expect(keys.privateKey, equals(seed));
      expect(keys.publicKey, equals(x25519.publicKey(seed)));
      seed[0] ^= 0xFF;
      expect(keys.privateKey[0], 1);
    });

    test('no call changes its inputs', () {
      final sk = Uint8List.fromList(List.filled(32, 0xFF));
      final pk = Uint8List.fromList(List.filled(32, 0xFF));
      x25519.keygen(seed: sk);
      x25519.publicKey(sk);
      x25519.sharedSecret(sk, pk);
      $x25519(sk, pk);
      expect(sk, equals(List.filled(32, 0xFF)));
      expect(pk, equals(List.filled(32, 0xFF)));
    });

    test('the private key is clamped', () {
      // decodeScalar25519 clears bits 0, 1, 2 and 255 and sets bit 254
      final sk = randomBytes(32);
      final other = Uint8List.fromList(sk);
      other[0] ^= 7;
      other[31] ^= 0xC0;
      expect(x25519.publicKey(other), equals(x25519.publicKey(sk)));
    });

    test('bit 255 of the public key is ignored', () {
      final sk = randomBytes(32);
      final pk = x25519.keygen().publicKey;
      final high = Uint8List.fromList(pk)..[31] |= 0x80;
      expect(x25519.sharedSecret(sk, high).bytes,
          equals(x25519.sharedSecret(sk, pk).bytes));
    });

    test('both parties get the same secret', () {
      for (int i = 0; i < 10; i++) {
        final a = x25519.keygen();
        final b = x25519.keygen();
        final ab = x25519.sharedSecret(a.privateKey, b.publicKey);
        final ba = x25519.sharedSecret(b.privateKey, a.publicKey);
        expect(ab.bytes, hasLength(32));
        expect(ab.isEqual(ba), isTrue, reason: '[round: $i]');
      }
    });

    test('every list type gives the same result', () {
      final sk = randomBytes(32);
      final pk = x25519.keygen().publicKey;
      final expected = x25519.sharedSecret(sk, pk).hex();
      final public = toHex(x25519.publicKey(sk));
      inputTypes(sk).forEach((type, input) {
        expect(x25519.sharedSecret(input, pk).hex(), expected,
            reason: 'private key as $type');
        expect(toHex(x25519.publicKey(input)), public,
            reason: 'public of $type');
        expect(toHex(x25519.keygen(seed: input).publicKey), public,
            reason: 'seed as $type');
      });
      inputTypes(pk).forEach((type, input) {
        expect(x25519.sharedSecret(sk, input).hex(), expected,
            reason: 'public key as $type');
      });
    });

    test('values outside 0..255 are read as their low byte', () {
      final sk = randomBytes(32);
      final pk = x25519.keygen().publicKey;
      final expected = x25519.sharedSecret(sk, pk).hex();
      List<int> widen(List<int> data) => [
            for (int i = 0; i < data.length; i++)
              data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
          ];
      expect(x25519.sharedSecret(widen(sk), pk).hex(), expected,
          reason: 'private key');
      expect(x25519.sharedSecret(sk, widen(pk)).hex(), expected,
          reason: 'public key');
      expect(
          x25519
              .sharedSecret(Int8List.fromList(sk), Int8List.fromList(pk))
              .hex(),
          expected,
          reason: 'Int8List');
      expect(x25519.keygen(seed: widen(sk)).privateKey, equals(sk),
          reason: 'seed');
    });
  });

  group('X25519 known answers: RFC 7748', () {
    // https://www.rfc-editor.org/rfc/rfc7748#section-5.2
    test('section 5.2 test vectors', () {
      const cases = [
        [
          'a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4',
          'e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c',
          'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552',
        ],
        [
          '4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d',
          'e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493',
          '95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957',
        ],
      ];
      for (final c in cases) {
        final k = fromHex(c[0]);
        final u = fromHex(c[1]);
        expect(toHex($x25519(k, u)), equals(c[2]));
        expect(x25519.sharedSecret(k, u).hex(), equals(c[2]));
      }
    });

    // https://www.rfc-editor.org/rfc/rfc7748#section-5.2: k and u start at
    // 9; each step sets k to X25519(k, u) and u to the old k
    test('section 5.2 iterated, 1 and 1,000 times', () {
      List<int> k = basePoint;
      List<int> u = basePoint;
      for (int i = 1; i <= 1000; i++) {
        final next = $x25519(k, u);
        u = k;
        k = next;
        if (i == 1) {
          expect(toHex(k),
              '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079');
        }
      }
      expect(toHex(k),
          '684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51');
    });

    // https://www.rfc-editor.org/rfc/rfc7748#section-6.1
    test('section 6.1 Diffie-Hellman', () {
      final a = fromHex(
          '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
      final b = fromHex(
          '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
      const ka =
          '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a';
      const kb =
          'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f';
      const k =
          '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
      expect(toHex(x25519.publicKey(a)), ka);
      expect(toHex(x25519.publicKey(b)), kb);
      expect(toHex(x25519.keygen(seed: a).publicKey), ka);
      expect(toHex(x25519.keygen(seed: b).publicKey), kb);
      expect(x25519.sharedSecret(a, fromHex(kb)).hex(), k);
      expect(x25519.sharedSecret(b, fromHex(ka)).hex(), k);
    });
  });

  // https://github.com/C2SP/wycheproof/blob/531e301a6b5dddf7313a106bca1dd1dc04aed310/testvectors_v1/x25519_test.json
  group('X25519 known answers: Wycheproof', () {
    test('the raw function on every case', () {
      for (final v in x25519WycheproofVectors) {
        final out = $x25519(fromHex(v['private']!), fromHex(v['public']!));
        expect(toHex(out), v['shared'],
            reason: 'tcId ${v['tcId']}: ${v['comment']}');
      }
    });

    test('sharedSecret refuses only the all-zero secrets', () {
      int refused = 0;
      for (final v in x25519WycheproofVectors) {
        final sk = fromHex(v['private']!);
        final pk = fromHex(v['public']!);
        final reason = 'tcId ${v['tcId']}: ${v['comment']}';
        if (v['shared'] == '0' * 64) {
          refused++;
          expect(
              () => x25519.sharedSecret(sk, pk),
              throwsWith<ArgumentError>(
                  'Invalid argument(s) (publicKey): low-order point: '
                  'the shared secret is all zero'),
              reason: reason);
        } else {
          expect(x25519.sharedSecret(sk, pk).hex(), v['shared'],
              reason: reason);
        }
      }
      expect(refused, 31);
    });
  });

  group('X25519 twins', () {
    test('each twin on every Wycheproof case', () {
      for (final v in x25519WycheproofVectors) {
        final k = fromHex(v['private']!);
        final u = fromHex(v['public']!);
        final reason = 'tcId ${v['tcId']}: ${v['comment']}';
        expect(ladder(vm.$scalarMult, k, u), v['shared'],
            reason: '64-bit, $reason');
        expect(ladder(web.$scalarMult, k, u), v['shared'],
            reason: '32-bit, $reason');
      }
    }, testOn: 'vm');

    test('each twin returns 0 exactly for an all-zero result', () {
      var zeros = 0;
      for (final v in x25519WycheproofVectors) {
        final k = fromHex(v['private']!);
        final u = fromHex(v['public']!);
        final allZero = v['shared'] == '0' * 64;
        if (allZero) zeros++;
        for (final ScalarMult f in [vm.$scalarMult, web.$scalarMult]) {
          expect(f(Uint8List(32), clamp(k), u) == 0, allZero,
              reason: 'tcId ${v['tcId']}: ${v['comment']}');
        }
      }
      expect(zeros, 31);
    }, testOn: 'vm');

    // https://www.rfc-editor.org/rfc/rfc7748#section-6.1
    test('each twin takes a null u as the base point', () {
      final a = fromHex(
          '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
      const ka =
          '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a';
      expect(ladder(vm.$scalarMult, a, null), ka);
      expect(ladder(web.$scalarMult, a, null), ka);
    }, testOn: 'vm');

    // The 64-bit twin takes a null u through its fixed-base comb, and u = 9
    // through its ladder. 1,000 random scalars reach every entry of every
    // row of the comb's table, with both signs; repeated bytes give runs of
    // one digit, and 0x78 the digit -8 in every place but the last.
    test('the comb gives what the ladder gives for u = 9', () {
      final scalars = <Uint8List>[
        for (int b = 0; b < 256; b += 17)
          Uint8List.fromList(List.filled(32, b)),
        Uint8List.fromList(List.filled(32, 0x78)),
        for (int i = 0; i < 1000; i++) randomBytes(32),
      ];
      for (final k in scalars) {
        expect(ladder(vm.$scalarMult, k, null),
            ladder(vm.$scalarMult, k, basePoint),
            reason: 'k ${toHex(k)}');
      }
    }, testOn: 'vm');

    test('the twins agree on random and extreme inputs', () {
      final inputs = <Uint8List>[
        Uint8List(32),
        Uint8List.fromList(List.filled(32, 0xFF)),
        // p, p + 1 and 2^255 - 1: not reduced modulo p
        fromHex(
            'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'),
        fromHex(
            'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'),
        fromHex(
            'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'),
        for (int i = 0; i < 300; i++) randomBytes(32),
      ];
      for (int i = 0; i < inputs.length; i++) {
        final k = inputs[(i * 7) % inputs.length];
        final u = inputs[i];
        expect(ladder(web.$scalarMult, k, u), ladder(vm.$scalarMult, k, u),
            reason: 'k ${toHex(k)}, u ${toHex(u)}');
      }
    }, testOn: 'vm');
  });

  group('X25519 rejection', () {
    test('a seed must be 32 bytes', () {
      for (final n in [0, 1, 31, 33, 64]) {
        expect(
            () => x25519.keygen(seed: Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (seed): length must be 32 bytes: $n'),
            reason: 'length $n');
      }
    });

    test('a private key must be 32 bytes', () {
      final pk = x25519.keygen().publicKey;
      for (final n in [0, 1, 31, 33, 64]) {
        final error = throwsWith<ArgumentError>(
            'Invalid argument (privateKey): length must be 32 bytes: $n');
        expect(() => x25519.publicKey(Uint8List(n)), error,
            reason: 'publicKey, length $n');
        expect(() => x25519.sharedSecret(Uint8List(n), pk), error,
            reason: 'sharedSecret, length $n');
      }
    });

    test('a public key must be 32 bytes', () {
      final sk = randomBytes(32);
      for (final n in [0, 1, 31, 33, 64]) {
        expect(
            () => x25519.sharedSecret(sk, Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (publicKey): length must be 32 bytes: $n'),
            reason: 'length $n');
      }
      // the public key is checked first
      expect(
          () => x25519.sharedSecret(Uint8List(31), Uint8List(33)),
          throwsWith<ArgumentError>(
              'Invalid argument (publicKey): length must be 32 bytes: 33'));
    });

    // The ladder reads the copies without bounds checks on the VM, so a
    // copy shorter than the length checked must be refused, not read past
    test('a key that shrinks after its length check is refused', () {
      final a = x25519.keygen(seed: Uint8List(32));
      final b = x25519.keygen(seed: Uint8List(32)..[0] = 1);
      final shortSk = throwsWith<ArgumentError>(
          'Invalid argument (privateKey): length must be 32 bytes: 16');
      expect(() => x25519.publicKey(ShrinkingList(a.privateKey, 16)), shortSk,
          reason: 'publicKey');
      expect(
          () =>
              x25519.sharedSecret(ShrinkingList(a.privateKey, 16), b.publicKey),
          shortSk,
          reason: 'sharedSecret, privateKey');
      expect(
          () =>
              x25519.sharedSecret(a.privateKey, ShrinkingList(b.publicKey, 31)),
          throwsWith<ArgumentError>(
              'Invalid argument (publicKey): length must be 32 bytes: 31'),
          reason: 'sharedSecret, publicKey');
      expect(
          () => $x25519(a.privateKey, ShrinkingList(b.publicKey, 31)),
          throwsWith<ArgumentError>(
              'Invalid argument (u): length must be 32 bytes: 31'),
          reason: r'$x25519');
    });

    test('the raw function checks its lengths', () {
      expect(
          () => $x25519(Uint8List(31), basePoint),
          throwsWith<ArgumentError>(
              'Invalid argument (k): length must be 32 bytes: 31'));
      expect(
          () => $x25519(Uint8List(32), Uint8List(33)),
          throwsWith<ArgumentError>(
              'Invalid argument (u): length must be 32 bytes: 33'));
    });

    test('a point of small order gives an all-zero secret', () {
      // u = 0 and u = 1 have order 1 and 4, and a clamped scalar is a
      // multiple of 8
      final sk = randomBytes(32);
      for (final u in [0, 1]) {
        final pk = Uint8List(32)..[0] = u;
        expect(toHex($x25519(sk, pk)), '0' * 64, reason: 'u = $u');
        expect(
            () => x25519.sharedSecret(sk, pk),
            throwsWith<ArgumentError>(
                'Invalid argument(s) (publicKey): low-order point: '
                'the shared secret is all zero'),
            reason: 'u = $u');
      }
    });
  });
}
