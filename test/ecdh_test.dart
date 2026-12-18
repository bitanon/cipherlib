// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'fixtures/ecdh_p384_vectors.dart';
import 'p384_helpers.dart';
import 'utils.dart';

const ecdh = ECDH.p384();

void main() {
  group('ECDH parameters', () {
    test('name and sizes', () {
      expect(ecdh.name, 'ECDH/P-384');
      expect(ecdh.privateKeySize, 48);
      expect(ecdh.publicKeySize, 97);
      expect(ecdh.sharedSecretSize, 48);
      expect(ecdh.seedSize, 56);
    });

    test('keygen without a seed makes random key pairs', () {
      final a = ecdh.keygen();
      final b = ecdh.keygen();
      expect(a.privateKey, hasLength(48));
      expect(a.publicKey, hasLength(97));
      expect(a.publicKey[0], 4);
      expect(a.privateKey, isNot(equals(b.privateKey)));
      expect(a.publicKey, isNot(equals(b.publicKey)));
      expect(a.publicKey, equals(ecdh.publicKey(a.privateKey)));
    });

    test('no call changes its inputs', () {
      final seed = Uint8List.fromList(List.filled(56, 0xA5));
      final keys = ecdh.keygen(seed: seed);
      final sk = Uint8List.fromList(keys.privateKey);
      final pk = Uint8List.fromList(keys.publicKey);
      ecdh.publicKey(sk);
      ecdh.sharedSecret(sk, pk);
      expect(seed, equals(List.filled(56, 0xA5)));
      expect(sk, equals(keys.privateKey));
      expect(pk, equals(keys.publicKey));
    });

    test('both parties get the same secret', () {
      for (int i = 0; i < 5; i++) {
        final a = ecdh.keygen();
        final b = ecdh.keygen();
        final ab = ecdh.sharedSecret(a.privateKey, b.publicKey);
        final ba = ecdh.sharedSecret(b.privateKey, a.publicKey);
        expect(ab.bytes, hasLength(48));
        expect(ab.isEqual(ba), isTrue, reason: '[round: $i]');
      }
    });

    test('a compressed public key gives the same secret', () {
      final a = ecdh.keygen();
      final b = ecdh.keygen();
      final expected = ecdh.sharedSecret(a.privateKey, b.publicKey).hex();
      final c = compress(b.publicKey);
      expect(ecdh.sharedSecret(a.privateKey, c).hex(), expected);
      // the other parity is -Q, whose multiples have the same x
      c[0] ^= 1;
      expect(ecdh.sharedSecret(a.privateKey, c).hex(), expected);
    });

    test('every list type gives the same result', () {
      final a = ecdh.keygen();
      final pk = ecdh.keygen().publicKey;
      final expected = ecdh.sharedSecret(a.privateKey, pk).hex();
      final seed = randomBytes(56);
      final fromSeed = toHex(ecdh.keygen(seed: seed).publicKey);
      inputTypes(a.privateKey).forEach((type, input) {
        expect(ecdh.sharedSecret(input, pk).hex(), expected,
            reason: 'private key as $type');
        expect(toHex(ecdh.publicKey(input)), toHex(a.publicKey),
            reason: 'public of $type');
      });
      inputTypes(pk).forEach((type, input) {
        expect(ecdh.sharedSecret(a.privateKey, input).hex(), expected,
            reason: 'public key as $type');
      });
      inputTypes(seed).forEach((type, input) {
        expect(toHex(ecdh.keygen(seed: input).publicKey), fromSeed,
            reason: 'seed as $type');
      });
    });

    test('values outside 0..255 are read as their low byte', () {
      final a = ecdh.keygen();
      final pk = ecdh.keygen().publicKey;
      final expected = ecdh.sharedSecret(a.privateKey, pk).hex();
      List<int> widen(List<int> data) => [
            for (int i = 0; i < data.length; i++)
              data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
          ];
      expect(ecdh.sharedSecret(widen(a.privateKey), pk).hex(), expected,
          reason: 'private key');
      expect(ecdh.sharedSecret(a.privateKey, widen(pk)).hex(), expected,
          reason: 'public key');
      expect(
          ecdh
              .sharedSecret(
                  Int8List.fromList(a.privateKey), Int8List.fromList(pk))
              .hex(),
          expected,
          reason: 'Int8List');
      final seed = randomBytes(56);
      expect(ecdh.keygen(seed: widen(seed)).privateKey,
          equals(ecdh.keygen(seed: seed).privateKey),
          reason: 'seed');
    });
  });

  // https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdh_secp384r1_ecpoint_test.json
  group('ECDH known answers: Wycheproof', () {
    test('every case', () {
      final counts = <String, int>{};
      for (final v in ecdhP384WycheproofVectors) {
        final result = v['result']!;
        counts[result] = (counts[result] ?? 0) + 1;
        final sk = fromHex(v['private']!);
        final pk = fromHex(v['public']!);
        final reason = 'tcId ${v['tcId']}: ${v['comment']}';
        if (result == 'invalid') {
          expect(() => ecdh.sharedSecret(sk, pk), throwsArgumentError,
              reason: reason);
        } else {
          expect(ecdh.sharedSecret(sk, pk).hex(), v['shared'], reason: reason);
        }
      }
      expect(counts, {'valid': 771, 'acceptable': 1, 'invalid': 18});
    });
  });

  group('ECDH known answers: pyca/cryptography', () {
    test('key pairs from seeds', () {
      for (final v in p384KeygenReferenceVectors) {
        final keys = ecdh.keygen(seed: fromHex(v['seed']!));
        expect(toHex(keys.privateKey), v['private'], reason: v['seed']);
        expect(toHex(keys.publicKey), v['public'], reason: v['seed']);
        expect(toHex(ecdh.publicKey(keys.privateKey)), v['public'],
            reason: v['seed']);
      }
    });

    test('shared secrets', () {
      for (final v in ecdhP384ReferenceVectors) {
        final sk = fromHex(v['private']!);
        final pk = fromHex(v['public']!);
        expect(ecdh.sharedSecret(sk, pk).hex(), v['shared'],
            reason: v['private']);
      }
    });
  });

  group('ECDH rejection', () {
    test('a seed must be 56 bytes', () {
      for (final n in [0, 1, 48, 55, 57, 64]) {
        expect(
            () => ecdh.keygen(seed: Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (seed): length must be 56 bytes: $n'),
            reason: 'length $n');
      }
    });

    test('a private key must be 48 bytes', () {
      final pk = ecdh.keygen().publicKey;
      for (final n in [0, 1, 47, 49, 56]) {
        final error = throwsWith<ArgumentError>(
            'Invalid argument (privateKey): length must be 48 bytes: $n');
        expect(() => ecdh.publicKey(Uint8List(n)), error,
            reason: 'publicKey, length $n');
        expect(() => ecdh.sharedSecret(Uint8List(n), pk), error,
            reason: 'sharedSecret, length $n');
      }
    });

    test('a private key must be in [1, n - 1]', () {
      final pk = ecdh.keygen().publicKey;
      final nPlus1 = Uint8List.fromList(p384n)..[47] += 1;
      for (final sk in [
        Uint8List(48),
        p384n,
        nPlus1,
        Uint8List.fromList(List.filled(48, 0xFF)),
      ]) {
        final error = throwsWith<ArgumentError>(
            'Invalid argument(s) (privateKey): must be in [1, n - 1]');
        expect(() => ecdh.publicKey(sk), error, reason: toHex(sk));
        expect(() => ecdh.sharedSecret(sk, pk), error, reason: toHex(sk));
      }
      // n - 1 and 1 are the ends of the range
      final nMinus1 = Uint8List.fromList(p384n)..[47] -= 1;
      final one = Uint8List(48)..[47] = 1;
      expect(ecdh.publicKey(nMinus1).sublist(1, 49),
          equals(ecdh.publicKey(one).sublist(1, 49)));
    });

    test('a public key must be 49 or 97 bytes', () {
      final sk = ecdh.keygen().privateKey;
      for (final n in [0, 1, 48, 50, 96, 98]) {
        final pk = Uint8List(n);
        if (n > 0) pk[0] = 4;
        expect(
            () => ecdh.sharedSecret(sk, pk),
            throwsWith<ArgumentError>('Invalid argument (publicKey): '
                'length must be one of [49, 97] bytes: $n'),
            reason: 'length $n');
      }
      // the public key is checked first
      expect(
          () => ecdh.sharedSecret(Uint8List(47), Uint8List(33)),
          throwsWith<ArgumentError>('Invalid argument (publicKey): '
              'length must be one of [49, 97] bytes: 33'));
    });

    test('a public key starts with 04, or 02 or 03 when compressed', () {
      final keys = ecdh.keygen();
      final full = keys.publicKey;
      final short = compress(full);
      final error = throwsWith<ArgumentError>('Invalid argument(s) '
          '(publicKey): not an uncompressed or compressed SEC 1 point');
      for (final tag in [0, 1, 2, 3, 5, 6, 7, 0x84]) {
        final pk = Uint8List.fromList(full)..[0] = tag;
        expect(() => ecdh.sharedSecret(keys.privateKey, pk), error,
            reason: 'uncompressed, $tag');
      }
      for (final tag in [0, 1, 4, 5, 6, 7, 0x82]) {
        final pk = Uint8List.fromList(short)..[0] = tag;
        expect(() => ecdh.sharedSecret(keys.privateKey, pk), error,
            reason: 'compressed, $tag');
      }
    });

    test('a public key is a point on the curve', () {
      final keys = ecdh.keygen();
      final full = keys.publicKey;
      final error = throwsWith<ArgumentError>(
          'Invalid argument(s) (publicKey): not a point on the curve');
      // x or y of p or more
      final xp = Uint8List.fromList(full)..setRange(1, 49, p384p);
      final yp = Uint8List.fromList(full)..setRange(49, 97, p384p);
      final cp = Uint8List.fromList([2, ...p384p]);
      final ff = Uint8List.fromList(full)..fillRange(49, 97, 0xFF);
      // y + 1: off the curve
      final y1 = Uint8List.fromList(full);
      for (int i = 96; i > 48 && ++y1[i] == 0; i--) {}
      for (final pk in [xp, yp, cp, ff, y1]) {
        expect(() => ecdh.sharedSecret(keys.privateKey, pk), error,
            reason: toHex(pk));
      }
    });
  });
}
