// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/ec.dart' show $schnorrSign;
import 'package:test/test.dart';

import 'ec_curves.dart' show big, bytes, curves;
import 'fixtures/schnorr_vectors.dart';
import 'utils.dart';

void main() {
  const schnorr = Schnorr();
  const det = Schnorr(deterministic: true);
  const ecdsa = ECDSA.secp256k1();
  final curve = curves.firstWhere((c) => c.name == 'secp256k1');
  final p = big(curve.p), n = big(curve.n);

  group('Schnorr parameters', () {
    test('name and sizes', () {
      for (final e in [schnorr, det]) {
        expect(e.name, 'Schnorr/secp256k1/SHA-256');
        expect(e.privateKeySize, 32);
        expect(e.publicKeySize, 32);
        expect(e.signatureSize, 64);
        expect(e.seedSize, 40);
      }
      expect(schnorr.deterministic, isFalse);
      expect(det.deterministic, isTrue);
      expect(schnorr, isA<SignatureBase>());
    });

    test('keygen makes the key pairs of ECDSA, with the x of the point', () {
      final a = schnorr.keygen();
      final b = schnorr.keygen();
      expect(a.privateKey, hasLength(32));
      expect(a.publicKey, hasLength(32));
      expect(a.privateKey, isNot(equals(b.privateKey)));
      expect(a.publicKey, equals(schnorr.publicKey(a.privateKey)));
      final seed = randomBytes(40);
      final x = schnorr.keygen(seed: seed);
      final y = ecdsa.keygen(seed: seed);
      expect(x.privateKey, equals(y.privateKey));
      expect(x.publicKey, equals(y.publicKey.sublist(1, 33)));
      expect(schnorr.publicKey(y.privateKey), equals(x.publicKey));
    });

    test('signs and verifies messages of any length', () {
      final keys = schnorr.keygen();
      for (final e in [schnorr, det]) {
        for (final len in [0, 1, 31, 32, 33, 64, 200, 1000]) {
          final message = randomBytes(len);
          final sig = e.sign(keys.privateKey, message);
          expect(sig, hasLength(64));
          expect(e.verify(keys.publicKey, message, sig), isTrue,
              reason: '$len bytes');
        }
      }
    });

    test('a key whose point has an odd y signs as its negative', () {
      // d and n - d have one public key, and each verifies the other's
      // signatures
      for (int i = 0; i < 6; i++) {
        final keys = schnorr.keygen();
        final other = bytes(n - big(keys.privateKey), 32);
        expect(schnorr.publicKey(other), equals(keys.publicKey));
        final message = randomBytes(32);
        expect(det.sign(other, message),
            equals(det.sign(keys.privateKey, message)));
      }
      // both parities of y come up
      final odd = <int>{};
      for (int i = 0; i < 40; i++) {
        odd.add(ecdsa.keygen().publicKey[64] & 1);
      }
      expect(odd, {0, 1});
    });

    test('a hedged nonce differs each time, a deterministic one never', () {
      final keys = schnorr.keygen();
      final message = randomBytes(32);
      final a = schnorr.sign(keys.privateKey, message);
      final b = schnorr.sign(keys.privateKey, message);
      expect(a, isNot(equals(b)));
      // both differ in the x of the nonce point
      expect(a.sublist(0, 32), isNot(equals(b.sublist(0, 32))));
      final d = det.sign(keys.privateKey, message);
      expect(det.sign(keys.privateKey, message), equals(d));
      expect(d, isNot(equals(a)));
      expect($schnorrSign(keys.privateKey, message, Uint8List(32)), equals(d));
    });

    test('a change anywhere fails', () {
      final keys = schnorr.keygen();
      final other = schnorr.keygen();
      final message = randomBytes(40);
      final sig = schnorr.sign(keys.privateKey, message);
      expect(schnorr.verify(other.publicKey, message, sig), isFalse);
      for (int i = 0; i < 64; i += 3) {
        final bad = Uint8List.fromList(sig)..[i] ^= 1 << (i % 8);
        expect(schnorr.verify(keys.publicKey, message, bad), isFalse,
            reason: 'signature byte $i');
      }
      for (int i = 0; i < message.length; i += 7) {
        final bad = Uint8List.fromList(message)..[i] ^= 0x80;
        expect(schnorr.verify(keys.publicKey, bad, sig), isFalse,
            reason: 'message byte $i');
      }
      expect(schnorr.verify(keys.publicKey, [...message, 0], sig), isFalse);
      expect(
          schnorr.verify(
              keys.publicKey, message.sublist(0, message.length - 1), sig),
          isFalse);
    });

    test('no call changes its inputs', () {
      final seed = Uint8List.fromList(List.filled(40, 0x5A));
      final keys = schnorr.keygen(seed: seed);
      final sk = Uint8List.fromList(keys.privateKey);
      final pk = Uint8List.fromList(keys.publicKey);
      final message = Uint8List.fromList(List.filled(33, 7));
      final sig = schnorr.sign(sk, message);
      final copy = Uint8List.fromList(sig);
      expect(schnorr.verify(pk, message, sig), isTrue);
      schnorr.publicKey(sk);
      expect(sig, equals(copy));
      expect(seed, equals(List.filled(40, 0x5A)));
      expect(sk, equals(keys.privateKey));
      expect(pk, equals(keys.publicKey));
      expect(message, equals(List.filled(33, 7)));
    });

    test('every list type gives the same result', () {
      final keys = schnorr.keygen();
      final message = randomBytes(50);
      final sig = det.sign(keys.privateKey, message);
      inputTypes(keys.privateKey).forEach((type, input) {
        expect(det.sign(input, message), equals(sig),
            reason: 'private key as $type');
        expect(schnorr.publicKey(input), equals(keys.publicKey),
            reason: 'private key as $type');
      });
      inputTypes(message).forEach((type, input) {
        expect(det.sign(keys.privateKey, input), equals(sig),
            reason: 'message as $type');
        expect(det.verify(keys.publicKey, input, sig), isTrue,
            reason: 'message as $type');
      });
      inputTypes(keys.publicKey).forEach((type, input) {
        expect(det.verify(input, message, sig), isTrue,
            reason: 'public key as $type');
      });
      inputTypes(sig).forEach((type, input) {
        expect(det.verify(keys.publicKey, message, input), isTrue,
            reason: 'signature as $type');
      });
    });

    test('values outside 0..255 are read as their low byte', () {
      final keys = schnorr.keygen();
      final message = randomBytes(50);
      List<int> widen(List<int> data) => [
            for (int i = 0; i < data.length; i++)
              data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
          ];
      final sig = det.sign(keys.privateKey, message);
      expect(det.sign(widen(keys.privateKey), message), equals(sig));
      expect(det.verify(widen(keys.publicKey), message, sig), isTrue);
      expect(det.verify(keys.publicKey, message, widen(sig)), isTrue);
    });
  });

  // https://github.com/bitcoin/bips/blob/79c931ea252c154f3afee2e2ca2c174f329e97cc/bip-0340/test-vectors.csv
  group('Schnorr known answers: BIP 340', () {
    test('signing, with the auxiliary bytes of each vector', () {
      int signed = 0;
      for (final v in schnorrBip340Vectors) {
        if (v['private']!.isEmpty) continue;
        final sk = fromHex(v['private']!);
        final message = fromHex(v['message']!);
        final reason = 'vector ${v['index']}';
        expect(toHex(schnorr.publicKey(sk)), v['public'], reason: reason);
        expect(toHex($schnorrSign(sk, message, fromHex(v['aux']!))),
            v['signature'],
            reason: reason);
        if (v['aux'] == '00' * 32) {
          expect(toHex(det.sign(sk, message)), v['signature'], reason: reason);
        } else {
          expect(toHex(det.sign(sk, message)), isNot(v['signature']),
              reason: reason);
        }
        signed++;
      }
      expect(signed, 8);
    });

    test('verifying, every vector', () {
      expect(schnorrBip340Vectors, hasLength(19));
      int valid = 0, invalid = 0, keys = 0;
      for (final v in schnorrBip340Vectors) {
        final pk = fromHex(v['public']!);
        final message = fromHex(v['message']!);
        final sig = fromHex(v['signature']!);
        final reason = 'vector ${v['index']}: ${v['comment']}';
        if (v['comment']!.contains('public key')) {
          // a public key that is not the x of a point throws
          expect(
              () => schnorr.verify(pk, message, sig),
              throwsWith<ArgumentError>(
                  'Invalid argument(s) (publicKey): not a point on the curve'),
              reason: reason);
          expect(v['result'], 'FALSE', reason: reason);
          keys++;
          continue;
        }
        final ok = schnorr.verify(pk, message, sig);
        expect(ok, v['result'] == 'TRUE', reason: reason);
        ok ? valid++ : invalid++;
      }
      expect([valid, invalid, keys], [9, 8, 2]);
    });
  });

  // https://github.com/bitcoin/bips/blob/79c931ea252c154f3afee2e2ca2c174f329e97cc/bip-0340/reference.py
  group('Schnorr known answers: the reference implementation', () {
    test('signatures', () {
      expect(schnorrReferenceVectors, hasLength(16));
      int zeros = 0;
      for (final v in schnorrReferenceVectors) {
        final sk = fromHex(v['private']!);
        final pk = fromHex(v['public']!);
        final message = fromHex(v['message']!);
        final reason = v['private'];
        expect(toHex(schnorr.publicKey(sk)), v['public'], reason: reason);
        expect(toHex($schnorrSign(sk, message, fromHex(v['aux']!))),
            v['signature'],
            reason: reason);
        expect(schnorr.verify(pk, message, fromHex(v['signature']!)), isTrue,
            reason: reason);
        if (v['aux'] == '00' * 32) {
          expect(toHex(det.sign(sk, message)), v['signature'], reason: reason);
          zeros++;
        }
        final hedged = schnorr.sign(sk, message);
        expect(toHex(hedged), isNot(v['signature']), reason: reason);
        expect(schnorr.verify(pk, message, hedged), isTrue, reason: reason);
      }
      expect(zeros, 4);
    });
  });

  group('Schnorr rejection', () {
    test('a seed must be 40 bytes', () {
      for (final len in [0, 32, 39, 41]) {
        expect(
            () => schnorr.keygen(seed: Uint8List(len)),
            throwsWith<ArgumentError>('Invalid argument (seed): '
                'length must be 40 bytes: $len'),
            reason: 'length $len');
      }
    });

    test('a private key must be 32 bytes in [1, n - 1]', () {
      for (final len in [0, 31, 33, 64]) {
        final error = throwsWith<ArgumentError>(
            'Invalid argument (privateKey): length must be 32 bytes: $len');
        expect(() => schnorr.sign(Uint8List(len), [1]), error,
            reason: 'sign, length $len');
        expect(() => schnorr.publicKey(Uint8List(len)), error,
            reason: 'publicKey, length $len');
      }
      for (final sk in [Uint8List(32), curve.n]) {
        final error = throwsWith<ArgumentError>(
            'Invalid argument(s) (privateKey): must be in [1, n - 1]');
        expect(() => schnorr.sign(sk, [1]), error, reason: toHex(sk));
        expect(() => schnorr.publicKey(sk), error, reason: toHex(sk));
      }
    });

    test('a public key must be the 32-byte x of a point', () {
      final keys = schnorr.keygen();
      final sig = schnorr.sign(keys.privateKey, [1]);
      for (final len in [0, 31, 33, 65]) {
        expect(
            () => schnorr.verify(Uint8List(len), [1], sig),
            throwsWith<ArgumentError>('Invalid argument (publicKey): '
                'length must be 32 bytes: $len'),
            reason: 'length $len');
      }
      final error = throwsWith<ArgumentError>(
          'Invalid argument(s) (publicKey): not a point on the curve');
      // p, p + 1 and 2^256 - 1 are not below p; 0 is below p, and 0^3 + 7
      // has no square root
      for (final x in [
        p,
        p + BigInt.one,
        (BigInt.one << 256) - BigInt.one,
        BigInt.zero,
      ]) {
        expect(() => schnorr.verify(bytes(x, 32), [1], sig), error,
            reason: '$x');
      }
      // even with a signature that is not valid
      expect(() => schnorr.verify(bytes(p, 32), [1], []), error);
    });

    test('a signature of another length is false', () {
      final keys = schnorr.keygen();
      final sig = schnorr.sign(keys.privateKey, [1]);
      for (final len in [0, 1, 32, 63, 65, 128]) {
        final bad = Uint8List(len)..setRange(0, len < 64 ? len : 64, sig);
        expect(schnorr.verify(keys.publicKey, [1], bad), isFalse,
            reason: 'length $len');
      }
    });

    test('an r of p or more, or an s of n or more, is false', () {
      final keys = schnorr.keygen();
      final sig = schnorr.sign(keys.privateKey, [1]);
      final r = sig.sublist(0, 32), s = sig.sublist(32);
      for (final bad in [
        [...curve.p, ...s],
        [...bytes(p + BigInt.one, 32), ...s],
        [...r, ...curve.n],
        // s + n: the same mod n, but out of range, when it fits
        if (big(s) + n < (BigInt.one << 256)) [...r, ...bytes(big(s) + n, 32)],
        [...r, ...List.filled(32, 0xFF)],
      ]) {
        expect(schnorr.verify(keys.publicKey, [1], bad), isFalse,
            reason: toHex(bad));
      }
    });

    test('an s of 0 with a sum at infinity is false', () {
      // With s = 0 and e = 0 the sum would be the point at infinity; e is a
      // hash, so only s is set here: R = -e P is a point, whose x is not r
      final keys = schnorr.keygen();
      final sig = [...keys.publicKey, ...Uint8List(32)];
      expect(schnorr.verify(keys.publicKey, [1], sig), isFalse);
    });
  });
}
