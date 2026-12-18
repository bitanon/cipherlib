// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha384;
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'fixtures/ecdh_p384_vectors.dart';
import 'fixtures/ecdsa_p384_vectors.dart';
import 'p384_helpers.dart';
import 'utils.dart';

const ecdsa = ECDSA.p384();
const ecdsaDer = ECDSA.p384(der: true);
const det = ECDSA.p384(deterministic: true);
const detDer = ECDSA.p384(der: true, deterministic: true);
const forms = {
  'raw': ecdsa,
  'der': ecdsaDer,
  'deterministic raw': det,
  'deterministic der': detDer,
};

BigInt big(List<int> b) => BigInt.parse('0${toHex(b)}', radix: 16);

Uint8List bytes(BigInt v, int size) =>
    fromHex(v.toRadixString(16).padLeft(2 * size, '0'));

void main() {
  group('ECDSA parameters', () {
    test('name and sizes', () {
      forms.forEach((form, e) {
        expect(e.name, 'ECDSA/P-384/SHA-384', reason: form);
        expect(e.privateKeySize, 48, reason: form);
        expect(e.publicKeySize, 97, reason: form);
        expect(e.seedSize, 56, reason: form);
        expect(e.signatureSize, e.der ? 104 : 96, reason: form);
      });
      expect(ecdsa.der, isFalse);
      expect(ecdsa.deterministic, isFalse);
      expect(detDer.der, isTrue);
      expect(detDer.deterministic, isTrue);
    });

    test('keygen makes the key pairs of ECDH', () {
      final a = ecdsa.keygen();
      final b = ecdsa.keygen();
      expect(a.privateKey, hasLength(48));
      expect(a.publicKey, hasLength(97));
      expect(a.privateKey, isNot(equals(b.privateKey)));
      expect(a.publicKey, equals(const ECDH.p384().publicKey(a.privateKey)));
      final seed = randomBytes(56);
      final c = ecdsa.keygen(seed: seed);
      final d = const ECDH.p384().keygen(seed: seed);
      expect(c.privateKey, equals(d.privateKey));
      expect(c.publicKey, equals(d.publicKey));
    });

    test('publicKey gives the public key of keygen', () {
      forms.forEach((form, e) {
        final keys = e.keygen();
        expect(e.publicKey(keys.privateKey), equals(keys.publicKey),
            reason: form);
      });
      final keys = ecdsa.keygen();
      final sk = Uint8List.fromList(keys.privateKey);
      inputTypes(sk).forEach((type, input) {
        expect(ecdsa.publicKey(input), equals(keys.publicKey), reason: type);
      });
      expect(sk, equals(keys.privateKey), reason: 'the input is unchanged');
    });

    test('every form signs and verifies', () {
      final keys = ecdsa.keygen();
      forms.forEach((form, e) {
        for (final n in [0, 1, 47, 48, 128, 1000]) {
          final message = randomBytes(n);
          final sig = e.sign(keys.privateKey, message);
          expect(sig.length, e.der ? lessThanOrEqualTo(104) : 96,
              reason: '$form, $n bytes');
          expect(e.verify(keys.publicKey, message, sig), isTrue,
              reason: '$form, $n bytes');
        }
      });
    });

    test('a hedged nonce differs each time, a deterministic one never', () {
      final keys = ecdsa.keygen();
      final message = randomBytes(32);
      final a = ecdsa.sign(keys.privateKey, message);
      final b = ecdsa.sign(keys.privateKey, message);
      expect(a, isNot(equals(b)));
      // both differ in r, made from k
      expect(a.sublist(0, 48), isNot(equals(b.sublist(0, 48))));
      final c = det.sign(keys.privateKey, message);
      expect(det.sign(keys.privateKey, message), equals(c));
      expect(c, isNot(equals(a)));
    });

    test('a signature verifies only in its own form', () {
      final keys = ecdsa.keygen();
      final message = randomBytes(32);
      final raw = det.sign(keys.privateKey, message);
      final der = detDer.sign(keys.privateKey, message);
      expect(detDer.verify(keys.publicKey, message, raw), isFalse);
      expect(det.verify(keys.publicKey, message, der), isFalse);
    });

    test('verify takes a compressed public key', () {
      final keys = ecdsa.keygen();
      final message = randomBytes(32);
      final sig = ecdsa.sign(keys.privateKey, message);
      final c = compress(keys.publicKey);
      expect(ecdsa.verify(c, message, sig), isTrue);
      // the other parity is -Q, another key
      c[0] ^= 1;
      expect(ecdsa.verify(c, message, sig), isFalse);
    });

    test('a change anywhere fails', () {
      final keys = ecdsa.keygen();
      final other = ecdsa.keygen();
      final message = randomBytes(40);
      forms.forEach((form, e) {
        final sig = e.sign(keys.privateKey, message);
        expect(e.verify(other.publicKey, message, sig), isFalse,
            reason: '$form, another key');
        for (int i = 0; i < sig.length; i += 7) {
          final bad = Uint8List.fromList(sig)..[i] ^= 1 << (i % 8);
          expect(e.verify(keys.publicKey, message, bad), isFalse,
              reason: '$form, signature byte $i');
        }
        for (int i = 0; i < message.length; i += 9) {
          final bad = Uint8List.fromList(message)..[i] ^= 0x80;
          expect(e.verify(keys.publicKey, bad, sig), isFalse,
              reason: '$form, message byte $i');
        }
        expect(e.verify(keys.publicKey, [...message, 0], sig), isFalse,
            reason: '$form, a longer message');
      });
    });

    test('no call changes its inputs', () {
      final seed = Uint8List.fromList(List.filled(56, 0x5A));
      final keys = ecdsa.keygen(seed: seed);
      final sk = Uint8List.fromList(keys.privateKey);
      final pk = Uint8List.fromList(keys.publicKey);
      final message = Uint8List.fromList(List.filled(33, 7));
      forms.forEach((form, e) {
        final sig = e.sign(sk, message);
        final copy = Uint8List.fromList(sig);
        e.verify(pk, message, sig);
        expect(sig, equals(copy), reason: form);
      });
      expect(seed, equals(List.filled(56, 0x5A)));
      expect(sk, equals(keys.privateKey));
      expect(pk, equals(keys.publicKey));
      expect(message, equals(List.filled(33, 7)));
    });

    test('every list type gives the same result', () {
      final keys = ecdsa.keygen();
      final message = randomBytes(50);
      for (final e in [det, detDer]) {
        final sig = e.sign(keys.privateKey, message);
        inputTypes(keys.privateKey).forEach((type, input) {
          expect(e.sign(input, message), equals(sig),
              reason: 'private key as $type');
        });
        inputTypes(message).forEach((type, input) {
          expect(e.sign(keys.privateKey, input), equals(sig),
              reason: 'message as $type');
          expect(e.verify(keys.publicKey, input, sig), isTrue,
              reason: 'message as $type');
        });
        inputTypes(keys.publicKey).forEach((type, input) {
          expect(e.verify(input, message, sig), isTrue,
              reason: 'public key as $type');
        });
        inputTypes(sig).forEach((type, input) {
          expect(e.verify(keys.publicKey, message, input), isTrue,
              reason: 'signature as $type');
        });
      }
    });

    test('values outside 0..255 are read as their low byte', () {
      final keys = ecdsa.keygen();
      final message = randomBytes(50);
      List<int> widen(List<int> data) => [
            for (int i = 0; i < data.length; i++)
              data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
          ];
      for (final e in [det, detDer]) {
        final sig = e.sign(keys.privateKey, message);
        expect(e.sign(widen(keys.privateKey), message), equals(sig),
            reason: 'private key');
        expect(e.verify(widen(keys.publicKey), message, sig), isTrue,
            reason: 'public key');
        expect(e.verify(keys.publicKey, message, widen(sig)), isTrue,
            reason: 'signature');
      }
    });
  });

  // https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.6
  group('ECDSA known answers: RFC 6979', () {
    test('P-384 with SHA-384', () {
      for (final v in ecdsaP384Rfc6979Vectors) {
        final sk = fromHex(v['private']!);
        final pk = fromHex(v['public']!);
        final message = v['message']!.codeUnits;
        expect(toHex(ecdsa.keygen(seed: Uint8List(56)).publicKey),
            isNot(v['public']));
        expect(toHex(const ECDH.p384().publicKey(sk)), v['public']);
        expect(toHex(det.sign(sk, message)), v['signature'],
            reason: v['message']);
        expect(det.verify(pk, message, fromHex(v['signature']!)), isTrue,
            reason: v['message']);
        final hedged = ecdsa.sign(sk, message);
        expect(toHex(hedged), isNot(v['signature']), reason: v['message']);
        expect(ecdsa.verify(pk, message, hedged), isTrue, reason: v['message']);
      }
    });
  });

  // https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdsa_secp384r1_sha384_test.json
  // https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json
  group('ECDSA known answers: Wycheproof', () {
    void check(ECDSA e, List<Map<String, String>> vectors, int valid) {
      int passed = 0;
      for (final v in vectors) {
        final ok = e.verify(fromHex(v['public']!), fromHex(v['message']!),
            fromHex(v['signature']!));
        expect(ok, v['result'] == 'valid',
            reason: 'tcId ${v['tcId']}: ${v['comment']} (${v['flags']})');
        if (ok) passed++;
      }
      expect(passed, valid);
    }

    test('DER, every case', () {
      check(ecdsaDer, ecdsaP384WycheproofVectors, 194);
      expect(ecdsaP384WycheproofVectors, hasLength(504));
    });

    test('r then s, every case', () {
      check(ecdsa, ecdsaP384P1363WycheproofVectors, 193);
      expect(ecdsaP384P1363WycheproofVectors, hasLength(280));
    });
  });

  group('ECDSA known answers: pyca/cryptography', () {
    test('deterministic signatures', () {
      for (final v in ecdsaP384ReferenceVectors) {
        final sk = fromHex(v['private']!);
        final pk = fromHex(v['public']!);
        final message = fromHex(v['message']!);
        expect(toHex(det.sign(sk, message)), v['signature'],
            reason: v['private']);
        expect(toHex(detDer.sign(sk, message)), v['der'], reason: v['private']);
        expect(det.verify(pk, message, fromHex(v['signature']!)), isTrue);
        expect(detDer.verify(pk, message, fromHex(v['der']!)), isTrue);
      }
    });

    test('key pairs from seeds', () {
      for (final v in p384KeygenReferenceVectors) {
        final keys = ecdsa.keygen(seed: fromHex(v['seed']!));
        expect(toHex(keys.privateKey), v['private'], reason: v['seed']);
        expect(toHex(keys.publicKey), v['public'], reason: v['seed']);
        expect(toHex(ecdsa.publicKey(fromHex(v['private']!))), v['public'],
            reason: v['private']);
      }
    });
  });

  group('ECDSA rejection', () {
    test('a seed must be 56 bytes', () {
      for (final n in [0, 48, 55, 57]) {
        expect(
            () => ecdsa.keygen(seed: Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (seed): length must be 56 bytes: $n'),
            reason: 'length $n');
      }
    });

    test('a private key must be 48 bytes in [1, n - 1]', () {
      for (final n in [0, 47, 49, 97]) {
        expect(
            () => ecdsa.sign(Uint8List(n), [1, 2, 3]),
            throwsWith<ArgumentError>(
                'Invalid argument (privateKey): length must be 48 bytes: $n'),
            reason: 'length $n');
      }
      for (final sk in [Uint8List(48), p384n]) {
        expect(
            () => ecdsa.sign(sk, [1, 2, 3]),
            throwsWith<ArgumentError>(
                'Invalid argument(s) (privateKey): must be in [1, n - 1]'),
            reason: toHex(sk));
        expect(
            () => ecdsa.publicKey(sk),
            throwsWith<ArgumentError>(
                'Invalid argument(s) (privateKey): must be in [1, n - 1]'),
            reason: toHex(sk));
      }
      expect(
          () => ecdsa.publicKey(Uint8List(47)),
          throwsWith<ArgumentError>(
              'Invalid argument (privateKey): length must be 48 bytes: 47'));
    });

    test('verify throws for a malformed public key', () {
      final keys = ecdsa.keygen();
      final sig = ecdsa.sign(keys.privateKey, [1]);
      final offCurve = Uint8List.fromList(keys.publicKey)
        ..setRange(49, 97, p384p);
      expect(
          () => ecdsa.verify(Uint8List(96), [1], sig),
          throwsWith<ArgumentError>('Invalid argument (publicKey): '
              'length must be one of [49, 97] bytes: 96'));
      expect(
          () => ecdsa.verify(Uint8List(97), [1], sig),
          throwsWith<ArgumentError>('Invalid argument(s) (publicKey): '
              'not an uncompressed or compressed SEC 1 point'));
      expect(
          () => ecdsa.verify(offCurve, [1], sig),
          throwsWith<ArgumentError>(
              'Invalid argument(s) (publicKey): not a point on the curve'));
      // even with a signature that is not valid
      expect(() => ecdsa.verify(offCurve, [1], []), throwsArgumentError);
    });

    test('a signature of another length is false', () {
      final keys = ecdsa.keygen();
      final sig = ecdsa.sign(keys.privateKey, [1]);
      for (final n in [0, 1, 48, 95, 97, 104, 192]) {
        final bad = Uint8List(n)..setRange(0, n < 96 ? n : 96, sig);
        expect(ecdsa.verify(keys.publicKey, [1], bad), isFalse,
            reason: 'length $n');
      }
    });

    test('r or s out of [1, n - 1] is false', () {
      final keys = ecdsa.keygen();
      final sig = ecdsa.sign(keys.privateKey, [1]);
      final r = sig.sublist(0, 48), s = sig.sublist(48);
      final zero = Uint8List(48);
      final nr = bytes(big(p384n) + big(r), 49);
      for (final bad in [
        [...zero, ...s],
        [...r, ...zero],
        [...p384n, ...s],
        [...r, ...p384n],
        // r + n, s + n: the same mod n, but out of range
        [...nr.sublist(1), ...s],
      ]) {
        expect(ecdsa.verify(keys.publicKey, [1], bad), isFalse,
            reason: toHex(bad));
      }
    });

    test('DER that is not strict is false', () {
      final keys = ecdsa.keygen();
      final der = detDer.sign(keys.privateKey, [1]);
      expect(detDer.verify(keys.publicKey, [1], der), isTrue);
      final n = der.length;
      final lr = der[3];
      final cases = {
        'a long length form': [0x30, 0x81, n - 2, ...der.sublist(2)],
        'a byte after the end': [0x30, n - 1, ...der.sublist(2), 0],
        'a cut end': [0x30, n - 3, ...der.sublist(2, n - 1)],
        'not a SEQUENCE': [0x31, ...der.sublist(1)],
        'r not an INTEGER': [...der.sublist(0, 2), 3, ...der.sublist(3)],
        's not an INTEGER': [
          ...der.sublist(0, 4 + lr),
          3,
          ...der.sublist(5 + lr),
        ],
        'r of length 0': [0x30, n - 2 - lr, 2, 0, ...der.sublist(4 + lr)],
        'r with a zero in front': [
          0x30,
          n - 1,
          2,
          lr + 1,
          0,
          ...der.sublist(4),
        ],
        'r negative': [
          ...der.sublist(0, 4),
          der[4] | 0x80,
          ...der.sublist(5),
        ],
      };
      cases.forEach((name, bad) {
        expect(detDer.verify(keys.publicKey, [1], bad), isFalse, reason: name);
      });
    });

    test('a sum at infinity is false', () {
      // With d = -z / r mod n, u1 G + u2 Q = (z + r d) / s G is the point
      // at infinity, for any s.
      final n = big(p384n);
      final message = 'infinity'.codeUnits;
      final z = big(sha384.convert(message).bytes);
      final r = BigInt.from(12345), s = BigInt.from(777);
      final d = (-z * r.modInverse(n)) % n;
      final pk = const ECDH.p384().publicKey(bytes(d, 48));
      final sig = [...bytes(r, 48), ...bytes(s, 48)];
      expect(ecdsa.verify(pk, message, sig), isFalse);
    });

    test('the seeds at the edge of the reduction', () {
      // c = n - 1 and c = 0 both give d = 1, c = n gives d = 2
      final one = Uint8List(48)..[47] = 1;
      final two = Uint8List(48)..[47] = 2;
      final nm1 = bytes(big(p384n) - BigInt.one, 56);
      expect(ecdsa.keygen(seed: nm1).privateKey, equals(one));
      expect(ecdsa.keygen(seed: Uint8List(56)).privateKey, equals(one));
      expect(ecdsa.keygen(seed: bytes(big(p384n), 56)).privateKey, equals(two));
      for (final v in p384KeygenReferenceVectors.take(6)) {
        expect(toHex(ecdsa.keygen(seed: fromHex(v['seed']!)).privateKey),
            v['private']);
      }
    });
  });
}
