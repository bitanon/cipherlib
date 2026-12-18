// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show Shake256;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/hybrid.dart' show $xwingEncapsDerand;
import 'package:test/test.dart';

import 'fixtures/xwing_vectors.dart';
import 'utils.dart';

const xwing = XWing();

void main() {
  group('X-Wing parameters', () {
    test('name and sizes', () {
      expect(xwing.name, 'X-Wing');
      expect(xwing.encapsulationKeySize, 1216);
      expect(xwing.decapsulationKeySize, 32);
      expect(xwing.cipherTextSize, 1120);
      expect(xwing.sharedSecretSize, 32);
      expect(xwing.seedSize, 32);
    });

    test('keygen without a seed makes random key pairs', () {
      final a = xwing.keygen();
      final b = xwing.keygen();
      expect(a.encapsulationKey, hasLength(1216));
      expect(a.decapsulationKey, hasLength(32));
      expect(a.encapsulationKey, isNot(equals(b.encapsulationKey)));
      expect(a.decapsulationKey, isNot(equals(b.decapsulationKey)));
      expect(xwing.keygen(seed: a.decapsulationKey).encapsulationKey,
          equals(a.encapsulationKey));
    });

    test('keygen keeps a copy of the seed as the decapsulation key', () {
      final seed = List<int>.generate(32, (i) => i * 7 + 1);
      final keys = xwing.keygen(seed: seed);
      expect(keys.decapsulationKey, equals(seed));
      seed[0] ^= 0xFF;
      expect(keys.decapsulationKey[0], 1);
    });

    // expandDecapsulationKey, section 5.2: SHAKE256(seed, 96) is the
    // ML-KEM-768 seed d || z, then the X25519 private key
    test('the encapsulation key is ML-KEM-768 then X25519', () {
      final seed = randomBytes(32);
      final x = const Shake256(96).convert(seed).bytes;
      final ek = xwing.keygen(seed: seed).encapsulationKey;
      expect(
          ek.sublist(0, 1184),
          equals(
              MLKEM.kem768().keygen(seed: x.sublist(0, 64)).encapsulationKey));
      expect(ek.sublist(1184), equals(const X25519().publicKey(x.sublist(64))));
    });

    test('no call changes its inputs', () {
      final keys = xwing.keygen();
      final seed = Uint8List.fromList(keys.decapsulationKey);
      final ek = Uint8List.fromList(keys.encapsulationKey);
      final eseed = randomBytes(64);
      final eseedCopy = Uint8List.fromList(eseed);
      xwing.keygen(seed: seed);
      final enc = xwing.encaps(ek);
      $xwingEncapsDerand(ek, eseed);
      final ct = Uint8List.fromList(enc.cipherText);
      xwing.decaps(seed, ct);
      expect(seed, equals(keys.decapsulationKey));
      expect(ek, equals(keys.encapsulationKey));
      expect(eseed, equals(eseedCopy));
      expect(ct, equals(enc.cipherText));
    });

    test('both parties get the same secret', () {
      for (int i = 0; i < 10; i++) {
        final keys = xwing.keygen();
        final enc = xwing.encaps(keys.encapsulationKey);
        final ss = xwing.decaps(keys.decapsulationKey, enc.cipherText);
        expect(enc.cipherText, hasLength(1120));
        expect(ss.bytes, hasLength(32));
        expect(ss.isEqual(enc.sharedSecret), isTrue, reason: '[round: $i]');
      }
    });

    test('every list type gives the same result', () {
      final keys = xwing.keygen();
      final eseed = randomBytes(64);
      final enc = $xwingEncapsDerand(keys.encapsulationKey, eseed);
      final expected = enc.sharedSecret.hex();
      final ct = toHex(enc.cipherText);
      inputTypes(keys.decapsulationKey).forEach((type, input) {
        expect(toHex(xwing.keygen(seed: input).encapsulationKey),
            toHex(keys.encapsulationKey),
            reason: 'seed as $type');
        expect(xwing.decaps(input, enc.cipherText).hex(), expected,
            reason: 'decapsulation key as $type');
      });
      inputTypes(enc.cipherText).forEach((type, input) {
        expect(xwing.decaps(keys.decapsulationKey, input).hex(), expected,
            reason: 'cipher text as $type');
      });
      inputTypes(keys.encapsulationKey).forEach((type, input) {
        final e = $xwingEncapsDerand(input, eseed);
        expect(toHex(e.cipherText), ct, reason: 'encapsulation key as $type');
        expect(e.sharedSecret.hex(), expected,
            reason: 'encapsulation key as $type');
      });
      inputTypes(eseed).forEach((type, input) {
        expect($xwingEncapsDerand(keys.encapsulationKey, input).cipherText,
            equals(enc.cipherText),
            reason: 'eseed as $type');
      });
    });

    test('values outside 0..255 are read as their low byte', () {
      final keys = xwing.keygen();
      final eseed = randomBytes(64);
      final enc = $xwingEncapsDerand(keys.encapsulationKey, eseed);
      final expected = enc.sharedSecret.hex();
      List<int> widen(List<int> data) => [
            for (int i = 0; i < data.length; i++)
              data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
          ];
      expect(xwing.keygen(seed: widen(keys.decapsulationKey)).decapsulationKey,
          equals(keys.decapsulationKey),
          reason: 'seed');
      expect(xwing.decaps(widen(keys.decapsulationKey), enc.cipherText).hex(),
          expected,
          reason: 'decapsulation key');
      expect(xwing.decaps(keys.decapsulationKey, widen(enc.cipherText)).hex(),
          expected,
          reason: 'cipher text');
      expect(
          $xwingEncapsDerand(widen(keys.encapsulationKey), widen(eseed))
              .sharedSecret
              .hex(),
          expected,
          reason: 'encapsulation key and eseed');
    });
  });

  group('X-Wing known answers', () {
    // https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt,
    // Appendix C
    test('draft-connolly-cfrg-xwing-kem-11, Appendix C', () {
      for (int i = 0; i < xwingDraftVectors.length; i++) {
        final v = xwingDraftVectors[i];
        final keys = xwing.keygen(seed: fromHex(v['seed']!));
        expect(toHex(keys.encapsulationKey), v['pk'], reason: '[$i] pk');
        expect(toHex(keys.decapsulationKey), v['seed'], reason: '[$i] sk');
        final enc =
            $xwingEncapsDerand(keys.encapsulationKey, fromHex(v['eseed']!));
        expect(toHex(enc.cipherText), v['ct'], reason: '[$i] ct');
        expect(enc.sharedSecret.hex(), v['ss'], reason: '[$i] encaps ss');
        expect(xwing.decaps(keys.decapsulationKey, fromHex(v['ct']!)).hex(),
            v['ss'],
            reason: '[$i] decaps ss');
      }
      expect(xwingDraftVectors, hasLength(3));
    });

    // https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.txt,
    // Appendix B.2, MLKEM768-X25519
    test('draft-irtf-cfrg-concrete-hybrid-kems-04, Appendix B.2', () {
      for (int i = 0; i < xwingConcreteVectors.length; i++) {
        final v = xwingConcreteVectors[i];
        final keys = xwing.keygen(seed: fromHex(v['seed']!));
        expect(toHex(keys.encapsulationKey), v['encapsulation_key'],
            reason: '[$i] encapsulation_key');
        final enc = $xwingEncapsDerand(
            keys.encapsulationKey, fromHex(v['randomness']!));
        expect(toHex(enc.cipherText), v['ciphertext'],
            reason: '[$i] ciphertext');
        expect(enc.sharedSecret.hex(), v['shared_secret'],
            reason: '[$i] encaps shared_secret');
        expect(
            xwing
                .decaps(keys.decapsulationKey, fromHex(v['ciphertext']!))
                .hex(),
            v['shared_secret'],
            reason: '[$i] decaps shared_secret');
      }
      expect(xwingConcreteVectors, hasLength(10));
    });
  });

  group('X-Wing implicit rejection', () {
    test('a changed cipher text gives another secret, without a throw', () {
      final keys = xwing.keygen();
      final enc = xwing.encaps(keys.encapsulationKey);
      final seen = {enc.sharedSecret.hex()};
      // bytes of the ML-KEM-768 half, then of the X25519 half
      for (final at in [0, 500, 1087, 1088, 1100, 1119]) {
        final ct = Uint8List.fromList(enc.cipherText);
        ct[at] ^= 1;
        final ss = xwing.decaps(keys.decapsulationKey, ct).hex();
        expect(seen.add(ss), isTrue, reason: 'byte $at');
        expect(xwing.decaps(keys.decapsulationKey, ct).hex(), ss,
            reason: 'byte $at, again');
      }
    });

    test('another decapsulation key gives another secret', () {
      final keys = xwing.keygen();
      final enc = xwing.encaps(keys.encapsulationKey);
      final other = xwing.keygen().decapsulationKey;
      expect(xwing.decaps(other, enc.cipherText).isEqual(enc.sharedSecret),
          isFalse);
    });

    // The draft checks neither X25519 half: an all-zero X25519 secret is
    // hashed with the ML-KEM-768 one
    test('an X25519 point of small order is not refused', () {
      final keys = xwing.keygen();
      for (final u in [0, 1]) {
        // in the encapsulation key: both sides get an all-zero X25519 part
        final ek = Uint8List.fromList(keys.encapsulationKey);
        ek.fillRange(1184, 1216, 0);
        ek[1184] = u;
        final enc = xwing.encaps(ek);
        expect(enc.cipherText, hasLength(1120), reason: 'u = $u in ek');
        // in the cipher text: decaps returns a secret
        final ct = Uint8List.fromList(enc.cipherText);
        ct.fillRange(1088, 1120, 0);
        ct[1088] = u;
        expect(xwing.decaps(keys.decapsulationKey, ct).bytes, hasLength(32),
            reason: 'u = $u in ct');
      }
    });
  });

  group('X-Wing rejection', () {
    test('a seed must be 32 bytes', () {
      for (final n in [0, 1, 31, 33, 64]) {
        expect(
            () => xwing.keygen(seed: Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (seed): length must be 32 bytes: $n'),
            reason: 'length $n');
      }
    });

    test('an encapsulation key must be 1216 bytes', () {
      for (final n in [0, 32, 1184, 1215, 1217]) {
        final error = throwsWith<ArgumentError>(
            'Invalid argument (encapsulationKey): length must be 1216 bytes: '
            '$n');
        expect(() => xwing.encaps(Uint8List(n)), error, reason: 'length $n');
        expect(() => $xwingEncapsDerand(Uint8List(n), Uint8List(64)), error,
            reason: 'derand, length $n');
      }
    });

    test('a key or cipher text that shrinks after its length check is refused',
        () {
      final keys = xwing.keygen(seed: Uint8List(32));
      final ek = keys.encapsulationKey, dk = keys.decapsulationKey;
      final ct = xwing.encaps(ek).cipherText;
      expect(
          () => xwing.encaps(ShrinkingList(ek, 608)),
          throwsWith<ArgumentError>(
              'Invalid argument (encapsulationKey): length must be 1216 bytes: '
              '608'));
      expect(
          () => xwing.decaps(ShrinkingList(dk, 16), ct),
          throwsWith<ArgumentError>(
              'Invalid argument (decapsulationKey): length must be 32 bytes: '
              '16'));
      expect(
          () => xwing.decaps(dk, ShrinkingList(ct, 560)),
          throwsWith<ArgumentError>(
              'Invalid argument (cipherText): length must be 1120 bytes: 560'));
    });

    test('the ML-KEM-768 half must pass the modulus check', () {
      // FIPS 203, section 7.2, which the draft requires
      final ek = Uint8List.fromList(xwing.keygen().encapsulationKey);
      ek[0] = 0xFF;
      ek[1] = 0xFF; // coefficient 0 is 0xFFF, not below 3329
      expect(
          () => xwing.encaps(ek),
          throwsWith<ArgumentError>(
              'Invalid argument(s) (encapsulationKey): modulus check failed'));
    });

    test('the derandomized eseed must be 64 bytes', () {
      final ek = xwing.keygen().encapsulationKey;
      for (final n in [0, 32, 63, 65]) {
        expect(
            () => $xwingEncapsDerand(ek, Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (eseed): length must be 64 bytes: $n'),
            reason: 'length $n');
      }
    });

    test('a decapsulation key must be 32 bytes', () {
      final ct = Uint8List(1120);
      for (final n in [0, 31, 33, 64, 2400]) {
        expect(
            () => xwing.decaps(Uint8List(n), ct),
            throwsWith<ArgumentError>(
                'Invalid argument (decapsulationKey): length must be 32 '
                'bytes: $n'),
            reason: 'length $n');
      }
    });

    test('a cipher text must be 1120 bytes', () {
      final dk = randomBytes(32);
      for (final n in [0, 32, 1088, 1119, 1121]) {
        expect(
            () => xwing.decaps(dk, Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (cipherText): length must be 1120 bytes: '
                '$n'),
            reason: 'length $n');
      }
      // the decapsulation key is checked first
      expect(
          () => xwing.decaps(Uint8List(31), Uint8List(33)),
          throwsWith<ArgumentError>(
              'Invalid argument (decapsulationKey): length must be 32 bytes: '
              '31'));
    });
  });
}
