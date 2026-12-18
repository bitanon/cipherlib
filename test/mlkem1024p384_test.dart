// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show Shake256, sha256, sha3_256;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/hybrid.dart' show $mlkem1024p384EncapsDerand;
import 'package:test/test.dart';

import 'fixtures/mlkem1024p384_vectors.dart';
import 'utils.dart';

const kem = MLKEM1024P384();

/// The order n of P-384, big-endian
final p384n =
    fromHex('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf'
        '581a0db248b0a77aecec196accc52973');

/// [randomness] with its last 48 bytes, the P-384 seed, set to [seedT]
Uint8List withSeedT(List<int> randomness, List<int> seedT) =>
    Uint8List.fromList(randomness)..setRange(32, 80, seedT);

void main() {
  group('MLKEM1024-P384 parameters', () {
    test('name and sizes', () {
      expect(kem.name, 'MLKEM1024-P384');
      expect(kem.encapsulationKeySize, 1665);
      expect(kem.decapsulationKeySize, 32);
      expect(kem.cipherTextSize, 1665);
      expect(kem.sharedSecretSize, 32);
      expect(kem.seedSize, 32);
    });

    test('keygen without a seed makes random key pairs', () {
      final a = kem.keygen();
      final b = kem.keygen();
      expect(a.encapsulationKey, hasLength(1665));
      expect(a.decapsulationKey, hasLength(32));
      expect(a.encapsulationKey, isNot(equals(b.encapsulationKey)));
      expect(a.decapsulationKey, isNot(equals(b.decapsulationKey)));
      expect(kem.keygen(seed: a.decapsulationKey).encapsulationKey,
          equals(a.encapsulationKey));
    });

    test('keygen keeps a copy of the seed as the decapsulation key', () {
      final seed = List<int>.generate(32, (i) => i * 7 + 1);
      final keys = kem.keygen(seed: seed);
      expect(keys.decapsulationKey, equals(seed));
      seed[0] ^= 0xFF;
      expect(keys.decapsulationKey[0], 1);
    });

    // expandDecapsKeyG, section 5.1.1 of draft-irtf-cfrg-hybrid-kems-12:
    // SHAKE256(seed, 112) is the ML-KEM-1024 seed d || z, then the P-384
    // private key
    test('the encapsulation key is ML-KEM-1024 then P-384', () {
      final seed = randomBytes(32);
      final x = const Shake256(112).convert(seed).bytes;
      final ek = kem.keygen(seed: seed).encapsulationKey;
      expect(
          ek.sublist(0, 1568),
          equals(
              MLKEM.kem1024().keygen(seed: x.sublist(0, 64)).encapsulationKey));
      expect(
          ek.sublist(1568), equals(const ECDH.p384().publicKey(x.sublist(64))));
    });

    // C2PRICombiner, section 5.1.3 of the framework: SHA3-256(ss_PQ || ss_T
    // || ct_T || ek_T || label)
    test('the secret hashes both secrets, the P-384 halves and the label', () {
      final seed = randomBytes(32);
      final x = const Shake256(112).convert(seed).bytes;
      final keys = kem.keygen(seed: seed);
      final enc = kem.encaps(keys.encapsulationKey);
      final ctT = enc.cipherText.sublist(1568);
      final ekT = keys.encapsulationKey.sublist(1568);
      final mlkem = MLKEM.kem1024();
      final ssM = mlkem.decaps(
          mlkem.keygen(seed: x.sublist(0, 64)).decapsulationKey,
          enc.cipherText.sublist(0, 1568));
      final ssT = const ECDH.p384().sharedSecret(x.sublist(64), ctT);
      final expected = sha3_256.convert([
        ...ssM.bytes,
        ...ssT.bytes,
        ...ctT,
        ...ekT,
        ...'MLKEM1024-P384'.codeUnits,
      ]);
      expect(enc.sharedSecret.hex(), expected.hex());
    });

    test('no call changes its inputs', () {
      final keys = kem.keygen();
      final seed = Uint8List.fromList(keys.decapsulationKey);
      final ek = Uint8List.fromList(keys.encapsulationKey);
      final randomness = randomBytes(80);
      final randomnessCopy = Uint8List.fromList(randomness);
      kem.keygen(seed: seed);
      final enc = kem.encaps(ek);
      $mlkem1024p384EncapsDerand(ek, randomness);
      final ct = Uint8List.fromList(enc.cipherText);
      kem.decaps(seed, ct);
      expect(seed, equals(keys.decapsulationKey));
      expect(ek, equals(keys.encapsulationKey));
      expect(randomness, equals(randomnessCopy));
      expect(ct, equals(enc.cipherText));
    });

    test('both parties get the same secret', () {
      for (int i = 0; i < 10; i++) {
        final keys = kem.keygen();
        final enc = kem.encaps(keys.encapsulationKey);
        final ss = kem.decaps(keys.decapsulationKey, enc.cipherText);
        expect(enc.cipherText, hasLength(1665));
        expect(ss.bytes, hasLength(32));
        expect(ss.isEqual(enc.sharedSecret), isTrue, reason: '[round: $i]');
      }
    });

    test('every list type gives the same result', () {
      final keys = kem.keygen();
      final randomness = randomBytes(80);
      final enc = $mlkem1024p384EncapsDerand(keys.encapsulationKey, randomness);
      final expected = enc.sharedSecret.hex();
      final ct = toHex(enc.cipherText);
      inputTypes(keys.decapsulationKey).forEach((type, input) {
        expect(toHex(kem.keygen(seed: input).encapsulationKey),
            toHex(keys.encapsulationKey),
            reason: 'seed as $type');
        expect(kem.decaps(input, enc.cipherText).hex(), expected,
            reason: 'decapsulation key as $type');
      });
      inputTypes(enc.cipherText).forEach((type, input) {
        expect(kem.decaps(keys.decapsulationKey, input).hex(), expected,
            reason: 'cipher text as $type');
      });
      inputTypes(keys.encapsulationKey).forEach((type, input) {
        final e = $mlkem1024p384EncapsDerand(input, randomness);
        expect(toHex(e.cipherText), ct, reason: 'encapsulation key as $type');
        expect(e.sharedSecret.hex(), expected,
            reason: 'encapsulation key as $type');
      });
      inputTypes(randomness).forEach((type, input) {
        expect(
            $mlkem1024p384EncapsDerand(keys.encapsulationKey, input).cipherText,
            equals(enc.cipherText),
            reason: 'randomness as $type');
      });
    });

    test('values outside 0..255 are read as their low byte', () {
      final keys = kem.keygen();
      final randomness = randomBytes(80);
      final enc = $mlkem1024p384EncapsDerand(keys.encapsulationKey, randomness);
      final expected = enc.sharedSecret.hex();
      List<int> widen(List<int> data) => [
            for (int i = 0; i < data.length; i++)
              data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
          ];
      expect(kem.keygen(seed: widen(keys.decapsulationKey)).decapsulationKey,
          equals(keys.decapsulationKey),
          reason: 'seed');
      expect(kem.decaps(widen(keys.decapsulationKey), enc.cipherText).hex(),
          expected,
          reason: 'decapsulation key');
      expect(kem.decaps(keys.decapsulationKey, widen(enc.cipherText)).hex(),
          expected,
          reason: 'cipher text');
      expect(
          $mlkem1024p384EncapsDerand(
                  widen(keys.encapsulationKey), widen(randomness))
              .sharedSecret
              .hex(),
          expected,
          reason: 'encapsulation key and randomness');
    });
  });

  group('MLKEM1024-P384 known answers', () {
    // https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.txt,
    // Appendix B.3
    test('draft-irtf-cfrg-concrete-hybrid-kems-04, Appendix B.3', () {
      for (int i = 0; i < mlkem1024p384DraftVectors.length; i++) {
        final v = mlkem1024p384DraftVectors[i];
        final keys = kem.keygen(seed: fromHex(v['seed']!));
        expect(toHex(keys.encapsulationKey), v['encapsulation_key'],
            reason: '[$i] encapsulation_key');
        final enc = $mlkem1024p384EncapsDerand(
            keys.encapsulationKey, fromHex(v['randomness']!));
        expect(toHex(enc.cipherText), v['ciphertext'],
            reason: '[$i] ciphertext');
        expect(enc.sharedSecret.hex(), v['shared_secret'],
            reason: '[$i] encaps shared_secret');
        expect(
            kem.decaps(keys.decapsulationKey, fromHex(v['ciphertext']!)).hex(),
            v['shared_secret'],
            reason: '[$i] decaps shared_secret');
      }
      expect(mlkem1024p384DraftVectors, hasLength(10));
    });

    // The draft's reference implementation at its tag -04, checked by a
    // second model (the fixture says how)
    // https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems/tree/draft-irtf-cfrg-concrete-hybrid-kems-04/reference-implementation
    test('the reference implementation of the draft', () {
      for (int i = 0; i < mlkem1024p384ReferenceVectors.length; i++) {
        final v = mlkem1024p384ReferenceVectors[i];
        final keys = kem.keygen(seed: fromHex(v['seed']!));
        expect(sha256.convert(keys.encapsulationKey).hex(),
            v['encapsulation_key_sha256'],
            reason: '[$i] encapsulation_key');
        final enc = $mlkem1024p384EncapsDerand(
            keys.encapsulationKey, fromHex(v['randomness']!));
        expect(sha256.convert(enc.cipherText).hex(), v['ciphertext_sha256'],
            reason: '[$i] ciphertext');
        expect(enc.sharedSecret.hex(), v['shared_secret'],
            reason: '[$i] encaps shared_secret');
        expect(kem.decaps(keys.decapsulationKey, enc.cipherText).hex(),
            v['shared_secret'],
            reason: '[$i] decaps shared_secret');
        // a bit flipped in the ML-KEM-1024 half
        final bit = int.parse(v['flip_bit']!);
        for (final at in [0, 777, 1567]) {
          final ct = Uint8List.fromList(enc.cipherText);
          ct[at] ^= 1 << bit;
          expect(
              kem.decaps(keys.decapsulationKey, ct).hex(), v['decaps_flip_$at'],
              reason: '[$i] byte $at, bit $bit');
        }
        // the encapsulation key's P-384 point as the cipher text's
        final ct = Uint8List.fromList(enc.cipherText)
          ..setRange(1568, 1665, keys.encapsulationKey, 1568);
        expect(
            kem.decaps(keys.decapsulationKey, ct).hex(), v['decaps_ek_point'],
            reason: '[$i] the P-384 point of the encapsulation key');
      }
      expect(mlkem1024p384ReferenceVectors, hasLength(14));
    });
  });

  group('MLKEM1024-P384 implicit rejection', () {
    test('a changed ML-KEM-1024 half gives another secret, without a throw',
        () {
      final keys = kem.keygen();
      final enc = kem.encaps(keys.encapsulationKey);
      final seen = {enc.sharedSecret.hex()};
      for (final at in [0, 500, 1000, 1567]) {
        final ct = Uint8List.fromList(enc.cipherText);
        ct[at] ^= 1;
        final ss = kem.decaps(keys.decapsulationKey, ct).hex();
        expect(seen.add(ss), isTrue, reason: 'byte $at');
        expect(kem.decaps(keys.decapsulationKey, ct).hex(), ss,
            reason: 'byte $at, again');
      }
    });

    test('another decapsulation key gives another secret', () {
      final keys = kem.keygen();
      final enc = kem.encaps(keys.encapsulationKey);
      final other = kem.keygen().decapsulationKey;
      expect(
          kem.decaps(other, enc.cipherText).isEqual(enc.sharedSecret), isFalse);
    });
  });

  group('MLKEM1024-P384 rejection', () {
    test('a seed must be 32 bytes', () {
      for (final n in [0, 1, 31, 33, 64]) {
        expect(
            () => kem.keygen(seed: Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (seed): length must be 32 bytes: $n'),
            reason: 'length $n');
      }
    });

    test('an encapsulation key must be 1665 bytes', () {
      for (final n in [0, 97, 1568, 1664, 1666]) {
        final error = throwsWith<ArgumentError>(
            'Invalid argument (encapsulationKey): length must be 1665 bytes: '
            '$n');
        expect(() => kem.encaps(Uint8List(n)), error, reason: 'length $n');
        expect(() => $mlkem1024p384EncapsDerand(Uint8List(n), Uint8List(80)),
            error,
            reason: 'derand, length $n');
      }
    });

    test('a key or cipher text that shrinks after its length check is refused',
        () {
      final keys = kem.keygen(seed: Uint8List(32));
      final ek = keys.encapsulationKey, dk = keys.decapsulationKey;
      final ct = kem.encaps(ek).cipherText;
      expect(
          () => kem.encaps(ShrinkingList(ek, 832)),
          throwsWith<ArgumentError>(
              'Invalid argument (encapsulationKey): length must be 1665 bytes: '
              '832'));
      expect(
          () => kem.decaps(ShrinkingList(dk, 16), ct),
          throwsWith<ArgumentError>(
              'Invalid argument (decapsulationKey): length must be 32 bytes: '
              '16'));
      expect(
          () => kem.decaps(dk, ShrinkingList(ct, 832)),
          throwsWith<ArgumentError>(
              'Invalid argument (cipherText): length must be 1665 bytes: 832'));
    });

    test('the ML-KEM-1024 half must pass the modulus check', () {
      // FIPS 203, section 7.2, which the draft requires
      final ek = Uint8List.fromList(kem.keygen().encapsulationKey);
      ek[0] = 0xFF;
      ek[1] = 0xFF; // coefficient 0 is 0xFFF, not below 3329
      final error = throwsWith<ArgumentError>(
          'Invalid argument(s) (encapsulationKey): modulus check failed');
      expect(() => kem.encaps(ek), error);
      // it is checked before the P-384 half
      ek[1568] = 0;
      expect(() => kem.encaps(ek), error, reason: 'both halves bad');
    });

    // Section 4.2 of the framework: Exp of an invalid element fails, and so
    // do Encaps and Decaps
    group('the P-384 half must be an uncompressed point on the curve', () {
      final keys = kem.keygen();
      final enc = kem.encaps(keys.encapsulationKey);
      final point = keys.encapsulationKey.sublist(1568);
      final bad = <String, (List<int>, String)>{
        'the point at infinity, as zeros': (
          Uint8List(97),
          'not an uncompressed or compressed SEC 1 point'
        ),
        'first byte 2': (
          Uint8List.fromList(point)..[0] = 2,
          'not an uncompressed or compressed SEC 1 point'
        ),
        'first byte 5': (
          Uint8List.fromList(point)..[0] = 5,
          'not an uncompressed or compressed SEC 1 point'
        ),
        'x of p or more': (
          Uint8List.fromList(point)..fillRange(1, 49, 0xFF),
          'not a point on the curve'
        ),
        'y of p or more': (
          Uint8List.fromList(point)..fillRange(49, 97, 0xFF),
          'not a point on the curve'
        ),
        'a point off the curve': (
          Uint8List.fromList(point)..[96] ^= 1,
          'not a point on the curve'
        ),
      };
      bad.forEach((name, value) {
        final (p, message) = value;
        test('$name, in the encapsulation key', () {
          final ek = Uint8List.fromList(keys.encapsulationKey)
            ..setRange(1568, 1665, p);
          final error = throwsWith<ArgumentError>(
              'Invalid argument(s) (encapsulationKey): $message');
          expect(() => kem.encaps(ek), error);
          expect(() => $mlkem1024p384EncapsDerand(ek, randomBytes(80)), error,
              reason: 'derand');
        });
        test('$name, in the cipher text', () {
          final ct = Uint8List.fromList(enc.cipherText)
            ..setRange(1568, 1665, p);
          expect(
              () => kem.decaps(keys.decapsulationKey, ct),
              throwsWith<ArgumentError>(
                  'Invalid argument(s) (cipherText): $message'));
        });
      });
    });

    test('the derandomized randomness must be 80 bytes', () {
      final ek = kem.keygen().encapsulationKey;
      for (final n in [0, 32, 48, 79, 81]) {
        expect(
            () => $mlkem1024p384EncapsDerand(ek, Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (randomness): length must be 80 bytes: $n'),
            reason: 'length $n');
      }
    });

    // RandomScalar, section 3.1.1 of the concrete draft: its 48 bytes are
    // one scalar, so 0 and n or more fail, and 1 and n - 1 do not
    test('the P-384 part of the randomness must be from 1 to n - 1', () {
      final ek = kem.keygen().encapsulationKey;
      final r = randomBytes(80);
      final error = throwsWith<ArgumentError>(
          'Invalid argument(s) (randomness): gives no scalar from 1 to n - 1');
      final nPlus1 = Uint8List.fromList(p384n)..[47] += 1;
      for (final seedT in [
        Uint8List(48),
        p384n,
        nPlus1,
        Uint8List(48)..fillRange(0, 48, 0xFF)
      ]) {
        expect(() => $mlkem1024p384EncapsDerand(ek, withSeedT(r, seedT)), error,
            reason: toHex(seedT));
      }
      final nMinus1 = Uint8List.fromList(p384n)..[47] -= 1;
      for (final seedT in [Uint8List(48)..[47] = 1, nMinus1]) {
        expect($mlkem1024p384EncapsDerand(ek, withSeedT(r, seedT)).cipherText,
            hasLength(1665),
            reason: toHex(seedT));
      }
    });

    test('a decapsulation key must be 32 bytes', () {
      final ct = Uint8List(1665);
      for (final n in [0, 31, 33, 64, 3168]) {
        expect(
            () => kem.decaps(Uint8List(n), ct),
            throwsWith<ArgumentError>(
                'Invalid argument (decapsulationKey): length must be 32 '
                'bytes: $n'),
            reason: 'length $n');
      }
    });

    test('a cipher text must be 1665 bytes', () {
      final dk = randomBytes(32);
      for (final n in [0, 97, 1568, 1664, 1666]) {
        expect(
            () => kem.decaps(dk, Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (cipherText): length must be 1665 bytes: '
                '$n'),
            reason: 'length $n');
      }
      // the decapsulation key is checked first
      expect(
          () => kem.decaps(Uint8List(31), Uint8List(33)),
          throwsWith<ArgumentError>(
              'Invalid argument (decapsulationKey): length must be 32 bytes: '
              '31'));
    });
  });
}
