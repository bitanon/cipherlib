// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart'
    show HashDigest, Shake128, Shake256, sha256;
import 'package:cipherlib/random.dart' show randomBytes;
import 'package:cipherlib/src/frodokem.dart' show $frodoEncaps;
import 'package:test/test.dart';

import 'fixtures/frodokem_vectors.dart';
import 'nist_drbg.dart';
import 'utils.dart';

/// Whether the tests run on the web, where an operation takes several times
/// longer: the known answers of the C reference run one entry of a file
/// there instead of five.
const onWeb = bool.fromEnvironment('dart.library.js_interop');

final salted = <FrodoKEM>[
  FrodoKEM.aes640(),
  FrodoKEM.shake640(),
  FrodoKEM.aes976(),
  FrodoKEM.shake976(),
  FrodoKEM.aes1344(),
  FrodoKEM.shake1344(),
];
final ephemeral = <EFrodoKEM>[
  EFrodoKEM.aes640(),
  EFrodoKEM.shake640(),
  EFrodoKEM.aes976(),
  EFrodoKEM.shake976(),
  EFrodoKEM.aes1344(),
  EFrodoKEM.shake1344(),
];
final sets = <KEMBase>[...salted, ...ephemeral];
final byName = {for (final kem in sets) kem.name: kem};

/// The four kinds at their smallest, for what does not depend on the size
final small = <KEMBase>[salted[0], salted[1], ephemeral[0], ephemeral[1]];

/// The bytes encapsulation draws for [kem]: mu, and the salt of FrodoKEM
int randomSize(KEMBase kem) =>
    kem is FrodoKEM ? 3 * kem.sharedSecretSize : kem.sharedSecretSize;

/// SHAKE128 on the 640 sets and SHAKE256 on the others, as the draft's
/// Table 1 has it, of [parts] in a row
Uint8List shake(KEMBase kem, int size, List<List<int>> parts) {
  final input = [for (final part in parts) ...part];
  return kem.sharedSecretSize == 16
      ? Shake128(size).convert(input).bytes
      : Shake256(size).convert(input).bytes;
}

String digest(List<int> data) => sha256.convert(data).hex();

void main() {
  group('FrodoKEM parameters', () {
    test('names', () {
      // draft-longa-cfrg-frodokem-04, section 9
      expect([
        for (final kem in sets) kem.name
      ], [
        'FrodoKEM-640-AES',
        'FrodoKEM-640-SHAKE',
        'FrodoKEM-976-AES',
        'FrodoKEM-976-SHAKE',
        'FrodoKEM-1344-AES',
        'FrodoKEM-1344-SHAKE',
        'eFrodoKEM-640-AES',
        'eFrodoKEM-640-SHAKE',
        'eFrodoKEM-976-AES',
        'eFrodoKEM-976-SHAKE',
        'eFrodoKEM-1344-AES',
        'eFrodoKEM-1344-SHAKE',
      ]);
    });

    test('sizes', () {
      // draft-longa-cfrg-frodokem-04, Table 6; the AES and SHAKE128
      // sets of a size have the same
      List<int> each(int Function(KEMBase kem) size) =>
          [for (int i = 0; i < 12; i += 2) size(sets[i])];
      expect(each((kem) => kem.encapsulationKeySize),
          [9616, 15632, 21520, 9616, 15632, 21520]);
      expect(each((kem) => kem.decapsulationKeySize),
          [19888, 31296, 43088, 19888, 31296, 43088]);
      expect(each((kem) => kem.cipherTextSize),
          [9752, 15792, 21696, 9720, 15744, 21632]);
      expect(each((kem) => kem.sharedSecretSize), [16, 24, 32, 16, 24, 32]);
      // s, seedSE and z: seedSE is as long as the secret in eFrodoKEM and
      // twice as long in FrodoKEM
      expect(each((kem) => kem.seedSize), [64, 88, 112, 48, 64, 80]);
      for (int i = 0; i < 12; i += 2) {
        final a = sets[i], b = sets[i + 1];
        expect(b.encapsulationKeySize, a.encapsulationKeySize);
        expect(b.decapsulationKeySize, a.decapsulationKeySize);
        expect(b.cipherTextSize, a.cipherTextSize);
        expect(b.sharedSecretSize, a.sharedSecretSize);
        expect(b.seedSize, a.seedSize);
      }
    });

    test('keygen without a seed makes random key pairs', () {
      for (final kem in small) {
        final a = kem.keygen();
        final b = kem.keygen();
        expect(a.encapsulationKey, isNot(equals(b.encapsulationKey)),
            reason: kem.name);
        expect(a.decapsulationKey, isNot(equals(b.decapsulationKey)),
            reason: kem.name);
      }
    });

    test('the seed and the random bytes given are left as they are', () {
      for (final kem in small) {
        final seed = Uint8List(kem.seedSize)..fillRange(0, kem.seedSize, 7);
        final keys = kem.keygen(seed: seed);
        expect(seed, everyElement(7), reason: kem.name);
        final random = Uint8List(randomSize(kem))
          ..fillRange(0, randomSize(kem), 9);
        $frodoEncaps(kem, keys.encapsulationKey, random);
        expect(random, everyElement(9), reason: kem.name);
      }
    });
  });

  group('FrodoKEM known answers', () {
    test('the generator of the NIST files', () {
      // PQCgenKAT_kem.c of a NIST package: the seeds of a file are 48 bytes
      // each from the generator started with the bytes 0 to 47
      final master = NistDrbg(List.generate(48, (i) => i));
      for (final tc in frodokemKatVectors['FrodoKEM-640-AES']!) {
        expect(toHex(master.bytes(48), upper: true), tc['seed'],
            reason: 'count: ${tc['count']}');
      }

      // FrodoKEM/python3/nist_kat.py of the reference: what `randombytes`
      // gives key generation and then encapsulation in the first entry of
      // the files, printed from rng.c
      const seed = '061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC'
          '9ABCFDE7056A8C266F9EF97ED08541DBD2E1FFA1';
      const outputs = [
        [
          '7C9935A0B07694AA0C6D10E4DB6B1ADD2FD81A25CCB148032DCD739936737F2D'
              'B505D7CFAD1B497499323C8686325E4792F267AAFA3F87CA60D01CB54F29'
              '202A',
          'EB4A7C66EF4EBA2DDB38C88D8BC706B1D639002198172A7B1942ECA8F6C001BA'
              '26202BEE59AC275484EA767D41D8D357',
        ],
        [
          '7C9935A0B07694AA0C6D10E4DB6B1ADD2FD81A25CCB148032DCD739936737F2D'
              'B505D7CFAD1B497499323C8686325E4792F267AAFA3F87CA60D01CB54F29'
              '202A3E784CCB7EBCDCFD45542B7F6AF778742E0F4479175084AA',
          'EE716762C15E3B72AA7650A63B9A510040B03C0FE70475C0463BBC45A0BA5B79'
              '80DD46EEF82FB062035077D042F306BB6391040E0DD965F1FDA9D183CA9F'
              'CCB48FC010B184AB0033',
        ],
        [
          '7C9935A0B07694AA0C6D10E4DB6B1ADD2FD81A25CCB148032DCD739936737F2D'
              'B505D7CFAD1B497499323C8686325E4792F267AAFA3F87CA60D01CB54F29'
              '202A3E784CCB7EBCDCFD45542B7F6AF778742E0F4479175084AA488B3B74'
              '340678AA38E22E9628B0A161FDEB0BD252173B9C',
          '9F08587687FF66765C671DE73E918D2823CA573FF4E7A31A9160324026E540EA'
              'CB3A04E0D54C75DEB9705BFDFBDF935A7528802EE6E5B0C6A73B2B761D9B'
              'D0848A6E4CF3FC4CA84F14E0331AF35BFEF41E42B13A6DAE6DF937F738C1'
              '857BA1CA',
        ],
      ];
      for (final pair in outputs) {
        final drbg = NistDrbg(fromHex(seed));
        for (final out in pair) {
          expect(toHex(drbg.bytes(out.length >> 1), upper: true), out);
        }
      }
      expect(() => NistDrbg(Uint8List(47)), throwsArgumentError);
    });

    for (final kem in sets) {
      test('C reference, the NIST file of ${kem.name}', () {
        // source: FrodoKEM/KAT and eFrodoKEM/KAT of the reference
        // (see fixtures/frodokem_vectors.dart)
        final entries = frodokemKatVectors[kem.name]!;
        expect(entries, hasLength(5));
        for (final tc in entries.take(onWeb ? 1 : 5)) {
          final reason = '${kem.name} count: ${tc['count']}';
          final drbg = NistDrbg(fromHex(tc['seed']!));
          final keys = kem.keygen(seed: drbg.bytes(kem.seedSize));
          expect(digest(keys.encapsulationKey), tc['pk'], reason: reason);
          expect(digest(keys.decapsulationKey), tc['sk'], reason: reason);
          final enc = $frodoEncaps(
              kem, keys.encapsulationKey, drbg.bytes(randomSize(kem)));
          expect(digest(enc.cipherText), tc['ct'], reason: reason);
          expect(enc.sharedSecret.hex(true), tc['ss'], reason: reason);
          final ss = kem.decaps(keys.decapsulationKey, enc.cipherText);
          expect(ss.hex(true), tc['ss'], reason: reason);
        }
      });
    }

    for (final tc in frodokemPythonVectors) {
      final kem = byName[tc['name']]!;
      test('Python reference, ${kem.name} with a changed cipher text', () {
        // source: FrodoKEM/python3 and eFrodoKEM/python3 of the reference
        // (see fixtures/frodokem_vectors.dart)
        final keys = kem.keygen(seed: fromHex(tc['seed']!));
        expect(digest(keys.encapsulationKey), tc['pk']);
        expect(digest(keys.decapsulationKey), tc['sk']);
        final enc =
            $frodoEncaps(kem, keys.encapsulationKey, fromHex(tc['random']!));
        expect(digest(enc.cipherText), tc['ct']);
        expect(enc.sharedSecret.hex(), tc['ss']);
        expect(
            kem.decaps(keys.decapsulationKey, enc.cipherText).hex(), tc['ss']);

        // one bit changed in B', in C and in the last byte: the secret of
        // each comes from s, the first bytes of the decapsulation key
        final s = keys.decapsulationKey.sublist(0, kem.sharedSecretSize);
        for (int i = 0; i < (onWeb ? 1 : 3); ++i) {
          final pos = int.parse(tc['pos$i']!);
          final bad = Uint8List.fromList(enc.cipherText);
          bad[pos] ^= int.parse(tc['mask$i']!);
          final ss = kem.decaps(keys.decapsulationKey, bad);
          expect(ss.hex(), tc['ss$i'], reason: 'byte: $pos');
          expect(ss.bytes, shake(kem, kem.sharedSecretSize, [bad, s]),
              reason: 'byte: $pos');
        }
      });
    }
  });

  group('FrodoKEM round trip', () {
    test('keygen, encaps and decaps agree on every set', () {
      for (final kem in sets) {
        final keys = kem.keygen();
        final enc = kem.encaps(keys.encapsulationKey);
        expect(keys.encapsulationKey, hasLength(kem.encapsulationKeySize));
        expect(keys.decapsulationKey, hasLength(kem.decapsulationKeySize));
        expect(enc.cipherText, hasLength(kem.cipherTextSize));
        expect(enc.sharedSecret.bytes, hasLength(kem.sharedSecretSize));
        final ss = kem.decaps(keys.decapsulationKey, enc.cipherText);
        expect(ss.isEqual(enc.sharedSecret), isTrue, reason: kem.name);
      }
    });

    test('the keys and the cipher text are laid out as the draft has them', () {
      // draft-longa-cfrg-frodokem-04, sections 7 and 8
      for (final kem in small) {
        final sec = kem.sharedSecretSize, ek = kem.encapsulationKeySize;
        final seed = randomBytes(kem.seedSize);
        final keys = kem.keygen(seed: seed);
        final pk = keys.encapsulationKey, dk = keys.decapsulationKey;

        // pk = seedA || b, with seedA = SHAKE(z, 16), z the end of the seed
        expect(pk.sublist(0, 16),
            shake(kem, 16, [seed.sublist(kem.seedSize - 16)]),
            reason: kem.name);

        // sk = s || pk || S^T || pkh, with s the start of the seed and
        // pkh = SHAKE(pk)
        expect(dk.sublist(0, sec), seed.sublist(0, sec), reason: kem.name);
        expect(dk.sublist(sec, sec + ek), pk, reason: kem.name);
        expect(dk.sublist(dk.length - sec), shake(kem, sec, [pk]),
            reason: kem.name);

        // S^T is 8 rows of 640 numbers, two bytes each, the low one first,
        // from -12 to 12 (Table 5), and uses that whole range
        final st = ByteData.sublistView(dk, sec + ek, dk.length - sec);
        expect(st.lengthInBytes, 8 * 640 * 2);
        final seen = <int>{};
        for (int i = 0; i < st.lengthInBytes; i += 2) {
          seen.add(st.getInt16(i, Endian.little));
        }
        expect(seen.every((v) => v >= -12 && v <= 12), isTrue,
            reason: '${kem.name}: $seen');
        expect(seen, containsAll([-3, -2, -1, 0, 1, 2, 3]), reason: kem.name);

        // ct = c1 || c2 || salt, with the salt the end of the random bytes,
        // and ss = SHAKE(ct || k), with seedSE || k = SHAKE(pkh || mu ||
        // salt)
        final random = randomBytes(randomSize(kem));
        final enc = $frodoEncaps(kem, pk, random);
        final ct = enc.cipherText;
        expect(
            ct.sublist(ct.length - (random.length - sec)), random.sublist(sec),
            reason: kem.name);
        final se = kem.seedSize - sec - 16;
        final k = shake(kem, se + sec, [
          shake(kem, sec, [pk]),
          random
        ]).sublist(se);
        expect(enc.sharedSecret.bytes, shake(kem, sec, [ct, k]),
            reason: kem.name);
      }
    });

    test('the same seed makes the same key pair', () {
      for (final kem in small) {
        final seed = List.generate(kem.seedSize, (i) => i);
        final a = kem.keygen(seed: seed);
        final b = kem.keygen(seed: seed);
        expect(a.encapsulationKey, equals(b.encapsulationKey),
            reason: kem.name);
        expect(a.decapsulationKey, equals(b.decapsulationKey),
            reason: kem.name);
      }
    });

    test('every byte of the seed changes the key pair', () {
      final kem = ephemeral[1];
      final seed = Uint8List(kem.seedSize);
      final base = kem.keygen(seed: seed).decapsulationKey;
      for (int i = 0; i < seed.length; i += onWeb ? 5 : 1) {
        seed[i] = 1;
        expect(kem.keygen(seed: seed).decapsulationKey, isNot(equals(base)),
            reason: 'byte: $i');
        seed[i] = 0;
      }
    });

    test('the same random bytes make the same encapsulation', () {
      for (final kem in small) {
        final keys = kem.keygen();
        final random = List.generate(randomSize(kem), (i) => 200 - i);
        final a = $frodoEncaps(kem, keys.encapsulationKey, random);
        final b = $frodoEncaps(kem, keys.encapsulationKey, random);
        expect(a.cipherText, equals(b.cipherText), reason: kem.name);
        expect(a.sharedSecret.isEqual(b.sharedSecret), isTrue,
            reason: kem.name);
      }
    });

    test('every byte of the random bytes changes the encapsulation', () {
      final kem = salted[1];
      final ek = kem.keygen().encapsulationKey;
      final random = Uint8List(randomSize(kem));
      final base = $frodoEncaps(kem, ek, random);
      for (int i = 0; i < random.length; i += onWeb ? 5 : 1) {
        random[i] = 0x80;
        final enc = $frodoEncaps(kem, ek, random);
        expect(enc.cipherText, isNot(equals(base.cipherText)),
            reason: 'byte: $i');
        expect(enc.sharedSecret.isEqual(base.sharedSecret), isFalse,
            reason: 'byte: $i');
        random[i] = 0;
      }
    });

    test('two encapsulations for one key differ', () {
      for (final kem in small) {
        final keys = kem.keygen();
        final a = kem.encaps(keys.encapsulationKey);
        final b = kem.encaps(keys.encapsulationKey);
        expect(a.cipherText, isNot(equals(b.cipherText)), reason: kem.name);
        expect(a.sharedSecret.isEqual(b.sharedSecret), isFalse,
            reason: kem.name);
      }
    });

    test('a changed cipher text gives another secret and never throws', () {
      for (final kem in small) {
        final keys = kem.keygen();
        final enc = kem.encaps(keys.encapsulationKey);
        final n = kem.cipherTextSize;
        // B' is as long as the b of a key, and C takes 120 bytes at n = 640
        final c1 = kem.encapsulationKeySize - 16, c2 = c1 + 120;
        final s = keys.decapsulationKey.sublist(0, kem.sharedSecretSize);
        for (final at in [0, 1, n >> 1, c1 - 1, c1, c2 - 1, n - 1]) {
          final bad = Uint8List.fromList(enc.cipherText);
          bad[at] ^= 0xFF;
          late HashDigest ss;
          expect(() => ss = kem.decaps(keys.decapsulationKey, bad),
              returnsNormally,
              reason: '${kem.name} [byte: $at]');
          expect(ss.isEqual(enc.sharedSecret), isFalse,
              reason: '${kem.name} [byte: $at]');
          // refused, so the secret comes from s and not from k'
          expect(ss.bytes, shake(kem, kem.sharedSecretSize, [bad, s]),
              reason: '${kem.name} [byte: $at]');
        }
      }
    });

    test('another key gives another secret and never throws', () {
      for (final kem in small) {
        final alice = kem.keygen();
        final mallory = kem.keygen();
        final enc = kem.encaps(alice.encapsulationKey);
        late HashDigest ss;
        expect(() => ss = kem.decaps(mallory.decapsulationKey, enc.cipherText),
            returnsNormally,
            reason: kem.name);
        expect(ss.isEqual(enc.sharedSecret), isFalse, reason: kem.name);
      }
    });

    // dk = s || seedA || b || S^T || pkh, checked for its length only
    test('a changed decapsulation key gives another secret, never throws', () {
      for (final kem in small) {
        final keys = kem.keygen();
        final enc = kem.encaps(keys.encapsulationKey);
        final sec = kem.sharedSecretSize, n = kem.decapsulationKeySize;
        final parts = {
          'seedA': sec,
          'b': sec + 16,
          'the last of b': sec + kem.encapsulationKeySize - 1,
          'the high byte of a sample': sec + kem.encapsulationKeySize + 1,
          'pkh': n - sec,
          'the last of pkh': n - 1,
        };
        for (final part in parts.entries) {
          final dk = Uint8List.fromList(keys.decapsulationKey);
          dk[part.value] ^= 0xFF;
          late HashDigest ss;
          expect(() => ss = kem.decaps(dk, enc.cipherText), returnsNormally,
              reason: '${kem.name}, ${part.key}');
          expect(ss.isEqual(enc.sharedSecret), isFalse,
              reason: '${kem.name}, ${part.key}');
        }
        // s is read only when a cipher text is refused
        final dk = Uint8List.fromList(keys.decapsulationKey);
        dk[0] ^= 0xFF;
        dk[sec - 1] ^= 0xFF;
        expect(kem.decaps(dk, enc.cipherText).bytes, enc.sharedSecret.bytes,
            reason: kem.name);
      }
    });

    test('the AES and SHAKE128 sets of a size do not work together', () {
      for (final pair in [
        [salted[0], salted[1]],
        [ephemeral[0], ephemeral[1]],
      ]) {
        final aes = pair[0], xof = pair[1];
        final seed = randomBytes(aes.seedSize);
        final a = aes.keygen(seed: seed);
        final b = xof.keygen(seed: seed);
        // the same seedA and the same S, with another matrix A
        expect(a.encapsulationKey.sublist(0, 16),
            b.encapsulationKey.sublist(0, 16));
        expect(a.encapsulationKey, isNot(equals(b.encapsulationKey)));
        final enc = aes.encaps(a.encapsulationKey);
        expect(xof.decaps(a.decapsulationKey, enc.cipherText).bytes,
            isNot(equals(enc.sharedSecret.bytes)));
      }
    });
  });

  group('FrodoKEM rejection', () {
    test('the seed has the length of the set', () {
      for (final kem in sets) {
        final n = kem.seedSize;
        for (final i in [0, 16, n - 1, n + 1, 2 * n]) {
          expect(
              () => kem.keygen(seed: Uint8List(i)),
              throwsWith<ArgumentError>(
                  'Invalid argument (seed): length must be $n bytes: $i'),
              reason: '${kem.name} length: $i');
        }
        expect(
            () => kem.keygen(seed: ShrinkingList(Uint8List(n), n - 1)),
            throwsWith<ArgumentError>(
                'Invalid argument (seed): length must be $n bytes: ${n - 1}'),
            reason: kem.name);
      }
    });

    test('the random bytes of encapsulation have the length of the set', () {
      for (final kem in sets) {
        final n = randomSize(kem);
        final ek = Uint8List(kem.encapsulationKeySize);
        for (final i in [0, kem.sharedSecretSize - 1, n - 1, n + 1, 4 * n]) {
          expect(
              () => $frodoEncaps(kem, ek, Uint8List(i)),
              throwsWith<ArgumentError>(
                  'Invalid argument (random): length must be $n bytes: $i'),
              reason: '${kem.name} length: $i');
        }
      }
      expect(randomSize(salted[0]), 48);
      expect(randomSize(ephemeral[0]), 16);
    });

    test('the hook takes no other KEM', () {
      final kem = MLKEM.kem512();
      expect(
          () => $frodoEncaps(kem, Uint8List(800), Uint8List(32)),
          throwsWith<ArgumentError>(
              'Invalid argument (kem): not a FrodoKEM: "ML-KEM-512"'));
    });

    test('encaps refuses an encapsulation key of another length', () {
      for (final kem in sets) {
        final n = kem.encapsulationKeySize;
        for (final i in [0, n - 1, n + 1, kem.decapsulationKeySize]) {
          expect(
              () => kem.encaps(Uint8List(i)),
              throwsWith<ArgumentError>(
                  'Invalid argument (encapsulationKey): length must be $n bytes: $i'),
              reason: '${kem.name} length: $i');
          expect(
              () => $frodoEncaps(kem, Uint8List(i), Uint8List(randomSize(kem))),
              throwsWith<ArgumentError>(
                  'Invalid argument (encapsulationKey): length must be $n bytes: $i'),
              reason: '${kem.name} length: $i');
        }
      }
    });

    test('decaps refuses a key or a cipher text of another length', () {
      for (final kem in sets) {
        final d = kem.decapsulationKeySize, c = kem.cipherTextSize;
        final dk = Uint8List(d), ct = Uint8List(c);
        for (final i in [0, d - 1, d + 1, c]) {
          expect(
              () => kem.decaps(Uint8List(i), ct),
              throwsWith<ArgumentError>(
                  'Invalid argument (decapsulationKey): length must be $d bytes: $i'),
              reason: '${kem.name} length: $i');
        }
        for (final i in [0, c - 1, c + 1, d]) {
          expect(
              () => kem.decaps(dk, Uint8List(i)),
              throwsWith<ArgumentError>(
                  'Invalid argument (cipherText): length must be $c bytes: $i'),
              reason: '${kem.name} length: $i');
        }
      }
    });

    test('a key or cipher text that shrinks after its length check is refused',
        () {
      for (final kem in sets) {
        final e = kem.encapsulationKeySize, d = kem.decapsulationKeySize;
        final c = kem.cipherTextSize;
        expect(
            () => kem.encaps(ShrinkingList(Uint8List(e), e ~/ 2)),
            throwsWith<ArgumentError>(
                'Invalid argument (encapsulationKey): length must be $e bytes: ${e ~/ 2}'),
            reason: '${kem.name} ek');
        expect(
            () => kem.decaps(ShrinkingList(Uint8List(d), d ~/ 2), Uint8List(c)),
            throwsWith<ArgumentError>(
                'Invalid argument (decapsulationKey): length must be $d bytes: ${d ~/ 2}'),
            reason: '${kem.name} dk');
        expect(
            () => kem.decaps(Uint8List(d), ShrinkingList(Uint8List(c), c - 1)),
            throwsWith<ArgumentError>(
                'Invalid argument (cipherText): length must be $c bytes: ${c - 1}'),
            reason: '${kem.name} ct');
      }
    });

    test('FrodoKEM and eFrodoKEM do not take each other\'s cipher text', () {
      final kem = salted[0], other = ephemeral[0];
      final keys = kem.keygen();
      final enc = kem.encaps(keys.encapsulationKey);
      // the keys are as long in both, the cipher text is not
      expect(
          () => other.decaps(keys.decapsulationKey, enc.cipherText),
          throwsWith<ArgumentError>(
              'Invalid argument (cipherText): length must be 9720 bytes: 9752'));
      expect(
          () => salted[2].encaps(keys.encapsulationKey),
          throwsWith<ArgumentError>(
              'Invalid argument (encapsulationKey): length must be 15632 bytes: 9616'));
    });
  });
}
