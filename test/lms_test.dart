// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:test/test.dart';

import 'fixtures/lms_vectors.dart';
import 'utils.dart';

const lms = LMS();
const hss = HSS();

/// Whether this runs on the web, as JavaScript or WebAssembly
const bool isWeb = bool.fromEnvironment('dart.library.js_interop');

/// The vectors of a test that verifies each many times with one byte
/// changed: all of them, or every third on the web, where a hash takes
/// several times as long. Where a field lies in a signature is the same
/// arithmetic on every platform, and the known answers run every set there.
List<Map<String, String>> changed(List<Map<String, String>> vectors) => [
      for (int i = 0; i < vectors.length; i += isWeb ? 3 : 1) vectors[i],
    ];

/// n and p of each LM-OTS type: the byte length of a hash value and the
/// number of them in a one-time signature (RFC 8554, Table 1, and RFC 9858,
/// Table 1)
const otsParams = <int, List<int>>{
  0x01: [32, 265],
  0x02: [32, 133],
  0x03: [32, 67],
  0x04: [32, 34],
  0x05: [24, 200],
  0x06: [24, 101],
  0x07: [24, 51],
  0x08: [24, 26],
  0x09: [32, 265],
  0x0A: [32, 133],
  0x0B: [32, 67],
  0x0C: [32, 34],
  0x0D: [24, 200],
  0x0E: [24, 101],
  0x0F: [24, 51],
  0x10: [24, 26],
};

/// m and h of each LMS type: the byte length of a node and the height of the
/// tree (RFC 8554, Table 2, and RFC 9858, Table 2)
const lmsParams = <int, List<int>>{
  0x05: [32, 5],
  0x06: [32, 10],
  0x07: [32, 15],
  0x08: [32, 20],
  0x09: [32, 25],
  0x0A: [24, 5],
  0x0B: [24, 10],
  0x0C: [24, 15],
  0x0D: [24, 20],
  0x0E: [24, 25],
  0x0F: [32, 5],
  0x10: [32, 10],
  0x11: [32, 15],
  0x12: [32, 20],
  0x13: [32, 25],
  0x14: [24, 5],
  0x15: [24, 10],
  0x16: [24, 15],
  0x17: [24, 20],
  0x18: [24, 25],
};

/// The hash function of an LMS type or an LM-OTS type, as a number from 0
/// to 3: SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192
int lmsFamily(int type) => (type - 5) ~/ 5;
int otsFamily(int type) => (type - 1) ~/ 4;

Uint8List bytesOf(Map<String, String> v, String key) => fromHex(v[key]!);

/// [data] with the bits of [mask] changed in the byte at [at]
Uint8List flip(List<int> data, int at, [int mask = 1]) =>
    Uint8List.fromList(data)..[at] ^= mask;

/// [data] with the 4 bytes at [at] replaced by the number [v]
Uint8List withU32(List<int> data, int at, int v) => Uint8List.fromList(data)
  ..[at] = v >>> 24
  ..[at + 1] = v >>> 16
  ..[at + 2] = v >>> 8
  ..[at + 3] = v;

/// The places of an LMS signature of the types in an LMS public key, the
/// key at [k] in [pk] and the signature from [s]: the ends of each of its
/// fields, by name.
Map<String, int> places(List<int> pk, int k, int s) {
  final n = otsParams[pk[k + 7]]![0];
  final p = otsParams[pk[k + 7]]![1];
  final h = lmsParams[pk[k + 3]]![1];
  final t = s + 8 + n * (p + 1);
  return {
    'the low byte of q': s + 3,
    'the first byte of the LM-OTS type': s + 4,
    'the last byte of the LM-OTS type': s + 7,
    'the first byte of C': s + 8,
    'the last byte of C': s + 8 + n - 1,
    'the first byte of y[0]': s + 8 + n,
    'a byte of the middle y': s + 8 + n + n * (p >> 1) + 5,
    'the last byte of the last y': t - 1,
    'the first byte of the LMS type': t,
    'the last byte of the LMS type': t + 3,
    'the first byte of the path': t + 4,
    'the last byte of the path': t + 4 + n * h - 1,
  };
}

/// The byte length of an LMS signature of the types in the LMS public key
/// at [k] in [pk]
int sizeOf(List<int> pk, int k) {
  final n = otsParams[pk[k + 7]]![0];
  final p = otsParams[pk[k + 7]]![1];
  final h = lmsParams[pk[k + 3]]![1];
  return 12 + n * (p + 1) + n * h;
}

const typesError = 'Invalid argument(s) (publicKey): the LMS and LM-OTS '
    'types must be types of one hash function';

const levelsError =
    'Invalid argument(s) (publicKey): the number of levels must be 1 to 8';

String lengthOf(int length, String sizes) =>
    'Invalid argument (publicKey): length must be $sizes bytes: $length';

void main() {
  group('LMS parameters', () {
    test('names', () {
      expect(lms.name, 'LMS');
      expect(hss.name, 'HSS');
    });

    test('the fixtures hold every LMS type and every LM-OTS type', () {
      final seenLms = <int>{};
      final seenOts = <int>{};
      for (final v in lmsReferenceVectors) {
        final pk = bytesOf(v, 'publicKey');
        seenLms.add(pk[3]);
        seenOts.add(pk[7]);
        expect(bytesOf(v, 'signature').length, sizeOf(pk, 0),
            reason: v['name']);
      }
      expect(seenLms, lmsParams.keys.toSet());
      expect(seenOts, otsParams.keys.toSet());
    });
  });

  group('HSS known answers: RFC 8554 and RFC 9858', () {
    for (final v in hssRfcVectors) {
      test(v['name'], () {
        expect(
          hss.verify(
            bytesOf(v, 'publicKey'),
            bytesOf(v, 'message'),
            bytesOf(v, 'signature'),
          ),
          isTrue,
        );
      });
    }
  });

  group('LMS known answers: NIST ACVP', () {
    for (final v in lmsAcvpVectors) {
      test(v['name'], () {
        expect(
          lms.verify(
            bytesOf(v, 'publicKey'),
            bytesOf(v, 'message'),
            bytesOf(v, 'signature'),
          ),
          v['valid'] == 'true',
        );
      });
    }
  });

  group('LMS known answers: pyhsslms', () {
    for (final v in lmsReferenceVectors) {
      test(v['name'], () {
        expect(
          lms.verify(
            bytesOf(v, 'publicKey'),
            bytesOf(v, 'message'),
            bytesOf(v, 'signature'),
          ),
          isTrue,
        );
      });
    }
  });

  group('HSS known answers: pyhsslms', () {
    for (final v in hssReferenceVectors) {
      test(v['name'], () {
        expect(
          hss.verify(
            bytesOf(v, 'publicKey'),
            bytesOf(v, 'message'),
            bytesOf(v, 'signature'),
          ),
          isTrue,
        );
      });
    }
  });

  group('LMS paths agree', () {
    test('HSS of one level is LMS with 4 bytes in front', () {
      for (final v in [...hssRfcVectors, ...hssReferenceVectors]) {
        final pk = bytesOf(v, 'publicKey');
        if (pk[3] != 1) continue;
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        expect(lms.verify(pk.sublist(4), message, sig.sublist(4)), isTrue,
            reason: v['name']);
      }
      for (final v in lmsReferenceVectors.take(8)) {
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        expect(
          hss.verify([0, 0, 0, 1, ...pk], message, [0, 0, 0, 0, ...sig]),
          isTrue,
          reason: v['name'],
        );
      }
    });

    test('every list type of a key, a message and a signature', () {
      // SHA-256/192 with W = 8: the smallest signature
      final v = hssRfcVectors[2];
      final pk = bytesOf(v, 'publicKey');
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      inputTypes(pk).forEach((type, input) {
        expect(hss.verify(input, message, sig), isTrue, reason: 'key: $type');
        expect(lms.verify(input.sublist(4), message, sig.sublist(4)), isTrue,
            reason: 'key: $type');
      });
      inputTypes(message).forEach((type, input) {
        expect(hss.verify(pk, input, sig), isTrue, reason: 'message: $type');
      });
      inputTypes(sig).forEach((type, input) {
        expect(hss.verify(pk, message, input), isTrue,
            reason: 'signature: $type');
        expect(hss.verify(pk, message, flip(input, 700)), isFalse,
            reason: 'signature: $type');
      });
    });

    test('a list keeps the low 8 bits of each element', () {
      final v = hssRfcVectors[2];
      final pk = bytesOf(v, 'publicKey');
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      List<int> wide(List<int> data) => [for (final b in data) b + 0x4500];
      expect(hss.verify(wide(pk), message, sig), isTrue);
      expect(hss.verify(pk, wide(message), sig), isTrue);
      expect(hss.verify(pk, message, wide(sig)), isTrue);
    });
  });

  group('LMS rejection', () {
    test('a change in any field of a signature', () {
      for (final v in changed(lmsReferenceVectors)) {
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        places(pk, 0, 0).forEach((place, at) {
          expect(lms.verify(pk, message, flip(sig, at)), isFalse,
              reason: '${v['name']}: $place');
          expect(lms.verify(pk, message, flip(sig, at, 0x80)), isFalse,
              reason: '${v['name']}: the high bit of $place');
        });
      }
    });

    test('a leaf number past the tree', () {
      for (final v in lmsReferenceVectors) {
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final h = lmsParams[pk[3]]![1];
        for (final q in [1 << h, (1 << h) + sig[3], 1 << 31, 0xFFFFFFFF]) {
          expect(lms.verify(pk, message, withU32(sig, 0, q)), isFalse,
              reason: '${v['name']}: q = $q');
        }
      }
    });

    test('a changed, shorter or longer message', () {
      for (final v in lmsReferenceVectors) {
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final n = message.length;
        if (n > 0) {
          expect(lms.verify(pk, flip(message, 0), sig), isFalse);
          expect(lms.verify(pk, flip(message, n - 1, 0x80), sig), isFalse);
          expect(lms.verify(pk, message.sublist(1), sig), isFalse);
        }
        expect(lms.verify(pk, [...message, 0], sig), isFalse,
            reason: v['name']);
      }
    });

    test('a signature of another length', () {
      for (final v in lmsReferenceVectors) {
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final n = sig.length;
        for (final cut in [0, 1, 4, 7, 8, 11, 12, n >> 1, n - 24, n - 1]) {
          expect(lms.verify(pk, message, sig.sublist(0, cut)), isFalse,
              reason: '${v['name']}: $cut bytes');
        }
        expect(lms.verify(pk, message, [...sig, 0]), isFalse);
        expect(lms.verify(pk, message, [...sig, ...sig]), isFalse);
        expect(lms.verify(pk, message, sig.sublist(1)), isFalse);
      }
    });

    test('a signature of another parameter set', () {
      // every signature under the key of the next vector, with the
      // identifier and the root of its own
      for (int i = 0; i < lmsReferenceVectors.length; ++i) {
        final v = lmsReferenceVectors[i];
        final w = lmsReferenceVectors[(i + 1) % lmsReferenceVectors.length];
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final pk = bytesOf(v, 'publicKey');
        final other = bytesOf(w, 'publicKey');
        expect(lms.verify(other, message, sig), isFalse, reason: v['name']);
        // the types of the other set, of the same hash length
        if (other.length == pk.length) {
          final mixed = Uint8List.fromList(pk)..setRange(0, 8, other);
          expect(lms.verify(mixed, message, sig), isFalse, reason: v['name']);
        }
      }
    });

    test('a signature with the types of another set, at its own length', () {
      // The types of a signature are checked, not only its length: SHA-256
      // and SHAKE256 sets of one shape have signatures of one length.
      for (final v in lmsReferenceVectors) {
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final n = otsParams[pk[7]]![0];
        final p = otsParams[pk[7]]![1];
        final t = 8 + n * (p + 1);
        // the same shape in the other hash function: 8 LM-OTS types and 10
        // LMS types further, or back
        final ots = pk[7] > 8 ? pk[7] - 8 : pk[7] + 8;
        final type = pk[3] > 14 ? pk[3] - 10 : pk[3] + 10;
        expect(lms.verify(pk, message, withU32(sig, 4, ots)), isFalse);
        expect(lms.verify(pk, message, withU32(sig, t, type)), isFalse);
        expect(
          lms.verify(pk, message, withU32(withU32(sig, 4, ots), t, type)),
          isFalse,
          reason: v['name'],
        );
      }
    });

    test('a changed public key of the same types', () {
      for (final v in changed(lmsReferenceVectors)) {
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        for (final at in [8, 15, 23, 24, pk.length - 1]) {
          expect(lms.verify(flip(pk, at), message, sig), isFalse,
              reason: '${v['name']}: byte $at of the key');
          expect(lms.verify(flip(pk, at, 0x80), message, sig), isFalse);
        }
      }
    });

    test('a public key of another length throws', () {
      final v = lmsReferenceVectors[0];
      final w = lmsReferenceVectors[5];
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      final pk = bytesOf(v, 'publicKey');
      final short = bytesOf(w, 'publicKey');
      expect(pk.length, 56);
      expect(short.length, 48);
      for (final n in [0, 1, 4, 7]) {
        expect(
          () => lms.verify(pk.sublist(0, n), message, sig),
          throwsWith<ArgumentError>(lengthOf(n, 'one of [48, 56]')),
        );
      }
      for (final n in [8, 24, 47, 48, 55]) {
        expect(
          () => lms.verify(pk.sublist(0, n), message, sig),
          throwsWith<ArgumentError>(lengthOf(n, '56')),
        );
      }
      for (final n in [8, 47]) {
        expect(
          () => lms.verify(short.sublist(0, n), message, sig),
          throwsWith<ArgumentError>(lengthOf(n, '48')),
        );
      }
      expect(
        () => lms.verify([...pk, 0], message, sig),
        throwsWith<ArgumentError>(lengthOf(57, '56')),
      );
      expect(
        () => lms.verify([...short, 0], message, sig),
        throwsWith<ArgumentError>(lengthOf(49, '48')),
      );
      // an HSS public key is 4 bytes longer, and starts with its levels
      expect(
        () => lms.verify([0, 0, 0, 1, ...pk], message, sig),
        throwsWith<ArgumentError>(typesError),
      );
    });

    test('a public key with an unknown type throws', () {
      final v = lmsReferenceVectors[0];
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      final pk = bytesOf(v, 'publicKey');
      for (final type in [0, 1, 4, 25, 26, 0x105, 0x1000005, 0x80000005]) {
        expect(
          () => lms.verify(withU32(pk, 0, type), message, sig),
          throwsWith<ArgumentError>(typesError),
          reason: 'LMS type $type',
        );
      }
      for (final type in [0, 17, 18, 0x101, 0x1000001, 0x80000001]) {
        expect(
          () => lms.verify(withU32(pk, 4, type), message, sig),
          throwsWith<ArgumentError>(typesError),
          reason: 'LM-OTS type $type',
        );
      }
      // the types come before the length
      expect(
        () => lms.verify(withU32(pk, 0, 0).sublist(0, 20), message, sig),
        throwsWith<ArgumentError>(typesError),
      );
    });

    test('a public key with types of two hash functions throws', () {
      final message = [1, 2, 3];
      for (final type in lmsParams.keys) {
        for (final ots in otsParams.keys) {
          final n = lmsParams[type]![0];
          final pk = withU32(withU32(Uint8List(24 + n), 0, type), 4, ots);
          final sig = Uint8List(sizeOf(pk, 0));
          if (lmsFamily(type) == otsFamily(ots)) {
            expect(lms.verify(pk, message, sig), isFalse);
          } else {
            expect(
              () => lms.verify(pk, message, sig),
              throwsWith<ArgumentError>(typesError),
              reason: 'LMS type $type with LM-OTS type $ots',
            );
          }
        }
      }
    });

    test('a list that changes its length', () {
      final v = lmsReferenceVectors[5];
      final pk = bytesOf(v, 'publicKey');
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      // A key and a signature are copied once, and every length checked is
      // the copy's: whichever length the copy took, the answer is that of
      // its bytes, with no read past them.
      for (final later in [0, 4, 100, sig.length - 1]) {
        expect(
          lms.verify(pk, message, ShrinkingList(sig, later)),
          anyOf(isTrue, isFalse),
        );
        try {
          expect(
            lms.verify(ShrinkingList(pk, later), message, sig),
            anyOf(isTrue, isFalse),
          );
        } on ArgumentError catch (e) {
          expect('$e', startsWith('Invalid argument (publicKey): length'));
        }
      }
    });
  });

  group('HSS rejection', () {
    // RFC 8554's first test case (two levels of SHA-256), and two, three
    // and eight levels of each other hash function
    final cases = [
      hssRfcVectors[0],
      hssReferenceVectors[3],
      hssReferenceVectors[4],
      hssReferenceVectors[5],
      hssReferenceVectors[6],
      hssReferenceVectors[7],
      hssReferenceVectors[8],
    ];

    /// Where each LMS signature and each signed public key of an HSS
    /// signature starts: `(key, signature)` for each level, the key being
    /// in the public key (-1) for the first.
    List<List<int>> levelsOf(Uint8List pk, Uint8List sig) {
      final out = <List<int>>[];
      List<int> key = pk;
      int k = 4, s = 4;
      for (int i = 0; i < pk[3]; ++i) {
        out.add([i == 0 ? -1 : k, s]);
        // the end of this LMS signature, where the next key starts
        final end = s + sizeOf(key, k);
        if (i == pk[3] - 1) {
          expect(end, sig.length);
          break;
        }
        key = sig;
        k = end;
        s = end + 24 + lmsParams[sig[end + 3]]![0];
      }
      return out;
    }

    test('a change in any field of any level', () {
      // The web takes every third case, the last being the eight levels,
      // and of a case the first two levels and the last
      for (final v in changed(cases)) {
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final levels = levelsOf(pk, sig);
        expect(levels.length, pk[3]);
        for (int i = 0; i < levels.length; ++i) {
          if (isWeb && i > 1 && i < levels.length - 1) continue;
          final k = levels[i][0];
          final s = levels[i][1];
          places(k < 0 ? pk : sig, k < 0 ? 4 : k, s).forEach((place, at) {
            expect(hss.verify(pk, message, flip(sig, at)), isFalse,
                reason: '${v['name']}: level $i, $place');
          });
          if (k >= 0) {
            // the signed public key: its types, identifier and root
            final end = s - 1;
            for (final at in [k, k + 3, k + 4, k + 7, k + 8, k + 23, end]) {
              expect(hss.verify(pk, message, flip(sig, at)), isFalse,
                  reason: '${v['name']}: level $i, byte ${at - k} of its key');
              expect(hss.verify(pk, message, flip(sig, at, 0x80)), isFalse,
                  reason: '${v['name']}: level $i, byte ${at - k} of its key');
            }
          }
        }
      }
    });

    test('a signed public key that is not an LMS public key', () {
      final v = hssReferenceVectors[2];
      final pk = bytesOf(v, 'publicKey');
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      final k = levelsOf(pk, sig)[1][0];
      for (final type in [0, 4, 10, 15, 20, 25, 0x80000005]) {
        expect(hss.verify(pk, message, withU32(sig, k, type)), isFalse,
            reason: 'LMS type $type');
      }
      for (final ots in [0, 5, 9, 13, 17, 0x80000002]) {
        expect(hss.verify(pk, message, withU32(sig, k + 4, ots)), isFalse,
            reason: 'LM-OTS type $ots');
      }
      // cut inside the signed key, and at its end
      for (final cut in [k, k + 3, k + 7, k + 8, k + 55, k + 56]) {
        expect(hss.verify(pk, message, sig.sublist(0, cut)), isFalse,
            reason: '$cut bytes');
      }
    });

    // The first level signed a key whose LMS type is no type, and the last
    // signature verifies if that type is read as a tree of height 5: only
    // the check of the signed key's types refuses it.
    test('a signed public key of no type, under a valid signature', () {
      const v = hssUnknownSignedKeyVector;
      final pk = bytesOf(v, 'publicKey');
      expect(
          lms.verify(pk.sublist(4), bytesOf(v, 'signedKey'),
              bytesOf(v, 'keySignature')),
          isTrue);
      expect(hss.verify(pk, bytesOf(v, 'message'), bytesOf(v, 'signature')),
          isFalse);
    });

    test('another number of levels', () {
      for (final v in cases) {
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final levels = pk[3];
        // in the signature
        for (final n in [0, levels - 2, levels, levels + 1, 8, 0xFFFFFFFF]) {
          if (n < 0) continue;
          expect(hss.verify(pk, message, withU32(sig, 0, n)), isFalse,
              reason: '${v['name']}: $n signed keys');
        }
        // in the public key
        for (int n = 1; n <= 8; ++n) {
          expect(hss.verify(withU32(pk, 0, n), message, sig), n == levels,
              reason: '${v['name']}: $n levels');
        }
      }
    });

    test('a level left out, or given twice', () {
      final v = hssReferenceVectors[6];
      final pk = bytesOf(v, 'publicKey');
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      final levels = levelsOf(pk, sig);
      expect(levels.length, 3);
      // the signature of the second key and that key
      final first = sig.sublist(4, levels[1][1]);
      final rest = sig.sublist(levels[1][1]);
      expect(hss.verify(pk, message, [0, 0, 0, 2, ...first, ...rest]), isTrue);
      expect(hss.verify(pk, message, [0, 0, 0, 1, ...rest]), isFalse);
      expect(hss.verify(pk, message, [0, 0, 0, 2, ...rest]), isFalse);
      expect(
        hss.verify(pk, message, [0, 0, 0, 3, ...first, ...first, ...rest]),
        isFalse,
      );
      expect(
        hss.verify(pk, message, [0, 0, 0, 2, ...first, ...first, ...rest]),
        isFalse,
      );
      // the last signature alone is one of the last key, not of the first
      final last = sig.sublist(levels[2][1]);
      expect(hss.verify(pk, message, [0, 0, 0, 0, ...last]), isFalse);
      expect(
        hss.verify(
          [0, 0, 0, 1, ...sig.sublist(levels[2][0], levels[2][1])],
          message,
          [0, 0, 0, 0, ...last],
        ),
        isTrue,
      );
    });

    test('a changed message or a signature of another length', () {
      for (final v in cases) {
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final n = sig.length;
        expect(hss.verify(pk, flip(message, 0), sig), isFalse);
        expect(hss.verify(pk, [...message, 0], sig), isFalse);
        expect(hss.verify(pk, const [], sig), isFalse);
        for (final cut in [0, 1, 3, 4, 8, 11, 12, n >> 1, n - 1]) {
          expect(hss.verify(pk, message, sig.sublist(0, cut)), isFalse,
              reason: '${v['name']}: $cut bytes');
        }
        expect(hss.verify(pk, message, [...sig, 0]), isFalse);
        expect(hss.verify(pk, message, sig.sublist(4)), isFalse);
      }
    });

    test('a public key that is not an HSS public key throws', () {
      final v = hssRfcVectors[0];
      final pk = bytesOf(v, 'publicKey');
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      for (final n in [0, 9, 0x100, 0x1000002, 0x80000002, 0xFFFFFFFF]) {
        expect(
          () => hss.verify(withU32(pk, 0, n), message, sig),
          throwsWith<ArgumentError>(levelsError),
          reason: '$n levels',
        );
      }
      for (final n in [0, 3, 4, 11]) {
        expect(
          () => hss.verify(pk.sublist(0, n), message, sig),
          throwsWith<ArgumentError>(lengthOf(n, 'one of [52, 60]')),
        );
      }
      for (final n in [12, 52, 59, 61]) {
        expect(
          () => hss.verify([...pk, 0].sublist(0, n), message, sig),
          throwsWith<ArgumentError>(lengthOf(n, '60')),
        );
      }
      // an LMS public key, without its levels
      expect(
        () => hss.verify(pk.sublist(4), message, sig),
        throwsWith<ArgumentError>(typesError),
      );
      expect(
        () => hss.verify(withU32(pk, 4, 0x0A), message, sig),
        throwsWith<ArgumentError>(typesError),
      );
      expect(
        () => hss.verify(withU32(pk, 8, 0x0C), message, sig),
        throwsWith<ArgumentError>(typesError),
      );
      // the types come before the levels
      expect(
        () => hss.verify(withU32(withU32(pk, 0, 9), 8, 0), message, sig),
        throwsWith<ArgumentError>(typesError),
      );
    });
  });
}
