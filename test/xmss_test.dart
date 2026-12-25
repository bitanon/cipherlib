// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:test/test.dart';

import 'fixtures/xmss_vectors.dart';
import 'utils.dart';

const xmss = XMSS();
const xmssmt = XMSSMT();

/// Whether this runs on the web, as JavaScript or WebAssembly
const bool isWeb = bool.fromEnvironment('dart.library.js_interop');

/// The parameter sets of XMSS by their numbers (RFC 8391, section 5.3, and
/// NIST SP 800-208, Tables 10 to 13): a name gives the hash function, the
/// height of the tree, and the bit length of a hash value.
const xmssSets = <int, String>{
  0x01: 'XMSS-SHA2_10_256',
  0x02: 'XMSS-SHA2_16_256',
  0x03: 'XMSS-SHA2_20_256',
  0x0D: 'XMSS-SHA2_10_192',
  0x0E: 'XMSS-SHA2_16_192',
  0x0F: 'XMSS-SHA2_20_192',
  0x10: 'XMSS-SHAKE256_10_256',
  0x11: 'XMSS-SHAKE256_16_256',
  0x12: 'XMSS-SHAKE256_20_256',
  0x13: 'XMSS-SHAKE256_10_192',
  0x14: 'XMSS-SHAKE256_16_192',
  0x15: 'XMSS-SHAKE256_20_192',
};

/// The parameter sets of XMSS^MT by their numbers (RFC 8391, section 5.4,
/// and NIST SP 800-208, Tables 14 to 17): a name gives the hash function,
/// the height of the whole tree over its number of layers, and the bit
/// length of a hash value.
const xmssmtSets = <int, String>{
  0x01: 'XMSSMT-SHA2_20/2_256',
  0x02: 'XMSSMT-SHA2_20/4_256',
  0x03: 'XMSSMT-SHA2_40/2_256',
  0x04: 'XMSSMT-SHA2_40/4_256',
  0x05: 'XMSSMT-SHA2_40/8_256',
  0x06: 'XMSSMT-SHA2_60/3_256',
  0x07: 'XMSSMT-SHA2_60/6_256',
  0x08: 'XMSSMT-SHA2_60/12_256',
  0x21: 'XMSSMT-SHA2_20/2_192',
  0x22: 'XMSSMT-SHA2_20/4_192',
  0x23: 'XMSSMT-SHA2_40/2_192',
  0x24: 'XMSSMT-SHA2_40/4_192',
  0x25: 'XMSSMT-SHA2_40/8_192',
  0x26: 'XMSSMT-SHA2_60/3_192',
  0x27: 'XMSSMT-SHA2_60/6_192',
  0x28: 'XMSSMT-SHA2_60/12_192',
  0x29: 'XMSSMT-SHAKE256_20/2_256',
  0x2A: 'XMSSMT-SHAKE256_20/4_256',
  0x2B: 'XMSSMT-SHAKE256_40/2_256',
  0x2C: 'XMSSMT-SHAKE256_40/4_256',
  0x2D: 'XMSSMT-SHAKE256_40/8_256',
  0x2E: 'XMSSMT-SHAKE256_60/3_256',
  0x2F: 'XMSSMT-SHAKE256_60/6_256',
  0x30: 'XMSSMT-SHAKE256_60/12_256',
  0x31: 'XMSSMT-SHAKE256_20/2_192',
  0x32: 'XMSSMT-SHAKE256_20/4_192',
  0x33: 'XMSSMT-SHAKE256_40/2_192',
  0x34: 'XMSSMT-SHAKE256_40/4_192',
  0x35: 'XMSSMT-SHAKE256_40/8_192',
  0x36: 'XMSSMT-SHAKE256_60/3_192',
  0x37: 'XMSSMT-SHAKE256_60/6_192',
  0x38: 'XMSSMT-SHAKE256_60/12_192',
};

/// Every valid vector, of both sources
const vectors = [...xmssKeyVectors, ...xmssPathVectors];

Map<String, String> named(String name) =>
    vectors.firstWhere((v) => v['name'] == name);

Uint8List bytesOf(Map<String, String> v, String key) => fromHex(v[key]!);

bool isMT(String name) => name.startsWith('XMSSMT-');

/// The byte length n of a hash value, the height h and the number of layers
/// d of the set [name]
List<int> shapeOf(String name) {
  final parts = name.split('_');
  final tree = parts[1].split('/');
  return [
    int.parse(parts[2]) >> 3,
    int.parse(tree[0]),
    tree.length == 1 ? 1 : int.parse(tree[1]),
  ];
}

/// The byte length of the leaf number in a signature of the set [name]
/// (RFC 8391, sections 4.1.8 and 4.2.3)
int indexSize(String name) => isMT(name) ? (shapeOf(name)[1] + 7) >> 3 : 4;

/// The byte length of a signature of the set [name]: the leaf number, r,
/// and for each layer the 2n + 3 values of a one-time signature and a path
int sizeOf(String name) {
  final s = shapeOf(name);
  final n = s[0], h = s[1], d = s[2];
  return indexSize(name) + n + d * (2 * n + 3) * n + h * n;
}

/// Verifies with the scheme of the set [name]
bool verify(String name, List<int> pk, List<int> message, List<int> sig) =>
    isMT(name)
        ? xmssmt.verify(pk, message, sig)
        : xmss.verify(pk, message, sig);

/// [data] with the bits of [mask] changed in the byte at [at]
Uint8List flip(List<int> data, int at, [int mask = 1]) =>
    Uint8List.fromList(data)..[at] ^= mask;

/// [data] with the 4 bytes at [at] replaced by the number [v]
Uint8List withU32(List<int> data, int at, int v) => Uint8List.fromList(data)
  ..[at] = v >>> 24
  ..[at + 1] = v >>> 16
  ..[at + 2] = v >>> 8
  ..[at + 3] = v;

/// The places of a signature of the set [name]: the ends of each of its
/// fields, by name, in the first layer, a middle one and the last.
Map<String, int> places(String name) {
  final s = shapeOf(name);
  final n = s[0], h = s[1], d = s[2];
  final idx = indexSize(name);
  final len = 2 * n + 3;
  final th = h ~/ d;
  final out = {
    'the low byte of the leaf number': idx - 1,
    'the first byte of r': idx,
    'the last byte of r': idx + n - 1,
  };
  for (final i in {0, d >> 1, d - 1}) {
    final w = idx + n + i * (len + th) * n;
    final path = w + len * n;
    out['layer $i, the first byte of the first value'] = w;
    out['layer $i, a byte of a middle value'] = w + n * (len >> 1) + 5;
    out['layer $i, the last byte of the last value'] = path - 1;
    out['layer $i, the first byte of the path'] = path;
    out['layer $i, the last byte of the path'] = path + th * n - 1;
  }
  return out;
}

/// The vectors of the tests that verify each many times: a tree of each
/// hash function, and of XMSS^MT two layers, eight, and three with a leaf
/// number of 60 bits. The web, where a hash takes several times as long,
/// takes every second: where a field lies in a signature is the same
/// arithmetic on every platform, and the known answers run every set there.
final cases = [
  for (int i = 0; i < caseNames.length; i += isWeb ? 2 : 1) named(caseNames[i]),
];

const caseNames = [
  'XMSS-SHA2_10_256',
  'XMSSMT-SHAKE256_40/8_256',
  'XMSS-SHAKE256_10_192',
  'XMSSMT-SHA2_20/2_192',
  'XMSSMT-SHA2_60/3_256',
  'XMSS-SHA2_10_192',
  'XMSS-SHAKE256_10_256',
];

const setError = 'Invalid argument(s) (publicKey): the parameter set must be '
    'one of NIST SP 800-208';

String lengthOf(int length, String sizes) =>
    'Invalid argument (publicKey): length must be $sizes bytes: $length';

void main() {
  group('XMSS parameters', () {
    test('names', () {
      expect(xmss.name, 'XMSS');
      expect(xmssmt.name, 'XMSSMT');
    });

    test('the fixtures hold every parameter set, under its number', () {
      final seen = <String>{};
      for (final v in vectors) {
        final name = v['name']!;
        final pk = bytesOf(v, 'publicKey');
        final oid = (pk[0] << 24) | (pk[1] << 16) | (pk[2] << 8) | pk[3];
        expect((isMT(name) ? xmssmtSets : xmssSets)[oid], name);
        expect(pk.length, 4 + 2 * shapeOf(name)[0], reason: name);
        expect(bytesOf(v, 'signature').length, sizeOf(name), reason: name);
        expect(seen.add(name), isTrue, reason: name);
      }
      expect(seen, {...xmssSets.values, ...xmssmtSets.values});
    });
  });

  group('XMSS known answers: go-xmssmt', () {
    for (final v in xmssKeyVectors) {
      test(v['name'], () {
        expect(
          verify(
            v['name']!,
            bytesOf(v, 'publicKey'),
            bytesOf(v, 'message'),
            bytesOf(v, 'signature'),
          ),
          isTrue,
        );
      });
    }
  });

  group('XMSS known answers: the reference code', () {
    for (final v in xmssPathVectors) {
      test(v['name'], () {
        expect(
          verify(
            v['name']!,
            bytesOf(v, 'publicKey'),
            bytesOf(v, 'message'),
            bytesOf(v, 'signature'),
          ),
          isTrue,
        );
      });
    }
  });

  group('XMSS paths agree', () {
    test('every list type of a key, a message and a signature', () {
      // SHA-256/192 with a tree of height 10: the smallest signature
      for (final name in ['XMSS-SHA2_10_192', 'XMSSMT-SHAKE256_20/4_192']) {
        final v = named(name);
        eachInputType([
          bytesOf(v, 'publicKey'),
          bytesOf(v, 'message'),
          bytesOf(v, 'signature'),
        ], (type, inputs) {
          expect(verify(name, inputs[0], inputs[1], inputs[2]), isTrue,
              reason: '$name: $type');
        });
      }
    });

    test('a list keeps the low 8 bits of each element', () {
      final v = named('XMSS-SHAKE256_10_192');
      final pk = bytesOf(v, 'publicKey');
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      List<int> wide(List<int> data) => [for (final b in data) b + 0x4500];
      expect(xmss.verify(wide(pk), message, sig), isTrue);
      expect(xmss.verify(pk, wide(message), sig), isTrue);
      expect(xmss.verify(pk, message, wide(sig)), isTrue);
    });

    test('no call changes its inputs', () {
      final v = named('XMSSMT-SHA2_20/4_256');
      final pk = bytesOf(v, 'publicKey');
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      expect(xmssmt.verify(pk, message, sig), isTrue);
      expect(xmssmt.verify(pk, message, flip(sig, 9)), isFalse);
      expect(toHex(pk), v['publicKey']);
      expect(toHex(message), v['message']);
      expect(toHex(sig), v['signature']);
    });
  });

  group('XMSS rejection', () {
    test('a change in any field of a signature', () {
      for (final v in cases) {
        final name = v['name']!;
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        int i = 0;
        places(name).forEach((place, at) {
          // a low bit and a high bit in turn
          final mask = (i++).isEven ? 1 : 0x80;
          expect(verify(name, pk, message, flip(sig, at, mask)), isFalse,
              reason: '$name: $place');
        });
      }
    });

    // The reference code and go-xmssmt verify these: only the check of the
    // leaf number refuses them.
    test('a leaf the tree does not have, under a valid signature', () {
      for (final v in xmssPastTreeVectors) {
        final name = v['name']!;
        final sig = bytesOf(v, 'signature');
        expect(sig.length, sizeOf(name));
        expect(
          verify(name, bytesOf(v, 'publicKey'), bytesOf(v, 'message'), sig),
          isFalse,
          reason: name,
        );
      }
    });

    test('a leaf number past the tree', () {
      for (final v in vectors) {
        final name = v['name']!;
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final h = shapeOf(name)[1];
        final bits = indexSize(name) << 3;
        // each bit of the number above the height of the tree
        for (int bit = h; bit < bits; ++bit) {
          final at = (bits - 1 - bit) >> 3;
          expect(sig[at] & (1 << (bit & 7)), 0, reason: name);
          expect(
            verify(name, pk, message, flip(sig, at, 1 << (bit & 7))),
            isFalse,
            reason: '$name: bit $bit',
          );
        }
      }
    });

    test('a changed, shorter or longer message', () {
      for (final v in cases) {
        final name = v['name']!;
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final n = message.length;
        if (n > 0) {
          expect(verify(name, pk, flip(message, 0), sig), isFalse);
          expect(verify(name, pk, flip(message, n - 1, 0x80), sig), isFalse);
          expect(verify(name, pk, message.sublist(1), sig), isFalse);
        }
        expect(verify(name, pk, [...message, 0], sig), isFalse, reason: name);
      }
    });

    test('a signature of another length', () {
      for (final v in vectors) {
        final name = v['name']!;
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final n = sig.length;
        for (final cut in [0, 1, 3, 4, 8, 40, n >> 1, n - 24, n - 1]) {
          expect(verify(name, pk, message, sig.sublist(0, cut)), isFalse,
              reason: '$name: $cut bytes');
        }
        expect(verify(name, pk, message, [...sig, 0]), isFalse);
        expect(verify(name, pk, message, [...sig, ...sig]), isFalse);
        expect(verify(name, pk, message, sig.sublist(1)), isFalse);
      }
    });

    test('a signature under the number of another set', () {
      // SHA-256 and SHAKE256 sets of one shape have keys and signatures of
      // one length: only the hash function tells them apart
      for (final v in cases) {
        final name = v['name']!;
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        int same = 0;
        (isMT(name) ? xmssmtSets : xmssSets).forEach((oid, other) {
          if (other == name || shapeOf(other)[0] != shapeOf(name)[0]) return;
          if (sizeOf(other) == sizeOf(name)) same++;
          expect(verify(name, withU32(pk, 0, oid), message, sig), isFalse,
              reason: '$name as $other');
        });
        expect(same, 1, reason: name);
      }
    });

    test('a changed public key of the same set', () {
      for (final v in cases) {
        final name = v['name']!;
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        final n = shapeOf(name)[0];
        // the ends of the root and of the seed
        for (final at in [4, 3 + n, 4 + n, pk.length - 1]) {
          expect(verify(name, flip(pk, at), message, sig), isFalse,
              reason: '$name: byte $at of the key');
        }
      }
    });

    test('a root that differs from the key\'s, but not in its last byte', () {
      // A change in the root of a key changes the hash of the message, and
      // with it every byte of the root a signature leads to. With this
      // change that root has the last byte of the key's, found by a search
      // of some 256 changes: a compare that kept only its last difference
      // would accept it.
      final v = named('XMSS-SHA2_10_192');
      final pk = flip(bytesOf(v, 'publicKey'), 4 + 1, 0x68);
      expect(
        xmss.verify(pk, bytesOf(v, 'message'), bytesOf(v, 'signature')),
        isFalse,
      );
    });

    test('a key of the other scheme', () {
      // The two schemes number their sets apart: 1 to 3 are sets of both,
      // with signatures of other lengths, and no other number of one is a
      // set of the other.
      for (final v in vectors) {
        final name = v['name']!;
        final pk = bytesOf(v, 'publicKey');
        final message = bytesOf(v, 'message');
        final sig = bytesOf(v, 'signature');
        bool other() => isMT(name)
            ? xmss.verify(pk, message, sig)
            : xmssmt.verify(pk, message, sig);
        if (pk[3] <= 3) {
          expect(other(), isFalse, reason: name);
        } else {
          expect(other, throwsWith<ArgumentError>(setError), reason: name);
        }
      }
    });

    test('a public key of another length throws', () {
      final v = named('XMSS-SHA2_10_256');
      final w = named('XMSSMT-SHAKE256_20/2_192');
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      final pk = bytesOf(v, 'publicKey');
      final short = bytesOf(w, 'publicKey');
      expect(pk.length, 68);
      expect(short.length, 52);
      for (final n in [0, 1, 3]) {
        expect(
          () => xmss.verify(pk.sublist(0, n), message, sig),
          throwsWith<ArgumentError>(lengthOf(n, 'one of [52, 68]')),
        );
        expect(
          () => xmssmt.verify(short.sublist(0, n), message, sig),
          throwsWith<ArgumentError>(lengthOf(n, 'one of [52, 68]')),
        );
      }
      for (final n in [4, 36, 52, 67, 69]) {
        expect(
          () => xmss.verify([...pk, 0].sublist(0, n), message, sig),
          throwsWith<ArgumentError>(lengthOf(n, '68')),
        );
      }
      for (final n in [4, 28, 51, 53, 68]) {
        expect(
          () => xmssmt.verify([...short, ...pk].sublist(0, n), message, sig),
          throwsWith<ArgumentError>(lengthOf(n, '52')),
        );
      }
    });

    test('a public key of a set that is not of SP 800-208 throws', () {
      final v = named('XMSS-SHA2_10_256');
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      final pk = bytesOf(v, 'publicKey');
      // RFC 8391 also has sets on SHA-512, SHAKE128, and SHAKE256 with 64
      // bytes: 4 to 12 of XMSS, and 9 to 32 of XMSS^MT
      final numbers = [
        for (int oid = 0; oid < 0x48; ++oid) oid,
        0x101,
        0x1000001,
        0x80000001,
        0xFFFFFFFF,
      ];
      for (final oid in numbers) {
        for (final mt in [false, true]) {
          final key = withU32(pk, 0, oid);
          bool run() => mt
              ? xmssmt.verify(key, message, sig)
              : xmss.verify(key, message, sig);
          final name = (mt ? xmssmtSets : xmssSets)[oid];
          if (name == null) {
            expect(run, throwsWith<ArgumentError>(setError),
                reason: 'set $oid of ${mt ? 'XMSS^MT' : 'XMSS'}');
          } else if (shapeOf(name)[0] == 32) {
            expect(run(), name == v['name'], reason: name);
          } else {
            expect(run, throwsWith<ArgumentError>(lengthOf(68, '52')),
                reason: name);
          }
        }
      }
      // the set comes before the length
      expect(
        () => xmss.verify(withU32(pk, 0, 4).sublist(0, 4), message, sig),
        throwsWith<ArgumentError>(setError),
      );
    });

    test('a list that changes its length', () {
      final v = named('XMSS-SHA2_10_192');
      final pk = bytesOf(v, 'publicKey');
      final message = bytesOf(v, 'message');
      final sig = bytesOf(v, 'signature');
      // A key and a signature are copied once, and every length checked is
      // the copy's: whichever length the copy took, the answer is that of
      // its bytes, with no read past them.
      for (final later in [0, 4, 100, sig.length - 1]) {
        expect(
          xmss.verify(pk, message, ShrinkingList(sig, later)),
          anyOf(isTrue, isFalse),
        );
        try {
          expect(
            xmss.verify(ShrinkingList(pk, later), message, sig),
            anyOf(isTrue, isFalse),
          );
        } on ArgumentError catch (e) {
          expect('$e', startsWith('Invalid argument (publicKey): length'));
        }
      }
    });
  });
}
