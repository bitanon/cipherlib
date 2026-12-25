// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256, sha512;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/algorithms/x25519/arith_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/x25519/arith_64bit.dart' as vm;
import 'package:cipherlib/src/ec.dart' show $p256Sswu, $p256VrfH;
import 'package:cipherlib/src/ed25519.dart' show $edEll2, $edVrfH;
import 'package:test/test.dart';

import 'fixtures/ecvrf_vectors.dart';
import 'fixtures/hash_to_curve_vectors.dart';
import 'utils.dart';

const suites = {
  'p256Tai': ECVRF.p256Tai(),
  'p256Sswu': ECVRF.p256Sswu(),
  'edwards25519Tai': ECVRF.edwards25519Tai(),
  'edwards25519Ell2': ECVRF.edwards25519Ell2(),
};

/// Whether the suite [name] is on P-256, and whether its hash to the curve
/// is the map of RFC 9380
bool onP256(String name) => name.startsWith('p256');
bool mapped(String name) => name.endsWith('Sswu') || name.endsWith('Ell2');

/// The field prime and the group order of P-256, big-endian, and those of
/// edwards25519, little-endian
const p256P =
    'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff';
const p256N =
    'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551';
const edP = 'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f';
const edL = 'edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010';

/// The number of the big-endian bytes [b]
BigInt big(List<int> b) => BigInt.parse('0${toHex(b)}', radix: 16);

/// The [size] big-endian bytes of [v]
Uint8List bytes(BigInt v, int size) =>
    fromHex(v.toRadixString(16).padLeft(2 * size, '0'));

/// The compressed SEC 1 form of the uncompressed P-256 point [pk]
Uint8List compressed(List<int> pk) =>
    Uint8List.fromList([2 | (pk[64] & 1), ...pk.sublist(1, 33)]);

/// H of the [input] under the public key [pk] as the RFC encodes both, in
/// at most [tries] hashes of try-and-increment
Uint8List pointOf(String name, List<int> pk, List<int> input, int tries) =>
    onP256(name)
        ? $p256VrfH(mapped(name), pk, input, tries)
        : $edVrfH(mapped(name), pk, input, tries);

/// The first hash of try-and-increment in the suite [name], which is the x
/// or the y of no point when the counter of a vector is past 0
Uint8List firstHash(String name, List<int> pk, List<int> input) => onP256(name)
    ? sha256.convert([1, 1, ...pk, ...input, 0, 0]).bytes
    : sha512.convert([3, 1, ...pk, ...input, 0, 0]).bytes.sublist(0, 32);

/// The [proof] with the bytes [part] from [at]
Uint8List patched(List<int> proof, int at, List<int> part) =>
    Uint8List.fromList(proof)..setAll(at, part);

void main() {
  group('ECVRF parameters', () {
    test('names and sizes', () {
      expect({
        for (final e in suites.entries) e.key: e.value.name
      }, {
        'p256Tai': 'ECVRF-P256-SHA256-TAI',
        'p256Sswu': 'ECVRF-P256-SHA256-SSWU',
        'edwards25519Tai': 'ECVRF-EDWARDS25519-SHA512-TAI',
        'edwards25519Ell2': 'ECVRF-EDWARDS25519-SHA512-ELL2',
      });
      suites.forEach((name, vrf) {
        final sizes = [
          vrf.privateKeySize,
          vrf.publicKeySize,
          vrf.proofSize,
          vrf.outputSize,
          vrf.seedSize,
        ];
        expect(
            sizes, onP256(name) ? [32, 65, 81, 32, 40] : [32, 32, 80, 64, 32],
            reason: name);
      });
    });

    test('keygen makes the key pairs of ECDSA on P-256, and of Ed25519', () {
      suites.forEach((name, vrf) {
        final SignatureBase scheme =
            onP256(name) ? const ECDSA.p256() : const Ed25519();
        final a = vrf.keygen();
        final b = vrf.keygen();
        expect(a.privateKey, hasLength(vrf.privateKeySize), reason: name);
        expect(a.publicKey, hasLength(vrf.publicKeySize), reason: name);
        expect(a.privateKey, isNot(equals(b.privateKey)), reason: name);
        expect(vrf.publicKey(a.privateKey), equals(a.publicKey), reason: name);
        final seed = randomBytes(vrf.seedSize);
        final x = vrf.keygen(seed: seed);
        final y = scheme.keygen(seed: seed);
        expect(x.privateKey, equals(y.privateKey), reason: name);
        expect(x.publicKey, equals(y.publicKey), reason: name);
        expect(
            () => vrf.keygen(seed: Uint8List(vrf.seedSize - 1)),
            throwsWith<ArgumentError>('Invalid argument (seed): length must '
                'be ${vrf.seedSize} bytes: ${vrf.seedSize - 1}'),
            reason: name);
      });
    });

    test('a proof is the same one each time, and verifies', () {
      suites.forEach((name, vrf) {
        final keys = vrf.keygen();
        for (final n in [0, 1, 32, 200]) {
          final input = randomBytes(n);
          final proof = vrf.prove(keys.privateKey, input);
          expect(proof, hasLength(vrf.proofSize), reason: name);
          expect(vrf.prove(keys.privateKey, input), equals(proof),
              reason: name);
          final output = vrf.proofToHash(proof);
          expect(output, hasLength(vrf.outputSize), reason: name);
          expect(vrf.verify(keys.publicKey, input, proof), equals(output),
              reason: '$name, $n bytes');
        }
      });
    });

    test('a proof is none of another input, key or suite', () {
      suites.forEach((name, vrf) {
        final keys = vrf.keygen();
        final other = vrf.keygen();
        final input = randomBytes(20);
        final proof = vrf.prove(keys.privateKey, input);
        final output = vrf.proofToHash(proof);
        expect(vrf.verify(keys.publicKey, input, proof), equals(output));
        expect(vrf.verify(other.publicKey, input, proof), isNull, reason: name);
        expect(vrf.verify(keys.publicKey, [...input, 0], proof), isNull,
            reason: name);
        expect(vrf.verify(keys.publicKey, input.sublist(1), proof), isNull,
            reason: name);
        // the other suite of the curve reads the same keys and proofs
        final twin = suites.entries
            .firstWhere((e) => e.key != name && onP256(e.key) == onP256(name))
            .value;
        expect(twin.verify(keys.publicKey, input, proof), isNull, reason: name);
        expect(twin.proofToHash(proof), isNot(equals(output)), reason: name);
        expect(twin.prove(keys.privateKey, input), isNot(equals(proof)),
            reason: name);
      });
    });

    test('P-256 takes a public key in either form', () {
      for (final name in ['p256Tai', 'p256Sswu']) {
        final vrf = suites[name]!;
        final keys = vrf.keygen();
        final input = randomBytes(9);
        final proof = vrf.prove(keys.privateKey, input);
        expect(vrf.verify(compressed(keys.publicKey), input, proof),
            equals(vrf.proofToHash(proof)),
            reason: name);
      }
    });

    test('edwards25519 takes a private key with its public key', () {
      for (final name in ['edwards25519Tai', 'edwards25519Ell2']) {
        final vrf = suites[name]!;
        final keys = vrf.keygen();
        final input = randomBytes(9);
        final both = [...keys.privateKey, ...keys.publicKey];
        expect(vrf.publicKey(both), equals(keys.publicKey), reason: name);
        expect(
            vrf.prove(both, input), equals(vrf.prove(keys.privateKey, input)),
            reason: name);
      }
    });

    test('every list type gives the same proof and output', () {
      suites.forEach((name, vrf) {
        final keys = vrf.keygen();
        final input = randomBytes(37);
        final proof = vrf.prove(keys.privateKey, input);
        final output = vrf.proofToHash(proof);
        eachInputType([keys.privateKey, keys.publicKey, input, proof],
            (type, lists) {
          final copies = [for (final e in lists) List<int>.of(e)];
          expect(vrf.prove(lists[0], lists[2]), equals(proof),
              reason: '$name, $type');
          expect(vrf.verify(lists[1], lists[2], lists[3]), equals(output),
              reason: '$name, $type');
          expect(vrf.proofToHash(lists[3]), equals(output),
              reason: '$name, $type');
          expect(vrf.publicKey(lists[0]), equals(keys.publicKey),
              reason: '$name, $type');
          expect(lists, equals(copies), reason: '$name, $type');
        });
      });
    });
  });

  // https://www.rfc-editor.org/rfc/rfc9381#appendix-B
  group('ECVRF known answers: RFC 9381', () {
    for (final v in ecvrfRfcVectors) {
      final name = v['suite']!;
      test('example ${v['example']}, $name', () {
        final vrf = suites[name]!;
        final sk = fromHex(v['sk']!);
        final pk = fromHex(v['pk']!);
        final input = fromHex(v['alpha']!);
        final proof = fromHex(v['pi']!);
        final output = fromHex(v['beta']!);
        final own = vrf.publicKey(sk);
        expect(toHex(onP256(name) ? compressed(own) : own), v['pk']);
        expect(toHex(vrf.prove(sk, input)), v['pi']);
        expect(vrf.verify(pk, input, proof), equals(output));
        expect(vrf.verify(own, input, proof), equals(output));
        expect(vrf.proofToHash(proof), equals(output));

        // the point of the input, which try-and-increment finds at the
        // counter of the example, and in no fewer hashes
        expect(toHex(pointOf(name, pk, input, 256)), v['h']);
        if (v.containsKey('ctr')) {
          final ctr = int.parse(v['ctr']!);
          expect(toHex(pointOf(name, pk, input, ctr + 1)), v['h']);
          expect(() => pointOf(name, pk, input, ctr),
              throwsWith<StateError>('Bad state: No point in $ctr hashes'));
        }
      });
    }
  });

  // https://crates.io/crates/vrf-rfc9381/0.0.7
  group('ECVRF known answers: vrf-rfc9381', () {
    suites.forEach((name, vrf) {
      test(name, () {
        final vectors = ecvrfRustVectors.where((v) => v['suite'] == name);
        expect(vectors, hasLength(5));
        for (final v in vectors) {
          final sk = fromHex(v['sk']!);
          final input = fromHex(v['alpha']!);
          final proof = fromHex(v['pi']!);
          final reason = '${input.length} bytes';
          expect(toHex(vrf.prove(sk, input)), v['pi'], reason: reason);
          expect(
              vrf.verify(vrf.publicKey(sk), input, proof), fromHex(v['beta']!),
              reason: reason);
          expect(toHex(vrf.proofToHash(proof)), v['beta'], reason: reason);
        }
      });
    });
  });

  group('ECVRF hashing to the curve', () {
    // https://www.rfc-editor.org/rfc/rfc9380#appendix-J.1.2
    test('P256_XMD:SHA-256_SSWU_NU_ of RFC 9380', () {
      final vectors = hashToCurveVectors['P256_XMD:SHA-256_SSWU_NU_']!;
      expect(vectors, hasLength(5));
      for (final v in vectors) {
        final msg = v['msg']!;
        expect(toHex($p256Sswu(msg.codeUnits, v['dst']!.codeUnits)),
            '04${v['x']}${v['y']}',
            reason: '${msg.length} bytes');
      }
    });

    // https://www.rfc-editor.org/rfc/rfc9380#appendix-J.5.2
    test('edwards25519_XMD:SHA-512_ELL2_NU_ of RFC 9380', () {
      final vectors = hashToCurveVectors['edwards25519_XMD:SHA-512_ELL2_NU_']!;
      expect(vectors, hasLength(5));
      for (final v in vectors) {
        final msg = v['msg']!;
        // RFC 8032's encoding: y, little-endian, with the low bit of x on top
        final point = fromHex(v['y']!).reversed.toList();
        point[31] |= (fromHex(v['x']!)[31] & 1) << 7;
        expect(toHex($edEll2(msg.codeUnits, v['dst']!.codeUnits)), toHex(point),
            reason: '${msg.length} bytes');
      }
    });

    test('the suites with a map hash the key, then the input', () {
      // H is encode_to_curve of RFC 9380 for the public key and the input,
      // under the tag of RFC 9381, section 5.4.1.2
      final input = randomBytes(40);
      final a = suites['p256Sswu']!.keygen();
      final pk = compressed(a.publicKey);
      final h = $p256Sswu(
          [...pk, ...input], 'ECVRF_P256_XMD:SHA-256_SSWU_NU_\x02'.codeUnits);
      expect($p256VrfH(true, pk, input, 256), equals(compressed(h)));
      final b = suites['edwards25519Ell2']!.keygen();
      expect(
          $edVrfH(true, b.publicKey, input, 256),
          equals($edEll2([...b.publicKey, ...input],
              'ECVRF_edwards25519_XMD:SHA-512_ELL2_NU_\x04'.codeUnits)));
    });
  });

  group('ECVRF rejection', () {
    test('verify gives null for a proof of another length', () {
      suites.forEach((name, vrf) {
        final keys = vrf.keygen();
        final proof = vrf.prove(keys.privateKey, const [1, 2, 3]);
        for (final bad in [
          <int>[],
          proof.sublist(1),
          proof.sublist(0, proof.length - 1),
          [...proof, 0],
        ]) {
          expect(vrf.verify(keys.publicKey, const [1, 2, 3], bad), isNull,
              reason: '$name, ${bad.length} bytes');
          expect(
              () => vrf.proofToHash(bad),
              throwsWith<ArgumentError>('Invalid argument (proof): length '
                  'must be ${vrf.proofSize} bytes: ${bad.length}'),
              reason: '$name, ${bad.length} bytes');
        }
      });
    });

    test('verify gives null for a proof with any part changed', () {
      suites.forEach((name, vrf) {
        final keys = vrf.keygen();
        final input = randomBytes(12);
        final proof = vrf.prove(keys.privateKey, input);
        final size = vrf.proofSize;
        // Gamma, c and s
        for (final at in [
          size - 80,
          size - 60,
          size - 48,
          size - 33,
          size - 1
        ]) {
          for (final bit in [1, 0x40]) {
            final bad = Uint8List.fromList(proof)..[at] ^= bit;
            expect(vrf.verify(keys.publicKey, input, bad), isNull,
                reason: '$name, byte $at');
          }
        }
      });
    });

    test('P-256 refuses a Gamma that is no compressed point, and an s of n',
        () {
      // example 10 of RFC 9381 found its point at the counter 1, so the hash
      // of the counter 0 is the x of no point
      final v = ecvrfRfcVectors.firstWhere((v) => v['example'] == '10');
      final pk = fromHex(v['pk']!);
      final input = fromHex(v['alpha']!);
      final proof = fromHex(v['pi']!);
      final n = big(fromHex(p256N));
      final none = firstHash('p256Tai', pk, input);
      for (final name in ['p256Tai', 'p256Sswu']) {
        final vrf = suites[name]!;
        final bad = {
          'an uncompressed tag': patched(proof, 0, [4]),
          'a tag of 0': patched(proof, 0, [0]),
          'an x of p': patched(proof, 1, fromHex(p256P)),
          'an x of no point': patched(proof, 1, none),
          's = n': patched(proof, 49, fromHex(p256N)),
          's above n': patched(proof, 49, List.filled(32, 0xff)),
        };
        bad.forEach((what, pi) {
          expect(vrf.verify(pk, input, pi), isNull, reason: '$name, $what');
          expect(
              () => vrf.proofToHash(pi),
              throwsWith<ArgumentError>('Invalid argument(s) (proof): not a '
                  'point, a challenge and a number below n'),
              reason: '$name, $what');
        });
        // s = n - 1 is in range: the proof has an output, and proves nothing
        final last = patched(proof, 49, bytes(n - BigInt.one, 32));
        expect(vrf.proofToHash(last), hasLength(32), reason: name);
        expect(vrf.verify(pk, input, last), isNull, reason: name);
      }
    });

    test('P-256 refuses a proof whose U and V are the point at infinity', () {
      // with s = c x, U = s G - c Y and V = s H - c Gamma have no encoding
      final n = big(fromHex(p256N));
      for (final name in ['p256Tai', 'p256Sswu']) {
        final vrf = suites[name]!;
        final keys = vrf.keygen();
        final input = randomBytes(8);
        final proof = vrf.prove(keys.privateKey, input);
        final c = big(proof.sublist(33, 49));
        final s = (c * big(keys.privateKey)) % n;
        final bad = patched(proof, 49, bytes(s, 32));
        expect(vrf.verify(keys.publicKey, input, bad), isNull, reason: name);
        expect(vrf.proofToHash(bad), equals(vrf.proofToHash(proof)),
            reason: name);
      }
    });

    test('edwards25519 refuses a Gamma that is no point, and an s of L', () {
      // example 17 of RFC 9381 found its point at the counter 1, so the hash
      // of the counter 0 is the y of no point
      final v = ecvrfRfcVectors.firstWhere((v) => v['example'] == '17');
      final pk = fromHex(v['pk']!);
      final input = fromHex(v['alpha']!);
      final proof = fromHex(v['pi']!);
      final none = firstHash('edwards25519Tai', pk, input);
      final l = fromHex(edL);
      for (final name in ['edwards25519Tai', 'edwards25519Ell2']) {
        final vrf = suites[name]!;
        final bad = {
          'a y of p': patched(proof, 0, fromHex(edP)),
          'a y of p + 1': patched(proof, 0, fromHex(edP)..[0] = 0xee),
          'a y of 1 with the sign of an x of 0': patched(
              proof,
              0,
              Uint8List(32)
                ..[0] = 1
                ..[31] = 0x80),
          'a y of p - 1 with the sign of an x of 0': patched(
              proof,
              0,
              fromHex(edP)
                ..[0] = 0xec
                ..[31] = 0xff),
          'a y of no point': patched(proof, 0, none),
          's = L': patched(proof, 48, l),
          's above L': patched(proof, 48, List.filled(32, 0xff)),
        };
        bad.forEach((what, pi) {
          expect(vrf.verify(pk, input, pi), isNull, reason: '$name, $what');
          expect(
              () => vrf.proofToHash(pi),
              throwsWith<ArgumentError>('Invalid argument(s) (proof): not a '
                  'point, a challenge and a number below L'),
              reason: '$name, $what');
        });
        // s = L - 1 is in range, and the neutral point is a point: each
        // proof has an output, and proves nothing
        for (final pi in [
          patched(proof, 48, Uint8List.fromList(l)..[0] -= 1),
          patched(proof, 0, Uint8List(32)..[0] = 1),
        ]) {
          expect(vrf.proofToHash(pi), hasLength(64), reason: name);
          expect(vrf.verify(pk, input, pi), isNull, reason: name);
        }
      }
    });

    test('a public key that is no key of the curve throws', () {
      final proof81 = Uint8List(81)..[0] = 2;
      for (final name in ['p256Tai', 'p256Sswu']) {
        final vrf = suites[name]!;
        final pk = vrf.keygen().publicKey;
        final bad = {
          'Invalid argument (publicKey): length must be one of [33, 65] bytes: 64':
              pk.sublist(1),
          'Invalid argument(s) (publicKey): not an uncompressed or compressed '
              'SEC 1 point': Uint8List.fromList(pk)..[0] = 2,
          'Invalid argument(s) (publicKey): not a point on the curve':
              Uint8List.fromList(pk)..[64] ^= 1,
        };
        bad.forEach((message, key) {
          expect(() => vrf.verify(key, const [], proof81),
              throwsWith<ArgumentError>(message),
              reason: name);
        });
      }
      final v = ecvrfRfcVectors.firstWhere((v) => v['example'] == '17');
      final none =
          firstHash('edwards25519Tai', fromHex(v['pk']!), fromHex(v['alpha']!));
      for (final name in ['edwards25519Tai', 'edwards25519Ell2']) {
        final vrf = suites[name]!;
        final pk = vrf.keygen().publicKey;
        final bad = {
          'Invalid argument (publicKey): length must be 32 bytes: 31':
              pk.sublist(1),
          'Invalid argument(s) (publicKey): not the canonical encoding of a '
              'point': fromHex(edP),
          'Invalid argument(s) (publicKey): a point of small order':
              Uint8List(32)..[0] = 1,
          'Invalid argument(s) (publicKey): not a point on the curve': none,
        };
        bad.forEach((message, key) {
          expect(() => vrf.verify(key, const [], Uint8List(80)),
              throwsWith<ArgumentError>(message),
              reason: '$name, $message');
        });
        // a proof that is none does not hide a key that is none
        for (final proof in [
          Uint8List(79),
          Uint8List(80)..fillRange(48, 80, 0xff),
        ]) {
          expect(
              () => vrf.verify(none, const [], proof),
              throwsWith<ArgumentError>('Invalid argument(s) (publicKey): '
                  'not a point on the curve'),
              reason: '$name, a proof of ${proof.length} bytes');
        }
      }
    });

    test('a private key that is none of the curve throws', () {
      for (final name in ['p256Tai', 'p256Sswu']) {
        final vrf = suites[name]!;
        final bad = {
          'Invalid argument (privateKey): length must be 32 bytes: 31':
              Uint8List(31),
          'Invalid argument(s) (privateKey): must be in [1, n - 1]':
              Uint8List(32),
          'Invalid argument(s) (privateKey): must be in [1, n - 1] ':
              fromHex(p256N),
        };
        bad.forEach((message, key) {
          final error = throwsWith<ArgumentError>(message.trim());
          expect(() => vrf.prove(key, const []), error, reason: name);
          expect(() => vrf.publicKey(key), error, reason: name);
        });
      }
      for (final name in ['edwards25519Tai', 'edwards25519Ell2']) {
        final vrf = suites[name]!;
        final keys = vrf.keygen();
        final other = vrf.keygen();
        for (final key in [
          Uint8List(31),
          Uint8List(33),
          [...keys.privateKey, ...other.publicKey],
        ]) {
          expect(() => vrf.prove(key, const []), throwsArgumentError,
              reason: '$name, ${key.length} bytes');
          expect(() => vrf.publicKey(key), throwsArgumentError,
              reason: '$name, ${key.length} bytes');
        }
      }
    });
  });

  // The 64-bit twin runs the tests above on the VM, the 32-bit one on node
  // and wasm; both run here on the VM, where the 32-bit one is exact too.
  group('ECVRF twins', () {
    final rfc = ecvrfRfcVectors.where((v) => !onP256(v['suite']!)).toList();
    final off = firstHash(
        'edwards25519Tai', fromHex(rfc[1]['pk']!), fromHex(rfc[1]['alpha']!));
    final points = <Uint8List>[
      for (final v in rfc) ...[fromHex(v['pk']!), fromHex(v['h']!)],
    ];
    final edges = <Uint8List>[
      Uint8List(32),
      Uint8List(32)..[0] = 1,
      fromHex(edP)..[0] = 0xec,
      fromHex(edP),
      Uint8List.fromList(List.filled(32, 0xff)),
    ];

    // the encoding of the point whose affine x and y are the 64 bytes
    Uint8List encoded(Uint8List xy) =>
        Uint8List.fromList(xy.sublist(32))..[31] |= (xy[0] & 1) << 7;

    test('agree on the map of Elligator 2', () {
      for (final r in [
        ...edges,
        for (int i = 0; i < 12; i++) randomBytes(32)
      ]) {
        final a = Uint8List(64), b = Uint8List(64);
        vm.$edVrfEll2(a, r);
        web.$edVrfEll2(b, r);
        expect(toHex(b), toHex(a), reason: 'u ${toHex(r)}');
      }
    }, testOn: 'vm');

    test('agree on 8 P, and on the encodings that have no P', () {
      int none = 0;
      for (final s in [
        ...edges,
        ...points,
        off,
        for (int i = 0; i < 12; i++) randomBytes(32),
      ]) {
        final a = Uint8List(64), b = Uint8List(64);
        final found = vm.$edVrfClear(a, s);
        expect(web.$edVrfClear(b, s), found, reason: 'y ${toHex(s)}');
        if (found) {
          expect(toHex(b), toHex(a), reason: 'y ${toHex(s)}');
        } else {
          none++;
        }
      }
      expect(vm.$edVrfClear(Uint8List(64), off), isFalse);
      expect(none, greaterThan(0));
    }, testOn: 'vm');

    test('agree on the points of a proof, for random and extreme scalars', () {
      final scalars = <Uint8List>[
        Uint8List(32),
        Uint8List(32)..[0] = 1,
        fromHex(edP)..[0] = 0xff,
        for (int i = 0; i < 5; i++) randomBytes(32)..[31] &= 0x7f,
      ];
      final h = Uint8List(64);
      for (int i = 0; i < scalars.length; i++) {
        final x = scalars[i], k = scalars[(i + 3) % scalars.length];
        vm.$edVrfClear(h, points[i % points.length]);
        final a = Uint8List(96), b = Uint8List(96);
        vm.$edVrfPoints(a, x, k, h);
        web.$edVrfPoints(b, x, k, h);
        expect(toHex(b), toHex(a), reason: 'x ${toHex(x)} k ${toHex(k)}');
      }
      // 0 H is the neutral point and 1 H is H, as 1 B is B
      final out = Uint8List(96);
      web.$edVrfPoints(out, scalars[0], scalars[1], h);
      expect(toHex(out.sublist(0, 32)), '01${'00' * 31}');
      expect(toHex(out.sublist(32, 64)), '58${'66' * 31}');
      expect(toHex(out.sublist(64)), toHex(encoded(h)));
    }, testOn: 'vm');

    test('agree on the points of a verification, and on what is no point', () {
      final h = Uint8List(64);
      // around bit 127, where the VM twin cuts s: 2^127, 2^127 - 1, and
      // bits 120 to 135
      final cut = <Uint8List>[
        Uint8List(32)..[15] = 0x80,
        Uint8List(32)
          ..fillRange(0, 16, 0xff)
          ..[15] = 0x7f,
        Uint8List(32)..fillRange(15, 17, 0xff),
      ];
      for (int i = 0; i < 8; i++) {
        final s = i == 0 || i == 2
            ? Uint8List(32)
            : i > 4
                ? cut[i - 5]
                : randomBytes(32)
          ..[31] &= 0x0f;
        final c = i == 1 || i == 2 ? Uint8List(32) : randomBytes(32)
          ..fillRange(16, 32, 0);
        final pk = points[i % points.length];
        final gamma = points[(i + 3) % points.length];
        vm.$edVrfClear(h, points[(i + 5) % points.length]);
        final a = Uint8List(96), b = Uint8List(96);
        expect(vm.$edVrfCheck(a, s, c, pk, gamma, h), 0);
        expect(web.$edVrfCheck(b, s, c, pk, gamma, h), 0);
        expect(toHex(b), toHex(a), reason: 's ${toHex(s)} c ${toHex(c)}');
      }
      // 0 B - 0 Y and 0 H - 0 Gamma are the neutral point
      final out = Uint8List(96), zero = Uint8List(32);
      web.$edVrfCheck(out, zero, zero, points[0], points[1], h);
      expect(toHex(out.sublist(0, 64)), '01${'00' * 31}' * 2);
      vm.$edVrfClear(h, points[1]);
      expect(toHex(out.sublist(64)), toHex(encoded(h)));
      for (final check in [vm.$edVrfCheck, web.$edVrfCheck]) {
        expect(check(out, zero, zero, off, points[1], h), 1);
        expect(check(out, zero, zero, points[0], off, h), 2);
      }
    }, testOn: 'vm');
  });
}
