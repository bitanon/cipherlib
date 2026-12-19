// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha512;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/algorithms/x25519/arith_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/x25519/arith_64bit.dart' as vm;
import 'package:cipherlib/src/ed25519.dart'
    show $ed25519Sign, $scMulAdd, $scReduce;
import 'package:test/test.dart';

import 'fixtures/ed25519_vectors.dart';
import 'utils.dart';

const ed = Ed25519();
const ph = Ed25519ph();
const hedged = Ed25519(deterministic: false);
const hedgedPh = Ed25519ph(deterministic: false);
const forms = {
  'Ed25519': ed,
  'Ed25519ph': ph,
  'hedged Ed25519': hedged,
  'hedged Ed25519ph': hedgedPh,
};

/// L, the order of the group of B, little-endian
final l =
    fromHex('edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010');

/// p = 2^255 - 19, the field prime
final p = (BigInt.one << 255) - BigInt.from(19);

/// The 32 little-endian bytes of [v]
Uint8List le(BigInt v) {
  final out = Uint8List(32);
  for (int i = 0; i < 32; i++) {
    out[i] = (v >> (8 * i)).toUnsigned(8).toInt();
  }
  return out;
}

/// The number of the little-endian bytes [b]
BigInt big(List<int> b) =>
    BigInt.parse('0${toHex(b.reversed.toList())}', radix: 16);

/// The scheme of a vector's algorithm
Ed25519 scheme(String algorithm) => algorithm == 'Ed25519ph' ? ph : ed;

/// What each twin's `$edVerify` gives for the [signature] of plain
/// Ed25519 of the [message] under the public key [pk], or null if a twin's
/// `$edDecode` refuses [pk]; it throws if the twins differ on that
List<bool>? twinsVerify(List<int> pk, List<int> message, List<int> signature) {
  final a = Uint8List.fromList(pk);
  final r = Uint8List.fromList(signature.sublist(0, 32));
  final s = Uint8List.fromList(signature.sublist(32, 64));
  final k = sha512.convert([...r, ...a, ...message]).bytes;
  $scReduce(k, k);
  final negA64 = vm.$edDecode(a);
  final negA32 = web.$edDecode(a);
  expect(negA32 == null, negA64 == null, reason: 'decode ${toHex(a)}');
  if (negA64 == null || negA32 == null) return null;
  return [
    vm.$edVerify(negA64, r, s, k),
    web.$edVerify(negA32, r, s, k),
  ];
}

/// The y of the points of small order: 0, 1, p - 1 and two of order 8
final smallOrderYs = {
  BigInt.zero,
  BigInt.one,
  p - BigInt.one,
  big(fromHex(
      '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05')),
  big(fromHex(
      'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a')),
};

/// Whether libsodium's rules refuse the point encoding [e] before any
/// arithmetic: a y of p or more, or a point of small order
bool refusedPoint(List<int> e) {
  final y = big(e) & ((BigInt.one << 255) - BigInt.one);
  return y >= p || smallOrderYs.contains(y);
}

/// Signatures that one rule of libsodium's verification alone decides, made
/// by a model of it in big integers (RFC 8032's Python code with the
/// cofactored check, canonical R and the refusal of small order) with a key
/// whose scalar it knows:
/// - R = r * B + T, with T of order 8: Q = s * B - k * A - R is -T, of
///   small order, which the cofactored check passes, but neither the
///   cofactorless check nor one of 2 * Q does;
/// - R the encoding of y = p + 1 or y = p, with S = k * a: read as y modulo
///   p, R is of small order and Q is too, so only the canonical check of R
///   refuses it.
const ruleVectors = [
  {
    'name': 'R with a component of order 8',
    'pk': '44c7b8a3c38dd0b620e5ca9f686d3201513dd14e89d3877f032ec13890f5d924',
    'msg': '6d69786564206f72646572',
    'sig': '035e2ccf7eb2933fb22f9d5f6dfb7a934ee2db976c166855ac60821ff04919cd'
        'c652763c32891ae6df481ae82923aca02c7cc8056b682597c1ea545f78b0180c',
    'expect': 'valid',
  },
  {
    'name': 'R = p + 1, the neutral point',
    'pk': '44c7b8a3c38dd0b620e5ca9f686d3201513dd14e89d3877f032ec13890f5d924',
    'msg': '6d69786564206f72646572',
    'sig': 'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'
        '8a461cac1575b629952583587d3c95aff7898d2bef66052914a463bc4493140a',
    'expect': 'invalid',
  },
  {
    'name': 'R = p, a point of order 4',
    'pk': '44c7b8a3c38dd0b620e5ca9f686d3201513dd14e89d3877f032ec13890f5d924',
    'msg': '6d69786564206f72646572',
    'sig': 'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'
        'b9f17695d5aaca5e257e54302b4b49f1b095e8f052c107777f5e5e2d73f9f80d',
    'expect': 'invalid',
  },
];

/// The field element of [n] limbs of [f] from [o], limb i at bit [shift]
BigInt fe(List<int> f, int o, int n, int Function(int i) shift) {
  var v = BigInt.zero;
  for (int i = 0; i < n; i++) {
    v += BigInt.from(f[o + i]) << shift(i);
  }
  return v % p;
}

/// k * B through a twin's `$edBase`
String base(void Function(Uint8List out, Uint8List k) edBase, List<int> k) {
  final out = Uint8List(32);
  edBase(out, Uint8List.fromList(k));
  return toHex(out);
}

void main() {
  group('Ed25519 parameters', () {
    test('name and sizes', () {
      forms.forEach((form, e) {
        expect(e.name, form.endsWith('ph') ? 'Ed25519ph' : 'Ed25519',
            reason: form);
        expect(e.privateKeySize, 32, reason: form);
        expect(e.publicKeySize, 32, reason: form);
        expect(e.seedSize, 32, reason: form);
        expect(e.signatureSize, 64, reason: form);
        expect(e.deterministic, !form.startsWith('hedged'), reason: form);
      });
    });

    test('keygen makes a random key pair, or the one of a seed', () {
      final a = ed.keygen();
      final b = ed.keygen();
      expect(a.privateKey, hasLength(32));
      expect(a.publicKey, hasLength(32));
      expect(a.privateKey, isNot(equals(b.privateKey)));
      final seed = randomBytes(32);
      final c = ed.keygen(seed: seed);
      expect(c.privateKey, equals(seed), reason: 'the seed is the key');
      expect(ph.keygen(seed: seed).publicKey, equals(c.publicKey));
    });

    test('publicKey gives the public key of keygen, in either form', () {
      final keys = ed.keygen();
      final sk = Uint8List.fromList(keys.privateKey);
      final full = [...sk, ...keys.publicKey];
      forms.forEach((form, e) {
        expect(e.publicKey(sk), equals(keys.publicKey), reason: form);
        expect(e.publicKey(full), equals(keys.publicKey), reason: form);
      });
      inputTypes(sk).forEach((type, input) {
        expect(ed.publicKey(input), equals(keys.publicKey), reason: type);
      });
      expect(sk, equals(keys.privateKey), reason: 'the input is unchanged');
    });

    test('every form signs and verifies, with and without a context', () {
      final keys = ed.keygen();
      forms.forEach((form, e) {
        for (final c in [<int>[], randomBytes(1), randomBytes(255)]) {
          for (final n in [0, 1, 63, 64, 128, 1000]) {
            final message = randomBytes(n);
            final reason = '$form, $n bytes, context of ${c.length}';
            final sig = e.sign(keys.privateKey, message, context: c);
            expect(sig, hasLength(64), reason: reason);
            expect(e.verify(keys.publicKey, message, sig, context: c), isTrue,
                reason: reason);
          }
        }
      });
    });

    test('the 64-byte private key signs as its seed', () {
      final keys = ed.keygen();
      final full = [...keys.privateKey, ...keys.publicKey];
      final message = randomBytes(40);
      for (final e in [ed, ph]) {
        expect(e.sign(full, message), equals(e.sign(keys.privateKey, message)),
            reason: e.name);
      }
      expect(ph.signDigest(full, sha512.convert(message).bytes),
          equals(ph.sign(keys.privateKey, message)));
    });

    test('a hedged signature differs each time, a deterministic one never', () {
      final keys = ed.keygen();
      final message = randomBytes(32);
      for (final (det, hed) in [(ed, hedged), (ph, hedgedPh)]) {
        final a = hed.sign(keys.privateKey, message);
        final b = hed.sign(keys.privateKey, message);
        // both differ in R, made from the nonce
        expect(a.sublist(0, 32), isNot(equals(b.sublist(0, 32))),
            reason: hed.name);
        final c = det.sign(keys.privateKey, message);
        expect(det.sign(keys.privateKey, message), equals(c), reason: det.name);
        expect(c, isNot(equals(a)), reason: det.name);
        // either verifies with either
        expect(det.verify(keys.publicKey, message, a), isTrue,
            reason: det.name);
        expect(hed.verify(keys.publicKey, message, c), isTrue,
            reason: hed.name);
      }
    });

    test('a signature verifies only in its own variant and context', () {
      final keys = ed.keygen();
      final message = randomBytes(32);
      final pk = keys.publicKey;
      final a = [0x61], b = [0x62];
      final pure = ed.sign(keys.privateKey, message);
      final ctx = ed.sign(keys.privateKey, message, context: a);
      final pre = ph.sign(keys.privateKey, message);
      final preCtx = ph.sign(keys.privateKey, message, context: a);
      expect(ed.verify(pk, message, pure, context: a), isFalse);
      expect(ph.verify(pk, message, pure), isFalse);
      expect(ed.verify(pk, message, ctx), isFalse);
      expect(ed.verify(pk, message, ctx, context: b), isFalse);
      expect(ph.verify(pk, message, ctx, context: a), isFalse);
      expect(ed.verify(pk, message, pre), isFalse);
      expect(ph.verify(pk, message, pre, context: a), isFalse);
      expect(ph.verify(pk, message, preCtx), isFalse);
      expect(ph.verify(pk, message, preCtx, context: b), isFalse);
      expect(ed.verify(pk, message, preCtx, context: a), isFalse);
      // Ed25519ph of the message is not Ed25519 of its digest
      final digest = sha512.convert(message).bytes;
      expect(ed.verify(pk, digest, pre), isFalse);
      expect(ph.verifyDigest(pk, digest, pure), isFalse);
    });

    test('signDigest and verifyDigest take the SHA-512 digest', () {
      final keys = ed.keygen();
      for (final c in [<int>[], randomBytes(9)]) {
        for (final n in [0, 1, 200]) {
          final message = randomBytes(n);
          final digest = sha512.convert(message).bytes;
          final sig = ph.sign(keys.privateKey, message, context: c);
          final reason = '$n bytes, context of ${c.length}';
          expect(
              ph.signDigest(keys.privateKey, digest, context: c), equals(sig),
              reason: reason);
          expect(
              ph.verifyDigest(keys.publicKey, digest, sig, context: c), isTrue,
              reason: reason);
          final other = Uint8List.fromList(digest)..[63] ^= 1;
          expect(
              ph.verifyDigest(keys.publicKey, other, sig, context: c), isFalse,
              reason: reason);
          final h = hedgedPh.signDigest(keys.privateKey, digest, context: c);
          expect(ph.verify(keys.publicKey, message, h, context: c), isTrue,
              reason: reason);
        }
      }
    });

    test('a change anywhere fails', () {
      final keys = ed.keygen();
      final other = ed.keygen();
      final message = randomBytes(40);
      final c = [1, 2, 3];
      forms.forEach((form, e) {
        final sig = e.sign(keys.privateKey, message, context: c);
        expect(e.verify(other.publicKey, message, sig, context: c), isFalse,
            reason: '$form, another key');
        for (int i = 0; i < 512; i += 5) {
          final bad = Uint8List.fromList(sig)..[i >> 3] ^= 1 << (i & 7);
          expect(e.verify(keys.publicKey, message, bad, context: c), isFalse,
              reason: '$form, signature bit $i');
        }
        for (int i = 0; i < message.length; i += 9) {
          final bad = Uint8List.fromList(message)..[i] ^= 0x80;
          expect(e.verify(keys.publicKey, bad, sig, context: c), isFalse,
              reason: '$form, message byte $i');
        }
        expect(
            e.verify(keys.publicKey, [...message, 0], sig, context: c), isFalse,
            reason: '$form, a longer message');
        expect(e.verify(keys.publicKey, message, sig, context: [1, 2]), isFalse,
            reason: '$form, a shorter context');
      });
    });

    test('no call changes its inputs', () {
      final seed = Uint8List.fromList(List.filled(32, 0x5A));
      final keys = ed.keygen(seed: seed);
      final sk = Uint8List.fromList(keys.privateKey);
      final full = Uint8List.fromList([...sk, ...keys.publicKey]);
      final pk = Uint8List.fromList(keys.publicKey);
      final message = Uint8List.fromList(List.filled(33, 7));
      final context = Uint8List.fromList(List.filled(5, 3));
      final digest = sha512.convert(message).bytes;
      final digestCopy = Uint8List.fromList(digest);
      forms.forEach((form, e) {
        final sig = e.sign(sk, message, context: context);
        e.sign(full, message, context: context);
        e.publicKey(full);
        final copy = Uint8List.fromList(sig);
        e.verify(pk, message, sig, context: context);
        expect(sig, equals(copy), reason: form);
      });
      final sig = ph.signDigest(full, digest, context: context);
      ph.verifyDigest(pk, digest, sig, context: context);
      $ed25519Sign(ed, sk, message, seed, context: context);
      expect(seed, equals(List.filled(32, 0x5A)));
      expect(sk, equals(keys.privateKey));
      expect(full, equals([...keys.privateKey, ...keys.publicKey]));
      expect(pk, equals(keys.publicKey));
      expect(message, equals(List.filled(33, 7)));
      expect(context, equals(List.filled(5, 3)));
      expect(digest, equals(digestCopy));
    });

    test('every list type gives the same result', () {
      final keys = ed.keygen();
      final message = randomBytes(50);
      final context = randomBytes(7);
      for (final e in [ed, ph]) {
        final sig = e.sign(keys.privateKey, message, context: context);
        inputTypes(keys.privateKey).forEach((type, input) {
          expect(e.sign(input, message, context: context), equals(sig),
              reason: '${e.name}, private key as $type');
        });
        inputTypes(message).forEach((type, input) {
          expect(e.sign(keys.privateKey, input, context: context), equals(sig),
              reason: '${e.name}, message as $type');
          expect(e.verify(keys.publicKey, input, sig, context: context), isTrue,
              reason: '${e.name}, message as $type');
        });
        inputTypes(context).forEach((type, input) {
          expect(e.sign(keys.privateKey, message, context: input), equals(sig),
              reason: '${e.name}, context as $type');
          expect(e.verify(keys.publicKey, message, sig, context: input), isTrue,
              reason: '${e.name}, context as $type');
        });
        inputTypes(keys.publicKey).forEach((type, input) {
          expect(e.verify(input, message, sig, context: context), isTrue,
              reason: '${e.name}, public key as $type');
        });
        inputTypes(sig).forEach((type, input) {
          expect(e.verify(keys.publicKey, message, input, context: context),
              isTrue,
              reason: '${e.name}, signature as $type');
        });
      }
      final digest = sha512.convert(message).bytes;
      final sig = ph.sign(keys.privateKey, message);
      inputTypes(digest).forEach((type, input) {
        expect(ph.signDigest(keys.privateKey, input), equals(sig),
            reason: 'digest as $type');
        expect(ph.verifyDigest(keys.publicKey, input, sig), isTrue,
            reason: 'digest as $type');
      });
    });

    test('values outside 0..255 are read as their low byte', () {
      final keys = ed.keygen();
      final message = randomBytes(50);
      final context = randomBytes(9);
      List<int> widen(List<int> data) => [
            for (int i = 0; i < data.length; i++)
              data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
          ];
      for (final e in [ed, ph]) {
        final sig = e.sign(keys.privateKey, message, context: context);
        expect(e.sign(widen(keys.privateKey), message, context: context),
            equals(sig),
            reason: '${e.name}, private key');
        expect(e.sign(keys.privateKey, message, context: widen(context)),
            equals(sig),
            reason: '${e.name}, context');
        expect(e.verify(widen(keys.publicKey), message, sig, context: context),
            isTrue,
            reason: '${e.name}, public key');
        expect(e.verify(keys.publicKey, message, widen(sig), context: context),
            isTrue,
            reason: '${e.name}, signature');
      }
      final digest = sha512.convert(message).bytes;
      final sig = ph.sign(keys.privateKey, message);
      expect(ph.signDigest(keys.privateKey, widen(digest)), equals(sig));
      expect(ph.verifyDigest(keys.publicKey, widen(digest), sig), isTrue);
    });
  });

  // https://www.rfc-editor.org/rfc/rfc8032#section-7.1
  group('Ed25519 known answers: RFC 8032', () {
    test('Ed25519, Ed25519ctx and Ed25519ph', () {
      for (final v in ed25519RfcVectors) {
        final e = scheme(v['algorithm']!);
        final reason = '${v['algorithm']} ${v['name']}';
        final sk = fromHex(v['secret']!);
        final pk = fromHex(v['public']!);
        final full = [...sk, ...pk];
        final message = fromHex(v['message']!);
        final c = fromHex(v['context']!);
        final sig = fromHex(v['signature']!);
        expect(toHex(e.keygen(seed: sk).publicKey), v['public'],
            reason: reason);
        expect(toHex(e.publicKey(sk)), v['public'], reason: reason);
        expect(toHex(e.publicKey(full)), v['public'], reason: reason);
        expect(toHex(e.sign(sk, message, context: c)), v['signature'],
            reason: reason);
        expect(toHex(e.sign(full, message, context: c)), v['signature'],
            reason: reason);
        expect(e.verify(pk, message, sig, context: c), isTrue, reason: reason);
        if (e is Ed25519ph) {
          final digest = sha512.convert(message).bytes;
          expect(toHex(e.signDigest(sk, digest, context: c)), v['signature'],
              reason: reason);
          expect(e.verifyDigest(pk, digest, sig, context: c), isTrue,
              reason: reason);
        }
      }
      expect(ed25519RfcVectors, hasLength(10));
    });

    // Dart 3.0's dart2js gave a constructor tear-off null for the default
    // that `super.deterministic` inherits, so `Ed25519ph.new` threw
    test('a tear-off of Ed25519ph signs as RFC 8032', () {
      final make = Ed25519ph.new;
      final v = ed25519RfcVectors.firstWhere(
          (v) => v['algorithm'] == 'Ed25519ph',
          orElse: () => throw StateError('no Ed25519ph vector'));
      final sig = make().sign(fromHex(v['secret']!), fromHex(v['message']!),
          context: fromHex(v['context']!));
      expect(toHex(sig), v['signature']);
      expect(make().deterministic, isTrue);
    });
  });

  // https://github.com/C2SP/wycheproof/blob/a3d5d1423f2592d6646836a45a21a1b209da9f4d/testvectors_v1/ed25519_test.json
  group('Ed25519 known answers: Wycheproof', () {
    test('every case', () {
      final counts = <String, int>{};
      for (final v in ed25519WycheproofVectors) {
        final reason = 'tcId ${v['tcId']}: ${v['comment']} (${v['flags']})';
        final pk = fromHex(v['pk']!);
        final message = fromHex(v['msg']!);
        final sig = fromHex(v['sig']!);
        final expected = v['expect']!;
        // the outcomes Wycheproof fixes
        if (v['result'] == 'valid') expect(expected, 'valid', reason: reason);
        if (v['result'] == 'invalid') {
          expect(expected, isNot('valid'), reason: reason);
        }
        if (expected == 'badkey') {
          expect(() => ed.verify(pk, message, sig), throwsArgumentError,
              reason: reason);
        } else {
          expect(ed.verify(pk, message, sig), expected == 'valid',
              reason: reason);
        }
        counts[expected] = (counts[expected] ?? 0) + 1;
      }
      expect(counts, {'valid': 138, 'invalid': 64, 'badkey': 8});
    });
  });

  // https://github.com/novifinancial/ed25519-speccheck/blob/5e4bfc4542293286e9ad3cb2b805badee00503de/cases.json
  group('Ed25519 known answers: ed25519-speccheck', () {
    test("libsodium's row of the table", () {
      final row = StringBuffer();
      for (final v in ed25519SpeccheckVectors) {
        final pk = fromHex(v['pk']!);
        final message = fromHex(v['msg']!);
        final sig = fromHex(v['sig']!);
        bool ok;
        try {
          ok = ed.verify(pk, message, sig);
        } on ArgumentError {
          expect(v['expect'], 'badkey', reason: 'case ${row.length}');
          ok = false;
        }
        expect(ok, v['expect'] == 'valid', reason: 'case ${row.length}');
        row.write(ok ? 'V' : 'X');
      }
      expect(row.toString(), 'XXXVVVXXXXXX');
    });
  });

  // From a model of libsodium's rule, as ruleVectors says
  group("Ed25519 known answers: libsodium's rule", () {
    test('a signature that one rule alone decides', () {
      for (final v in ruleVectors) {
        final pk = fromHex(v['pk']!);
        final message = fromHex(v['msg']!);
        final sig = fromHex(v['sig']!);
        expect(ed.verify(pk, message, sig), v['expect'] == 'valid',
            reason: v['name']);
      }
    });
  });

  // https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files
  group('Ed25519 known answers: ACVP', () {
    test('key generation', () {
      for (final v in ed25519AcvpKeyGenVectors) {
        final keys = ed.keygen(seed: fromHex(v['d']!));
        expect(toHex(keys.privateKey), v['d'], reason: 'tcId ${v['tcId']}');
        expect(toHex(keys.publicKey), v['q'], reason: 'tcId ${v['tcId']}');
      }
      expect(ed25519AcvpKeyGenVectors, hasLength(3));
    });

    test('signature generation, pure and pre-hashed', () {
      for (final v in ed25519AcvpSigGenVectors) {
        final e = v['preHash'] == 'true' ? ph : ed;
        final reason = 'tgId ${v['tgId']}, tcId ${v['tcId']}';
        final sk = fromHex(v['d']!);
        final pk = fromHex(v['q']!);
        final message = fromHex(v['message']!);
        final c = fromHex(v['context']!);
        expect(toHex(e.publicKey(sk)), v['q'], reason: reason);
        expect(toHex(e.sign(sk, message, context: c)), v['signature'],
            reason: reason);
        expect(
            e.verify(pk, message, fromHex(v['signature']!), context: c), isTrue,
            reason: reason);
      }
      expect(ed25519AcvpSigGenVectors, hasLength(84));
    });

    test('signature verification', () {
      for (final v in ed25519AcvpSigVerVectors) {
        final e = v['preHash'] == 'true' ? ph : ed;
        final ok = e.verify(
            fromHex(v['q']!), fromHex(v['message']!), fromHex(v['signature']!));
        expect(ok, v['expect'] == 'valid',
            reason: 'tgId ${v['tgId']}, tcId ${v['tcId']}: ${v['reason']}');
      }
      expect(ed25519AcvpSigVerVectors, hasLength(10));
    });

    test('public key validation', () {
      for (final v in ed25519AcvpKeyVerVectors) {
        final pk = fromHex(v['q']!);
        final reason = 'tcId ${v['tcId']}: ${v['reason']}';
        if (v['testPassed'] == 'true') {
          // a valid key, and a signature that is not
          expect(ed.verify(pk, const [], Uint8List(64)), isFalse,
              reason: reason);
        } else {
          expect(
              () => ed.verify(pk, const [], Uint8List(64)),
              throwsWith<ArgumentError>(
                  'Invalid argument(s) (publicKey): not a point on the curve'),
              reason: reason);
        }
      }
      expect(ed25519AcvpKeyVerVectors, hasLength(4));
    });
  });

  // https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-det-sigs-with-noise-05
  group('Ed25519 known answers: hedged', () {
    test('the nonce of the random bytes z', () {
      for (final v in ed25519HedgedVectors) {
        final e = scheme(v['algorithm']!);
        final reason = '${v['algorithm']}, ${v['message']}';
        final sk = fromHex(v['secret']!);
        final pk = fromHex(v['public']!);
        final message = fromHex(v['message']!);
        final c = fromHex(v['context']!);
        final z = fromHex(v['z']!);
        final sig = $ed25519Sign(e, sk, message, z, context: c);
        expect(toHex(sig), v['signature'], reason: reason);
        expect(e.verify(pk, message, sig, context: c), isTrue, reason: reason);
        expect(toHex(e.sign(sk, message, context: c)), isNot(v['signature']),
            reason: reason);
        expect(toHex($ed25519Sign(e, sk, message, null, context: c)),
            toHex(e.sign(sk, message, context: c)),
            reason: reason);
      }
      expect(ed25519HedgedVectors, hasLength(6));
    });
  });

  group('Ed25519 rejection', () {
    test('a seed must be 32 bytes', () {
      for (final n in [0, 31, 33, 64]) {
        expect(
            () => ed.keygen(seed: Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (seed): length must be 32 bytes: $n'),
            reason: 'length $n');
      }
    });

    test('a private key must be 32 or 64 bytes', () {
      final digest = Uint8List(64);
      for (final n in [0, 31, 33, 63, 65]) {
        final m = throwsWith<ArgumentError>('Invalid argument (privateKey): '
            'length must be one of [32, 64] bytes: $n');
        final sk = Uint8List(n);
        expect(() => ed.sign(sk, [1]), m, reason: 'length $n');
        expect(() => ph.sign(sk, [1]), m, reason: 'length $n');
        expect(() => hedged.sign(sk, [1]), m, reason: 'length $n');
        expect(() => ph.signDigest(sk, digest), m, reason: 'length $n');
        expect(() => ed.publicKey(sk), m, reason: 'length $n');
      }
    });

    test('a 64-byte private key must end with the public key of its seed', () {
      final keys = ed.keygen();
      final m = throwsWith<ArgumentError>('Invalid argument(s) (privateKey): '
          'its last 32 bytes are not the public key of its seed');
      for (int i = 32; i < 64; i++) {
        final full = [...keys.privateKey, ...keys.publicKey];
        full[i] ^= 1 << (i & 7);
        expect(() => ed.sign(full, [1]), m, reason: 'byte $i');
        expect(() => hedgedPh.sign(full, [1]), m, reason: 'byte $i');
        expect(() => ph.signDigest(full, Uint8List(64)), m, reason: 'byte $i');
        expect(() => ed.publicKey(full), m, reason: 'byte $i');
      }
      // the public key of another seed
      final other = ed.keygen();
      expect(() => ed.sign([...keys.privateKey, ...other.publicKey], [1]), m);
    });

    test('a context must be at most 255 bytes', () {
      final keys = ed.keygen();
      final c = Uint8List(256);
      final digest = Uint8List(64);
      final sig = Uint8List(64);
      final m = throwsWith<ArgumentError>(
          'Invalid argument (context): length must be at most 255 bytes: 256');
      forms.forEach((form, e) {
        expect(() => e.sign(keys.privateKey, [1], context: c), m, reason: form);
        expect(() => e.verify(keys.publicKey, [1], sig, context: c), m,
            reason: form);
      });
      expect(() => ph.signDigest(keys.privateKey, digest, context: c), m);
      expect(() => ph.verifyDigest(keys.publicKey, digest, sig, context: c), m);
      // before the key: even with a key of a wrong length
      expect(() => ed.sign(Uint8List(5), [1], context: c), m);
      expect(() => ed.verify(Uint8List(5), [1], sig, context: c), m);
      expect(() => $ed25519Sign(ed, keys.privateKey, [1], null, context: c), m);
    });

    test('a digest must be 64 bytes', () {
      final keys = ed.keygen();
      final sig = ph.sign(keys.privateKey, [1]);
      for (final n in [0, 32, 63, 65]) {
        final m = throwsWith<ArgumentError>(
            'Invalid argument (digest): length must be 64 bytes: $n');
        expect(() => ph.signDigest(keys.privateKey, Uint8List(n)), m,
            reason: 'length $n');
        expect(() => ph.verifyDigest(keys.publicKey, Uint8List(n), sig), m,
            reason: 'length $n');
      }
    });

    test('z must be 32 bytes', () {
      final keys = ed.keygen();
      for (final n in [0, 31, 33]) {
        expect(
            () => $ed25519Sign(ed, keys.privateKey, [1], Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (z): length must be 32 bytes: $n'),
            reason: 'length $n');
      }
    });

    test('verify throws for a public key that is refused', () {
      final keys = ed.keygen();
      final sig = ed.sign(keys.privateKey, [1]);
      for (final n in [0, 31, 33, 64]) {
        expect(
            () => ed.verify(Uint8List(n), [1], sig),
            throwsWith<ArgumentError>(
                'Invalid argument (publicKey): length must be 32 bytes: $n'),
            reason: 'length $n');
      }
      final nonCanonical = {
        'y = p': le(p),
        'y = p + 1': le(p + BigInt.one),
        'y = 2^255 - 1': le(p + BigInt.from(18)),
        'y = p, x negative': le(p)..[31] |= 0x80,
      };
      nonCanonical.forEach((name, pk) {
        expect(
            () => ed.verify(pk, [1], sig),
            throwsWith<ArgumentError>('Invalid argument(s) (publicKey): '
                'not the canonical encoding of a point'),
            reason: name);
      });
      final smallOrder = {
        'the neutral point': le(BigInt.one),
        'the neutral point, x negative': le(BigInt.one)..[31] |= 0x80,
        'order 2': le(p - BigInt.one),
        'order 4': le(BigInt.zero),
        'order 4, x negative': le(BigInt.zero)..[31] |= 0x80,
        'order 8': fromHex(
            '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05'),
        'order 8, x negative': fromHex(
            '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85'),
        'the other order 8': fromHex(
            'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a'),
      };
      smallOrder.forEach((name, pk) {
        expect(
            () => ed.verify(pk, [1], sig),
            throwsWith<ArgumentError>(
                'Invalid argument(s) (publicKey): a point of small order'),
            reason: name);
      });
      // ACVP EDDSA KeyVer, tcId 1: a y with no x
      final offCurve = fromHex(
          '5bc0d8831f8d7fb200e32daf36c54bf2808e69d40bd48bd915df585b2696c166');
      expect(
          () => ed.verify(offCurve, [1], sig),
          throwsWith<ArgumentError>(
              'Invalid argument(s) (publicKey): not a point on the curve'));
      // before the signature: even with one of a wrong length
      expect(() => ed.verify(offCurve, [1], const []), throwsArgumentError);
      expect(() => ph.verifyDigest(offCurve, Uint8List(64), sig),
          throwsArgumentError);
    });

    test('a signature of another length is false', () {
      final keys = ed.keygen();
      final sig = ed.sign(keys.privateKey, [1]);
      for (final n in [0, 1, 32, 63, 65, 128]) {
        final bad = Uint8List(n)..setRange(0, n < 64 ? n : 64, sig);
        expect(ed.verify(keys.publicKey, [1], bad), isFalse,
            reason: 'length $n');
      }
    });

    test('an S of L or more is false', () {
      final keys = ed.keygen();
      final sig = ed.sign(keys.privateKey, [1]);
      final r = sig.sublist(0, 32);
      final s = big(sig.sublist(32));
      final cases = {
        'S + L, the same modulo L': le(s + big(l)),
        'L': l,
        'L + 1': le(big(l) + BigInt.one),
        '2^255 + S': le(s + (BigInt.one << 255)),
        '2^256 - 1': Uint8List(32)..fillRange(0, 32, 0xff),
      };
      cases.forEach((name, bad) {
        expect(ed.verify(keys.publicKey, [1], [...r, ...bad]), isFalse,
            reason: name);
      });
      // L - 1 is in range, but not this signature's S
      expect(ed.verify(keys.publicKey, [1], [...r, ...le(big(l) - BigInt.one)]),
          isFalse);
    });

    test('an R refused is false', () {
      final keys = ed.keygen();
      final sig = ed.sign(keys.privateKey, [1]);
      final s = sig.sublist(32);
      final cases = {
        'y = p + 1, not canonical': le(p + BigInt.one),
        'y = p + 2, not canonical': le(p + BigInt.two),
        'the neutral point': le(BigInt.one),
        'order 2': le(p - BigInt.one),
        'order 8': fromHex(
            'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa'),
        'a y with no x': fromHex(
            '5bc0d8831f8d7fb200e32daf36c54bf2808e69d40bd48bd915df585b2696c166'),
      };
      cases.forEach((name, r) {
        expect(ed.verify(keys.publicKey, [1], [...r, ...s]), isFalse,
            reason: name);
      });
    });

    test('a key that shrinks after its check is refused', () {
      final keys = ed.keygen();
      final sig = ed.sign(keys.privateKey, [1]);
      expect(() => ed.keygen(seed: ShrinkingList(keys.privateKey, 31)),
          throwsArgumentError);
      expect(() => ed.sign(ShrinkingList(keys.privateKey, 31), [1]),
          throwsArgumentError);
      expect(() => ed.publicKey(ShrinkingList(keys.privateKey, 16)),
          throwsArgumentError);
      expect(
          () => ed.sign(
              ShrinkingList([...keys.privateKey, ...keys.publicKey], 32), [1]),
          throwsArgumentError);
      expect(() => ed.verify(ShrinkingList(keys.publicKey, 31), [1], sig),
          throwsArgumentError);
      expect(
          () => ph.signDigest(keys.privateKey, ShrinkingList(Uint8List(64), 1)),
          throwsArgumentError);
    });
  });

  // The 64-bit twin runs the tests above on the VM, the 32-bit one on node
  // and wasm; both run here on the VM, where the 32-bit one is exact too.
  group('Ed25519 twins', () {
    // https://www.rfc-editor.org/rfc/rfc8032#section-5.1: B, and the
    // neutral point (0, 1), which is L * B
    test('each twin gives k * B', () {
      const b =
          '5866666666666666666666666666666666666666666666666666666666666666';
      final neutral = '01${'00' * 31}';
      final one = le(BigInt.one);
      for (final f in [vm.$edBase, web.$edBase]) {
        expect(base(f, one), b);
        expect(base(f, Uint8List(32)), neutral);
        expect(base(f, l), neutral);
        expect(base(f, le(big(l) + BigInt.one)), b);
        // the public key is s * B, s the first half of SHA-512 of the
        // seed, clamped
        for (final v in ed25519RfcVectors) {
          final h = sha512.convert(fromHex(v['secret']!)).bytes;
          h[0] &= 248;
          h[31] = (h[31] & 127) | 64;
          expect(base(f, h.sublist(0, 32)), v['public'], reason: v['name']);
        }
      }
    }, testOn: 'vm');

    test('each twin makes two points with one call, as with two', () {
      for (final (edBase, edBase2) in [
        (vm.$edBase, vm.$edBase2),
        (web.$edBase, web.$edBase2),
      ]) {
        for (int i = 0; i < 20; i++) {
          final k1 = randomBytes(32)..[31] &= 0x7f;
          final k2 = i == 0 ? Uint8List.fromList(k1) : randomBytes(32)
            ..[31] &= 0x7f;
          final out1 = Uint8List(32), out2 = Uint8List(32);
          edBase2(out1, k1, out2, k2);
          expect(toHex(out1), base(edBase, k1), reason: 'k ${toHex(k1)}');
          expect(toHex(out2), base(edBase, k2), reason: 'k ${toHex(k2)}');
        }
      }
    }, testOn: 'vm');

    test('the twins agree on k * B for random and extreme scalars', () {
      final scalars = <Uint8List>[
        for (int b = 0; b < 256; b += 17)
          Uint8List.fromList(List.filled(32, b))..[31] &= 0x7f,
        le((BigInt.one << 255) - BigInt.one),
        le(big(l) - BigInt.one),
        for (int i = 0; i < 300; i++) randomBytes(32)..[31] &= 0x7f,
      ];
      for (final k in scalars) {
        expect(base(web.$edBase, k), base(vm.$edBase, k),
            reason: 'k ${toHex(k)}');
      }
    }, testOn: 'vm');

    test('each twin decodes a point on the curve, with the sign of x', () {
      final d = (-BigInt.from(121665) * BigInt.from(121666).modInverse(p)) % p;
      int decoded = 0;
      for (int i = 0; i < 300; i++) {
        final e = randomBytes(32);
        if (refusedPoint(e)) continue;
        final a = vm.$edDecode(e);
        final b = web.$edDecode(e);
        expect(b == null, a == null, reason: toHex(e));
        if (a == null || b == null) continue;
        decoded++;
        final y = big(e) & ((BigInt.one << 255) - BigInt.one);
        // each twin gives -x, then y
        for (final (x, yy) in [
          (
            (p - fe(a, 0, 10, (i) => (51 * i + 1) >> 1)) % p,
            fe(a, 10, 10, (i) => (51 * i + 1) >> 1),
          ),
          ((p - fe(b, 0, 16, (i) => 16 * i)) % p, fe(b, 16, 16, (i) => 16 * i)),
        ]) {
          expect(yy, y, reason: toHex(e));
          final x2 = x * x % p, y2 = y * y % p;
          expect((y2 - x2 - BigInt.one - d * x2 * y2) % p, BigInt.zero,
              reason: toHex(e));
          expect(x.isOdd, e[31] >= 0x80, reason: toHex(e));
        }
      }
      // about half of all y have an x
      expect(decoded, inInclusiveRange(100, 200));
    }, testOn: 'vm');

    test('each twin on every Wycheproof and speccheck case', () {
      final cases = [
        for (final v in ed25519WycheproofVectors)
          (v['pk']!, v['msg']!, v['sig']!, v['expect']!, 'tcId ${v['tcId']}'),
        for (final v in ed25519SpeccheckVectors)
          (v['pk']!, v['msg']!, v['sig']!, v['expect']!, 'speccheck'),
        for (final v in ruleVectors)
          (v['pk']!, v['msg']!, v['sig']!, v['expect']!, v['name']!),
      ];
      int valid = 0;
      for (final (pk, message, signature, expected, reason) in cases) {
        final sig = fromHex(signature);
        // only what passes the checks before the arithmetic
        if (pk.length != 64 ||
            refusedPoint(fromHex(pk)) ||
            sig.length != 64 ||
            refusedPoint(sig.sublist(0, 32)) ||
            big(sig.sublist(32)) >= big(l)) {
          expect(expected, isNot('valid'), reason: reason);
          continue;
        }
        final r = twinsVerify(fromHex(pk), fromHex(message), sig);
        if (r == null) {
          expect(expected, 'badkey', reason: reason);
          continue;
        }
        expect(r, [expected == 'valid', expected == 'valid'], reason: reason);
        if (expected == 'valid') valid++;
      }
      expect(valid, 138 + 3 + 1);
    }, testOn: 'vm');

    test('the twins agree on signatures, and on each with a change', () {
      for (int i = 0; i < 40; i++) {
        final keys = ed.keygen();
        final message = randomBytes(i * 7);
        final sig = ed.sign(keys.privateKey, message);
        final r = sig.sublist(0, 32);
        final s = le((big(sig.sublist(32)) + BigInt.from(i + 1)) % big(l));
        expect(twinsVerify(keys.publicKey, message, sig), [true, true]);
        expect(
            twinsVerify(keys.publicKey, message, [...r, ...s]), [false, false]);
        expect(
            twinsVerify(keys.publicKey, [...message, 1], sig), [false, false]);
      }
    }, testOn: 'vm');
  });

  // ref10's sc_reduce and sc_muladd, one file on every platform
  group('Ed25519 scalars', () {
    test('a 64-byte number modulo L', () {
      final inputs = <Uint8List>[
        Uint8List(64),
        Uint8List(64)..fillRange(0, 64, 0xff),
        Uint8List(64)..setRange(0, 32, l),
        Uint8List(64)..setRange(0, 32, le(big(l) - BigInt.one)),
        Uint8List(64)..setRange(32, 64, l),
        for (int i = 0; i < 500; i++) randomBytes(64),
      ];
      for (final s in inputs) {
        final expected = toHex(le(big(s) % big(l)));
        final out = Uint8List(32);
        $scReduce(out, Uint8List.fromList(s));
        expect(toHex(out), expected, reason: toHex(s));
        final t = Uint8List.fromList(s);
        $scReduce(t, t);
        expect(toHex(t.sublist(0, 32)), expected, reason: 'in place');
      }
    });

    test('a * b + c modulo L', () {
      final edges = [
        Uint8List(32),
        Uint8List(32)..fillRange(0, 32, 0xff),
        l,
        le(big(l) - BigInt.one),
      ];
      final inputs = [
        for (final a in edges)
          for (final b in edges)
            for (final c in edges) [a, b, c],
        for (int i = 0; i < 500; i++)
          [randomBytes(32), randomBytes(32), randomBytes(32)],
      ];
      for (final [a, b, c] in inputs) {
        final expected = toHex(le((big(a) * big(b) + big(c)) % big(l)));
        final reason = '${toHex(a)} ${toHex(b)} ${toHex(c)}';
        final out = Uint8List(32);
        $scMulAdd(out, a, b, c);
        expect(toHex(out), expected, reason: reason);
        // out may be any of them
        for (int j = 0; j < 3; j++) {
          final x = [
            Uint8List.fromList(a),
            Uint8List.fromList(b),
            Uint8List.fromList(c),
          ];
          $scMulAdd(x[j], x[0], x[1], x[2]);
          expect(toHex(x[j]), expected, reason: '$reason, out at $j');
        }
      }
    });
  });
}
