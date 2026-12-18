// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/mldsa.dart' show $mldsaSign, $mldsaVerify;
import 'package:test/test.dart';

import 'fixtures/mldsa_acvp_vectors.dart';
import 'fixtures/mldsa_wycheproof_vectors.dart';
import 'utils.dart';

const dsa44 = MLDSA.dsa44();
const dsa65 = MLDSA.dsa65();
const dsa87 = MLDSA.dsa87();
const levels = [dsa44, dsa65, dsa87];
const bySet = {'44': dsa44, '65': dsa65, '87': dsa87};
const detBySet = {
  '44': MLDSA.dsa44(deterministic: true),
  '65': MLDSA.dsa65(deterministic: true),
  '87': MLDSA.dsa87(deterministic: true),
};

/// The deterministic form of [dsa]
MLDSA det(MLDSA dsa) => detBySet[dsa.name.substring(7)]!;

/// The SHA-256 of [data] in hex, as the fixtures keep the long outputs
String sha(List<int> data) => toHex(sha256.convert(data).bytes);

/// The error of a context over 255 bytes
Matcher throwsContext(int n) => throwsWith<ArgumentError>(
    'Invalid argument (context): length must be at most 255 bytes: $n');

/// The error of a private key whose s1 or s2 is out of [-eta, eta]
final throwsSecretRange = throwsWith<ArgumentError>(
    'Invalid argument(s) (privateKey): s1 and s2 must be in [-eta, eta]');

void main() {
  group('ML-DSA parameters', () {
    test('name and sizes', () {
      expect([for (final d in levels) d.name],
          ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
      expect([for (final d in levels) d.publicKeySize], [1312, 1952, 2592]);
      expect([for (final d in levels) d.privateKeySize], [2560, 4032, 4896]);
      expect([for (final d in levels) d.signatureSize], [2420, 3309, 4627]);
      expect([for (final d in levels) d.seedSize], [32, 32, 32]);
      for (final d in levels) {
        expect(d, isA<SignatureBase>());
        expect(d.deterministic, isFalse, reason: d.name);
        expect(det(d).deterministic, isTrue, reason: d.name);
        expect(det(d).name, d.name);
        expect(det(d).signatureSize, d.signatureSize, reason: d.name);
      }
    });

    test('keygen makes a random key pair, or the one of a seed', () {
      for (final d in levels) {
        final a = d.keygen();
        final b = d.keygen();
        expect(a.privateKey, hasLength(d.privateKeySize), reason: d.name);
        expect(a.publicKey, hasLength(d.publicKeySize), reason: d.name);
        expect(a.publicKey, isNot(equals(b.publicKey)), reason: d.name);
        expect(a.privateKey, isNot(equals(b.privateKey)), reason: d.name);
        final seed = randomBytes(32);
        final c = d.keygen(seed: seed);
        final e = det(d).keygen(seed: seed);
        expect(c.privateKey, equals(e.privateKey), reason: d.name);
        expect(c.publicKey, equals(e.publicKey), reason: d.name);
      }
    });

    test('publicKey gives the public key of keygen', () {
      for (final d in levels) {
        final keys = d.keygen();
        expect(d.publicKey(keys.privateKey), equals(keys.publicKey),
            reason: d.name);
      }
      final keys = dsa44.keygen();
      final sk = Uint8List.fromList(keys.privateKey);
      inputTypes(sk).forEach((type, input) {
        expect(dsa44.publicKey(input), equals(keys.publicKey), reason: type);
      });
      expect(sk, equals(keys.privateKey), reason: 'the input is unchanged');
    });

    test('every set signs and verifies, in either form', () {
      for (final d in levels) {
        final keys = d.keygen();
        for (final e in [d, det(d)]) {
          for (final n in [0, 1, 64, 1000]) {
            final message = randomBytes(n);
            final context = randomBytes(n & 255);
            final sig = e.sign(keys.privateKey, message, context: context);
            final reason = '${e.name}, ${e.deterministic}, $n bytes';
            expect(sig, hasLength(d.signatureSize), reason: reason);
            expect(d.verify(keys.publicKey, message, sig, context: context),
                isTrue,
                reason: reason);
          }
        }
        final context = randomBytes(255);
        final sig = d.sign(keys.privateKey, [1, 2], context: context);
        expect(d.verify(keys.publicKey, [1, 2], sig, context: context), isTrue,
            reason: '${d.name}, a context of 255 bytes');
      }
    });

    test('a hedged signature differs each time, a deterministic one never', () {
      for (final d in levels) {
        final keys = d.keygen();
        final m = randomBytes(32);
        final a = d.sign(keys.privateKey, m);
        final b = d.sign(keys.privateKey, m);
        expect(a, isNot(equals(b)), reason: d.name);
        final c = det(d).sign(keys.privateKey, m);
        expect(det(d).sign(keys.privateKey, m), equals(c), reason: d.name);
        expect(c, isNot(equals(a)), reason: d.name);
        // rnd is 32 zero bytes (FIPS 204, Algorithm 2)
        expect($mldsaSign(d, keys.privateKey, m, Uint8List(32), context: []),
            equals(c),
            reason: d.name);
      }
    });

    test("M' is 0, the length of the context, the context, then M", () {
      // FIPS 204, Algorithms 2 and 3: the external forms are the internal
      // ones of that string
      for (final d in levels) {
        final keys = d.keygen();
        final m = randomBytes(40);
        final ctx = randomBytes(9);
        final sig = det(d).sign(keys.privateKey, m, context: ctx);
        final prime = [0, 9, ...ctx, ...m];
        expect(
            $mldsaSign(d, keys.privateKey, prime, Uint8List(32)), equals(sig),
            reason: d.name);
        expect($mldsaVerify(d, keys.publicKey, prime, sig), isTrue,
            reason: d.name);
        expect($mldsaVerify(d, keys.publicKey, m, sig), isFalse,
            reason: d.name);
        final rnd = randomBytes(32);
        final hedged = $mldsaSign(d, keys.privateKey, m, rnd, context: ctx);
        expect($mldsaSign(d, keys.privateKey, prime, rnd), equals(hedged),
            reason: d.name);
      }
    });

    test('the context binds the signature', () {
      final keys = dsa44.keygen();
      final m = randomBytes(20);
      final sig = dsa44.sign(keys.privateKey, m, context: [1, 2, 3]);
      expect(dsa44.verify(keys.publicKey, m, sig, context: [1, 2, 3]), isTrue);
      expect(dsa44.verify(keys.publicKey, m, sig), isFalse);
      expect(dsa44.verify(keys.publicKey, m, sig, context: [1, 2]), isFalse);
      expect(dsa44.verify(keys.publicKey, m, sig, context: [1, 2, 4]), isFalse);
      // the length of the context keeps it apart from the message
      expect(dsa44.verify(keys.publicKey, [3, ...m], sig, context: [1, 2]),
          isFalse);
    });

    test('a change anywhere fails', () {
      for (final d in levels) {
        final keys = d.keygen();
        final other = d.keygen();
        final message = randomBytes(40);
        final sig = d.sign(keys.privateKey, message);
        expect(d.verify(other.publicKey, message, sig), isFalse,
            reason: '${d.name}, another key');
        for (int i = 0; i < sig.length; i += 61) {
          final bad = Uint8List.fromList(sig)..[i] ^= 1 << (i % 8);
          expect(d.verify(keys.publicKey, message, bad), isFalse,
              reason: '${d.name}, signature byte $i');
        }
        for (int i = 0; i < message.length; i += 9) {
          final bad = Uint8List.fromList(message)..[i] ^= 0x80;
          expect(d.verify(keys.publicKey, bad, sig), isFalse,
              reason: '${d.name}, message byte $i');
        }
        expect(d.verify(keys.publicKey, [...message, 0], sig), isFalse,
            reason: '${d.name}, a longer message');
        final pk = Uint8List.fromList(keys.publicKey)..[100] ^= 4;
        expect(d.verify(pk, message, sig), isFalse,
            reason: '${d.name}, a changed public key');
      }
    });

    test('no call changes its inputs', () {
      final seed = Uint8List.fromList(List.filled(32, 0x5A));
      for (final d in levels) {
        final keys = d.keygen(seed: seed);
        final sk = Uint8List.fromList(keys.privateKey);
        final pk = Uint8List.fromList(keys.publicKey);
        final message = Uint8List.fromList(List.filled(33, 7));
        final context = Uint8List.fromList(List.filled(5, 9));
        for (final e in [d, det(d)]) {
          final sig = e.sign(sk, message, context: context);
          final copy = Uint8List.fromList(sig);
          e.verify(pk, message, sig, context: context);
          expect(sig, equals(copy), reason: e.name);
        }
        d.publicKey(sk);
        expect(seed, equals(List.filled(32, 0x5A)), reason: d.name);
        expect(sk, equals(keys.privateKey), reason: d.name);
        expect(pk, equals(keys.publicKey), reason: d.name);
        expect(message, equals(List.filled(33, 7)), reason: d.name);
        expect(context, equals(List.filled(5, 9)), reason: d.name);
      }
    });

    test('every list type gives the same result', () {
      for (final d in [dsa44, dsa87]) {
        final e = det(d);
        final keys = d.keygen();
        final message = randomBytes(50);
        final context = randomBytes(11);
        final sig = e.sign(keys.privateKey, message, context: context);
        inputTypes(keys.privateKey).forEach((type, input) {
          expect(e.sign(input, message, context: context), equals(sig),
              reason: '${d.name}, private key as $type');
        });
        inputTypes(message).forEach((type, input) {
          expect(e.sign(keys.privateKey, input, context: context), equals(sig),
              reason: '${d.name}, message as $type');
          expect(e.verify(keys.publicKey, input, sig, context: context), isTrue,
              reason: '${d.name}, message as $type');
        });
        inputTypes(context).forEach((type, input) {
          expect(e.sign(keys.privateKey, message, context: input), equals(sig),
              reason: '${d.name}, context as $type');
          expect(e.verify(keys.publicKey, message, sig, context: input), isTrue,
              reason: '${d.name}, context as $type');
        });
        inputTypes(keys.publicKey).forEach((type, input) {
          expect(e.verify(input, message, sig, context: context), isTrue,
              reason: '${d.name}, public key as $type');
        });
        inputTypes(sig).forEach((type, input) {
          expect(e.verify(keys.publicKey, message, input, context: context),
              isTrue,
              reason: '${d.name}, signature as $type');
        });
        inputTypes(Uint8List(32)..[5] = 1).forEach((type, input) {
          expect(e.keygen(seed: input).publicKey,
              equals(e.keygen(seed: Uint8List(32)..[5] = 1).publicKey),
              reason: '${d.name}, seed as $type');
        });
      }
    });

    test('values outside 0..255 are read as their low byte', () {
      List<int> widen(List<int> data) => [
            for (int i = 0; i < data.length; i++)
              data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
          ];
      final keys = dsa65.keygen();
      final e = det(dsa65);
      final message = randomBytes(50);
      final context = randomBytes(12);
      final sig = e.sign(keys.privateKey, message, context: context);
      expect(e.sign(widen(keys.privateKey), message, context: context),
          equals(sig),
          reason: 'private key');
      expect(e.sign(keys.privateKey, widen(message), context: context),
          equals(sig),
          reason: 'message');
      expect(e.sign(keys.privateKey, message, context: widen(context)),
          equals(sig),
          reason: 'context');
      expect(e.verify(widen(keys.publicKey), message, sig, context: context),
          isTrue,
          reason: 'public key');
      expect(e.verify(keys.publicKey, message, widen(sig), context: context),
          isTrue,
          reason: 'signature');
      expect(e.verify(keys.publicKey, widen(message), sig, context: context),
          isTrue,
          reason: 'message');
      expect(e.verify(keys.publicKey, message, sig, context: widen(context)),
          isTrue,
          reason: 'context');
      final seed = randomBytes(32);
      expect(e.keygen(seed: widen(seed)).publicKey,
          equals(e.keygen(seed: seed).publicKey),
          reason: 'seed');
    });
  });

  // Every keyGen case and a sample of the pure sigGen and sigVer cases of
  // NIST's ACVP-Server (see fixtures/mldsa_acvp_vectors.dart)
  group('ML-DSA known answers: ACVP', () {
    test('key generation', () {
      for (final v in mldsaAcvpKeygenVectors) {
        final d = bySet[v['set']]!;
        final reason = '${d.name} tcId ${v['tcId']}';
        final keys = d.keygen(seed: fromHex(v['seed']!));
        expect(sha(keys.publicKey), v['pkSha256'], reason: reason);
        expect(sha(keys.privateKey), v['skSha256'], reason: reason);
        expect(sha(d.publicKey(keys.privateKey)), v['pkSha256'],
            reason: reason);
      }
      expect(mldsaAcvpKeygenVectors, hasLength(75));
    });

    test('signature generation, internal and external', () {
      for (final v in mldsaAcvpSigGenVectors) {
        final d = bySet[v['set']]!;
        final reason = '${d.name} tgId ${v['tgId']} tcId ${v['tcId']}';
        final sk = fromHex(v['sk']!);
        final message = fromHex(v['message']!);
        final deterministic = v['deterministic'] == 'true';
        final rnd = deterministic ? Uint8List(32) : fromHex(v['rnd']!);
        final pk = d.publicKey(sk);
        expect(sha(pk), v['pkSha256'], reason: reason);
        if (v['interface'] == 'internal') {
          final sig = $mldsaSign(d, sk, message, rnd);
          expect(sha(sig), v['sigSha256'], reason: reason);
          expect($mldsaVerify(d, pk, message, sig), isTrue, reason: reason);
          continue;
        }
        final context = fromHex(v['context']!);
        final sig = $mldsaSign(d, sk, message, rnd, context: context);
        expect(sha(sig), v['sigSha256'], reason: reason);
        expect(d.verify(pk, message, sig, context: context), isTrue,
            reason: reason);
        if (deterministic) {
          expect(
              sha(det(d).sign(sk, message, context: context)), v['sigSha256'],
              reason: reason);
        }
      }
      expect(mldsaAcvpSigGenVectors, hasLength(12));
    });

    test('signature verification', () {
      int valid = 0;
      for (final v in mldsaAcvpSigVerVectors) {
        final d = bySet[v['set']]!;
        final ok = d.verify(
            fromHex(v['pk']!), fromHex(v['message']!), fromHex(v['signature']!),
            context: fromHex(v['context']!));
        expect(ok, v['testPassed'] == 'true',
            reason: '${d.name} tcId ${v['tcId']}: ${v['reason']}');
        if (ok) valid++;
      }
      expect(valid, 3);
      expect(mldsaAcvpSigVerVectors, hasLength(15));
    });
  });

  // A sample of Project Wycheproof's ML-DSA files (see
  // fixtures/mldsa_wycheproof_vectors.dart): boundaries of the rounding, the
  // norms and the hints, samplers that read many blocks, signatures that
  // take up to 39 tries, malformed keys, hints and contexts
  group('ML-DSA known answers: Wycheproof', () {
    String reason(String set, Map<String, String> v) =>
        'ML-DSA-$set tcId ${v['tcId']}: ${v['comment']} (${v['flags']})';

    test('signing with the key pair of a seed', () {
      for (final v in mldsaWycheproofSignSeedTests) {
        final e = detBySet[v['set']]!;
        final r = reason(v['set']!, v);
        final seed = fromHex(v['seed']!);
        final msg = fromHex(v['msg']!);
        final ctx = fromHex(v['ctx']!);
        if (v['flags'] == 'IncorrectPrivateKeyLength') {
          expect(
              () => e.keygen(seed: seed),
              throwsWith<ArgumentError>('Invalid argument (seed): '
                  'length must be 32 bytes: ${seed.length}'),
              reason: r);
          continue;
        }
        final keys = e.keygen(seed: seed);
        expect(sha(keys.publicKey), v['pkSha256'], reason: r);
        if (v['result'] == 'invalid') {
          expect(v['flags'], 'InvalidContext', reason: r);
          expect(() => e.sign(keys.privateKey, msg, context: ctx),
              throwsContext(ctx.length),
              reason: r);
          continue;
        }
        final sig = e.sign(keys.privateKey, msg, context: ctx);
        expect(e.verify(keys.publicKey, msg, sig, context: ctx), isTrue,
            reason: r);
        if (v['sig'] == null) {
          expect(sha(sig), v['sigSha256'], reason: r);
          continue;
        }
        // randomized: the file's signature verifies, and a hedged one too
        expect(toHex(keys.publicKey), v['pk'], reason: r);
        expect(e.verify(keys.publicKey, msg, fromHex(v['sig']!), context: ctx),
            isTrue,
            reason: r);
        final hedged =
            bySet[v['set']]!.sign(keys.privateKey, msg, context: ctx);
        expect(e.verify(keys.publicKey, msg, hedged, context: ctx), isTrue,
            reason: r);
      }
      expect(mldsaWycheproofSignSeedTests, hasLength(245));
    });

    test('signing with an expanded private key', () {
      for (final v in mldsaWycheproofSignNoSeedTests) {
        final e = detBySet[v['set']]!;
        final r = reason(v['set']!, v);
        final sk = fromHex(v['sk']!);
        final msg = fromHex(v['msg']!);
        final ctx = fromHex(v['ctx']!);
        if (v['result'] == 'invalid') {
          expect(v['flags'], 'InvalidPrivateKey', reason: r);
          expect(() => e.sign(sk, msg, context: ctx), throwsSecretRange,
              reason: r);
          expect(() => e.publicKey(sk), throwsSecretRange, reason: r);
          continue;
        }
        final sig = e.sign(sk, msg, context: ctx);
        expect(sha(sig), v['sigSha256'], reason: r);
        expect(e.verify(e.publicKey(sk), msg, sig, context: ctx), isTrue,
            reason: r);
      }
      expect(mldsaWycheproofSignNoSeedTests, hasLength(8));
    });

    test('verification', () {
      int cases = 0;
      for (final g in mldsaWycheproofVerifyGroups) {
        final set = g['set'] as String;
        final d = bySet[set]!;
        final pk = fromHex(g['publicKey'] as String);
        for (final v in (g['tests'] as List).cast<Map<String, String>>()) {
          final r = reason(set, v);
          final msg = fromHex(v['msg']!);
          final ctx = fromHex(v['ctx']!);
          final sig = fromHex(v['sig']!);
          cases++;
          if (v['flags'] == 'InvalidContext') {
            expect(() => d.verify(pk, msg, sig, context: ctx),
                throwsContext(ctx.length),
                reason: r);
            continue;
          }
          expect(d.verify(pk, msg, sig, context: ctx), v['result'] == 'valid',
              reason: r);
        }
      }
      expect(cases, 52);
    });
  });

  group('ML-DSA rejection', () {
    test('a seed must be 32 bytes', () {
      for (final n in [0, 16, 31, 33, 64]) {
        expect(
            () => dsa65.keygen(seed: Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (seed): length must be 32 bytes: $n'),
            reason: 'length $n');
      }
    });

    test('a private key must be of its set', () {
      for (final d in levels) {
        final size = d.privateKeySize;
        for (final n in [0, size - 1, size + 1, 2560, 4032, 4896]) {
          if (n == size) continue;
          final error = throwsWith<ArgumentError>(
              'Invalid argument (privateKey): length must be $size bytes: $n');
          expect(() => d.sign(Uint8List(n), [1]), error,
              reason: '${d.name}, length $n');
          expect(() => d.publicKey(Uint8List(n)), error,
              reason: '${d.name}, length $n');
          expect(() => $mldsaSign(d, Uint8List(n), [1], Uint8List(32)), error,
              reason: '${d.name}, length $n');
        }
      }
    });

    test('verify throws for a public key of another length', () {
      for (final d in levels) {
        final size = d.publicKeySize;
        for (final n in [0, size - 1, size + 1, 1312, 1952, 2592]) {
          if (n == size) continue;
          final error = throwsWith<ArgumentError>(
              'Invalid argument (publicKey): length must be $size bytes: $n');
          // even with a signature that is not valid
          expect(() => d.verify(Uint8List(n), [1], []), error,
              reason: '${d.name}, length $n');
          expect(() => $mldsaVerify(d, Uint8List(n), [1], []), error,
              reason: '${d.name}, length $n');
        }
      }
    });

    test('a signature of another length is false', () {
      for (final d in levels) {
        final keys = d.keygen();
        final sig = d.sign(keys.privateKey, [1]);
        final size = d.signatureSize;
        for (final n in [0, 1, size - 1, size + 1, 2420, 3309, 4627]) {
          if (n == size) continue;
          final bad = Uint8List(n)..setRange(0, n < size ? n : size, sig);
          expect(d.verify(keys.publicKey, [1], bad), isFalse,
              reason: '${d.name}, length $n');
          expect($mldsaVerify(d, keys.publicKey, [0, 0, 1], bad), isFalse,
              reason: '${d.name}, length $n');
        }
        expect($mldsaVerify(d, keys.publicKey, [0, 0, 1], sig), isTrue,
            reason: d.name);
      }
    });

    test('a hint with a nonzero byte after its last index is false', () {
      // sigEncode (FIPS 204, Algorithm 26) ends with the hint: omega bytes
      // of indices, zero after the last, then k counts, the last one the
      // number of indices; HintBitUnpack (Algorithm 21) refuses any
      // nonzero byte after the last index
      for (final d in levels) {
        // omega and k of FIPS 204, Table 1
        final (om, k) = switch (d.name) {
          'ML-DSA-44' => (80, 4),
          'ML-DSA-65' => (55, 6),
          _ => (75, 8),
        };
        // a key and message whose signature leaves padding in each set
        final keys = d.keygen(seed: Uint8List(32)..[0] = 3);
        final m = [4, 5, 6];
        final sig = det(d).sign(keys.privateKey, m);
        expect(d.verify(keys.publicKey, m, sig), isTrue, reason: d.name);
        final hp = d.signatureSize - om - k;
        final n = sig[d.signatureSize - 1];
        expect(n, lessThan(om), reason: d.name);
        for (int i = hp + n; i < hp + om; i++) {
          expect(sig[i], 0, reason: '${d.name}, byte $i');
          for (final x in [1, 0x80]) {
            final bad = Uint8List.fromList(sig)..[i] = x;
            expect(d.verify(keys.publicKey, m, bad), isFalse,
                reason: '${d.name}, byte $i set to $x');
          }
        }
      }
    });

    test('a context must be at most 255 bytes', () {
      final keys = dsa44.keygen();
      final sig = dsa44.sign(keys.privateKey, [1]);
      for (final n in [256, 300, 1000]) {
        final context = Uint8List(n);
        expect(() => dsa44.sign(keys.privateKey, [1], context: context),
            throwsContext(n));
        expect(() => dsa44.verify(keys.publicKey, [1], sig, context: context),
            throwsContext(n));
        expect(
            () => $mldsaSign(dsa44, keys.privateKey, [1], Uint8List(32),
                context: context),
            throwsContext(n));
      }
    });

    test('rnd must be 32 bytes', () {
      final keys = dsa44.keygen();
      for (final n in [0, 31, 33]) {
        expect(
            () => $mldsaSign(dsa44, keys.privateKey, [1], Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (rnd): length must be 32 bytes: $n'));
      }
    });

    // The twins read the copies without bounds checks on the VM, so a copy
    // shorter than the length checked must be refused, not read past. A
    // signature has no check before its copy: verify reads its length once.
    test('a key or seed that shrinks after its check is refused', () {
      for (final d in levels) {
        final keys = d.keygen(seed: Uint8List(32));
        final sk = keys.privateKey, pk = keys.publicKey;
        final sig = d.sign(sk, [1]);
        final s = sk.length, p = pk.length;
        expect(
            () => d.keygen(seed: ShrinkingList(Uint8List(32), 16)),
            throwsWith<ArgumentError>(
                'Invalid argument (seed): length must be 32 bytes: 16'),
            reason: d.name);
        final skError = throwsWith<ArgumentError>(
            'Invalid argument (privateKey): length must be $s bytes: '
            '${s ~/ 2}');
        expect(() => d.sign(ShrinkingList(sk, s ~/ 2), [1]), skError,
            reason: d.name);
        expect(() => d.publicKey(ShrinkingList(sk, s ~/ 2)), skError,
            reason: d.name);
        expect(
            () => d.verify(ShrinkingList(pk, p ~/ 2), [1], sig),
            throwsWith<ArgumentError>(
                'Invalid argument (publicKey): length must be $p bytes: '
                '${p ~/ 2}'),
            reason: d.name);
      }
    });

    test('a private key with s1 or s2 out of [-eta, eta] throws', () {
      // skEncode (FIPS 204, Algorithm 24) writes eta - x for each x of s1
      // then s2, in 3 bits for eta 2 and 4 for eta 4; the bits hold values
      // up to 7 and 15, past 2 * eta
      for (final d in levels) {
        // k, l and eta of FIPS 204, Table 1
        final (k, l, eta) = switch (d.name) {
          'ML-DSA-44' => (4, 4, 2),
          'ML-DSA-65' => (6, 5, 4),
          _ => (8, 7, 2),
        };
        final bits = eta == 2 ? 3 : 4;
        final s2 = 128 + 32 * bits * l;
        final t0 = 128 + 32 * bits * (k + l);
        final keys = d.keygen(seed: Uint8List(32)..[0] = 3);
        final m = [1, 2, 3];
        // the first coefficient of s1: 2 * eta is -eta, 2 * eta + 1 too far
        final low = Uint8List.fromList(keys.privateKey);
        low[128] = (low[128] & ~((1 << bits) - 1)) | (2 * eta);
        expect(() => det(d).sign(low, m), returnsNormally, reason: d.name);
        low[128] += 1;
        expect(() => det(d).sign(low, m), throwsSecretRange, reason: d.name);
        expect(() => d.publicKey(low), throwsSecretRange, reason: d.name);
        // the largest value the bits hold, at the ends of s1 and s2
        for (final at in [128, s2 - 1, s2, t0 - 1]) {
          final sk = Uint8List.fromList(keys.privateKey);
          sk[at] |= at == s2 - 1 || at == t0 - 1 ? 0xF0 : 0x0F;
          expect(() => det(d).sign(sk, m), throwsSecretRange,
              reason: '${d.name}, byte $at');
          expect(() => d.publicKey(sk), throwsSecretRange,
              reason: '${d.name}, byte $at');
        }
      }
    });
  });
}
