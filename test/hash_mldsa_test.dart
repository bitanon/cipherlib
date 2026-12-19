// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart'
    show
        BlockHashBase,
        Shake128,
        Shake256,
        keccak256,
        md5,
        sha1,
        sha224,
        sha256,
        sha384,
        sha3_224,
        sha3_256,
        sha3_384,
        sha3_512,
        sha512,
        sha512t224,
        sha512t256,
        shake128_256,
        shake256_512,
        sm3;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/mldsa.dart'
    show $hashMldsaSign, $mldsaSign, $mldsaVerify;
import 'package:test/test.dart';

import 'fixtures/mldsa_acvp_vectors.dart';
import 'utils.dart';

/// The twelve hashes of HashML-DSA, each with the last arc of its OID
/// 2.16.840.1.101.3.4.2.x in NIST's Computer Security Objects Register
/// (FIPS 204, Algorithm 4, lists those of SHA-256, SHA-512 and SHAKE128),
/// the name ACVP gives it, its name in hashlib, which `HashMLDSA.name`
/// ends with, and its digest size in bytes (FIPS 180-4 and FIPS 202;
/// SHAKE128 with 256 bits out, SHAKE256 with 512)
const hashes = <BlockHashBase, (int, String, String, int)>{
  sha256: (1, 'SHA2-256', 'SHA-256', 32),
  sha384: (2, 'SHA2-384', 'SHA-384', 48),
  sha512: (3, 'SHA2-512', 'SHA-512', 64),
  sha224: (4, 'SHA2-224', 'SHA-224', 28),
  sha512t224: (5, 'SHA2-512/224', 'SHA-512/224', 28),
  sha512t256: (6, 'SHA2-512/256', 'SHA-512/256', 32),
  sha3_224: (7, 'SHA3-224', 'SHA3-224', 28),
  sha3_256: (8, 'SHA3-256', 'SHA3-256', 32),
  sha3_384: (9, 'SHA3-384', 'SHA3-384', 48),
  sha3_512: (10, 'SHA3-512', 'SHA3-512', 64),
  shake128_256: (11, 'SHAKE-128', 'SHAKE-128/256', 32),
  shake256_512: (12, 'SHAKE-256', 'SHAKE-256/512', 64),
};

/// The hash ACVP names [name]
BlockHashBase byAcvpName(String name) =>
    hashes.entries.firstWhere((e) => e.value.$2 == name).key;

/// HashML-DSA of each set, with its hash, as tear-offs: Dart 3.0's dart2js
/// gave a constructor tear-off null for the default that
/// `super.deterministic` inherits, so these threw
const sets = <String, HashMLDSA Function(BlockHashBase, {bool deterministic})>{
  '44': HashMLDSA.dsa44,
  '65': HashMLDSA.dsa65,
  '87': HashMLDSA.dsa87,
};

/// Pure ML-DSA of each set
const pure = {'44': MLDSA.dsa44(), '65': MLDSA.dsa65(), '87': MLDSA.dsa87()};

/// The SHA-256 of [data] in hex, as the fixtures keep the long outputs
String sha(List<int> data) => toHex(sha256.convert(data).bytes);

/// M' of HashML-DSA (FIPS 204, Algorithms 4 and 5): 1, the length of the
/// [context], the context, the DER encoding of the OID of [hash] (FIPS 204,
/// Algorithm 4: tag 06, length 09, then 2.16.840.1.101.3.4.2.x), then the
/// digest of [message]
List<int> messagePrime(
        BlockHashBase hash, List<int> context, List<int> message) =>
    [
      1,
      context.length,
      ...context,
      ...[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02],
      hashes[hash]!.$1,
      ...hash.convert(message).bytes,
    ];

/// The error of a context over 255 bytes
Matcher throwsContext(int n) => throwsWith<ArgumentError>(
    'Invalid argument (context): length must be at most 255 bytes: $n');

void main() {
  group('HashML-DSA parameters', () {
    test('names and sizes', () {
      for (final s in sets.keys) {
        hashes.forEach((hash, h) {
          final d = sets[s]!(hash);
          expect(d.name, 'HashML-DSA-$s-with-${h.$3}');
          expect(d, isA<MLDSA>());
          expect(d, isA<SignatureBase>());
          expect(d.preHash, same(hash));
          expect(d.deterministic, isFalse);
          expect(sets[s]!(hash, deterministic: true).deterministic, isTrue);
          expect(d.publicKeySize, pure[s]!.publicKeySize, reason: d.name);
          expect(d.privateKeySize, pure[s]!.privateKeySize, reason: d.name);
          expect(d.signatureSize, pure[s]!.signatureSize, reason: d.name);
          expect(d.seedSize, 32, reason: d.name);
        });
      }
      const a = HashMLDSA.dsa65(sha512);
      expect(a, same(const HashMLDSA.dsa65(sha512)));
      // a SHAKE made apart from hashlib's constants, with their lengths
      expect(HashMLDSA.dsa87(Shake128(32)).name,
          'HashML-DSA-87-with-SHAKE-128/256');
      expect(HashMLDSA.dsa44(Shake256(64)).name,
          'HashML-DSA-44-with-SHAKE-256/512');
    });

    test('keys are those of ML-DSA', () {
      for (final s in sets.keys) {
        final d = sets[s]!(sha512);
        final seed = randomBytes(32);
        final keys = d.keygen(seed: seed);
        final other = pure[s]!.keygen(seed: seed);
        expect(keys.privateKey, equals(other.privateKey), reason: d.name);
        expect(keys.publicKey, equals(other.publicKey), reason: d.name);
        expect(d.publicKey(keys.privateKey), equals(keys.publicKey),
            reason: d.name);
      }
    });

    test('every set and hash signs and verifies, by message and digest', () {
      for (final s in sets.keys) {
        final keys = pure[s]!.keygen();
        int n = 0;
        for (final hash in hashes.keys) {
          final d = sets[s]!(hash);
          final message = randomBytes(n * 29);
          final context = randomBytes(n * 23);
          final digest = hash.convert(message).bytes;
          final sig = d.sign(keys.privateKey, message, context: context);
          expect(sig, hasLength(d.signatureSize), reason: d.name);
          expect(
              d.verify(keys.publicKey, message, sig, context: context), isTrue,
              reason: d.name);
          expect(d.verifyDigest(keys.publicKey, digest, sig, context: context),
              isTrue,
              reason: d.name);
          final byDigest =
              d.signDigest(keys.privateKey, digest, context: context);
          expect(d.verify(keys.publicKey, message, byDigest, context: context),
              isTrue,
              reason: d.name);
          n++;
        }
      }
    });

    test('a hedged signature differs each time, a deterministic one never', () {
      for (final s in sets.keys) {
        final d = sets[s]!(sha3_512);
        final e = sets[s]!(sha3_512, deterministic: true);
        final keys = d.keygen();
        final m = randomBytes(50);
        final digest = sha3_512.convert(m).bytes;
        final a = d.sign(keys.privateKey, m);
        expect(d.sign(keys.privateKey, m), isNot(equals(a)), reason: d.name);
        expect(d.signDigest(keys.privateKey, digest), isNot(equals(a)),
            reason: d.name);
        final c = e.sign(keys.privateKey, m);
        expect(e.sign(keys.privateKey, m), equals(c), reason: d.name);
        expect(e.signDigest(keys.privateKey, digest), equals(c),
            reason: d.name);
        // rnd is 32 zero bytes (FIPS 204, Algorithm 4)
        expect($hashMldsaSign(d, keys.privateKey, m, Uint8List(32)), equals(c),
            reason: d.name);
      }
    });

    test("M' is 1, the length of the context, the context, the OID, then PH(M)",
        () {
      // FIPS 204, Algorithms 4 and 5: the pre-hash forms are the internal
      // ones of that string
      for (final s in sets.keys) {
        final keys = pure[s]!.keygen();
        int n = 0;
        for (final hash in hashes.keys) {
          final d = sets[s]!(hash);
          final e = sets[s]!(hash, deterministic: true);
          final m = randomBytes(40 + n);
          final ctx = randomBytes(n * 21);
          final prime = messagePrime(hash, ctx, m);
          final sig = e.sign(keys.privateKey, m, context: ctx);
          expect($mldsaSign(pure[s]!, keys.privateKey, prime, Uint8List(32)),
              equals(sig),
              reason: d.name);
          expect($mldsaVerify(pure[s]!, keys.publicKey, prime, sig), isTrue,
              reason: d.name);
          final rnd = randomBytes(32);
          expect($hashMldsaSign(d, keys.privateKey, m, rnd, context: ctx),
              equals($mldsaSign(pure[s]!, keys.privateKey, prime, rnd)),
              reason: d.name);
          n++;
        }
      }
    });

    test('a signature verifies only in its form, with its hash', () {
      final keys = MLDSA.dsa44().keygen();
      final m = randomBytes(33);
      final ctx = [7, 8];
      const d = HashMLDSA.dsa44(sha256);
      final sig = d.sign(keys.privateKey, m, context: ctx);
      final plain = const MLDSA.dsa44().sign(keys.privateKey, m, context: ctx);
      expect(d.verify(keys.publicKey, m, sig, context: ctx), isTrue);
      expect(d.verify(keys.publicKey, m, plain, context: ctx), isFalse);
      expect(const MLDSA.dsa44().verify(keys.publicKey, m, sig, context: ctx),
          isFalse);
      // the same digest bytes under another 32-byte hash: only the OID
      // tells them apart
      final digest = sha256.convert(m).bytes;
      for (final other in [sha512t256, sha3_256, shake128_256]) {
        final e = HashMLDSA.dsa44(other);
        expect(
            e.verifyDigest(keys.publicKey, digest, sig, context: ctx), isFalse,
            reason: e.name);
        expect(e.verify(keys.publicKey, m, sig, context: ctx), isFalse,
            reason: e.name);
      }
      expect(d.verify(keys.publicKey, m, sig), isFalse, reason: 'no context');
      expect(d.verify(keys.publicKey, [...m, 0], sig, context: ctx), isFalse,
          reason: 'another message');
      final bad = Uint8List.fromList(digest)..[31] ^= 1;
      expect(d.verifyDigest(keys.publicKey, bad, sig, context: ctx), isFalse,
          reason: 'another digest');
    });

    test('takes every list type', () {
      const d = HashMLDSA.dsa44(sha384, deterministic: true);
      final keys = d.keygen();
      final m = randomBytes(70);
      final ctx = randomBytes(5);
      final digest = sha384.convert(m).bytes;
      final sig = d.sign(keys.privateKey, m, context: ctx);
      for (final bytes in [keys.privateKey, m, digest, ctx]) {
        inputTypes(bytes).forEach((type, input) {
          List<int> pick(List<int> x) => identical(x, bytes) ? input : x;
          expect(d.sign(pick(keys.privateKey), pick(m), context: pick(ctx)),
              equals(sig),
              reason: type);
          expect(
              d.signDigest(pick(keys.privateKey), pick(digest),
                  context: pick(ctx)),
              equals(sig),
              reason: type);
          expect(d.verify(keys.publicKey, pick(m), sig, context: pick(ctx)),
              isTrue,
              reason: type);
          expect(
              d.verifyDigest(keys.publicKey, pick(digest), sig,
                  context: pick(ctx)),
              isTrue,
              reason: type);
        });
      }
      inputTypes(keys.publicKey).forEach((type, pk) {
        expect(d.verify(pk, m, sig, context: ctx), isTrue, reason: type);
        expect(d.verifyDigest(pk, digest, sig, context: ctx), isTrue,
            reason: type);
      });
      inputTypes(sig).forEach((type, s) {
        expect(d.verify(keys.publicKey, m, s, context: ctx), isTrue,
            reason: type);
      });
    });
  });

  // A sample of the HashML-DSA (preHash) sigGen and sigVer cases of NIST's
  // ACVP-Server (see fixtures/mldsa_acvp_vectors.dart)
  group('HashML-DSA known answers: ACVP', () {
    test('signature generation, each hash', () {
      final seen = <String>{};
      for (final v in mldsaAcvpHashSigGenVectors) {
        final hash = byAcvpName(v['hashAlg']!);
        final deterministic = v['deterministic'] == 'true';
        final d = sets[v['set']]!(hash, deterministic: deterministic);
        final reason = '${d.name} tgId ${v['tgId']} tcId ${v['tcId']}';
        final sk = fromHex(v['sk']!);
        final message = fromHex(v['message']!);
        final context = fromHex(v['context']!);
        final digest = hash.convert(message).bytes;
        final pk = d.publicKey(sk);
        expect(sha(pk), v['pkSha256'], reason: reason);
        final Uint8List sig;
        if (deterministic) {
          sig = d.sign(sk, message, context: context);
          expect(
              sha(d.signDigest(sk, digest, context: context)), v['sigSha256'],
              reason: reason);
        } else {
          sig = $hashMldsaSign(d, sk, message, fromHex(v['rnd']!),
              context: context);
        }
        expect(sha(sig), v['sigSha256'], reason: reason);
        expect(d.verify(pk, message, sig, context: context), isTrue,
            reason: reason);
        expect(d.verifyDigest(pk, digest, sig, context: context), isTrue,
            reason: reason);
        seen.add(v['hashAlg']!);
      }
      expect(seen, hasLength(12));
      expect(mldsaAcvpHashSigGenVectors, hasLength(12));
    });

    test('signature verification', () {
      int valid = 0;
      for (final v in mldsaAcvpHashSigVerVectors) {
        final hash = byAcvpName(v['hashAlg']!);
        final d = sets[v['set']]!(hash);
        final pk = fromHex(v['pk']!);
        final message = fromHex(v['message']!);
        final context = fromHex(v['context']!);
        final sig = fromHex(v['signature']!);
        final reason = '${d.name} tcId ${v['tcId']}: ${v['reason']}';
        final ok = d.verify(pk, message, sig, context: context);
        expect(ok, v['testPassed'] == 'true', reason: reason);
        expect(
            d.verifyDigest(pk, hash.convert(message).bytes, sig,
                context: context),
            ok,
            reason: reason);
        if (ok) valid++;
      }
      expect(valid, 9);
      expect(mldsaAcvpHashSigVerVectors, hasLength(12));
    });
  });

  group('HashML-DSA rejection', () {
    test('a hash HashML-DSA does not take throws before any key is read', () {
      final keys = MLDSA.dsa65().keygen();
      for (final bad in [
        md5,
        sha1,
        sm3,
        keccak256,
        Shake128(64),
        Shake256(32),
      ]) {
        final d = HashMLDSA.dsa65(bad);
        final error = throwsWith<ArgumentError>(
            'Invalid argument (preHash): is not a hash HashML-DSA takes: '
            '"${bad.name}"');
        final reason = bad.name;
        expect(() => d.name, error, reason: reason);
        // keys of no length at all: the hash is checked first
        expect(() => d.sign([], [1]), error, reason: reason);
        expect(() => d.signDigest([], [1]), error, reason: reason);
        expect(() => d.verify([], [1], []), error, reason: reason);
        expect(() => d.verifyDigest([], [1], []), error, reason: reason);
        expect(() => $hashMldsaSign(d, [], [1], Uint8List(32)), error,
            reason: reason);
        // keys need no hash
        expect(d.keygen(seed: Uint8List(32)).publicKey,
            equals(const MLDSA.dsa65().keygen(seed: Uint8List(32)).publicKey),
            reason: reason);
        expect(d.publicKey(keys.privateKey), equals(keys.publicKey),
            reason: reason);
      }
    });

    test('a digest must be as long as the hash gives', () {
      final keys = MLDSA.dsa44().keygen();
      hashes.forEach((hash, h) {
        final d = HashMLDSA.dsa44(hash);
        final size = h.$4;
        final sig = d.signDigest(keys.privateKey, Uint8List(size));
        for (final n in [0, size - 1, size + 1, 28, 32, 48, 64]) {
          if (n == size) continue;
          final error = throwsWith<ArgumentError>(
              'Invalid argument (digest): length must be $size bytes: $n');
          expect(() => d.signDigest(keys.privateKey, Uint8List(n)), error,
              reason: '${d.name}, length $n');
          expect(() => d.verifyDigest(keys.publicKey, Uint8List(n), sig), error,
              reason: '${d.name}, length $n');
        }
        // one that shrinks after its check
        final error = throwsWith<ArgumentError>(
            'Invalid argument (digest): length must be $size bytes: 1');
        expect(
            () => d.signDigest(
                keys.privateKey, ShrinkingList(Uint8List(size), 1)),
            error,
            reason: d.name);
        expect(
            () => d.verifyDigest(
                keys.publicKey, ShrinkingList(Uint8List(size), 1), sig),
            error,
            reason: d.name);
      });
    });

    test('a context must be at most 255 bytes', () {
      const d = HashMLDSA.dsa44(sha256);
      final keys = d.keygen();
      final sig = d.sign(keys.privateKey, [1]);
      final digest = Uint8List(32);
      for (final n in [256, 300, 1000]) {
        final context = Uint8List(n);
        expect(() => d.sign(keys.privateKey, [1], context: context),
            throwsContext(n));
        expect(() => d.signDigest(keys.privateKey, digest, context: context),
            throwsContext(n));
        expect(() => d.verify(keys.publicKey, [1], sig, context: context),
            throwsContext(n));
        expect(
            () => d.verifyDigest(keys.publicKey, digest, sig, context: context),
            throwsContext(n));
        expect(
            () => $hashMldsaSign(d, keys.privateKey, [1], Uint8List(32),
                context: context),
            throwsContext(n));
      }
      final context = randomBytes(255);
      final sig255 = d.sign(keys.privateKey, [1], context: context);
      expect(d.verify(keys.publicKey, [1], sig255, context: context), isTrue);
    });

    test('keys must be of their set, and a signature of its length', () {
      for (final s in sets.keys) {
        final d = sets[s]!(shake256_512);
        final keys = d.keygen();
        final digest = Uint8List(64);
        final sig = d.signDigest(keys.privateKey, digest);
        final sk = d.privateKeySize, pk = d.publicKeySize;
        for (final n in [0, sk - 1, sk + 1]) {
          final error = throwsWith<ArgumentError>(
              'Invalid argument (privateKey): length must be $sk bytes: $n');
          expect(() => d.sign(Uint8List(n), [1]), error, reason: d.name);
          expect(() => d.signDigest(Uint8List(n), digest), error,
              reason: d.name);
          expect(
              () => $hashMldsaSign(d, Uint8List(n), [1], Uint8List(32)), error,
              reason: d.name);
        }
        for (final n in [0, pk - 1, pk + 1]) {
          final error = throwsWith<ArgumentError>(
              'Invalid argument (publicKey): length must be $pk bytes: $n');
          expect(() => d.verify(Uint8List(n), [1], sig), error, reason: d.name);
          expect(() => d.verifyDigest(Uint8List(n), digest, sig), error,
              reason: d.name);
        }
        final size = d.signatureSize;
        for (final n in [0, 1, size - 1, size + 1]) {
          final bad = Uint8List(n)..setRange(0, n < size ? n : size, sig);
          expect(d.verifyDigest(keys.publicKey, digest, bad), isFalse,
              reason: '${d.name}, length $n');
        }
        expect(d.verifyDigest(keys.publicKey, digest, sig), isTrue,
            reason: d.name);
      }
    });

    test('rnd must be 32 bytes', () {
      const d = HashMLDSA.dsa44(sha256);
      final keys = d.keygen();
      for (final n in [0, 31, 33]) {
        expect(
            () => $hashMldsaSign(d, keys.privateKey, [1], Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (rnd): length must be 32 bytes: $n'));
      }
    });
  });
}
