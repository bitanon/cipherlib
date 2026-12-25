// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/slhdsa.dart' show $slhdsaSign, $slhdsaVerify;
import 'package:test/test.dart';

import 'fixtures/slhdsa_acvp_vectors.dart';
import 'fixtures/slhdsa_openssl_vectors.dart';
import 'utils.dart';

const sha2s128 = SLHDSA.sha2_128s();
const sha2f128 = SLHDSA.sha2_128f();
const sha2s192 = SLHDSA.sha2_192s();
const sha2f192 = SLHDSA.sha2_192f();
const sha2s256 = SLHDSA.sha2_256s();
const sha2f256 = SLHDSA.sha2_256f();
const shakes128 = SLHDSA.shake_128s();
const shakef128 = SLHDSA.shake_128f();
const shakes192 = SLHDSA.shake_192s();
const shakef192 = SLHDSA.shake_192f();
const shakes256 = SLHDSA.shake_256s();
const shakef256 = SLHDSA.shake_256f();

/// The twelve sets, in the order of FIPS 205's Table 2 for each family
const sets = [
  sha2s128, sha2f128, sha2s192, sha2f192, sha2s256, sha2f256, //
  shakes128, shakef128, shakes192, shakef192, shakes256, shakef256,
];

const detBySet = {
  'SLH-DSA-SHA2-128s': SLHDSA.sha2_128s(deterministic: true),
  'SLH-DSA-SHA2-128f': SLHDSA.sha2_128f(deterministic: true),
  'SLH-DSA-SHA2-192s': SLHDSA.sha2_192s(deterministic: true),
  'SLH-DSA-SHA2-192f': SLHDSA.sha2_192f(deterministic: true),
  'SLH-DSA-SHA2-256s': SLHDSA.sha2_256s(deterministic: true),
  'SLH-DSA-SHA2-256f': SLHDSA.sha2_256f(deterministic: true),
  'SLH-DSA-SHAKE-128s': SLHDSA.shake_128s(deterministic: true),
  'SLH-DSA-SHAKE-128f': SLHDSA.shake_128f(deterministic: true),
  'SLH-DSA-SHAKE-192s': SLHDSA.shake_192s(deterministic: true),
  'SLH-DSA-SHAKE-192f': SLHDSA.shake_192f(deterministic: true),
  'SLH-DSA-SHAKE-256s': SLHDSA.shake_256s(deterministic: true),
  'SLH-DSA-SHAKE-256f': SLHDSA.shake_256f(deterministic: true),
};

/// The set named [name], hedged
SLHDSA byName(String name) => sets.firstWhere((d) => d.name == name);

/// The deterministic form of [dsa]
SLHDSA det(SLHDSA dsa) => detBySet[dsa.name]!;

/// The SHA-256 of [data] in hex, as the fixtures keep the signatures
String sha(List<int> data) => toHex(sha256.convert(data).bytes);

/// Whether this runs on the web, as JavaScript or WebAssembly, where
/// hashlib's Keccak works on halves of 32 bits
const bool isWeb = bool.fromEnvironment('dart.library.js_interop');

/// Whether this runs on the VM's JIT, which runs hashlib's SHA-512 about
/// two hundred times slower than native code does
const bool isJit = !isWeb && !bool.fromEnvironment('dart.vm.product');

/// The sets that sign fast enough to sign many times in a test: one of each
/// family, and a second security level. On the web only the SHA-2 one, as a
/// SHAKE signature takes a second or more there; the known answers below
/// sign with the SHAKE family on every platform.
const fast = isWeb ? [sha2f128] : [sha2f128, shakef128, shakef192];

/// Two sets of [fast]: one of each family, where the platform has both
const fastPair = isWeb ? [sha2f128] : [sha2f128, shakef128];

/// The one set of the tests of how a call reads its lists, which is the
/// same code for every set
const one = [sha2f128];

/// Whether the set [name] signs in a known answer. A signature of a small
/// (`s`) set takes about two million hashes: seconds on the VM and up to a
/// minute on the web. The small sets run the code of the fast ones on other
/// numbers, so their known answers are key generation and verification, and
/// the fast sets sign.
bool signs(String name) => name.endsWith('f');

/// Whether a second look at one code with the set [name] is left to the VM:
/// the tree of a small set, the second signing case of a set, the signature
/// of OpenSSL. A SHAKE signature of a larger set takes seconds on the web,
/// so the 128-bit sets run those there, and every set its first cases.
bool vmOnly(String name) => isWeb && !name.contains('128');

/// Why a signing known answer of the set [name] does not run here, or null
/// if it does: the VM's JIT is too slow for the SHA-2 sets on SHA-512, which
/// sign natively (`dart test -p vm -c exe`) and on the web. [once] marks the
/// one case the JIT keeps of SLH-DSA-SHA2-192f.
String? signSkip(String name, {bool once = false}) {
  if (isJit && name.contains('SHA2') && !name.contains('128')) {
    if (once && name.endsWith('192f')) return null;
    return 'SHA-512 is slow on the JIT: this case runs natively and on the web';
  }
  return null;
}

/// The time limit of a test that makes one XMSS tree or more of a small
/// set: up to 18 seconds on wasm here, and a shared CI machine is slower
const slow = Timeout.factor(4);

/// The error of a context over 255 bytes
Matcher throwsContext(int n) => throwsWith<ArgumentError>(
    'Invalid argument (context): length must be at most 255 bytes: $n');

/// The error of a list [name] of [got] bytes where [want] are due
Matcher throwsLength(String name, int want, int got) =>
    throwsWith<ArgumentError>(
        'Invalid argument ($name): length must be $want bytes: $got');

void main() {
  group('SLH-DSA parameters', () {
    test('name and sizes', () {
      // FIPS 205, Table 2
      expect([
        for (final d in sets) d.name
      ], [
        'SLH-DSA-SHA2-128s', 'SLH-DSA-SHA2-128f', 'SLH-DSA-SHA2-192s', //
        'SLH-DSA-SHA2-192f', 'SLH-DSA-SHA2-256s', 'SLH-DSA-SHA2-256f',
        'SLH-DSA-SHAKE-128s', 'SLH-DSA-SHAKE-128f', 'SLH-DSA-SHAKE-192s',
        'SLH-DSA-SHAKE-192f', 'SLH-DSA-SHAKE-256s', 'SLH-DSA-SHAKE-256f',
      ]);
      const pk = [32, 32, 48, 48, 64, 64];
      const sig = [7856, 17088, 16224, 35664, 29792, 49856];
      expect([for (final d in sets) d.publicKeySize], [...pk, ...pk]);
      expect([for (final d in sets) d.privateKeySize],
          [for (final n in pk) 2 * n, for (final n in pk) 2 * n]);
      expect([for (final d in sets) d.signatureSize], [...sig, ...sig]);
      expect([for (final d in sets) d.seedSize],
          [for (final n in pk) 3 * n ~/ 2, for (final n in pk) 3 * n ~/ 2]);
      for (final d in sets) {
        expect(d, isA<SignatureBase>());
        expect(d.deterministic, isFalse, reason: d.name);
        expect(det(d).deterministic, isTrue, reason: d.name);
        expect(det(d).name, d.name);
        expect(det(d).signatureSize, d.signatureSize, reason: d.name);
      }
    });

    test('keygen makes a random key pair, or the one of a seed', () {
      for (final d in fast) {
        final a = d.keygen();
        final b = d.keygen();
        expect(a.privateKey, hasLength(d.privateKeySize), reason: d.name);
        expect(a.publicKey, hasLength(d.publicKeySize), reason: d.name);
        expect(a.publicKey, isNot(equals(b.publicKey)), reason: d.name);
        expect(a.privateKey, isNot(equals(b.privateKey)), reason: d.name);
        final seed = randomBytes(d.seedSize);
        final c = d.keygen(seed: seed);
        final e = det(d).keygen(seed: seed);
        expect(c.privateKey, equals(e.privateKey), reason: d.name);
        expect(c.publicKey, equals(e.publicKey), reason: d.name);
        // SK.seed, SK.prf and PK.seed, then PK.root (FIPS 205, Algorithm 18)
        expect(c.privateKey.sublist(0, d.seedSize), equals(seed),
            reason: d.name);
        expect(c.privateKey.sublist(2 * d.seedSize ~/ 3), equals(c.publicKey),
            reason: d.name);
      }
    });

    test('publicKey gives the public key of keygen', () {
      for (final d in fast) {
        final keys = d.keygen();
        expect(d.publicKey(keys.privateKey), equals(keys.publicKey),
            reason: d.name);
      }
      final keys = sha2f128.keygen();
      final sk = Uint8List.fromList(keys.privateKey);
      inputTypes(sk).forEach((type, input) {
        expect(sha2f128.publicKey(input), equals(keys.publicKey), reason: type);
      });
      expect(sk, equals(keys.privateKey), reason: 'the input is unchanged');
    });

    test('the fast sets sign and verify, in either form', () {
      for (final d in fast) {
        final keys = d.keygen();
        for (final e in [d, det(d)]) {
          for (final n in [0, 1000]) {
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
      for (final d in fast) {
        final keys = d.keygen();
        final n = d.publicKeySize >>> 1;
        final m = randomBytes(32);
        final a = d.sign(keys.privateKey, m);
        final b = d.sign(keys.privateKey, m);
        expect(a, isNot(equals(b)), reason: d.name);
        // only R, the first n bytes, takes the random bytes directly
        expect(a.sublist(0, n), isNot(equals(b.sublist(0, n))), reason: d.name);
        final c = det(d).sign(keys.privateKey, m);
        expect(det(d).sign(keys.privateKey, m), equals(c), reason: d.name);
        expect(c, isNot(equals(a)), reason: d.name);
        // opt_rand is PK.seed (FIPS 205, Algorithm 19)
        expect(
            $slhdsaSign(d, keys.privateKey, m,
                rnd: keys.publicKey.sublist(0, n), context: []),
            equals(c),
            reason: d.name);
      }
    });

    test('M is 0, the length of the context, the context, then the message',
        () {
      // FIPS 205, Algorithms 22 and 24: the external forms are the internal
      // ones of that string
      for (final d in fast) {
        final keys = d.keygen();
        final m = randomBytes(40);
        final ctx = randomBytes(9);
        final sig = det(d).sign(keys.privateKey, m, context: ctx);
        final prime = [0, 9, ...ctx, ...m];
        expect($slhdsaSign(d, keys.privateKey, prime), equals(sig),
            reason: d.name);
        expect($slhdsaVerify(d, keys.publicKey, prime, sig), isTrue,
            reason: d.name);
        expect($slhdsaVerify(d, keys.publicKey, m, sig), isFalse,
            reason: d.name);
        final rnd = randomBytes(d.publicKeySize >>> 1);
        final hedged =
            $slhdsaSign(d, keys.privateKey, m, rnd: rnd, context: ctx);
        expect($slhdsaSign(d, keys.privateKey, prime, rnd: rnd), equals(hedged),
            reason: d.name);
        expect(d.verify(keys.publicKey, m, hedged, context: ctx), isTrue,
            reason: d.name);
      }
    });

    test('the context binds the signature', () {
      const d = sha2f128;
      final keys = d.keygen();
      final m = randomBytes(20);
      final sig = d.sign(keys.privateKey, m, context: [1, 2, 3]);
      expect(d.verify(keys.publicKey, m, sig, context: [1, 2, 3]), isTrue);
      expect(d.verify(keys.publicKey, m, sig), isFalse);
      expect(d.verify(keys.publicKey, m, sig, context: [1, 2]), isFalse);
      expect(d.verify(keys.publicKey, m, sig, context: [1, 2, 4]), isFalse);
      // the length of the context keeps it apart from the message
      expect(
          d.verify(keys.publicKey, [3, ...m], sig, context: [1, 2]), isFalse);
    });

    test('a change anywhere fails', () {
      for (final d in fastPair) {
        final keys = d.keygen();
        final other = d.keygen();
        final message = randomBytes(40);
        final sig = d.sign(keys.privateKey, message);
        expect(d.verify(other.publicKey, message, sig), isFalse,
            reason: '${d.name}, another key');
        // R, the FORS signature, each XMSS signature and the last byte
        for (int i = 0; i < sig.length; i += 211) {
          final bad = Uint8List.fromList(sig)..[i] ^= 1 << (i % 8);
          expect(d.verify(keys.publicKey, message, bad), isFalse,
              reason: '${d.name}, signature byte $i');
        }
        final last = Uint8List.fromList(sig)..[sig.length - 1] ^= 1;
        expect(d.verify(keys.publicKey, message, last), isFalse,
            reason: '${d.name}, the last signature byte');
        for (int i = 0; i < message.length; i += 9) {
          final bad = Uint8List.fromList(message)..[i] ^= 0x80;
          expect(d.verify(keys.publicKey, bad, sig), isFalse,
              reason: '${d.name}, message byte $i');
        }
        expect(d.verify(keys.publicKey, [...message, 0], sig), isFalse,
            reason: '${d.name}, a longer message');
        for (final i in [0, d.publicKeySize - 1]) {
          final pk = Uint8List.fromList(keys.publicKey)..[i] ^= 4;
          expect(d.verify(pk, message, sig), isFalse,
              reason: '${d.name}, public key byte $i');
        }
      }
    });

    test('a signature of one set is not one of another', () {
      // the same key and signature sizes, another hash family
      final seed = randomBytes(48);
      final a = sha2f128.keygen(seed: seed);
      final b = shakef128.keygen(seed: seed);
      expect(a.publicKey, isNot(equals(b.publicKey)));
      final sig = sha2f128.sign(a.privateKey, [1, 2, 3]);
      expect(sha2f128.verify(a.publicKey, [1, 2, 3], sig), isTrue);
      expect(shakef128.verify(a.publicKey, [1, 2, 3], sig), isFalse);
      expect(shakef128.verify(b.publicKey, [1, 2, 3], sig), isFalse);
      // the same key sizes, another shape of the trees
      expect(sha2s128.verify(a.publicKey, [1, 2, 3], sig), isFalse);
    });

    test('no call changes its inputs', () {
      for (final d in fast) {
        final seed = Uint8List.fromList(List.filled(d.seedSize, 0x5A));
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
        expect(seed, equals(List.filled(d.seedSize, 0x5A)), reason: d.name);
        expect(sk, equals(keys.privateKey), reason: d.name);
        expect(pk, equals(keys.publicKey), reason: d.name);
        expect(message, equals(List.filled(33, 7)), reason: d.name);
        expect(context, equals(List.filled(5, 9)), reason: d.name);
      }
    });

    test('every list type gives the same result', () {
      for (final d in one) {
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
        final seed = Uint8List(d.seedSize)..[5] = 1;
        final pk = e.keygen(seed: seed).publicKey;
        inputTypes(seed).forEach((type, input) {
          expect(e.keygen(seed: input).publicKey, equals(pk),
              reason: '${d.name}, seed as $type');
        });
      }
    });

    test('values outside 0..255 are read as their low byte', () {
      List<int> widen(List<int> data) => [
            for (int i = 0; i < data.length; i++)
              data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
          ];
      for (final d in one) {
        final keys = d.keygen();
        final e = det(d);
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
        final seed = randomBytes(d.seedSize);
        expect(e.keygen(seed: widen(seed)).publicKey,
            equals(e.keygen(seed: seed).publicKey),
            reason: 'seed');
        expect(e.publicKey(widen(keys.privateKey)), equals(keys.publicKey),
            reason: 'publicKey');
      }
    });
  });

  // A sample of the pure keyGen, sigGen and sigVer cases of NIST's
  // ACVP-Server (see fixtures/slhdsa_acvp_vectors.dart)
  group('SLH-DSA known answers: ACVP', () {
    for (final d in sets) {
      // A key pair of a small set is one tree of 512 leaves, a second or
      // more: the first of the two cases of each set runs
      final web = isWeb && d.name.endsWith('s');
      if (web && vmOnly(d.name)) continue;
      test('key generation: ${d.name}', () {
        int count = 0;
        for (final v in slhdsaAcvpKeygenVectors) {
          if (v['set'] != d.name) continue;
          if (count > 0) break;
          final reason = 'tcId ${v['tcId']}';
          final keys = d.keygen(seed: fromHex(v['seed']!));
          expect(toHex(keys.publicKey), v['pk'], reason: reason);
          expect(toHex(keys.privateKey), v['sk'], reason: reason);
          if (!web) {
            expect(toHex(d.publicKey(keys.privateKey)), v['pk'],
                reason: reason);
          }
          count++;
        }
        expect(count, 1);
      }, timeout: slow);
    }

    for (final v in slhdsaAcvpSigGenVectors) {
      final name = v['set']!;
      if (!signs(name)) continue;
      final external = v['interface'] == 'external';
      if (!external && vmOnly(name)) continue;
      test(
        'signature generation: $name, ${v['interface']}, tcId ${v['tcId']}',
        () {
          final d = byName(name);
          final sk = fromHex(v['sk']!);
          final message = fromHex(v['message']!);
          final pk = d.publicKey(sk);
          if (external) {
            // deterministic, within a context
            final context = fromHex(v['context']!);
            final sig = det(d).sign(sk, message, context: context);
            expect(sha(sig), v['signatureSha256']);
            expect(d.verify(pk, message, sig, context: context), isTrue);
          } else {
            // hedged, the message as it is
            final sig = $slhdsaSign(d, sk, message, rnd: fromHex(v['rnd']!));
            expect(sha(sig), v['signatureSha256']);
            expect($slhdsaVerify(d, pk, message, sig), isTrue);
          }
        },
        skip: signSkip(name, once: external),
        timeout: slow,
      );
    }

    test('signature verification', () {
      final reasons = <String>{};
      for (final v in slhdsaAcvpSigVerVectors) {
        final d = byName(v['set']!);
        reasons.add(v['reason']!);
        expect(
            d.verify(fromHex(v['pk']!), fromHex(v['message']!),
                fromHex(v['signature']!),
                context: fromHex(v['context']!)),
            v['testPassed'] == 'true',
            reason: '${d.name} tcId ${v['tcId']}: ${v['reason']}');
      }
      expect(slhdsaAcvpSigVerVectors, hasLength(24));
      expect(reasons, hasLength(7));
      expect(slhdsaAcvpSigGenVectors, hasLength(24));
    });
  });

  // OpenSSL 3.5: the key pair of a seed, and the deterministic signature of
  // a message within a context (see fixtures/slhdsa_openssl_vectors.dart)
  group('SLH-DSA known answers: OpenSSL', () {
    for (final v in slhdsaOpensslVectors) {
      final name = v['set']!;
      if (!signs(name) || vmOnly(name)) continue;
      test(
        'deterministic signature: $name',
        () {
          final d = det(byName(name));
          final keys = d.keygen(seed: fromHex(v['seed']!));
          expect(toHex(keys.publicKey), v['pk']);
          expect(toHex(keys.privateKey), v['sk']);
          final message = fromHex(v['message']!);
          final context = fromHex(v['context']!);
          final sig = d.sign(fromHex(v['sk']!), message, context: context);
          expect(sha(sig), v['signatureSha256']);
          expect(d.verify(fromHex(v['pk']!), message, sig, context: context),
              isTrue);
        },
        skip: signSkip(name),
        timeout: slow,
      );
    }
  });

  group('SLH-DSA rejection', () {
    test('a seed of the wrong length', () {
      for (final d in sets) {
        final n = d.seedSize;
        for (final bad in [0, n - 1, n + 1, d.privateKeySize]) {
          expect(() => d.keygen(seed: Uint8List(bad)),
              throwsLength('seed', n, bad),
              reason: d.name);
        }
      }
    });

    test('a private key of the wrong length', () {
      for (final d in sets) {
        final n = d.privateKeySize;
        for (final bad in [0, n - 1, n + 1, d.publicKeySize]) {
          expect(() => d.sign(Uint8List(bad), [1]),
              throwsLength('privateKey', n, bad),
              reason: d.name);
          expect(() => d.publicKey(Uint8List(bad)),
              throwsLength('privateKey', n, bad),
              reason: d.name);
        }
      }
    });

    test('a public key of the wrong length', () {
      for (final d in sets) {
        final n = d.publicKeySize;
        final sig = Uint8List(d.signatureSize);
        for (final bad in [0, n - 1, n + 1, d.privateKeySize]) {
          expect(() => d.verify(Uint8List(bad), [1], sig),
              throwsLength('publicKey', n, bad),
              reason: d.name);
        }
      }
    });

    test('a context over 255 bytes', () {
      const d = sha2f128;
      final keys = d.keygen();
      final sig = d.sign(keys.privateKey, [1], context: Uint8List(255));
      expect(
          d.verify(keys.publicKey, [1], sig, context: Uint8List(255)), isTrue);
      expect(() => d.sign(keys.privateKey, [1], context: Uint8List(256)),
          throwsContext(256));
      expect(() => d.verify(keys.publicKey, [1], sig, context: Uint8List(300)),
          throwsContext(300));
      // before the key is read
      expect(
          () => d.sign([1], [1], context: Uint8List(256)), throwsContext(256));
      expect(() => d.verify([1], [1], sig, context: Uint8List(256)),
          throwsContext(256));
    });

    test('a signature of another length is not valid', () {
      for (final d in fastPair) {
        final keys = d.keygen();
        final sig = d.sign(keys.privateKey, [1, 2, 3]);
        expect(d.verify(keys.publicKey, [1, 2, 3], sig), isTrue);
        for (final bad in [
          Uint8List(0),
          sig.sublist(1),
          sig.sublist(0, sig.length - 1),
          Uint8List.fromList([...sig, 0]),
          Uint8List.fromList([0, ...sig]),
        ]) {
          expect(d.verify(keys.publicKey, [1, 2, 3], bad), isFalse,
              reason: '${d.name}, ${bad.length} bytes');
          expect($slhdsaVerify(d, keys.publicKey, [1, 2, 3], bad), isFalse,
              reason: '${d.name}, ${bad.length} bytes');
        }
      }
    });

    test('a list whose length changes between reads', () {
      const d = sha2f128;
      final keys = d.keygen();
      expect(
          () => d.sign(ShrinkingList(keys.privateKey, 8), [1]),
          throwsWith<ArgumentError>(
              'Invalid argument (privateKey): length must be 64 bytes: 8'));
      expect(
          () => d.verify(ShrinkingList(keys.publicKey, 8), [1],
              Uint8List(d.signatureSize)),
          throwsWith<ArgumentError>(
              'Invalid argument (publicKey): length must be 32 bytes: 8'));
      expect(
          () => d.keygen(seed: ShrinkingList(Uint8List(48), 8)),
          throwsWith<ArgumentError>(
              'Invalid argument (seed): length must be 48 bytes: 8'));
    });

    test('the hooks check their lengths', () {
      const d = sha2f128;
      final keys = d.keygen();
      expect(() => $slhdsaSign(d, Uint8List(63), [1]),
          throwsLength('privateKey', 64, 63));
      expect(() => $slhdsaSign(d, keys.privateKey, [1], rnd: Uint8List(15)),
          throwsLength('rnd', 16, 15));
      expect(
          () => $slhdsaSign(d, keys.privateKey, [1], context: Uint8List(256)),
          throwsContext(256));
      expect(() => $slhdsaVerify(d, Uint8List(31), [1], Uint8List(17088)),
          throwsLength('publicKey', 32, 31));
    });
  });
}
