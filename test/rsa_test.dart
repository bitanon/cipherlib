// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256;
import 'package:cipherlib/src/rsa.dart'
    show $rsaIsProbablePrime, $rsaKeygen, $rsaPrivate, $rsaPublic;
import 'package:test/test.dart';

import 'fixtures/rsa_acvp_vectors.dart';
import 'fixtures/rsa_pyca_vectors.dart';
import 'fixtures/rsa_wycheproof_vectors.dart';
import 'rsa_utils.dart';

/// Whether this runs on the web, where the long keys take too long
const bool onWeb = bool.fromEnvironment('dart.library.js_interop');

/// The pyca key called [name], as its numbers
RsaNumbers pyca(String name) => RsaNumbers.pkcs1(fromHex(
    rsaPycaVectors.firstWhere((v) => v['name'] == name)['pkcs1'] as String));

void main() {
  final k2048 = pyca('2048 bits');

  group('RSA parameters', () {
    test('a public key from its numbers', () {
      final n = bytesOf(k2048.n), e = bytesOf(k2048.e);
      final key = RSAPublicKey(n, e);
      expect(key.bits, 2048);
      expect(key.size, 256);
      expect(key.modulus, n);
      expect(key.exponent, e);
      // leading zeros are ignored, and the getters give copies
      final padded = RSAPublicKey([0, 0, ...n], [0, ...e]);
      expect(padded.toSpki(), key.toSpki());
      key.modulus.fillRange(0, 256, 0);
      key.exponent.fillRange(0, 3, 0);
      expect(key.modulus, n);
      expect(key.exponent, e);
      // the lists given are not changed
      expect(n, bytesOf(k2048.n));
      expect(e, bytesOf(k2048.e));
    });

    test('the size of the modulus', () {
      // an odd number of the bits, which need not be a product of primes
      List<int> odd(int bits) => bytesOf((one << (bits - 1)) | one);
      for (final bits in [1024, 1025, 2047, 4096, 8191, 8192]) {
        final key = RSAPublicKey(odd(bits), [3]);
        expect(key.bits, bits);
        expect(key.size, (bits + 7) >> 3);
        expect(key.modulus, odd(bits));
      }
      for (final bits in [1, 8, 512, 1016, 1023, 8193, 8200, 16384]) {
        expect(
          () => RSAPublicKey(odd(bits), [3]),
          throwsA(isA<ArgumentError>()
              .having((e) => e.name, 'name', 'modulus')
              .having((e) => e.invalidValue, 'value', bits)
              .having((e) => e.message, 'message',
                  'the modulus must have 1024 to 8192 bits')),
          reason: '$bits',
        );
      }
      expect(() => RSAPublicKey([], [3]), throwsArgumentError);
      expect(() => RSAPublicKey([0, 0], [3]), throwsArgumentError);
      expect(
        () => RSAPublicKey(bytesOf(one << 1023), [3]),
        throwsA(isA<ArgumentError>()
            .having((e) => e.message, 'message', 'the modulus must be odd')),
      );
    });

    test('the public exponent', () {
      final n = bytesOf(k2048.n);
      for (final e in [
        [3],
        [5],
        [1, 0, 1],
        [1, 1],
        List.filled(32, 0xFF),
        [0, 0, ...List.filled(32, 0xFF)],
      ]) {
        final key = RSAPublicKey(n, e);
        expect(big(key.exponent), big(e));
      }
      for (final e in [
        <int>[],
        [0],
        [1],
        [2],
        [4],
        [1, 0, 0],
        [0, 1],
        List.filled(33, 0xFF),
        [1, ...List.filled(32, 0)],
      ]) {
        expect(
          () => RSAPublicKey(n, e),
          throwsA(isA<ArgumentError>().having(
              (e) => e.message,
              'message',
              'the public exponent must be odd, at least 3 and at most 256 '
                  'bits')),
          reason: '$e',
        );
      }
    });

    test('the sizes that keygen makes', () {
      for (final bits in [0, 512, 1024, 2047, 2049, 3071, 4097, 8192]) {
        expect(
          () => RSA.keygen(bits: bits),
          throwsA(isA<ArgumentError>()
              .having((e) => e.name, 'name', 'bits')
              .having((e) => e.invalidValue, 'value', bits)
              .having(
                  (e) => e.message, 'message', 'must be 2048, 3072 or 4096')),
          reason: '$bits',
        );
      }
    });
  });

  group('RSA known answers: pyca/cryptography', () {
    for (final v in rsaPycaVectors) {
      final name = v['name'] as String;
      final bits = int.parse(v['bits'] as String);
      // the longest key takes seconds, on the steps of the others
      if (bits > 4096) continue;
      String s(String key) => v[key] as String;
      test(name, () {
        final n = fromHex(s('n')), e = fromHex(s('e'));
        final keys = [
          RSAPrivateKey.fromDer(fromHex(s('pkcs8'))),
          RSAPrivateKey.fromDer(fromHex(s('pkcs1'))),
          RSAPrivateKey.fromPem(s('pkcs8Pem')),
          RSAPrivateKey.fromPem(s('pkcs1Pem')),
        ];
        final pubs = [
          RSAPublicKey.fromDer(fromHex(s('spki'))),
          RSAPublicKey.fromDer(fromHex(s('publicPkcs1'))),
          RSAPublicKey.fromPem(s('spkiPem')),
          RSAPublicKey.fromPem(s('publicPkcs1Pem')),
          RSAPublicKey(n, e),
          for (final key in keys) key.publicKey,
        ];
        for (final pub in pubs) {
          expect(pub.bits, bits);
          expect(pub.size, n.length);
          expect(pub.modulus, n);
          expect(pub.exponent, e);
          expect(toHex(pub.toSpki()), s('spki'));
          expect(toHex(pub.toPkcs1()), s('publicPkcs1'));
          expect(pub.toPem(), s('spkiPem'));
          expect(pub.toPem(pkcs1: true), s('publicPkcs1Pem'));
        }
        for (final key in keys) {
          expect(key.bits, bits);
          expect(toHex(key.toPkcs8()), s('pkcs8'));
          expect(toHex(key.toPkcs1()), s('pkcs1'));
          expect(key.toPem(), s('pkcs8Pem'));
          expect(key.toPem(pkcs1: true), s('pkcs1Pem'));
        }
        final ops = (v['ops'] as List).cast<Map<String, String>>();
        for (int i = 0; i < ops.length; ++i) {
          final input = fromHex(ops[i]['input']!);
          final copy = Uint8List.fromList(input);
          expect(
            toHex($rsaPublic(pubs[i % pubs.length], input)!),
            ops[i]['public'],
            reason: 'public $i',
          );
          // the long keys take seconds an operation on the web
          if (onWeb && bits > 4096 && i < ops.length - 1) continue;
          expect(
            toHex($rsaPrivate(keys[i % keys.length], input)!),
            ops[i]['private'],
            reason: 'private $i',
          );
          expect(input, copy);
        }
      }, timeout: const Timeout.factor(4));
    }

    test('an input that is not a number below the modulus', () {
      final key = RSAPrivateKey.fromDer(k2048.pkcs1);
      final pub = key.publicKey;
      final n = bytesOf(k2048.n);
      for (final input in [
        n,
        bytesOf(k2048.n + one),
        List.filled(256, 0xFF),
        bytesOf(k2048.n - one, 255),
        bytesOf(k2048.n - one, 257),
        [1],
        <int>[],
      ]) {
        expect($rsaPublic(pub, input), isNull);
        expect($rsaPrivate(key, input), isNull);
      }
      expect($rsaPublic(pub, bytesOf(k2048.n - one)), bytesOf(k2048.n - one));
    });

    test('many operations with one key, past a new blinding', () {
      final key = RSAPrivateKey.fromDer(k2048.pkcs1);
      final input = bytesOf(k2048.n >> 3, 256);
      final want = bytesOf((k2048.n >> 3).modPow(k2048.d, k2048.n), 256);
      for (int i = 0; i < (onWeb ? 34 : 70); ++i) {
        expect($rsaPrivate(key, input), want, reason: '$i');
      }
    }, timeout: const Timeout.factor(4));
  });

  group('RSA known answers: Wycheproof', () {
    for (int i = 0; i < rsaWycheproofDecryptVectors.length; ++i) {
      final g = rsaWycheproofDecryptVectors[i];
      test('decryption, key $i of ${g['bits']} bits', () {
        final der = fromHex(g['pkcs8'] as String);
        final key = RSAPrivateKey.fromDer(der);
        expect(key.toPkcs8(), der);
        expect(RSAPrivateKey.fromPem(g['pem'] as String).toPkcs8(), der);
        for (final t in (g['tests'] as List).cast<Map<String, String>>()) {
          final em = $rsaPrivate(key, fromHex(t['ct']!));
          final message = em == null ? null : unpadPkcs1(em);
          if (t['result'] == 'valid') {
            expect(message, fromHex(t['msg']!), reason: t['tcId']);
          } else if (t['result'] == 'invalid') {
            expect(message, isNull, reason: t['tcId']);
          }
        }
      }, timeout: const Timeout.factor(4));
    }

    for (int i = 0; i < rsaWycheproofVerifyVectors.length; ++i) {
      final g = rsaWycheproofVerifyVectors[i];
      test('verification, key $i of ${g['bits']} bits', () {
        final der = fromHex(g['spki'] as String);
        final key = RSAPublicKey.fromDer(der);
        expect(key.bits, int.parse(g['bits'] as String));
        expect(key.toSpki(), der);
        expect(RSAPublicKey.fromPem(g['pem'] as String).toSpki(), der);
        for (final t in (g['tests'] as List).cast<Map<String, String>>()) {
          final em = $rsaPublic(key, fromHex(t['sig']!));
          final want = emsaPkcs1Sha256(fromHex(t['msg']!), key.size);
          if (t['result'] == 'valid') {
            expect(em, want, reason: t['tcId']);
          } else if (t['result'] == 'invalid') {
            expect(em, isNot(want), reason: t['tcId']);
          }
        }
      });
    }

    test('primality', () {
      int primes = 0, index = 0;
      for (final t in rsaWycheproofPrimalityVectors) {
        final hex = t['value']!;
        if (t['result'] == 'acceptable') continue;
        // 24 rounds a number take 19 seconds in all on the web: there
        // every third number, and the VM counts them all
        if (onWeb && index++ % 3 != 0) continue;
        // two's complement: a first digit of 8 or more is a negative number
        final negative = hex.codeUnitAt(0) >= 0x38;
        final v = bigHex(hex);
        final bool prime;
        if (negative || v < BigInt.from(4) || v.isEven) {
          prime = !negative && (v == two || v == BigInt.from(3));
        } else {
          prime = $rsaIsProbablePrime(
              bytesOf(v), 24, seeded(int.parse(t['tcId']!)));
        }
        expect(prime, t['result'] == 'valid', reason: t['tcId']);
        if (prime) ++primes;
      }
      expect(primes, onWeb ? greaterThan(10) : 66);
    }, timeout: const Timeout.factor(4));
  });

  group('RSA known answers: NIST ACVP', () {
    void primitive(String name, List<Map<String, String>> vectors, int edges) {
      test(name, () {
        int failures = 0, trivial = 0;
        for (final t in vectors) {
          if (onWeb && t['bits'] != '2048') continue;
          final key = RSAPrivateKey.fromDer(RsaNumbers.of(
            bigHex(t['p']!),
            bigHex(t['q']!),
            bigHex(t['e']!),
            t['d']!.isEmpty ? null : bigHex(t['d']!),
          ).pkcs1);
          expect(key.publicKey.modulus, fromHex(t['n']!), reason: t['tcId']);
          final input = fromHex(t['input']!);
          final out = $rsaPrivate(key, input);
          if (t['output']!.isNotEmpty) {
            expect(toHex(out!), t['output'], reason: t['tcId']);
          } else if (big(input) >= big(key.publicKey.modulus)) {
            expect(out, isNull, reason: t['tcId']);
            ++failures;
          } else {
            // SP 800-56B also refuses 0, 1 and n - 1, which RFC 8017 takes
            // and which are their own results
            expect(out, input, reason: t['tcId']);
            final c = big(input);
            expect(c <= one || c == bigHex(t['n']!) - one, isTrue);
            ++trivial;
          }
        }
        expect(trivial, edges);
        expect(failures, greaterThan(0));
      }, timeout: const Timeout.factor(8));
    }

    primitive(
        'the decryption primitive', rsaAcvpDecryptVectors, onWeb ? 6 : 18);
    primitive('the signature primitive', rsaAcvpSignVectors, 0);

    test('the CRT numbers of generated keys', () {
      for (final t in rsaAcvpKeyVectors) {
        BigInt v(String key) => bigHex(t[key]!);
        final p = v('p'), q = v('q'), e = v('e');
        final d = e.modInverse((p - one) * (q - one));
        final k =
            RsaNumbers(v('n'), e, d, p, q, v('dmp1'), v('dmq1'), v('iqmp'));
        final key = RSAPrivateKey.fromDer(k.pkcs1);
        expect(key.publicKey.modulus, fromHex(t['n']!));
        expect(key.toPkcs1(), k.pkcs1);
        // and each of them is checked
        for (final bad in [
          k.copy(dp: k.dp + two),
          k.copy(dq: k.dq + two),
          k.copy(qi: k.qi + one),
        ]) {
          expect(() => RSAPrivateKey.fromDer(bad.pkcs1), throwsArgumentError);
        }
      }
    }, timeout: const Timeout.factor(4));
  });

  group('RSA key generation', () {
    void check(RSAKeyPair pair, int bits) {
      final k = RsaNumbers.pkcs1(pair.privateKey.toPkcs1());
      final half = bits >> 1;
      expect(pair.publicKey.bits, bits);
      expect(pair.privateKey.bits, bits);
      expect(pair.privateKey.publicKey, same(pair.publicKey));
      expect(pair.publicKey.modulus, bytesOf(k.n));
      expect(pair.publicKey.exponent, [1, 0, 1]);
      expect(k.n, k.p * k.q);
      expect(k.n.bitLength, bits);
      for (final prime in [k.p, k.q]) {
        expect(prime.bitLength, half);
        expect(prime >> (half - 2), BigInt.from(3));
        expect(prime & BigInt.from(3), BigInt.from(3));
        expect(isPrime(prime), isTrue);
      }
      expect((k.p - k.q).abs() > (one << (half - 100)), isTrue);
      final a = k.p - one, b = k.q - one;
      expect(k.e, BigInt.from(65537));
      expect(k.d, k.e.modInverse(a * b ~/ a.gcd(b)));
      expect(k.dp, k.d % a);
      expect(k.dq, k.d % b);
      expect(k.qi, k.q.modInverse(k.p));
      final m = bytesOf(k.n >> 1, k.size);
      final c = $rsaPublic(pair.publicKey, m)!;
      expect(c, bytesOf((k.n >> 1).modPow(k.e, k.n), k.size));
      expect($rsaPrivate(pair.privateKey, c), m);
    }

    // The longer keys take the same steps with longer numbers, and many
    // times as long: the default below makes one of 3072 bits on the VM
    test('a key of 2048 bits', () {
      check(RSA.keygen(bits: 2048), 2048);
    }, timeout: const Timeout.factor(8));

    test('3072 bits by default', () {
      check(RSA.keygen(), 3072);
    }, skip: onWeb, timeout: const Timeout.factor(8));

    test('the same key from the same random bytes, on every platform', () {
      final pair = $rsaKeygen(2048, seeded(49));
      check(pair, 2048);
      // recorded from the VM: the web twin must agree
      expect(
        sha256.convert(pair.privateKey.toPkcs1()).hex(),
        '6cca4889a359d07b6d808d3fb5dbfa1a659c2fafcae0daed7a14a6f03ed3e80a',
      );
    }, timeout: const Timeout.factor(8));

    // The three choices below are one code on every platform, and each
    // makes a key: the VM runs them
    test('a second prime near the first is drawn again', () {
      final first =
          RsaNumbers.pkcs1($rsaKeygen(2048, seeded(7)).privateKey.toPkcs1());
      final high = first.p > first.q ? first.p : first.q;
      final low = first.p > first.q ? first.q : first.p;
      final p = bytesOf(high, 128);
      final random = seeded(11);
      int calls = 0;
      final pair = $rsaKeygen(2048, (int length) {
        ++calls;
        // the prime, the bases of its 5 rounds, the prime again, then a
        // number that shares its first 16 bytes. The fifth base is the
        // other prime: with a round fewer it would be taken as q
        if (calls == 1 || calls == 7) return Uint8List.fromList(p);
        if (calls == 6) return bytesOf(low, 128);
        if (calls < 7) return Uint8List(length)..fillRange(0, length, 1);
        final out = random(length);
        if (calls == 8) out.setRange(0, 16, p);
        return out;
      });
      check(pair, 2048);
      final k = RsaNumbers.pkcs1(pair.privateKey.toPkcs1());
      expect(k.p, high);
      expect(k.q, isNot(low));
      expect(calls, greaterThan(8));
    }, skip: onWeb);

    test('a second prime exactly 2^924 from the first is drawn again', () {
      // two primes 2^(1024 - 100) apart, found by a search from a fixed
      // seed: FIPS 186-5 wants more than that between p and q
      final first = bigHex(
          'e9bce9f980f73a7dc4fc8052129a7f31b73a3d4f6c6ba0d89b1af9c3ca283c90'
          '58d7180967a52eb624225e51e92dfa12d484001b5e4fd0d26f1c73dc4fef30ab'
          '16c85dd6567b495481fa9c27b35d98de5402bca43d2f7ff73f0132c8cde116f7'
          '5f6f51ccf795a51173d497704cc8fa211d0b9a8d3eac7a424d875bb2397b039f');
      final second = first + (one << 924);
      expect(isPrime(first) && isPrime(second), isTrue);
      final random = seeded(13);
      int calls = 0;
      final pair = $rsaKeygen(2048, (int length) {
        ++calls;
        if (calls == 1) return bytesOf(first, 128);
        if (calls < 7) return Uint8List(length)..fillRange(0, length, 1);
        if (calls == 7) return bytesOf(second, 128);
        return random(length);
      });
      check(pair, 2048);
      final k = RsaNumbers.pkcs1(pair.privateKey.toPkcs1());
      expect(k.p, first);
      expect(k.q, isNot(second));
    }, skip: onWeb);

    test('a prime p with e dividing p - 1 is passed over', () {
      // a prime that is 1 modulo 65537, found by a search from a fixed seed
      final p = bigHex(
          'eeead04410e09aa522b3065a098ef946d9138bf942bec8e4697bd60b3bff78bb'
          'd82242e487610084b0bc32619670148aa9995f74484b3198435a7a19323e74e6'
          'c6f6d745464cd3cf8bc6659a4302e0726fac28aa4861928186aba527f0b6f257'
          '00813dd749337c94e26d0901f6dbda46e2ee5697ce4190a99bf5d2b9448b07a7');
      expect(isPrime(p), isTrue);
      expect((p - one) % BigInt.from(65537), BigInt.zero);
      final random = seeded(17);
      int calls = 0;
      final pair = $rsaKeygen(2048, (int length) {
        ++calls;
        return calls == 1 ? bytesOf(p, 128) : random(length);
      });
      check(pair, 2048);
      final k = RsaNumbers.pkcs1(pair.privateKey.toPkcs1());
      expect(k.p, isNot(p));
      expect(k.q, isNot(p));
    }, skip: onWeb);

    test('a random generator that gives no prime', () {
      int calls = 0;
      expect(
        () => $rsaKeygen(2048, (int length) {
          ++calls;
          return Uint8List(length)..fillRange(0, length, 0xFF);
        }),
        throwsA(isA<StateError>().having((e) => e.message, 'message',
            'No prime found: the random generator may be broken')),
      );
      // 2^1024 - 1 is a multiple of 3, and FIPS 186-5 allows 5 nlen tries
      expect(calls, 5 * 2048);
    });
  });

  group('RSA private keys that are not one key', () {
    final k = k2048;
    final cases = <String, RsaNumbers>{
      'd': k.copy(d: k.d + two),
      'dP': k.copy(dp: k.dp + two),
      'dP even': k.copy(dp: k.dp + one),
      'dP not reduced': k.copy(dp: k.dp + k.p - one),
      'dP of 0': k.copy(dp: BigInt.zero),
      'd, dP and dQ of 0':
          k.copy(d: BigInt.zero, dp: BigInt.zero, dq: BigInt.zero),
      'dQ': k.copy(dq: k.dq + two),
      'dQ not reduced': k.copy(dq: k.dq + k.q - one),
      'qInv': k.copy(qi: k.qi + one),
      'qInv not reduced': k.copy(qi: k.qi + k.p),
      'qInv of 0': k.copy(qi: BigInt.zero),
      'n': k.copy(n: k.n + two),
      'p': k.copy(p: k.p + two),
      'q': k.copy(q: k.q + two),
      'p and q swapped': k.copy(p: k.q, q: k.p),
      'p of 1': k.copy(p: one, q: k.n),
      'q of 1': k.copy(p: k.n, q: one),
      'p of 0': k.copy(p: BigInt.zero),
      'q of 0': k.copy(q: BigInt.zero),
      'even p': k.copy(p: k.p + one),
      'even q': k.copy(q: k.q - one),
      'p equal to q':
          RsaNumbers(k.p * k.p, k.e, k.d, k.p, k.p, k.dp, k.dp, one),
      'p times a small prime': k.copy(p: k.p * BigInt.from(3)),
      'e': k.copy(e: BigInt.from(3)),
      'long d': k.copy(d: k.d + (k.n << 64)),
      'long dP': k.copy(dp: k.dp + (one << 1200)),
      'long dQ': k.copy(dq: k.dq + (one << 1200)),
      'long qInv': k.copy(qi: k.qi + (one << 1200)),
    };
    cases.forEach((name, bad) {
      test(name, () {
        for (final der in [bad.pkcs1, bad.pkcs8]) {
          expect(
            () => RSAPrivateKey.fromDer(der),
            throwsA(isA<ArgumentError>()
                .having((e) => e.name, 'name', 'der')
                .having((e) => e.invalidValue, 'value', der.length)
                .having((e) => e.message, 'message',
                    'not a consistent RSA private key')),
          );
        }
      });
    });

    test('the key itself, and a d that is a period longer', () {
      final a = k.p - one, b = k.q - one;
      final longer = k.copy(d: k.d + a * b ~/ a.gcd(b));
      final key = RSAPrivateKey.fromDer(longer.pkcs1);
      expect(key.toPkcs1(), longer.pkcs1);
      final m = bytesOf(k.n >> 2, 256);
      expect($rsaPrivate(key, m), bytesOf((k.n >> 2).modPow(k.d, k.n), 256));
    });

    test('a prime that is not prime fails the check of the result', () {
      // the modulus of the 1024-bit key as p: every number of the key
      // agrees, yet x^(e dP) is not x modulo a composite
      final small = pyca('1024 bits');
      final bad = RsaNumbers.of(small.n, k.q, BigInt.from(65537));
      final key = RSAPrivateKey.fromDer(bad.pkcs1);
      final input = bytesOf(bad.n >> 1, bad.size);
      for (int i = 0; i < 3; ++i) {
        expect(
          () => $rsaPrivate(key, input),
          throwsA(isA<StateError>().having((e) => e.message, 'message',
              'The RSA private-key operation failed its check')),
        );
      }
    });
  });

  group('RSA key encodings', () {
    final k = k2048;
    final pkcs1 = k.pkcs1, pkcs8 = k.pkcs8;
    final spki = k.spki, publicPkcs1 = k.publicPkcs1;

    Uint8List seq(List<int> content) => Uint8List.fromList(tlv(0x30, content));

    test('PKCS #8 of version 2, with attributes and a public key', () {
      final body = [...rsaAlgorithm, ...tlv(0x04, pkcs1)];
      final attributes = tlv(0xA0, tlv(0x30, [0x06, 0x01, 0x2A, 0x31, 0x00]));
      final public = tlv(0x81, [0, ...publicPkcs1]);
      for (final der in [
        seq([...derInt(BigInt.zero), ...body, ...attributes]),
        seq([...derInt(one), ...body, ...public]),
        seq([...derInt(one), ...body, ...attributes, ...public]),
      ]) {
        expect(RSAPrivateKey.fromDer(der).toPkcs8(), pkcs8);
      }
      for (final der in [
        seq([...derInt(BigInt.zero), ...body, ...public]),
        seq([...derInt(two), ...body]),
        seq([...derInt(one), ...body, ...public, ...attributes]),
        seq([...derInt(one), ...body, ...public, ...public]),
        seq([...derInt(BigInt.from(256)), ...body]),
      ]) {
        expect(() => RSAPrivateKey.fromDer(der), throwsArgumentError);
      }
    });

    test('a private key that is not valid DER', () {
      final ints = [
        for (final v in [k.n, k.e, k.d, k.p, k.q, k.dp, k.dq, k.qi])
          ...derInt(v),
      ];
      final bad = <String, List<int>>{
        'empty': [],
        'a byte left over': [...pkcs1, 0],
        'a byte left over, PKCS #8': [...pkcs8, 0],
        'cut': pkcs1.sublist(0, pkcs1.length - 1),
        'cut, PKCS #8': pkcs8.sublist(0, pkcs8.length - 1),
        'more primes': seq([...derInt(one), ...ints]),
        'a ninth number':
            seq([...derInt(BigInt.zero), ...ints, ...derInt(one)]),
        'seven numbers': seq([
          ...derInt(BigInt.zero),
          ...ints.sublist(0, ints.length - derInt(k.qi).length),
        ]),
        'no version': seq(ints),
        'a public key': spki,
        'a PKCS #1 public key': publicPkcs1,
        'another algorithm': seq([
          ...derInt(BigInt.zero),
          ...rsaAlgorithm.sublist(0, 12),
          10,
          5,
          0,
          ...tlv(0x04, pkcs1),
        ]),
        'no parameters': seq([
          ...derInt(BigInt.zero),
          ...tlv(0x30, rsaAlgorithm.sublist(2, 13)),
          ...tlv(0x04, pkcs1),
        ]),
        'bytes after the key': seq([
          ...derInt(BigInt.zero),
          ...rsaAlgorithm,
          ...tlv(0x04, [...pkcs1, 0]),
        ]),
        'a set': [0x31, ...pkcs1.sublist(1)],
        'a negative modulus': seq([
          ...derInt(BigInt.zero),
          ...tlv(0x02, bytesOf(k.n)),
          ...ints.sublist(derInt(k.n).length),
        ]),
        'a modulus with two zeros': seq([
          ...derInt(BigInt.zero),
          ...tlv(0x02, [0, 0, ...bytesOf(k.n)]),
          ...ints.sublist(derInt(k.n).length),
        ]),
        'an exponent with a zero': seq([
          ...derInt(BigInt.zero),
          ...derInt(k.n),
          ...tlv(0x02, [0, ...bytesOf(k.e)]),
          ...ints.sublist(derInt(k.n).length + derInt(k.e).length),
        ]),
        'an empty number': seq([
          ...derInt(BigInt.zero),
          ...derInt(k.n),
          0x02,
          0x00,
          ...ints.sublist(derInt(k.n).length + derInt(k.e).length),
        ]),
      };
      bad.forEach((name, der) {
        expect(
          () => RSAPrivateKey.fromDer(der),
          throwsA(isA<ArgumentError>()
              .having((e) => e.name, 'name', 'der')
              .having((e) => e.invalidValue, 'value', der.length)
              .having((e) => e.message, 'message', 'not a valid encoding')),
          reason: name,
        );
      });
    });

    test('a public key that is not valid DER', () {
      final numbers = [...derInt(k.n), ...derInt(k.e)];
      final bad = <String, List<int>>{
        'empty': [],
        'a byte left over': [...spki, 0],
        'a byte left over, PKCS #1': [...publicPkcs1, 0],
        'cut': spki.sublist(0, spki.length - 1),
        'a private key': pkcs1,
        'a PKCS #8 private key': pkcs8,
        'a third number': seq([...numbers, ...derInt(one)]),
        'one number': seq(derInt(k.n)),
        'bits left over': seq([
          ...rsaAlgorithm,
          ...tlv(0x03, [1, ...publicPkcs1]),
        ]),
        'an empty bit string': seq([...rsaAlgorithm, 0x03, 0x00]),
        'bytes after the bit string': seq([
          ...rsaAlgorithm,
          ...tlv(0x03, [0, ...publicPkcs1]),
          0x05,
          0x00,
        ]),
        'bytes after the key': seq([
          ...rsaAlgorithm,
          ...tlv(0x03, [0, ...publicPkcs1, 0]),
        ]),
        'the algorithm of RSASSA-PSS': seq([
          ...rsaAlgorithm.sublist(0, 12),
          10,
          5,
          0,
          ...tlv(0x03, [0, ...publicPkcs1]),
        ]),
        'no parameters': seq([
          ...tlv(0x30, rsaAlgorithm.sublist(2, 13)),
          ...tlv(0x03, [0, ...publicPkcs1]),
        ]),
        'parameters after the NULL': seq([
          ...tlv(0x30, [...rsaAlgorithm.sublist(2), 0x05, 0x00]),
          ...tlv(0x03, [0, ...publicPkcs1]),
        ]),
        'an octet string': seq([...rsaAlgorithm, ...tlv(0x04, publicPkcs1)]),
        'a length in the long form': [
          0x30,
          0x83,
          0,
          ...publicPkcs1.sublist(2),
        ],
        'a short length in the long form': seq([
          ...derInt(k.n),
          0x02,
          0x81,
          0x03,
          1,
          0,
          1,
        ]),
        'a length of five bytes': [0x30, 0x85, 0, 0, 0, 1, 0, ...numbers],
        'an indefinite length': [0x30, 0x80, ...numbers, 0, 0],
        'a length past the end': [0x30, 0x82, 0xFF, 0xFF, ...numbers],
        'one byte': [0x30],
      };
      bad.forEach((name, der) {
        expect(
          () => RSAPublicKey.fromDer(der),
          throwsA(isA<ArgumentError>()
              .having((e) => e.name, 'name', 'der')
              .having((e) => e.invalidValue, 'value', der.length)
              .having((e) => e.message, 'message', 'not a valid encoding')),
          reason: name,
        );
      });
      // a key that the numbers refuse names them
      expect(
        () => RSAPublicKey.fromDer(seq([...derInt(k.n), ...derInt(two)])),
        throwsA(isA<ArgumentError>().having((e) => e.name, 'name', 'der')),
      );
      expect(
        () =>
            RSAPublicKey.fromDer(seq([...derInt(k.n >> 1100), ...derInt(k.e)])),
        throwsA(isA<ArgumentError>()
            .having((e) => e.name, 'name', 'der')
            .having((e) => e.invalidValue, 'value', 948)),
      );
    });

    test('PEM text', () {
      final key = RSAPrivateKey.fromDer(pkcs1);
      final pub = key.publicKey;
      final pem = key.toPem(), pem1 = key.toPem(pkcs1: true);
      final pubPem = pub.toPem(), pubPem1 = pub.toPem(pkcs1: true);
      expect(pem, startsWith('-----BEGIN PRIVATE KEY-----\nMII'));
      expect(pem, endsWith('\n-----END PRIVATE KEY-----\n'));
      expect(pem1, startsWith('-----BEGIN RSA PRIVATE KEY-----\nMII'));
      expect(pubPem, startsWith('-----BEGIN PUBLIC KEY-----\nMII'));
      expect(pubPem1, startsWith('-----BEGIN RSA PUBLIC KEY-----\nMII'));
      for (final line in pem.trim().split('\n')) {
        expect(line.length, lessThanOrEqualTo(64));
      }
      // line ends of two bytes, spaces around, and no last line end
      for (final change in <String Function(String)>[
        (s) => s.replaceAll('\n', '\r\n'),
        (s) => ' \t\r\n$s\n\n ',
        (s) => s.trim(),
        (s) => s.replaceAll('\n', ''),
        (s) => s.replaceAll('\n', ' \n\t'),
      ]) {
        expect(RSAPrivateKey.fromPem(change(pem)).toPkcs1(), pkcs1);
        expect(RSAPrivateKey.fromPem(change(pem1)).toPkcs1(), pkcs1);
        expect(RSAPublicKey.fromPem(change(pubPem)).toSpki(), spki);
        expect(RSAPublicKey.fromPem(change(pubPem1)).toSpki(), spki);
      }
      final body = pem.split('\n').sublist(1, 27).join('\n');
      final bad = <String, String>{
        'empty': '',
        'no block': 'MIIB',
        'text before': 'key:\n$pem',
        'text after': '${pem}end',
        'two blocks': '$pem$pem',
        'no end': pem.replaceFirst('-----END PRIVATE KEY-----', ''),
        'another end': pem.replaceFirst('END PRIVATE', 'END PUBLIC'),
        'four dashes': pem.replaceFirst('-----END', '----END'),
        'not base64': pem.replaceFirst('MII', 'M!I'),
        'a cut body': pem.replaceFirst('MII', 'MI'),
        'headers': '-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n'
            '$body\n-----END PRIVATE KEY-----\n',
        'only a first line': '-----BEGIN PRIVATE KEY-----',
        'only the lines': '-----BEGIN PRIVATE KEY----------END PRIVATE KEY',
      };
      bad.forEach((name, text) {
        expect(
          () => RSAPrivateKey.fromPem(text),
          throwsA(isA<ArgumentError>()
              .having((e) => e.name, 'name', 'pem')
              .having((e) => e.invalidValue, 'value', text.length)
              .having((e) => e.message, 'message', 'not a valid PEM text')),
          reason: name,
        );
        expect(() => RSAPublicKey.fromPem(text), throwsArgumentError,
            reason: name);
      });
      // a block of another kind, or with the other form inside
      String relabel(String s, String from, String to) =>
          s.replaceAll(from, to);
      expect(
        () => RSAPrivateKey.fromPem(pubPem),
        throwsA(isA<ArgumentError>()
            .having((e) => e.message, 'message', 'not an RSA private key')),
      );
      expect(
        () => RSAPublicKey.fromPem(pem),
        throwsA(isA<ArgumentError>()
            .having((e) => e.message, 'message', 'not an RSA public key')),
      );
      for (final text in [
        relabel(pem, 'PRIVATE KEY', 'ENCRYPTED PRIVATE KEY'),
        relabel(pem, 'PRIVATE KEY', 'EC PRIVATE KEY'),
        relabel(pem, 'PRIVATE KEY', 'RSA PRIVATE KEY'),
        relabel(pem1, 'RSA PRIVATE KEY', 'PRIVATE KEY'),
        relabel(pem, 'PRIVATE KEY', 'private key'),
      ]) {
        expect(() => RSAPrivateKey.fromPem(text), throwsArgumentError);
      }
      for (final text in [
        relabel(pubPem, 'PUBLIC KEY', 'CERTIFICATE'),
        relabel(pubPem, 'PUBLIC KEY', 'RSA PUBLIC KEY'),
        relabel(pubPem1, 'RSA PUBLIC KEY', 'PUBLIC KEY'),
      ]) {
        expect(() => RSAPublicKey.fromPem(text), throwsArgumentError);
      }
    });

    test('a list that is not bytes is read as its low 8 bits', () {
      final wide = [for (final b in pkcs1) b + 0x300];
      expect(RSAPrivateKey.fromDer(wide).toPkcs1(), pkcs1);
      expect(wide[0], 0x330);
      expect(RSAPublicKey.fromDer([for (final b in spki) b - 0x100]).toSpki(),
          spki);
    });
  });

  group('RSA dispose', () {
    test('a disposed key refuses, and its public key goes on', () {
      final key = RSAPrivateKey.fromDer(k2048.pkcs1);
      final pub = key.publicKey;
      final input = bytesOf(k2048.n >> 1, 256);
      final signed = $rsaPrivate(key, input)!;
      key.dispose();
      key.dispose();
      final disposed = throwsA(isA<StateError>()
          .having((e) => e.message, 'message', 'The key is disposed'));
      expect(() => $rsaPrivate(key, input), disposed);
      expect(() => key.toPkcs1(), disposed);
      expect(() => key.toPkcs8(), disposed);
      expect(() => key.toPem(), disposed);
      expect(() => key.toPem(pkcs1: true), disposed);
      expect(key.bits, 2048);
      expect(key.publicKey, same(pub));
      expect($rsaPublic(pub, signed), input);
      expect(pub.toSpki(), k2048.spki);
      // a key that was never used disposes too
      RSAPrivateKey.fromDer(k2048.pkcs1).dispose();
    });
  });
}
