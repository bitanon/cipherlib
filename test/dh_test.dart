// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'fixtures/dh_vectors.dart';
import 'rsa_utils.dart';
import 'utils.dart';

/// Whether this runs on the web, as JavaScript or WebAssembly
const _onWeb = bool.fromEnvironment('dart.library.js_interop');

const _groups = <String, DH>{
  'ffdhe2048': DH.ffdhe2048(),
  'ffdhe3072': DH.ffdhe3072(),
  'ffdhe4096': DH.ffdhe4096(),
  'ffdhe6144': DH.ffdhe6144(),
  'ffdhe8192': DH.ffdhe8192(),
  'modp2048': DH.modp2048(),
  'modp3072': DH.modp3072(),
  'modp4096': DH.modp4096(),
  'modp6144': DH.modp6144(),
  'modp8192': DH.modp8192(),
};

/// The bytes of a private key for each size of prime: RFC 7919, appendix A,
/// asks for at least 225, 275, 325, 375 and 400 bits.
const _exponents = {256: 29, 384: 35, 512: 41, 768: 47, 1024: 50};

void main() {
  final two = BigInt.two, one = BigInt.one;

  test('DH names', () {
    expect(const DH.ffdhe2048().name, 'DH/ffdhe2048');
    expect(const DH.ffdhe8192().name, 'DH/ffdhe8192');
    expect(const DH.modp2048().name, 'DH/modp2048');
    expect(const DH.modp8192().name, 'DH/modp8192');
    expect(dhPrimes.keys, _groups.keys);
  });

  _groups.forEach((name, dh) {
    final p = bigHex(dhPrimes[name]!);
    final q = (p - one) >> 1;
    final size = (p.bitLength + 7) >> 3;
    final k = _exponents[size]!;
    // BigInt and the full-length keys are slow on the web: the large
    // groups get fewer rounds, and the vectors below cover them
    final small = size <= 384;
    final rounds = small ? 4 : (size == 512 ? 1 : 0);

    group('DH $name parameters', () {
      test('name and sizes', () {
        expect(dh.name, 'DH/$name');
        expect(p.bitLength, 8 * size);
        expect(dh.publicKeySize, size);
        expect(dh.sharedSecretSize, size);
        expect(dh.privateKeySize, k);
        expect(dh.seedSize, k + 8);
      });

      test('keygen without a seed makes random key pairs', () {
        final a = dh.keygen();
        final b = dh.keygen();
        expect(a.privateKey, hasLength(k));
        expect(a.publicKey, hasLength(size));
        expect(a.privateKey, isNot(equals(b.privateKey)));
        expect(a.publicKey, isNot(equals(b.publicKey)));
        expect(a.publicKey, equals(dh.publicKey(a.privateKey)));
      });

      test('both parties get the same secret', () {
        final a = dh.keygen();
        final b = dh.keygen();
        final ab = dh.sharedSecret(a.privateKey, b.publicKey);
        final ba = dh.sharedSecret(b.privateKey, a.publicKey);
        expect(ab.bytes, hasLength(size));
        expect(ab.isEqual(ba), isTrue);
      });

      test('no call changes its inputs', () {
        final seed = Uint8List.fromList(List.filled(k + 8, 0xA5));
        final keys = dh.keygen(seed: seed);
        final sk = Uint8List.fromList(keys.privateKey);
        final pk = Uint8List.fromList(keys.publicKey);
        dh.publicKey(sk);
        dh.sharedSecret(sk, pk);
        expect(seed, equals(List.filled(k + 8, 0xA5)));
        expect(sk, equals(keys.privateKey));
        expect(pk, equals(keys.publicKey));
      });
    });

    // The prime of the RFC and Dart's BigInt give every expected value. Every
    // group is one code on its own prime, and BigInt takes seconds a power
    // on the web: there the 2048-bit groups run this, and the vectors below
    // cover the others.
    if (!_onWeb || size == 256) {
      group('DH $name against the prime of its RFC', () {
        test('the public key is 2^x mod p', () {
          for (int i = 0; i < rounds; ++i) {
            final x = big(randomBytes(k)) | one;
            expect(toHex(dh.publicKey(bytesOf(x, k))),
                toHex(bytesOf(two.modPow(x, p), size)),
                reason: 'round $i');
          }
          // the least and the greatest of a short key
          expect(
              toHex(dh.publicKey(bytesOf(one, k))), toHex(bytesOf(two, size)));
          final top = (one << (8 * k)) - one;
          expect(toHex(dh.publicKey(bytesOf(top, k))),
              toHex(bytesOf(two.modPow(top, p), size)));
        });

        if (rounds > 0) {
          test('the shared secret is y^x mod p', () {
            for (int i = 0; i < rounds; ++i) {
              final x = big(randomBytes(k)) | one;
              final y = two.modPow(big(randomBytes(k)) | one, p);
              expect(dh.sharedSecret(bytesOf(x, k), bytesOf(y, size)).hex(),
                  toHex(bytesOf(y.modPow(x, p), size)),
                  reason: 'round $i');
            }
          });
        }

        test('a private key as long as p', () {
          // q - 1 is the greatest: 2^(q - 1) is the inverse of 2, (p + 1) / 2
          expect(toHex(dh.publicKey(bytesOf(q - one, size))),
              toHex(bytesOf((p + one) >> 1, size)));
          if (!small) return;
          final x = big(randomBytes(k)) | one;
          final expected = toHex(dh.publicKey(bytesOf(x, k)));
          expect(toHex(dh.publicKey(bytesOf(x, size))), expected);
          final y = dh.keygen().publicKey;
          expect(dh.sharedSecret(bytesOf(x, size), y).hex(),
              dh.sharedSecret(bytesOf(x, k), y).hex());
        });

        test('keygen takes (c mod (2^N - 1)) + 1 of its seed', () {
          final m = (one << (8 * k)) - one;
          final seeds = <BigInt>[
            BigInt.zero,
            one,
            m - one,
            m,
            m + one,
            (one << (8 * k + 64)) - one,
            for (int i = 0; i < rounds; ++i) big(randomBytes(k + 8)),
          ];
          for (final c in seeds) {
            final x = (c % m) + one;
            final keys = dh.keygen(seed: bytesOf(c, k + 8));
            expect(toHex(keys.privateKey), toHex(bytesOf(x, k)),
                reason: 'seed ${c.bitLength} bits');
            if (!small && c != m) continue;
            expect(
                toHex(keys.publicKey), toHex(bytesOf(two.modPow(x, p), size)),
                reason: 'seed ${c.bitLength} bits');
          }
        });

        test('a public key of order q is taken, and no other', () {
          final sk = dh.keygen().privateKey;
          final x = big(sk);
          void taken(BigInt y) {
            expect(dh.sharedSecret(sk, bytesOf(y, size)).hex(),
                toHex(bytesOf(y.modPow(x, p), size)));
          }

          void refused(BigInt y, String reason) {
            expect(
                () => dh.sharedSecret(sk, bytesOf(y, size)),
                throwsWith<ArgumentError>(
                    'Invalid argument(s) (publicKey): not an element of order q'),
                reason: reason);
          }

          refused(BigInt.zero, '0');
          refused(one, '1');
          refused(p - one, 'p - 1');
          refused(p, 'p');
          refused(p + one, 'p + 1');
          refused((one << (8 * size)) - one, 'all ones');
          // 2 and 4 are squares; -1 is not one, so neither are -2 and -4
          taken(two);
          taken(BigInt.from(4));
          refused(p - two, 'p - 2');
          refused(p - BigInt.from(4), 'p - 4');
          // of y and -y, one has the order q: Euler's criterion tells which.
          // That power takes BigInt a minute in the large groups on the web,
          // which the powers of 2 below cover.
          for (int i = 0; small && i < (size == 256 ? 4 : 1); ++i) {
            final y = big(randomBytes(size)) % (p - BigInt.from(3)) + two;
            final square = y.modPow(q, p) == one;
            if (square) {
              taken(y);
              refused(p - y, 'round $i: -y');
            } else {
              refused(y, 'round $i: y');
              taken(p - y);
            }
          }
          // a power of 2 has the order q, and its negative has not
          final g = big(dh.keygen().publicKey);
          taken(g);
          refused(p - g, '-g^k');
        });

        test('a private key from 1 to q - 1 is taken, and no other', () {
          final y = dh.keygen().publicKey;
          final range = throwsWith<ArgumentError>(
              'Invalid argument(s) (privateKey): must be in [1, q - 1]');
          expect(() => dh.publicKey(Uint8List(k)), range);
          expect(() => dh.publicKey(Uint8List(size)), range);
          expect(() => dh.sharedSecret(Uint8List(k), y), range);
          for (final x in [q, q + one, p - one, p, (one << (8 * size)) - one]) {
            expect(() => dh.publicKey(bytesOf(x, size)), range);
            expect(() => dh.sharedSecret(bytesOf(x, size), y), range);
          }
          if (!small) return;
          expect(dh.sharedSecret(bytesOf(q - one, size), y).hex(),
              toHex(bytesOf(big(y).modInverse(p), size)));
        });
      });
    }

    group('DH $name inputs', () {
      test('a wrong length is refused by name', () {
        final keys = dh.keygen();
        for (final n in [0, 1, k - 1, k + 1, size - 1, size + 1]) {
          final message = 'Invalid argument (privateKey): '
              'length must be one of [$k, $size] bytes: $n';
          expect(() => dh.publicKey(Uint8List(n)..fillRange(0, n, 1)),
              throwsWith<ArgumentError>(message));
          expect(
              () => dh.sharedSecret(
                  Uint8List(n)..fillRange(0, n, 1), keys.publicKey),
              throwsWith<ArgumentError>(message));
        }
        for (final n in [0, k, size - 1, size + 1]) {
          expect(
              () => dh.sharedSecret(keys.privateKey, Uint8List(n)),
              throwsWith<ArgumentError>(
                  'Invalid argument (publicKey): length must be $size bytes: $n'));
        }
        for (final n in [0, k, k + 7, k + 9]) {
          expect(
              () => dh.keygen(seed: Uint8List(n)),
              throwsWith<ArgumentError>(
                  'Invalid argument (seed): length must be ${k + 8} bytes: $n'));
        }
      });

      // the small groups cover the input types
      if (small) {
        test('every list type gives the same result', () {
          final a = dh.keygen();
          final pk = dh.keygen().publicKey;
          final expected = dh.sharedSecret(a.privateKey, pk).hex();
          final seed = randomBytes(k + 8);
          final fromSeed = toHex(dh.keygen(seed: seed).privateKey);
          inputTypes(a.privateKey).forEach((type, input) {
            expect(dh.sharedSecret(input, pk).hex(), expected,
                reason: 'private key as $type');
          });
          inputTypes(pk).forEach((type, input) {
            expect(dh.sharedSecret(a.privateKey, input).hex(), expected,
                reason: 'public key as $type');
          });
          inputTypes(seed).forEach((type, input) {
            expect(toHex(dh.keygen(seed: input).privateKey), fromSeed,
                reason: 'seed as $type');
          });
        });
      }

      if (small) {
        test('values outside 0..255 are read as their low byte', () {
          final a = dh.keygen();
          final pk = dh.keygen().publicKey;
          final expected = dh.sharedSecret(a.privateKey, pk).hex();
          List<int> widen(List<int> data) => [
                for (int i = 0; i < data.length; i++)
                  data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
              ];
          expect(dh.sharedSecret(widen(a.privateKey), pk).hex(), expected,
              reason: 'private key');
          expect(dh.sharedSecret(a.privateKey, widen(pk)).hex(), expected,
              reason: 'public key');
          final seed = randomBytes(k + 8);
          expect(dh.keygen(seed: widen(seed)).privateKey,
              equals(dh.keygen(seed: seed).privateKey),
              reason: 'seed');
        });
      }
    });
  });

  void known(String title, List<Map<String, String>> vectors, int count) {
    test(title, () {
      expect(vectors, hasLength(count));
      for (final v in vectors) {
        final dh = _groups[v['group']]!;
        final sk = fromHex(v['privateKey']!);
        final reason = '${v['group']} ${v['tcId'] ?? v['name'] ?? ''}';
        expect(toHex(dh.publicKey(sk)), v['publicKey'], reason: reason);
        expect(dh.sharedSecret(sk, fromHex(v['peer']!)).hex(), v['secret'],
            reason: reason);
      }
    });
  }

  group('DH known answers', () {
    // https://github.com/usnistgov/ACVP-Server/blob/master/gen-val/json-files/KAS-FFC-SSC-Sp800-56Ar3/internalProjection.json
    known('NIST ACVP, KAS-FFC-SSC dhEphem', dhAcvpVectors, 5);

    // https://github.com/openssl/openssl/blob/master/test/recipes/30-test_evp_data/evppkey_ffdhe.txt
    known('the tests of OpenSSL', dhOpensslVectors, 11);

    test('a shared secret keeps its leading zeros', () {
      // "ffdhe2048-1 and ffdhe2048-2 [...] have a shared secret less than
      // 256 bytes in length (to test padding)"
      expect(dhOpensslVectors.first['secret'], startsWith('0000'));
    });

    known('pyca/cryptography, every group', dhPycaVectors, 20);
  });
}
