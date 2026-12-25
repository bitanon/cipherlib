// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'ec_curves.dart';
import 'utils.dart';

void main() {
  test('ECDH names', () {
    expect(const ECDH.p256().name, 'ECDH/P-256');
    expect(const ECDH.p384().name, 'ECDH/P-384');
    expect(const ECDH.p521().name, 'ECDH/P-521');
    expect(const ECDH.secp256k1().name, 'ECDH/secp256k1');
    expect(const ECDH.secp256k1().privateKeySize, 32);
    expect(const ECDH.brainpoolP256r1().name, 'ECDH/brainpoolP256r1');
    expect(const ECDH.brainpoolP384r1().name, 'ECDH/brainpoolP384r1');
    expect(const ECDH.brainpoolP512r1().name, 'ECDH/brainpoolP512r1');
    expect(const ECDH.brainpoolP256r1().privateKeySize, 32);
    expect(const ECDH.brainpoolP384r1().privateKeySize, 48);
    expect(const ECDH.brainpoolP512r1().privateKeySize, 64);
    expect(const ECDH.p256().privateKeySize, 32);
    expect(const ECDH.p384().privateKeySize, 48);
    expect(const ECDH.p521().privateKeySize, 66);
  });

  for (final c in curves) {
    final ecdh = c.ecdh;
    final z = c.size, full = 1 + 2 * z, seedSize = z + 8;

    group('ECDH ${c.name} parameters', () {
      test('name and sizes', () {
        expect(ecdh.name, 'ECDH/${c.name}');
        expect(ecdh.privateKeySize, z);
        expect(ecdh.publicKeySize, full);
        expect(ecdh.sharedSecretSize, z);
        expect(ecdh.seedSize, seedSize);
      });

      test('keygen without a seed makes random key pairs', () {
        final a = ecdh.keygen();
        final b = ecdh.keygen();
        expect(a.privateKey, hasLength(z));
        expect(a.publicKey, hasLength(full));
        expect(a.publicKey[0], 4);
        expect(a.privateKey, isNot(equals(b.privateKey)));
        expect(a.publicKey, isNot(equals(b.publicKey)));
        expect(a.publicKey, equals(ecdh.publicKey(a.privateKey)));
      });

      c.shared('no call changes its inputs', () {
        final seed = Uint8List.fromList(List.filled(seedSize, 0xA5));
        final keys = ecdh.keygen(seed: seed);
        final sk = Uint8List.fromList(keys.privateKey);
        final pk = Uint8List.fromList(keys.publicKey);
        ecdh.publicKey(sk);
        ecdh.sharedSecret(sk, pk);
        expect(seed, equals(List.filled(seedSize, 0xA5)));
        expect(sk, equals(keys.privateKey));
        expect(pk, equals(keys.publicKey));
      });

      test('both parties get the same secret', () {
        for (int i = 0; i < 5; i++) {
          final a = ecdh.keygen();
          final b = ecdh.keygen();
          final ab = ecdh.sharedSecret(a.privateKey, b.publicKey);
          final ba = ecdh.sharedSecret(b.privateKey, a.publicKey);
          expect(ab.bytes, hasLength(z));
          expect(ab.isEqual(ba), isTrue, reason: '[round: $i]');
        }
      });

      test('a compressed public key gives the same secret', () {
        final a = ecdh.keygen();
        final b = ecdh.keygen();
        final expected = ecdh.sharedSecret(a.privateKey, b.publicKey).hex();
        final q = c.compress(b.publicKey);
        expect(ecdh.sharedSecret(a.privateKey, q).hex(), expected);
        // the other parity is -Q, whose multiples have the same x
        q[0] ^= 1;
        expect(ecdh.sharedSecret(a.privateKey, q).hex(), expected);
      });

      c.shared('every list type gives the same result', () {
        final a = ecdh.keygen();
        final pk = ecdh.keygen().publicKey;
        final expected = ecdh.sharedSecret(a.privateKey, pk).hex();
        final seed = randomBytes(seedSize);
        final fromSeed = toHex(ecdh.keygen(seed: seed).publicKey);
        inputTypes(a.privateKey).forEach((type, input) {
          expect(ecdh.sharedSecret(input, pk).hex(), expected,
              reason: 'private key as $type');
          expect(toHex(ecdh.publicKey(input)), toHex(a.publicKey),
              reason: 'public of $type');
        });
        inputTypes(pk).forEach((type, input) {
          expect(ecdh.sharedSecret(a.privateKey, input).hex(), expected,
              reason: 'public key as $type');
        });
        inputTypes(seed).forEach((type, input) {
          expect(toHex(ecdh.keygen(seed: input).publicKey), fromSeed,
              reason: 'seed as $type');
        });
      });

      c.shared('values outside 0..255 are read as their low byte', () {
        final a = ecdh.keygen();
        final pk = ecdh.keygen().publicKey;
        final expected = ecdh.sharedSecret(a.privateKey, pk).hex();
        List<int> widen(List<int> data) => [
              for (int i = 0; i < data.length; i++)
                data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
            ];
        expect(ecdh.sharedSecret(widen(a.privateKey), pk).hex(), expected,
            reason: 'private key');
        expect(ecdh.sharedSecret(a.privateKey, widen(pk)).hex(), expected,
            reason: 'public key');
        expect(
            ecdh
                .sharedSecret(
                    Int8List.fromList(a.privateKey), Int8List.fromList(pk))
                .hex(),
            expected,
            reason: 'Int8List');
        final seed = randomBytes(seedSize);
        expect(ecdh.keygen(seed: widen(seed)).privateKey,
            equals(ecdh.keygen(seed: seed).privateKey),
            reason: 'seed');
      });
    });

    // https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdh_secp256r1_ecpoint_test.json
    // https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdh_secp384r1_ecpoint_test.json
    // https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdh_secp521r1_ecpoint_test.json
    // https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdh_secp256k1_test.json
    // https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdh_brainpoolP256r1_test.json
    // https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdh_brainpoolP384r1_test.json
    // https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdh_brainpoolP512r1_test.json
    group('ECDH ${c.name} known answers: Wycheproof', () {
      test('every case', () {
        final counts = <String, int>{};
        final step = c.step();
        int read = 0;
        for (int i = 0; i < c.ecdhWycheproof.length; i += step) {
          final v = c.ecdhWycheproof[i];
          final result = v['result']!;
          counts[result] = (counts[result] ?? 0) + 1;
          final sk = fromHex(v['private']!);
          final reason = 'tcId ${v['tcId']}: ${v['comment']}';
          if (c.ecdhAsn) {
            // The key is a SubjectPublicKeyInfo: read when it is strict DER
            // with the curve by its name, and the point in either form.
            final der = fromHex(v['public']!);
            final flags = v['flags']!.split(' ');
            if (result == 'valid' ||
                flags.every((f) => f.startsWith('Compressed'))) {
              final pk = ecdh.publicKeyFromDer(der);
              expect(ecdh.sharedSecret(sk, pk).hex(), v['shared'],
                  reason: reason);
              read++;
            } else {
              expect(() => ecdh.publicKeyFromDer(der), throwsArgumentError,
                  reason: reason);
            }
            continue;
          }
          final pk = fromHex(v['public']!);
          if (result == 'invalid') {
            expect(() => ecdh.sharedSecret(sk, pk), throwsArgumentError,
                reason: reason);
          } else {
            expect(ecdh.sharedSecret(sk, pk).hex(), v['shared'],
                reason: reason);
          }
        }
        if (step > 1) {
          // a sample: the VM counts them all
          expect(counts['valid'], greaterThan(20));
          return;
        }
        expect(counts, c.ecdhCounts);
        // the valid ones, and one compressed point among the acceptable
        expect(read, c.ecdhAsn ? c.ecdhCounts['valid']! + 1 : 0);
      });
    });

    if (c.ecdhRfc7027.isNotEmpty) {
      // https://www.rfc-editor.org/rfc/rfc7027#appendix-A
      test('ECDH ${c.name} known answers: RFC 7027', () {
        final v = c.ecdhRfc7027.single;
        final da = fromHex(v['privateA']!), db = fromHex(v['privateB']!);
        final qa = fromHex(v['publicA']!), qb = fromHex(v['publicB']!);
        expect(toHex(ecdh.publicKey(da)), v['publicA']);
        expect(toHex(ecdh.publicKey(db)), v['publicB']);
        expect(ecdh.sharedSecret(da, qb).hex(), v['shared']);
        expect(ecdh.sharedSecret(db, qa).hex(), v['shared']);
        expect(ecdh.sharedSecret(da, c.compress(qb)).hex(), v['shared']);
      });
    }

    group('ECDH ${c.name} known answers: pyca/cryptography', () {
      test('key pairs from seeds', () {
        expect(c.keygenReference, hasLength(16));
        for (final v in c.keygenReference) {
          final keys = ecdh.keygen(seed: fromHex(v['seed']!));
          expect(toHex(keys.privateKey), v['private'], reason: v['seed']);
          expect(toHex(keys.publicKey), v['public'], reason: v['seed']);
          expect(toHex(ecdh.publicKey(keys.privateKey)), v['public'],
              reason: v['seed']);
        }
      });

      test('shared secrets', () {
        expect(c.ecdhReference, hasLength(12));
        for (final v in c.ecdhReference) {
          final sk = fromHex(v['private']!);
          final pk = fromHex(v['public']!);
          expect(ecdh.sharedSecret(sk, pk).hex(), v['shared'],
              reason: v['private']);
        }
      });
    });

    group('ECDH ${c.name} rejection', () {
      test('a seed must be ${z + 8} bytes', () {
        for (final n in [0, 1, z, seedSize - 1, seedSize + 1, 2 * z]) {
          expect(
              () => ecdh.keygen(seed: Uint8List(n)),
              throwsWith<ArgumentError>('Invalid argument (seed): '
                  'length must be $seedSize bytes: $n'),
              reason: 'length $n');
        }
      });

      test('a private key must be $z bytes', () {
        final pk = ecdh.keygen().publicKey;
        for (final n in [0, 1, z - 1, z + 1, seedSize]) {
          final error = throwsWith<ArgumentError>(
              'Invalid argument (privateKey): length must be $z bytes: $n');
          expect(() => ecdh.publicKey(Uint8List(n)), error,
              reason: 'publicKey, length $n');
          expect(() => ecdh.sharedSecret(Uint8List(n), pk), error,
              reason: 'sharedSecret, length $n');
        }
      });

      test('a private key must be in [1, n - 1]', () {
        final pk = ecdh.keygen().publicKey;
        final nPlus1 = Uint8List.fromList(c.n)..[z - 1] += 1;
        for (final sk in [
          Uint8List(z),
          c.n,
          nPlus1,
          Uint8List.fromList(List.filled(z, 0xFF)),
        ]) {
          final error = throwsWith<ArgumentError>(
              'Invalid argument(s) (privateKey): must be in [1, n - 1]');
          expect(() => ecdh.publicKey(sk), error, reason: toHex(sk));
          expect(() => ecdh.sharedSecret(sk, pk), error, reason: toHex(sk));
        }
        // n - 1 and 1 are the ends of the range
        final nMinus1 = Uint8List.fromList(c.n)..[z - 1] -= 1;
        final one = Uint8List(z)..[z - 1] = 1;
        expect(ecdh.publicKey(nMinus1).sublist(1, 1 + z),
            equals(ecdh.publicKey(one).sublist(1, 1 + z)));
      });

      test('a public key must be ${1 + z} or $full bytes', () {
        final sk = ecdh.keygen().privateKey;
        for (final n in [0, 1, z, z + 2, full - 1, full + 1]) {
          final pk = Uint8List(n);
          if (n > 0) pk[0] = 4;
          expect(
              () => ecdh.sharedSecret(sk, pk),
              throwsWith<ArgumentError>('Invalid argument (publicKey): '
                  'length must be one of [${1 + z}, $full] bytes: $n'),
              reason: 'length $n');
        }
        // the public key is checked first
        expect(
            () => ecdh.sharedSecret(Uint8List(z - 1), Uint8List(z - 1)),
            throwsWith<ArgumentError>('Invalid argument (publicKey): '
                'length must be one of [${1 + z}, $full] bytes: ${z - 1}'));
      });

      test('a public key starts with 04, or 02 or 03 when compressed', () {
        final keys = ecdh.keygen();
        final whole = keys.publicKey;
        final short = c.compress(whole);
        final error = throwsWith<ArgumentError>('Invalid argument(s) '
            '(publicKey): not an uncompressed or compressed SEC 1 point');
        for (final tag in [0, 1, 2, 3, 5, 6, 7, 0x84]) {
          final pk = Uint8List.fromList(whole)..[0] = tag;
          expect(() => ecdh.sharedSecret(keys.privateKey, pk), error,
              reason: 'uncompressed, $tag');
        }
        for (final tag in [0, 1, 4, 5, 6, 7, 0x82]) {
          final pk = Uint8List.fromList(short)..[0] = tag;
          expect(() => ecdh.sharedSecret(keys.privateKey, pk), error,
              reason: 'compressed, $tag');
        }
      });

      test('a public key is a point on the curve', () {
        final keys = ecdh.keygen();
        final whole = keys.publicKey;
        final error = throwsWith<ArgumentError>(
            'Invalid argument(s) (publicKey): not a point on the curve');
        // x or y of p or more
        final xp = Uint8List.fromList(whole)..setRange(1, 1 + z, c.p);
        final yp = Uint8List.fromList(whole)..setRange(1 + z, full, c.p);
        final cp = Uint8List.fromList([2, ...c.p]);
        final ff = Uint8List.fromList(whole)..fillRange(1 + z, full, 0xFF);
        // y + 1: off the curve
        final y1 = Uint8List.fromList(whole);
        for (int i = full - 1; i > z && ++y1[i] == 0; i--) {}
        for (final pk in [xp, yp, cp, ff, y1]) {
          expect(() => ecdh.sharedSecret(keys.privateKey, pk), error,
              reason: toHex(pk));
        }
      });
    });
  }
}
