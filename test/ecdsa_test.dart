// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'ec_curves.dart';
import 'fixtures/ecdsa_recovery_vectors.dart';
import 'fixtures/ecdsa_secp256k1_vectors.dart';
import 'utils.dart';

/// The DER SEQUENCE of the [content]
List<int> sequence(List<int> content) => [
      0x30,
      if (content.length >= 128) 0x81,
      content.length,
      ...content,
    ];

/// The strict DER of a signature of r then s
List<int> derOf(List<int> sig) {
  List<int> integer(List<int> v) {
    int i = 0;
    while (i < v.length - 1 && v[i] == 0) {
      i++;
    }
    return [2, v.length - i + (v[i] >> 7), if (v[i] > 127) 0, ...v.sublist(i)];
  }

  final z = sig.length >> 1;
  return sequence([...integer(sig.sublist(0, z)), ...integer(sig.sublist(z))]);
}

void main() {
  test('ECDSA names', () {
    expect(const ECDSA.p256().name, 'ECDSA/P-256/SHA-256');
    expect(const ECDSA.p384().name, 'ECDSA/P-384/SHA-384');
    expect(const ECDSA.p521().name, 'ECDSA/P-521/SHA-512');
    expect(const ECDSA.p256().signatureSize, 64);
    expect(const ECDSA.p384().signatureSize, 96);
    expect(const ECDSA.p521().signatureSize, 132);
    expect(const ECDSA.p256(der: true).signatureSize, 72);
    expect(const ECDSA.p384(der: true).signatureSize, 104);
    expect(const ECDSA.p521(der: true).signatureSize, 139);
    expect(const ECDSA.secp256k1().name, 'ECDSA/secp256k1/SHA-256');
    expect(const ECDSA.secp256k1().signatureSize, 64);
    expect(const ECDSA.secp256k1(der: true).signatureSize, 72);
    expect(const ECDSA.secp256k1(recoverable: true).signatureSize, 65);
    expect(const ECDSA.brainpoolP256r1().name, 'ECDSA/brainpoolP256r1/SHA-256');
    expect(const ECDSA.brainpoolP384r1().name, 'ECDSA/brainpoolP384r1/SHA-384');
    expect(const ECDSA.brainpoolP512r1().name, 'ECDSA/brainpoolP512r1/SHA-512');
    expect(const ECDSA.brainpoolP256r1().signatureSize, 64);
    expect(const ECDSA.brainpoolP384r1(der: true).signatureSize, 104);
    expect(const ECDSA.brainpoolP512r1(der: true).signatureSize, 137);
    expect(const ECDSA.brainpoolP512r1(recoverable: true).signatureSize, 129);
    expect(const ECDSA.brainpoolP512r1().lowS, isFalse);
  });

  for (final c in curves) {
    final ecdsa = c.ecdsa, ecdsaDer = c.ecdsaDer;
    final det = c.det, detDer = c.detDer;
    final forms = c.forms;
    final z = c.size, full = 1 + 2 * z, seedSize = z + 8;

    group('ECDSA ${c.name} parameters', () {
      test('name and sizes', () {
        forms.forEach((form, e) {
          expect(e.name, 'ECDSA/${c.name}/${c.hashName}', reason: form);
          expect(e.privateKeySize, z, reason: form);
          expect(e.publicKeySize, full, reason: form);
          expect(e.seedSize, seedSize, reason: form);
          expect(e.signatureSize, e.der ? c.derSize : 2 * z, reason: form);
        });
        expect(ecdsa.der, isFalse);
        expect(ecdsa.deterministic, isFalse);
        expect(detDer.der, isTrue);
        expect(detDer.deterministic, isTrue);
      });

      test('keygen makes the key pairs of ECDH', () {
        final a = ecdsa.keygen();
        final b = ecdsa.keygen();
        expect(a.privateKey, hasLength(z));
        expect(a.publicKey, hasLength(full));
        expect(a.privateKey, isNot(equals(b.privateKey)));
        expect(a.publicKey, equals(c.ecdh.publicKey(a.privateKey)));
        final seed = randomBytes(seedSize);
        final x = ecdsa.keygen(seed: seed);
        final y = c.ecdh.keygen(seed: seed);
        expect(x.privateKey, equals(y.privateKey));
        expect(x.publicKey, equals(y.publicKey));
      });

      test('publicKey gives the public key of keygen', () {
        forms.forEach((form, e) {
          final keys = e.keygen();
          expect(e.publicKey(keys.privateKey), equals(keys.publicKey),
              reason: form);
        });
        final keys = ecdsa.keygen();
        final sk = Uint8List.fromList(keys.privateKey);
        inputTypes(sk).forEach((type, input) {
          expect(ecdsa.publicKey(input), equals(keys.publicKey), reason: type);
        });
        expect(sk, equals(keys.privateKey), reason: 'the input is unchanged');
      });

      test('every form signs and verifies', () {
        final keys = ecdsa.keygen();
        // the length of a message only reaches the hash: one for each form
        int n = 0;
        forms.forEach((form, e) {
          final message = randomBytes(n);
          final sig = e.sign(keys.privateKey, message);
          expect(sig.length, e.der ? lessThanOrEqualTo(c.derSize) : 2 * z,
              reason: '$form, $n bytes');
          expect(e.verify(keys.publicKey, message, sig), isTrue,
              reason: '$form, $n bytes');
          n = 3 * n + 111;
        });
      });

      test('a hedged nonce differs each time, a deterministic one never', () {
        final keys = ecdsa.keygen();
        final message = randomBytes(32);
        final a = ecdsa.sign(keys.privateKey, message);
        final b = ecdsa.sign(keys.privateKey, message);
        expect(a, isNot(equals(b)));
        // both differ in r, made from k
        expect(a.sublist(0, z), isNot(equals(b.sublist(0, z))));
        final d = det.sign(keys.privateKey, message);
        expect(det.sign(keys.privateKey, message), equals(d));
        expect(d, isNot(equals(a)));
      });

      test('a signature verifies only in its own form', () {
        final keys = ecdsa.keygen();
        final message = randomBytes(32);
        final raw = det.sign(keys.privateKey, message);
        final der = detDer.sign(keys.privateKey, message);
        expect(detDer.verify(keys.publicKey, message, raw), isFalse);
        expect(det.verify(keys.publicKey, message, der), isFalse);
      });

      test('verify takes a compressed public key', () {
        final keys = ecdsa.keygen();
        final message = randomBytes(32);
        final sig = ecdsa.sign(keys.privateKey, message);
        final q = c.compress(keys.publicKey);
        expect(ecdsa.verify(q, message, sig), isTrue);
        // the other parity is -Q, another key
        q[0] ^= 1;
        expect(ecdsa.verify(q, message, sig), isFalse);
      });

      c.shared('a change anywhere fails', () {
        final keys = ecdsa.keygen();
        final other = ecdsa.keygen();
        final message = randomBytes(40);
        // verify is the same for a hedged and a deterministic signature
        ({'raw': ecdsa, 'der': ecdsaDer}).forEach((form, e) {
          final sig = e.sign(keys.privateKey, message);
          expect(e.verify(other.publicKey, message, sig), isFalse,
              reason: '$form, another key');
          for (int i = 0; i < sig.length; i += 7 * c.step(4)) {
            final bad = Uint8List.fromList(sig)..[i] ^= 1 << (i % 8);
            expect(e.verify(keys.publicKey, message, bad), isFalse,
                reason: '$form, signature byte $i');
          }
          for (int i = 0; i < message.length; i += 9) {
            final bad = Uint8List.fromList(message)..[i] ^= 0x80;
            expect(e.verify(keys.publicKey, bad, sig), isFalse,
                reason: '$form, message byte $i');
          }
          expect(e.verify(keys.publicKey, [...message, 0], sig), isFalse,
              reason: '$form, a longer message');
        });
      });

      c.shared('no call changes its inputs', () {
        final seed = Uint8List.fromList(List.filled(seedSize, 0x5A));
        final keys = ecdsa.keygen(seed: seed);
        final sk = Uint8List.fromList(keys.privateKey);
        final pk = Uint8List.fromList(keys.publicKey);
        final message = Uint8List.fromList(List.filled(33, 7));
        forms.forEach((form, e) {
          final sig = e.sign(sk, message);
          final copy = Uint8List.fromList(sig);
          e.verify(pk, message, sig);
          expect(sig, equals(copy), reason: form);
        });
        expect(seed, equals(List.filled(seedSize, 0x5A)));
        expect(sk, equals(keys.privateKey));
        expect(pk, equals(keys.publicKey));
        expect(message, equals(List.filled(33, 7)));
      });

      c.shared('every list type gives the same result', () {
        final keys = ecdsa.keygen();
        final message = randomBytes(50);
        for (final e in [det, detDer]) {
          final sig = e.sign(keys.privateKey, message);
          eachInputType([keys.privateKey, message, keys.publicKey, sig],
              (type, v) {
            expect(e.sign(v[0], v[1]), equals(sig), reason: 'inputs as $type');
            expect(e.verify(v[2], v[1], v[3]), isTrue,
                reason: 'inputs as $type');
          });
        }
      });

      c.shared('values outside 0..255 are read as their low byte', () {
        final keys = ecdsa.keygen();
        final message = randomBytes(50);
        List<int> widen(List<int> data) => [
              for (int i = 0; i < data.length; i++)
                data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
            ];
        for (final e in [det, detDer]) {
          final sig = e.sign(keys.privateKey, message);
          expect(e.sign(widen(keys.privateKey), message), equals(sig),
              reason: 'private key');
          expect(e.verify(widen(keys.publicKey), message, sig), isTrue,
              reason: 'public key');
          expect(e.verify(keys.publicKey, message, widen(sig)), isTrue,
              reason: 'signature');
        }
      });
    });

    // https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.5
    // https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.6
    // https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.7
    group('ECDSA ${c.name} known answers: RFC 6979', () {
      test('with ${c.hashName}', () {
        expect(c.ecdsaRfc6979, hasLength(c.name.startsWith('P-') ? 2 : 0));
        for (final v in c.ecdsaRfc6979) {
          final sk = fromHex(v['private']!);
          final pk = fromHex(v['public']!);
          final message = v['message']!.codeUnits;
          expect(toHex(ecdsa.keygen(seed: Uint8List(seedSize)).publicKey),
              isNot(v['public']));
          expect(toHex(c.ecdh.publicKey(sk)), v['public']);
          expect(toHex(det.sign(sk, message)), v['signature'],
              reason: v['message']);
          expect(det.verify(pk, message, fromHex(v['signature']!)), isTrue,
              reason: v['message']);
          final hedged = ecdsa.sign(sk, message);
          expect(toHex(hedged), isNot(v['signature']), reason: v['message']);
          expect(ecdsa.verify(pk, message, hedged), isTrue,
              reason: v['message']);
        }
      });
    });

    // https://github.com/C2SP/wycheproof/tree/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1
    // ecdsa_secp256r1_sha256_test.json, ecdsa_secp384r1_sha384_test.json and
    // ecdsa_secp521r1_sha512_test.json, and the _p1363_test.json of each
    group('ECDSA ${c.name} known answers: Wycheproof', () {
      void check(ECDSA e, Vectors vectors, int valid) {
        final step = c.step();
        int passed = 0;
        for (int i = 0; i < vectors.length; i += step) {
          final v = vectors[i];
          final ok = e.verify(fromHex(v['public']!), fromHex(v['message']!),
              fromHex(v['signature']!));
          expect(ok, v['result'] == 'valid',
              reason: 'tcId ${v['tcId']}: ${v['comment']} (${v['flags']})');
          if (ok) passed++;
        }
        if (step > 1) {
          // a sample: the VM counts them all
          expect(passed, greaterThan(5));
          return;
        }
        expect(passed, valid);
      }

      test('DER, every case', () {
        check(ecdsaDer, c.ecdsaWycheproof, c.ecdsaValid);
      });

      // Wycheproof makes both files of a curve from one list of r and s:
      // all but some twenty cases of this file are a case of the DER file
      // in the other form, with the same key, message and result. Those
      // twenty run, each a length or a range only this form has, and every
      // eighth of the rest.
      test('r then s, every case the DER file does not hold', () {
        final held = {
          for (final v in c.ecdsaWycheproof)
            '${v['public']} ${v['message']} ${v['signature']}': v['result'],
        };
        final step = 8 * c.step(4);
        int own = 0, repeats = 0, passed = 0;
        for (final v in c.ecdsaP1363Wycheproof) {
          final sig = fromHex(v['signature']!);
          // a signature of another length has no DER form
          final key = sig.length != 2 * z
              ? ''
              : '${v['public']} ${v['message']} ${toHex(derOf(sig))}';
          if (held[key] == v['result']) {
            if (repeats++ % step != 0) continue;
          } else {
            own++;
          }
          final ok =
              ecdsa.verify(fromHex(v['public']!), fromHex(v['message']!), sig);
          expect(ok, v['result'] == 'valid',
              reason: 'tcId ${v['tcId']}: ${v['comment']} (${v['flags']})');
          if (ok) passed++;
        }
        expect(own, c.ecdsaP1363Own);
        expect(own + repeats, c.ecdsaP1363Wycheproof.length);
        expect(passed, greaterThan(5));
      });
    });

    group('ECDSA ${c.name} known answers: pyca/cryptography', () {
      test('deterministic signatures', () {
        expect(c.ecdsaReference, hasLength(12));
        final step = c.step(4);
        for (int i = 0; i < 12; i += step) {
          final v = c.ecdsaReference[i];
          final sk = fromHex(v['private']!);
          final pk = fromHex(v['public']!);
          final message = fromHex(v['message']!);
          // both forms hold one r and s: each signs and verifies half
          final e = (i ~/ step).isEven ? det : detDer;
          final want = e.der ? v['der']! : v['signature']!;
          expect(toHex(e.sign(sk, message)), want, reason: v['private']);
          expect(e.verify(pk, message, fromHex(want)), isTrue,
              reason: v['private']);
        }
      });

      // A hash of n or more, which bits2octets reduces, and a first nonce
      // candidate of n or more, after which RFC 6979 takes the next: each
      // once in 2^32 signatures on P-256, and out of reach on the others.
      test('the reduced hash and the second nonce candidate', () {
        expect(c.ecdsaEdge, hasLength(c.name == 'P-256' ? 2 : 0));
        for (final v in c.ecdsaEdge) {
          final sk = fromHex(v['private']!);
          final pk = fromHex(v['public']!);
          final message = fromHex(v['message']!);
          expect(toHex(det.sign(sk, message)), v['signature'],
              reason: v['comment']);
          expect(toHex(detDer.sign(sk, message)), v['der'],
              reason: v['comment']);
          expect(det.verify(pk, message, fromHex(v['signature']!)), isTrue,
              reason: v['comment']);
          expect(ecdsa.verify(pk, message, ecdsa.sign(sk, message)), isTrue,
              reason: v['comment']);
        }
      });

      test('key pairs from seeds', () {
        for (final v in c.keygenReference) {
          final keys = ecdsa.keygen(seed: fromHex(v['seed']!));
          expect(toHex(keys.privateKey), v['private'], reason: v['seed']);
          expect(toHex(keys.publicKey), v['public'], reason: v['seed']);
          expect(toHex(ecdsa.publicKey(fromHex(v['private']!))), v['public'],
              reason: v['private']);
        }
      });
    });

    group('ECDSA ${c.name} rejection', () {
      test('a seed must be $seedSize bytes', () {
        for (final n in [0, z, seedSize - 1, seedSize + 1]) {
          expect(
              () => ecdsa.keygen(seed: Uint8List(n)),
              throwsWith<ArgumentError>('Invalid argument (seed): '
                  'length must be $seedSize bytes: $n'),
              reason: 'length $n');
        }
      });

      test('a private key must be $z bytes in [1, n - 1]', () {
        for (final n in [0, z - 1, z + 1, full]) {
          expect(
              () => ecdsa.sign(Uint8List(n), [1, 2, 3]),
              throwsWith<ArgumentError>('Invalid argument (privateKey): '
                  'length must be $z bytes: $n'),
              reason: 'length $n');
        }
        for (final sk in [Uint8List(z), c.n]) {
          expect(
              () => ecdsa.sign(sk, [1, 2, 3]),
              throwsWith<ArgumentError>(
                  'Invalid argument(s) (privateKey): must be in [1, n - 1]'),
              reason: toHex(sk));
          expect(
              () => ecdsa.publicKey(sk),
              throwsWith<ArgumentError>(
                  'Invalid argument(s) (privateKey): must be in [1, n - 1]'),
              reason: toHex(sk));
        }
        expect(
            () => ecdsa.publicKey(Uint8List(z - 1)),
            throwsWith<ArgumentError>('Invalid argument (privateKey): '
                'length must be $z bytes: ${z - 1}'));
      });

      test('verify throws for a malformed public key', () {
        final keys = ecdsa.keygen();
        final sig = ecdsa.sign(keys.privateKey, [1]);
        final offCurve = Uint8List.fromList(keys.publicKey)
          ..setRange(1 + z, full, c.p);
        expect(
            () => ecdsa.verify(Uint8List(full - 1), [1], sig),
            throwsWith<ArgumentError>('Invalid argument (publicKey): '
                'length must be one of [${1 + z}, $full] bytes: ${full - 1}'));
        expect(
            () => ecdsa.verify(Uint8List(full), [1], sig),
            throwsWith<ArgumentError>('Invalid argument(s) (publicKey): '
                'not an uncompressed or compressed SEC 1 point'));
        expect(
            () => ecdsa.verify(offCurve, [1], sig),
            throwsWith<ArgumentError>(
                'Invalid argument(s) (publicKey): not a point on the curve'));
        // even with a signature that is not valid
        expect(() => ecdsa.verify(offCurve, [1], []), throwsArgumentError);
      });

      test('a signature of another length is false', () {
        final keys = ecdsa.keygen();
        final sig = ecdsa.sign(keys.privateKey, [1]);
        for (final n in [0, 1, z, 2 * z - 1, 2 * z + 1, c.derSize, 4 * z]) {
          final bad = Uint8List(n)..setRange(0, n < 2 * z ? n : 2 * z, sig);
          expect(ecdsa.verify(keys.publicKey, [1], bad), isFalse,
              reason: 'length $n');
        }
      });

      test('r or s out of [1, n - 1] is false', () {
        final keys = ecdsa.keygen();
        final sig = ecdsa.sign(keys.privateKey, [1]);
        final r = sig.sublist(0, z), s = sig.sublist(z);
        final zero = Uint8List(z);
        final nr = bytes(big(c.n) + big(r), z + 1);
        for (final bad in [
          [...zero, ...s],
          [...r, ...zero],
          [...c.n, ...s],
          [...r, ...c.n],
          // r + n, s + n: the same mod n, but out of range
          [...nr.sublist(1), ...s],
        ]) {
          expect(ecdsa.verify(keys.publicKey, [1], bad), isFalse,
              reason: toHex(bad));
        }
      });

      test('DER that is not strict is false', () {
        final keys = ecdsa.keygen();
        final der = detDer.sign(keys.privateKey, [1]);
        expect(detDer.verify(keys.publicKey, [1], der), isTrue);
        // the INTEGERs, after a header of 2 bytes, or 3 from 128 bytes on
        final head = der[1] == 0x81 ? 3 : 2;
        final body = der.sublist(head);
        expect(der, equals(sequence(body)));
        expect(head, z < 62 ? 2 : 3);
        final n = body.length;
        final lr = body[1];
        final cases = {
          'a longer length form': head == 2
              ? [0x30, 0x81, n, ...body]
              : [0x30, 0x82, 0, n, ...body],
          'a SEQUENCE one byte longer than said': [...der, 0],
          'a SEQUENCE one byte shorter than said': der.sublist(0, n + head - 1),
          'a byte after the end': sequence([...body, 0]),
          'a cut end': sequence(body.sublist(0, n - 1)),
          'not a SEQUENCE': [0x31, ...der.sublist(1)],
          'r not an INTEGER': sequence([3, ...body.sublist(1)]),
          's not an INTEGER': sequence([
            ...body.sublist(0, 2 + lr),
            3,
            ...body.sublist(3 + lr),
          ]),
          'r of length 0': sequence([2, 0, ...body.sublist(2 + lr)]),
          'r with a zero in front': sequence([
            2,
            lr + 1,
            0,
            ...body.sublist(2),
          ]),
          'r negative': sequence([
            ...body.sublist(0, 2),
            body[2] | 0x80,
            ...body.sublist(3),
          ]),
          'only r': sequence(body.sublist(0, 2 + lr)),
        };
        cases.forEach((name, bad) {
          expect(detDer.verify(keys.publicKey, [1], bad), isFalse,
              reason: name);
        });
      });

      test('a sum at infinity is false', () {
        // With d = -z / r mod n, u1 G + u2 Q = (z + r d) / s G is the point
        // at infinity, for any s.
        final n = big(c.n);
        final message = 'infinity'.codeUnits;
        final h = big(c.hash(message));
        final r = BigInt.from(12345), s = BigInt.from(777);
        final d = (-h * r.modInverse(n)) % n;
        final pk = c.ecdh.publicKey(bytes(d, z));
        final sig = [...bytes(r, z), ...bytes(s, z)];
        expect(ecdsa.verify(pk, message, sig), isFalse);
      });

      test('the seeds at the edge of the reduction', () {
        // c = n - 1 and c = 0 both give d = 1, c = n gives d = 2
        final one = Uint8List(z)..[z - 1] = 1;
        final two = Uint8List(z)..[z - 1] = 2;
        final nm1 = bytes(big(c.n) - BigInt.one, seedSize);
        expect(ecdsa.keygen(seed: nm1).privateKey, equals(one));
        expect(ecdsa.keygen(seed: Uint8List(seedSize)).privateKey, equals(one));
        expect(ecdsa.keygen(seed: bytes(big(c.n), seedSize)).privateKey,
            equals(two));
        for (final v in c.keygenReference.take(6)) {
          expect(toHex(ecdsa.keygen(seed: fromHex(v['seed']!)).privateKey),
              v['private']);
        }
      });
    });

    group('ECDSA ${c.name} digests', () {
      final hl = c.hash(const []).length;

      c.deep('signDigest gives the signature of sign', () {
        final keys = ecdsa.keygen();
        final message = randomBytes(100);
        final digest = c.hash(message);
        for (final e in [det, detDer]) {
          final sig = e.sign(keys.privateKey, message);
          expect(e.signDigest(keys.privateKey, digest), equals(sig));
          expect(e.verifyDigest(keys.publicKey, digest, sig), isTrue);
        }
        forms.forEach((form, e) {
          final sig = e.signDigest(keys.privateKey, digest);
          expect(e.verify(keys.publicKey, message, sig), isTrue, reason: form);
          expect(e.verifyDigest(keys.publicKey, digest, sig), isTrue,
              reason: form);
          final other = Uint8List.fromList(digest)..[hl - 1] ^= 1;
          expect(e.verifyDigest(keys.publicKey, other, sig), isFalse,
              reason: form);
        });
      });

      c.shared('every list type gives the same result', () {
        final keys = ecdsa.keygen();
        final digest = c.hash(randomBytes(20));
        final sig = det.signDigest(keys.privateKey, digest);
        inputTypes(digest).forEach((type, input) {
          expect(det.signDigest(keys.privateKey, input), equals(sig),
              reason: type);
          expect(det.verifyDigest(keys.publicKey, input, sig), isTrue,
              reason: type);
        });
        final wide = [for (final b in digest) b + 0x300];
        expect(det.signDigest(keys.privateKey, wide), equals(sig));
        expect(det.verifyDigest(keys.publicKey, wide, sig), isTrue);
      });

      test('a digest must be $hl bytes', () {
        final keys = ecdsa.keygen();
        final sig = ecdsa.sign(keys.privateKey, [1]);
        for (final n in [0, hl - 1, hl + 1, 2 * hl]) {
          final error = throwsWith<ArgumentError>(
              'Invalid argument (digest): length must be $hl bytes: $n');
          expect(() => ecdsa.signDigest(keys.privateKey, Uint8List(n)), error,
              reason: 'signDigest, length $n');
          expect(() => ecdsa.verifyDigest(keys.publicKey, Uint8List(n), sig),
              error,
              reason: 'verifyDigest, length $n');
          expect(
              () => ecdsa.recoverPublicKeyFromDigest(Uint8List(n), [...sig, 0]),
              error,
              reason: 'recoverPublicKeyFromDigest, length $n');
        }
      });
    });

    group('ECDSA ${c.name} recovery', () {
      final rec = c.recoverable();
      final recDet = c.recoverable(deterministic: true);
      final vectors =
          ecdsaRecoveryVectors.where((v) => v['curve'] == c.name).toList();

      test('the form', () {
        expect(ecdsa.recoverable, isFalse);
        expect(rec.recoverable, isTrue);
        expect(rec.der, isFalse);
        expect(rec.signatureSize, 2 * z + 1);
        expect(recDet.signatureSize, 2 * z + 1);
        expect(rec.name, ecdsa.name);
      });

      // pyca/cryptography, python-ecdsa and the arithmetic of the script
      c.deep('known answers', () {
        expect(vectors, hasLength(8));
        int signed = 0, made = 0, none = 0;
        for (final v in vectors) {
          final message = fromHex(v['message']!);
          final sig = fromHex(v['signature']!);
          final reason = '${v['kind']} ${v['signature']}';
          if (v['kind'] == 'none') {
            expect(rec.recoverPublicKey(message, sig), isNull, reason: reason);
            none++;
            continue;
          }
          final pk = fromHex(v['public']!);
          if (v['kind'] == 'signed') {
            expect(toHex(recDet.sign(fromHex(v['private']!), message)),
                v['signature'],
                reason: reason);
            expect(sig[2 * z], lessThan(2), reason: reason);
            signed++;
          } else {
            expect(sig[2 * z], greaterThan(1), reason: reason);
            made++;
          }
          expect(toHex(rec.recoverPublicKey(message, sig)!), v['public'],
              reason: reason);
          expect(toHex(ecdsa.recoverPublicKey(message, sig)!), v['public'],
              reason: reason);
          expect(toHex(rec.recoverPublicKeyFromDigest(c.hash(message), sig)!),
              v['public'],
              reason: reason);
          expect(rec.verify(pk, message, sig), isTrue, reason: reason);
          expect(rec.verifyDigest(pk, c.hash(message), sig), isTrue,
              reason: reason);
          expect(ecdsa.verify(pk, message, sig.sublist(0, 2 * z)), isTrue,
              reason: reason);
          // another id is that of another key, or of none, and the
          // signature with it is not valid
          for (int id = 0; id < 4; id++) {
            if (id == sig[2 * z]) continue;
            final bad = Uint8List.fromList(sig)..[2 * z] = id;
            final other = rec.recoverPublicKey(message, bad);
            expect(other == null ? null : toHex(other), isNot(v['public']),
                reason: '$reason, id $id');
            expect(rec.verify(pk, message, bad), isFalse,
                reason: '$reason, id $id');
            if (other != null) {
              expect(rec.verify(other, message, bad), isTrue,
                  reason: '$reason, id $id');
            }
          }
        }
        expect([signed, made, none], [4, 2, 2]);
      });

      c.deep('a signature gives its public key back', () {
        for (int i = 0; i < 4; i++) {
          final keys = ecdsa.keygen();
          final message = randomBytes(20 * i);
          final sig = rec.sign(keys.privateKey, message);
          expect(sig, hasLength(2 * z + 1));
          // x of the nonce point is below n, for all but 2^-128 of them
          expect(sig[2 * z], lessThan(2));
          expect(rec.recoverPublicKey(message, sig), equals(keys.publicKey));
          expect(rec.verify(keys.publicKey, message, sig), isTrue);
          expect(ecdsa.verify(keys.publicKey, message, sig.sublist(0, 2 * z)),
              isTrue);
          final digest = c.hash(message);
          final other = rec.signDigest(keys.privateKey, digest);
          expect(rec.recoverPublicKeyFromDigest(digest, other),
              equals(keys.publicKey));
          // another message gives another key
          expect(rec.recoverPublicKey([...message, 1], sig),
              isNot(equals(keys.publicKey)));
        }
      });

      test('a signature only verifies in its own form', () {
        final keys = ecdsa.keygen();
        final message = randomBytes(30);
        final sig = rec.sign(keys.privateKey, message);
        expect(ecdsa.verify(keys.publicKey, message, sig), isFalse);
        expect(rec.verify(keys.publicKey, message, sig.sublist(0, 2 * z)),
            isFalse);
        for (final id in [4, 5, 0x80, 0xFF]) {
          final bad = Uint8List.fromList(sig)..[2 * z] = id;
          expect(rec.verify(keys.publicKey, message, bad), isFalse,
              reason: 'id $id');
          expect(rec.recoverPublicKey(message, bad), isNull, reason: 'id $id');
        }
      });

      c.shared('every list type gives the same result', () {
        final keys = ecdsa.keygen();
        final message = randomBytes(30);
        final sig = recDet.sign(keys.privateKey, message);
        eachInputType([message, sig], (type, v) {
          expect(rec.recoverPublicKey(v[0], v[1]), equals(keys.publicKey),
              reason: type);
          expect(rec.verify(keys.publicKey, v[0], v[1]), isTrue, reason: type);
        });
        final wide = [for (final b in sig) b - 0x100];
        expect(rec.recoverPublicKey(message, wide), equals(keys.publicKey));
        expect(rec.verify(keys.publicKey, message, wide), isTrue);
        expect(sig, equals(recDet.sign(keys.privateKey, message)));
      });

      test('a signature that is not r, s and an id gives no key', () {
        final keys = ecdsa.keygen();
        final message = randomBytes(30);
        final sig = recDet.sign(keys.privateKey, message);
        final r = sig.sublist(0, z), s = sig.sublist(z, 2 * z);
        final id = sig[2 * z];
        final zero = Uint8List(z);
        for (final n in [0, 1, 2 * z - 1, 2 * z, 2 * z + 2, c.derSize]) {
          final bad = Uint8List(n)
            ..setRange(0, n < sig.length ? n : 2 * z, sig);
          expect(rec.recoverPublicKey(message, bad), isNull,
              reason: 'length $n');
        }
        for (final bad in [
          [...zero, ...s, id],
          [...r, ...zero, id],
          [...c.n, ...s, id],
          [...r, ...c.n, id],
        ]) {
          expect(rec.recoverPublicKey(message, bad), isNull,
              reason: toHex(bad));
          expect(rec.verify(keys.publicKey, message, bad), isFalse,
              reason: toHex(bad));
        }
      });

      test('an x of p or more gives no key', () {
        final message = randomBytes(30);
        // r + n for r = n - 1, past the limbs of a 256-bit or 384-bit
        // curve, and for r = p - n, which is p
        final n = big(c.n), p = big(c.p);
        final s = bytes(BigInt.from(1234567), z);
        for (final r in [n - BigInt.one, p - n]) {
          for (final id in [2, 3]) {
            final sig = [...bytes(r, z), ...s, id];
            expect(rec.recoverPublicKey(message, sig), isNull,
                reason: '$r, id $id');
          }
        }
      });

      c.deep('an x of n or more has the recovery ids 2 and 3', () {
        // x = r + n is below p for a small r, and on the curve for about
        // half of them. No signer meets such a point by chance, so these
        // signatures come from the recovered keys, not from a private one.
        final message = 'the second bit'.codeUnits;
        final s = bytes(BigInt.from(1234567), z);
        int found = 0;
        for (int r = 1; found < 2; ++r) {
          final rs = [...bytes(BigInt.from(r), z), ...s];
          final even = rec.recoverPublicKey(message, [...rs, 2]);
          final odd = rec.recoverPublicKey(message, [...rs, 3]);
          expect(even == null, odd == null, reason: 'r = $r');
          if (even == null || odd == null) continue;
          found++;
          expect(even, isNot(equals(odd)), reason: 'r = $r');
          expect(ecdsa.verify(even, message, rs), isTrue, reason: 'r = $r');
          expect(ecdsa.verify(odd, message, rs), isTrue, reason: 'r = $r');
          for (int id = 0; id < 6; ++id) {
            final sig = [...rs, id];
            expect(rec.verify(even, message, sig), id == 2,
                reason: 'r = $r, id $id');
            expect(rec.verify(odd, message, sig), id == 3,
                reason: 'r = $r, id $id');
            if (id > 3) {
              expect(rec.recoverPublicKey(message, sig), isNull,
                  reason: 'r = $r, id $id');
            }
          }
        }
      });

      test('a key at infinity is no key', () {
        // With R = k G and s = z / k, s R - z G is the point at infinity.
        final n = big(c.n);
        final message = 'infinity'.codeUnits;
        final h = big(c.hash(message));
        final k = big(ecdsa.keygen().privateKey);
        final point = c.ecdh.publicKey(bytes(k, z));
        final x = big(point.sublist(1, 1 + z));
        expect(x < n, isTrue);
        final s = (h * k.modInverse(n)) % n;
        final sig = [...bytes(x, z), ...bytes(s, z), point[2 * z] & 1];
        expect(rec.recoverPublicKey(message, sig), isNull);
        // one more in s, and there is a key
        final next = [...bytes(x, z), ...bytes(s + BigInt.one, z), sig.last];
        expect(rec.recoverPublicKey(message, next), isNotNull);
      });

      test('DER holds no recovery id', () {
        final both = c.recoverable(der: true);
        final keys = ecdsa.keygen();
        final error = throwsWith<StateError>(
            'Bad state: A DER signature holds no recovery id');
        expect(() => both.sign(keys.privateKey, [1]), error);
        expect(() => both.signDigest(keys.privateKey, c.hash([1])), error);
        expect(() => both.verify(keys.publicKey, [1], Uint8List(2 * z + 1)),
            error);
        expect(
            () => both.verifyDigest(
                keys.publicKey, c.hash([1]), Uint8List(2 * z + 1)),
            error);
        // it still recovers, from r, s and an id
        final sig = rec.sign(keys.privateKey, [1]);
        expect(both.recoverPublicKey([1], sig), equals(keys.publicKey));
      });
    });
  }

  // The lower s of BIP 146 and EIP-2, and the digests that Bitcoin and
  // Ethereum sign
  group('ECDSA secp256k1 low s', () {
    const ecdsa = ECDSA.secp256k1();
    const det = ECDSA.secp256k1(deterministic: true);
    const strict = ECDSA.secp256k1(lowS: true);
    const strictDer = ECDSA.secp256k1(der: true, lowS: true);
    const rec = ECDSA.secp256k1(recoverable: true);
    const recStrict = ECDSA.secp256k1(recoverable: true, lowS: true);
    final c = curves.firstWhere((e) => e.name == 'secp256k1');
    final n = big(c.n), half = n >> 1;

    /// The signature with n - s, and the other id where it has one
    Uint8List twin(List<int> sig) => Uint8List.fromList([
          ...sig.sublist(0, 32),
          ...bytes(n - big(sig.sublist(32, 64)), 32),
          if (sig.length > 64) sig[64] ^ 1,
        ]);

    test('the option', () {
      expect(ecdsa.lowS, isFalse);
      expect(strict.lowS, isTrue);
      expect(strictDer.lowS, isTrue);
      expect(strict.name, ecdsa.name);
      for (final e in [
        const ECDSA.p256(),
        const ECDSA.p384(),
        const ECDSA.p521()
      ]) {
        expect(e.lowS, isFalse);
      }
    });

    test('sign gives the lower s', () {
      final keys = ecdsa.keygen();
      int flipped = 0;
      for (int i = 0; i < 24; i++) {
        final message = randomBytes(i);
        for (final e in [ecdsa, det, strict]) {
          final sig = e.sign(keys.privateKey, message);
          expect(big(sig.sublist(32)) <= half, isTrue);
          expect(strict.verify(keys.publicKey, message, sig), isTrue);
          expect(ecdsa.verify(keys.publicKey, message, sig), isTrue);
        }
        final sig = rec.sign(keys.privateKey, message);
        expect(big(sig.sublist(32, 64)) <= half, isTrue);
        expect(rec.recoverPublicKey(message, sig), equals(keys.publicKey));
        expect(recStrict.verify(keys.publicKey, message, sig), isTrue);
        // the y of the nonce point is odd for half of them: an s that was
        // not changed keeps its parity as the id
        flipped += sig[64];
      }
      expect(flipped, inInclusiveRange(1, 23));
    });

    test('the twin with n - s verifies only without lowS', () {
      final keys = ecdsa.keygen();
      final message = randomBytes(33);
      final sig = rec.sign(keys.privateKey, message);
      final other = twin(sig);
      expect(big(other.sublist(32, 64)) > half, isTrue);
      expect(rec.verify(keys.publicKey, message, other), isTrue);
      expect(rec.recoverPublicKey(message, other), equals(keys.publicKey));
      expect(
          ecdsa.verify(keys.publicKey, message, other.sublist(0, 64)), isTrue);
      expect(recStrict.verify(keys.publicKey, message, other), isFalse);
      expect(recStrict.recoverPublicKey(message, other), isNull);
      expect(strict.verify(keys.publicKey, message, other.sublist(0, 64)),
          isFalse);
      expect(
          strict.verify(keys.publicKey, message, sig.sublist(0, 64)), isTrue);
      // the twin with the id of the first is not valid
      final wrong = Uint8List.fromList(other)..[64] = sig[64];
      expect(rec.verify(keys.publicKey, message, wrong), isFalse);
    });

    test('s at the middle of the range', () {
      // (n - 1) / 2 is the largest low s, and one more is high
      // r is the x of a point: that of a public key
      final r = ecdsa.keygen().publicKey.sublist(1, 33);
      for (final (s, low) in [(half, true), (half + BigInt.one, false)]) {
        final sig = [...r, ...bytes(s, 32), 0];
        expect(rec.recoverPublicKey([1], sig), isNotNull, reason: '$s');
        expect(recStrict.recoverPublicKey([1], sig), low ? isNotNull : isNull,
            reason: '$s');
        final pk = rec.recoverPublicKey([1], sig)!;
        expect(rec.verify(pk, [1], sig), isTrue, reason: '$s');
        expect(recStrict.verify(pk, [1], sig), low, reason: '$s');
      }
    });

    // pyca/cryptography signs with either s, python-ecdsa with the lower
    test('known answers: pyca/cryptography and python-ecdsa', () {
      const recDet = ECDSA.secp256k1(deterministic: true, recoverable: true);
      int high = 0;
      for (final v in ecdsaSecp256k1ReferenceVectors) {
        final sk = fromHex(v['private']!);
        final pk = fromHex(v['public']!);
        final message = fromHex(v['message']!);
        final plain = fromHex(v['plain']!);
        final id = int.parse(v['id']!);
        expect(toHex(recDet.sign(sk, message)), '${v['signature']}0$id',
            reason: v['private']);
        expect(ecdsa.verify(pk, message, plain), isTrue, reason: v['private']);
        final isLow = v['plain'] == v['signature'];
        expect(strict.verify(pk, message, plain), isLow, reason: v['private']);
        expect(strictDer.verify(pk, message, fromHex(v['der']!)), isTrue,
            reason: v['private']);
        if (!isLow) {
          expect(toHex(twin(plain)), v['signature'], reason: v['private']);
          high++;
        }
      }
      expect(high, 4);
    });

    // https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/ecdsa_secp256k1_sha256_bitcoin_test.json
    test('known answers: Wycheproof, as Bitcoin takes signatures', () {
      const der = ECDSA.secp256k1(der: true);
      int passed = 0;
      final high = <String?>[];
      for (final v in ecdsaSecp256k1BitcoinWycheproofVectors) {
        final pk = fromHex(v['public']!);
        final message = fromHex(v['message']!);
        final sig = fromHex(v['signature']!);
        final reason = 'tcId ${v['tcId']}: ${v['comment']} (${v['flags']})';
        final ok = strictDer.verify(pk, message, sig);
        expect(ok, v['result'] == 'valid', reason: reason);
        if (ok) passed++;
        // without lowS, only a signature with the higher s differs. The
        // valid ones verify without it in the cases of the curve above
        if (!ok && der.verify(pk, message, sig)) {
          high.add(v['tcId']);
        }
      }
      expect(passed, 162);
      // the twin of a valid signature, and the one whose s is (n + 1) / 2
      expect(high, ['1', '388']);
    });
  });

  group('ECDSA secp256k1 digests', () {
    const rec = ECDSA.secp256k1(deterministic: true, recoverable: true);
    const strict =
        ECDSA.secp256k1(recoverable: true, lowS: true, deterministic: true);

    void check(Map<String, String> v) {
      final sk = fromHex(v['private']!);
      final pk = fromHex(v['public']!);
      final digest = fromHex(v['digest']!);
      final sig = fromHex(v['signature']!);
      final reason = v['digest'];
      for (final e in [rec, strict]) {
        expect(toHex(e.signDigest(sk, digest)), v['signature'], reason: reason);
        expect(e.verifyDigest(pk, digest, sig), isTrue, reason: reason);
        expect(toHex(e.recoverPublicKeyFromDigest(digest, sig)!), v['public'],
            reason: reason);
      }
    }

    // pycryptodome's Keccak-256, python-ecdsa and pyca/cryptography
    test('known answers: Keccak-256 and double SHA-256', () {
      expect(ecdsaSecp256k1DigestVectors, hasLength(8));
      expect(ecdsaSecp256k1DigestVectors.map((v) => v['hash']).toSet(),
          {'Keccak-256', 'double SHA-256'});
      ecdsaSecp256k1DigestVectors.forEach(check);
    });

    // https://eips.ethereum.org/EIPS/eip-155
    test('known answers: the example of EIP-155', () {
      expect(ecdsaSecp256k1Eip155Vectors, hasLength(1));
      final v = ecdsaSecp256k1Eip155Vectors.single;
      expect(v['private'], '46' * 32);
      check(v);
    });
  });
}
