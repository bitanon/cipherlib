// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:test/test.dart';

import 'ec_curves.dart' as ec;
import 'fixtures/key_encoding_vectors.dart';
import 'fixtures/key_wycheproof_vectors.dart';
import 'rsa_utils.dart' show tlv;

/// The key methods of one algorithm object, which share no interface
class Keys {
  Keys.ecdh(ECDH a)
      : name = a.name,
        ec = true,
        privateKeySize = a.privateKeySize,
        keygen = a.keygen,
        publicKeyFromDer = a.publicKeyFromDer,
        publicKeyFromPem = a.publicKeyFromPem,
        publicKeyToDer = a.publicKeyToDer,
        publicKeyToPem = a.publicKeyToPem,
        privateKeyFromDer = a.privateKeyFromDer,
        privateKeyFromPem = a.privateKeyFromPem,
        privateKeyToDer = a.privateKeyToDer,
        privateKeyToPem = a.privateKeyToPem,
        sec1ToDer = ((sk) => a.privateKeyToDer(sk, sec1: true)),
        sec1ToPem = ((sk) => a.privateKeyToPem(sk, sec1: true));

  Keys.ecdsa(ECDSA a)
      : name = a.name,
        ec = true,
        privateKeySize = a.privateKeySize,
        keygen = a.keygen,
        publicKeyFromDer = a.publicKeyFromDer,
        publicKeyFromPem = a.publicKeyFromPem,
        publicKeyToDer = a.publicKeyToDer,
        publicKeyToPem = a.publicKeyToPem,
        privateKeyFromDer = a.privateKeyFromDer,
        privateKeyFromPem = a.privateKeyFromPem,
        privateKeyToDer = a.privateKeyToDer,
        privateKeyToPem = a.privateKeyToPem,
        sec1ToDer = ((sk) => a.privateKeyToDer(sk, sec1: true)),
        sec1ToPem = ((sk) => a.privateKeyToPem(sk, sec1: true));

  Keys.ed25519(Ed25519 a)
      : name = a.name,
        ec = false,
        privateKeySize = 32,
        keygen = a.keygen,
        publicKeyFromDer = a.publicKeyFromDer,
        publicKeyFromPem = a.publicKeyFromPem,
        publicKeyToDer = a.publicKeyToDer,
        publicKeyToPem = a.publicKeyToPem,
        privateKeyFromDer = a.privateKeyFromDer,
        privateKeyFromPem = a.privateKeyFromPem,
        privateKeyToDer = a.privateKeyToDer,
        privateKeyToPem = a.privateKeyToPem,
        sec1ToDer = null,
        sec1ToPem = null;

  Keys.x25519(X25519 a)
      : name = a.name,
        ec = false,
        privateKeySize = 32,
        keygen = a.keygen,
        publicKeyFromDer = a.publicKeyFromDer,
        publicKeyFromPem = a.publicKeyFromPem,
        publicKeyToDer = a.publicKeyToDer,
        publicKeyToPem = a.publicKeyToPem,
        privateKeyFromDer = a.privateKeyFromDer,
        privateKeyFromPem = a.privateKeyFromPem,
        privateKeyToDer = a.privateKeyToDer,
        privateKeyToPem = a.privateKeyToPem,
        sec1ToDer = null,
        sec1ToPem = null;

  final String name;
  final bool ec;
  final int privateKeySize;
  final KeyPair Function({List<int>? seed}) keygen;
  final Uint8List Function(List<int>) publicKeyFromDer;
  final Uint8List Function(String) publicKeyFromPem;
  final Uint8List Function(List<int>) publicKeyToDer;
  final String Function(List<int>) publicKeyToPem;
  final Uint8List Function(List<int>) privateKeyFromDer;
  final Uint8List Function(String) privateKeyFromPem;
  final Uint8List Function(List<int>) privateKeyToDer;
  final String Function(List<int>) privateKeyToPem;
  final Uint8List Function(List<int>)? sec1ToDer;
  final String Function(List<int>)? sec1ToPem;
}

/// Every object that reads and writes keys of the name in the fixtures
final keysOf = <String, List<Keys>>{
  'P-256': [
    Keys.ecdh(const ECDH.p256()),
    Keys.ecdsa(const ECDSA.p256()),
  ],
  'P-384': [
    Keys.ecdh(const ECDH.p384()),
    Keys.ecdsa(const ECDSA.p384(der: true)),
  ],
  'P-521': [
    Keys.ecdh(const ECDH.p521()),
    Keys.ecdsa(const ECDSA.p521(deterministic: true)),
  ],
  'secp256k1': [
    Keys.ecdh(const ECDH.secp256k1()),
    Keys.ecdsa(const ECDSA.secp256k1(lowS: true)),
  ],
  'brainpoolP256r1': [
    Keys.ecdh(const ECDH.brainpoolP256r1()),
    Keys.ecdsa(const ECDSA.brainpoolP256r1()),
  ],
  'brainpoolP384r1': [
    Keys.ecdh(const ECDH.brainpoolP384r1()),
    Keys.ecdsa(const ECDSA.brainpoolP384r1()),
  ],
  'brainpoolP512r1': [
    Keys.ecdh(const ECDH.brainpoolP512r1()),
    Keys.ecdsa(const ECDSA.brainpoolP512r1()),
  ],
  'Ed25519': [
    Keys.ed25519(const Ed25519()),
    Keys.ed25519(const Ed25519ph()),
  ],
  'X25519': [Keys.x25519(const X25519())],
};

/// The names of the elliptic curves of ECDH and ECDSA
final ecNames = [
  for (final e in keysOf.entries)
    if (e.value.first.ec) e.key
];

final allKeys = [for (final list in keysOf.values) ...list];

/// The first vector of each name
Map<String, String> vectorOf(String name) =>
    keyEncodingVectors.firstWhere((v) => v['name'] == name);

/// Matches the [ArgumentError] of an encoding of [length] bytes in the
/// argument [name], with the [message].
Matcher throwsEncoding(String name, int length, String message) =>
    throwsA(isA<ArgumentError>()
        .having((e) => e.name, 'name', name)
        .having((e) => e.invalidValue, 'value', length)
        .having((e) => e.message, 'message', message));

/// A PEM block of the [label] and the [der]
String pemOf(String label, List<int> der) =>
    toPem(PemData(label, Uint8List.fromList(der)));

/// A PrivateKeyInfo of the [version] with the [algorithm] and the [key],
/// then what [more] holds
List<int> pkcs8Of(int version, List<int> algorithm, List<int> key,
        [List<int> more = const []]) =>
    tlv(0x30, [
      ...tlv(0x02, [version]),
      ...algorithm,
      ...tlv(0x04, key),
      ...more,
    ]);

const ed25519Algorithm = [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70];
const x25519Algorithm = [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6E];

void main() {
  group('Key encoding known answers: pyca/cryptography and OpenSSL', () {
    for (final v in keyEncodingVectors) {
      final name = v['name']!;
      final private = v['private']!, public = v['public']!;
      for (final k in keysOf[name]!) {
        test('${k.name}, ${private.substring(0, 16)}', () {
          for (final spki in [v['spki']!, v['opensslSpki']!]) {
            expect(toHex(k.publicKeyFromDer(fromHex(spki))), public);
          }
          for (final pem in [v['spkiPem']!, v['opensslSpkiPem']!]) {
            expect(toHex(k.publicKeyFromPem(pem)), public);
          }
          expect(toHex(k.publicKeyToDer(fromHex(public))), v['spki']);
          expect(toHex(k.publicKeyToDer(fromHex(public))), v['opensslSpki']);
          expect(k.publicKeyToPem(fromHex(public)), v['spkiPem']);
          expect(k.publicKeyToPem(fromHex(public)), v['opensslSpkiPem']);

          for (final pkcs8 in [v['pkcs8']!, v['opensslPkcs8']!]) {
            expect(toHex(k.privateKeyFromDer(fromHex(pkcs8))), private);
          }
          for (final pem in [v['pkcs8Pem']!, v['opensslPkcs8Pem']!]) {
            expect(toHex(k.privateKeyFromPem(pem)), private);
          }
          expect(toHex(k.privateKeyToDer(fromHex(private))), v['pkcs8']);
          expect(toHex(k.privateKeyToDer(fromHex(private))), v['opensslPkcs8']);
          expect(k.privateKeyToPem(fromHex(private)), v['pkcs8Pem']);
          expect(k.privateKeyToPem(fromHex(private)), v['opensslPkcs8Pem']);
          if (!k.ec) return;

          for (final sec1 in [v['sec1']!, v['opensslSec1']!]) {
            expect(toHex(k.privateKeyFromDer(fromHex(sec1))), private);
          }
          for (final pem in [v['sec1Pem']!, v['opensslSec1Pem']!]) {
            expect(toHex(k.privateKeyFromPem(pem)), private);
          }
          expect(toHex(k.sec1ToDer!(fromHex(private))), v['sec1']);
          expect(toHex(k.sec1ToDer!(fromHex(private))), v['opensslSec1']);
          expect(k.sec1ToPem!(fromHex(private)), v['sec1Pem']);
          expect(k.sec1ToPem!(fromHex(private)), v['opensslSec1Pem']);

          // a compressed point is read, and written uncompressed
          final compressed = fromHex(v['spkiCompressed']!);
          expect(toHex(k.publicKeyFromDer(compressed)), public);
          expect(toHex(k.publicKeyFromPem(pemOf('PUBLIC KEY', compressed))),
              public);
          final point =
              compressed.sublist(compressed.length - k.privateKeySize - 1);
          expect(point[0] | 1, 3);
          expect(toHex(k.publicKeyToDer(point)), v['spki']);
          expect(k.publicKeyToPem(point), v['spkiPem']);
          for (final form in ['pkcs8Compressed', 'sec1Compressed']) {
            expect(toHex(k.privateKeyFromDer(fromHex(v[form]!))), private,
                reason: form);
          }

          // no public key inside
          final bare = fromHex(v['sec1NoPublic']!);
          expect(toHex(k.privateKeyFromDer(bare)), private);
          expect(toHex(k.privateKeyFromPem(pemOf('EC PRIVATE KEY', bare))),
              private);

          // a curve by its parameters, not its name
          for (final form in ['spkiExplicit']) {
            final der = fromHex(v[form]!);
            expect(() => k.publicKeyFromDer(der),
                throwsEncoding('der', der.length, 'not a valid encoding'),
                reason: form);
          }
          for (final form in ['sec1Explicit', 'pkcs8Explicit']) {
            final der = fromHex(v[form]!);
            expect(() => k.privateKeyFromDer(der),
                throwsEncoding('der', der.length, 'not a valid encoding'),
                reason: form);
          }
        });
      }
    }
  });

  group('Key encoding known answers: RFC 8410', () {
    // https://www.rfc-editor.org/rfc/rfc8410#section-10.1
    const publicPem = '-----BEGIN PUBLIC KEY-----\n'
        'MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n'
        '-----END PUBLIC KEY-----\n';
    // https://www.rfc-editor.org/rfc/rfc8410#section-10.3
    const privatePem = '-----BEGIN PRIVATE KEY-----\n'
        'MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n'
        '-----END PRIVATE KEY-----\n';
    // The same key in version 2, with an attribute and the public key
    const bothPem = '-----BEGIN PRIVATE KEY-----\n'
        'MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n'
        'oB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrB\n'
        'Z9w7lshQhqowtrbLDFw4rXAxZuE=\n'
        '-----END PRIVATE KEY-----\n';
    const private =
        'd4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842';
    const public =
        '19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1';
    const ed = Ed25519();

    test('Ed25519 public key', () {
      expect(toHex(ed.publicKeyFromPem(publicPem)), public);
      expect(ed.publicKeyToPem(fromHex(public)), publicPem);
    });

    test('Ed25519 private key', () {
      expect(toHex(ed.privateKeyFromPem(privatePem)), private);
      expect(ed.privateKeyToPem(fromHex(private)), privatePem);
      expect(toHex(ed.publicKey(fromHex(private))), public);
    });

    test('Ed25519 private key of version 2, with its public key', () {
      expect(toHex(ed.privateKeyFromPem(bothPem)), private);
      expect(toHex(ed.privateKeyFromDer(fromPem(bothPem).bytes)), private);
    });
  });

  group('Key encoding known answers: Wycheproof', () {
    final curves = <String, (ECDH, ECDSA, List<Map<String, String>>)>{
      'P-256': (
        const ECDH.p256(),
        const ECDSA.p256(),
        keyP256WycheproofVectors
      ),
      'P-384': (
        const ECDH.p384(),
        const ECDSA.p384(),
        keyP384WycheproofVectors
      ),
      'P-521': (
        const ECDH.p521(),
        const ECDSA.p521(),
        keyP521WycheproofVectors
      ),
    };
    curves.forEach((name, entry) {
      final (ecdh, ecdsa, vectors) = entry;
      test('$name public keys as SubjectPublicKeyInfo', () {
        int read = 0, refused = 0;
        for (final v in vectors) {
          final reason = '$name tcId ${v['tcId']}: ${v['comment']}';
          final der = fromHex(v['public']!);
          final flags = v['flags']!.split(' ');
          // strict DER with a named curve, and a point in either form
          final ok = v['result'] == 'valid' ||
              flags.every((f) => f.startsWith('Compressed'));
          if (ok) {
            final pk = ecdh.publicKeyFromDer(der);
            expect(pk.length, ecdh.publicKeySize, reason: reason);
            expect(ecdsa.publicKeyFromDer(der), pk, reason: reason);
            expect(ecdh.sharedSecret(fromHex(v['private']!), pk).hex(),
                v['shared'],
                reason: reason);
            read++;
          } else {
            expect(() => ecdh.publicKeyFromDer(der), throwsArgumentError,
                reason: reason);
            expect(() => ecdsa.publicKeyFromDer(der), throwsArgumentError,
                reason: reason);
            refused++;
          }
        }
        expect(read, 7);
        expect(refused, vectors.length - 7);
      });
    });

    test('X25519 keys as SubjectPublicKeyInfo and PKCS #8', () {
      const x = X25519();
      int read = 0, zero = 0, refused = 0;
      for (final v in keyX25519WycheproofVectors) {
        final reason = 'tcId ${v['tcId']}: ${v['comment']}';
        final public = fromHex(v['public']!);
        final private = fromHex(v['private']!);
        if (v['result'] == 'invalid') {
          expect(() {
            x.publicKeyFromDer(public);
            x.privateKeyFromDer(private);
          }, throwsArgumentError, reason: reason);
          refused++;
          continue;
        }
        final pk = x.publicKeyFromDer(public);
        final sk = x.privateKeyFromDer(private);
        expect(x.publicKeyToDer(pk), public, reason: reason);
        expect(x.privateKeyToDer(sk), private, reason: reason);
        if (v['flags']!.contains('ZeroSharedSecret')) {
          expect(() => x.sharedSecret(sk, pk), throwsArgumentError,
              reason: reason);
          zero++;
        } else {
          expect(x.sharedSecret(sk, pk).hex(), v['shared'], reason: reason);
          read++;
        }
      }
      expect(read, 40);
      expect(zero, 31);
      expect(refused, 19);
    });

    test('Ed25519 public keys as SubjectPublicKeyInfo and PEM', () {
      const ed = Ed25519();
      int read = 0, refused = 0;
      for (final v in keyEd25519WycheproofVectors) {
        final public = fromHex(v['public']!);
        final der = fromHex(v['der']!);
        if (v['flags']!.contains('SmallOrderPublicKey')) {
          // refused, as verify refuses it
          expect(
            () => ed.publicKeyFromDer(der),
            throwsA(isA<ArgumentError>()
                .having((e) => e.name, 'name', 'der')
                .having((e) => e.message, 'message', 'a point of small order')),
          );
          expect(() => ed.publicKeyFromPem(v['pem']!), throwsArgumentError);
          expect(() => ed.publicKeyToDer(public), throwsArgumentError);
          refused++;
          continue;
        }
        expect(ed.publicKeyFromDer(der), public);
        expect(ed.publicKeyFromPem(v['pem']!), public);
        expect(ed.publicKeyToDer(public), der);
        expect(ed.publicKeyToPem(public).trim(), v['pem']!.trim());
        read++;
      }
      expect(read + refused, keyEd25519WycheproofVectors.length);
      expect(refused, greaterThan(0));
    });
  });

  group('Key encoding round trip', () {
    for (final k in allKeys) {
      test(k.name, () {
        // a key pair of a large curve takes a tenth of a second on the web
        for (int i = 0; i < (ec.onWeb ? 2 : 8); ++i) {
          final pair = k.keygen();
          final sk = pair.privateKey, pk = pair.publicKey;
          expect(k.publicKeyFromDer(k.publicKeyToDer(pk)), pk);
          expect(k.publicKeyFromPem(k.publicKeyToPem(pk)), pk);
          expect(k.privateKeyFromDer(k.privateKeyToDer(sk)), sk);
          expect(k.privateKeyFromPem(k.privateKeyToPem(sk)), sk);
          if (k.ec) {
            expect(k.privateKeyFromDer(k.sec1ToDer!(sk)), sk);
            expect(k.privateKeyFromPem(k.sec1ToPem!(sk)), sk);
          }
        }
      });
    }

    test('PEM text', () {
      for (final k in allKeys) {
        final pair = k.keygen();
        final public = k.publicKeyToPem(pair.publicKey);
        final private = k.privateKeyToPem(pair.privateKey);
        expect(public, startsWith('-----BEGIN PUBLIC KEY-----\nM'));
        expect(public, endsWith('\n-----END PUBLIC KEY-----\n'));
        expect(private, startsWith('-----BEGIN PRIVATE KEY-----\nM'));
        expect(private, endsWith('\n-----END PRIVATE KEY-----\n'));
        if (k.ec) {
          final sec1 = k.sec1ToPem!(pair.privateKey);
          expect(sec1, startsWith('-----BEGIN EC PRIVATE KEY-----\nM'));
          expect(sec1, endsWith('\n-----END EC PRIVATE KEY-----\n'));
        }
        for (final change in <String Function(String)>[
          (s) => s.replaceAll('\n', '\r\n'),
          (s) => ' \t\r\n$s\n\n ',
          (s) => s.trim(),
          (s) => s.replaceAll('\n', ''),
        ]) {
          expect(k.publicKeyFromPem(change(public)), pair.publicKey);
          expect(k.privateKeyFromPem(change(private)), pair.privateKey);
        }
      }
    });

    test('an Ed25519 key of 64 bytes is written as its seed', () {
      const ed = Ed25519();
      final pair = ed.keygen();
      final long = [...pair.privateKey, ...pair.publicKey];
      expect(ed.privateKeyToDer(long), ed.privateKeyToDer(pair.privateKey));
      expect(ed.privateKeyToPem(long), ed.privateKeyToPem(pair.privateKey));
      long[40] ^= 1;
      expect(
        () => ed.privateKeyToDer(long),
        throwsA(isA<ArgumentError>()
            .having((e) => e.name, 'name', 'privateKey')
            .having((e) => e.message, 'message',
                'its last 32 bytes are not the public key of its seed')),
      );
      expect(() => ed.privateKeyToPem(long), throwsArgumentError);
    });

    test('a list that is not bytes is read as its low 8 bits', () {
      for (final k in allKeys) {
        final pair = k.keygen();
        final spki = k.publicKeyToDer(pair.publicKey);
        final pkcs8 = k.privateKeyToDer(pair.privateKey);
        final wide = [for (final b in pkcs8) b + 0x300];
        expect(k.privateKeyFromDer(wide), pair.privateKey);
        expect(wide[0], 0x330);
        expect(k.publicKeyFromDer([for (final b in spki) b - 0x100]),
            pair.publicKey);
        expect(k.publicKeyToDer([for (final b in pair.publicKey) b + 0x100]),
            spki);
        expect(k.privateKeyToDer([for (final b in pair.privateKey) b - 0x100]),
            pkcs8);
      }
    });

    test('the encoding given is left as it was', () {
      for (final k in allKeys) {
        final pair = k.keygen();
        final pkcs8 = k.privateKeyToDer(pair.privateKey);
        final copy = Uint8List.fromList(pkcs8);
        k.privateKeyFromDer(pkcs8);
        expect(pkcs8, copy);
        final sk = Uint8List.fromList(pair.privateKey);
        k.privateKeyToDer(sk);
        k.privateKeyToPem(sk);
        expect(sk, pair.privateKey);
      }
    });
  });

  group('Key encoding: the public key in a private key', () {
    test('Ed25519 and X25519, version 2', () {
      final cases = <(Keys, List<int>)>[
        (Keys.ed25519(const Ed25519()), ed25519Algorithm),
        (Keys.x25519(const X25519()), x25519Algorithm),
      ];
      for (final (k, algorithm) in cases) {
        final pair = k.keygen();
        final key = tlv(0x04, pair.privateKey);
        final public = tlv(0x81, [0, ...pair.publicKey]);
        final attributes = tlv(0xA0, tlv(0x30, [0x06, 0x01, 0x2A, 0x31, 0x00]));
        for (final der in [
          pkcs8Of(1, algorithm, key),
          pkcs8Of(1, algorithm, key, public),
          pkcs8Of(1, algorithm, key, [...attributes, ...public]),
          pkcs8Of(0, algorithm, key, attributes),
        ]) {
          expect(k.privateKeyFromDer(der), pair.privateKey);
          expect(
              k.privateKeyFromPem(pemOf('PRIVATE KEY', der)), pair.privateKey);
        }
        // the public key of another private key
        final other = tlv(0x81, [0, ...k.keygen().publicKey]);
        final swapped = pkcs8Of(1, algorithm, key, other);
        expect(
          () => k.privateKeyFromDer(swapped),
          throwsEncoding('der', swapped.length,
              'its public key is not the one of its private key'),
        );
        expect(
          () => k.privateKeyFromPem(pemOf('PRIVATE KEY', swapped)),
          throwsEncoding('pem', swapped.length,
              'its public key is not the one of its private key'),
        );
        // not in version 1, not of another length, and not with unused bits
        for (final der in [
          pkcs8Of(0, algorithm, key, public),
          pkcs8Of(2, algorithm, key),
          pkcs8Of(1, algorithm, key, tlv(0x81, [0, ...pair.publicKey, 0])),
          pkcs8Of(1, algorithm, key, tlv(0x81, pair.publicKey)),
          pkcs8Of(1, algorithm, key, tlv(0x81, [])),
          pkcs8Of(1, algorithm, key, [...public, ...attributes]),
          pkcs8Of(1, algorithm, tlv(0x04, pair.privateKey.sublist(1))),
          pkcs8Of(1, algorithm, pair.privateKey),
          pkcs8Of(1, algorithm, [...key, 0x05, 0x00]),
        ]) {
          expect(() => k.privateKeyFromDer(der),
              throwsEncoding('der', der.length, 'not a valid encoding'),
              reason: toHex(der.sublist(0, 4)));
        }
      }
    });

    test('ECDH and ECDSA', () {
      for (final name in ecNames) {
        final v = vectorOf(name);
        final other = keyEncodingVectors.lastWhere((o) => o['name'] == name);
        for (final k in keysOf[name]!) {
          // the point of another key: in SEC 1 and in PKCS #8
          final point = v['public']!, wrong = other['public']!;
          expect(point, isNot(wrong));
          for (final form in ['sec1', 'pkcs8']) {
            final der = fromHex(v[form]!.replaceFirst(point, wrong));
            expect(
              () => k.privateKeyFromDer(der),
              throwsEncoding('der', der.length,
                  'its public key is not the one of its private key'),
              reason: form,
            );
          }
          // a point that is not on the curve
          final last = point.length - 2;
          final off = point.replaceRange(
              last, null, point.substring(last) == '00' ? '01' : '00');
          final der = fromHex(v['pkcs8']!.replaceFirst(point, off));
          expect(
            () => k.privateKeyFromDer(der),
            throwsA(isA<ArgumentError>()
                .having((e) => e.name, 'name', 'der')
                .having(
                    (e) => e.message, 'message', 'not a point on the curve')),
          );
          // the public key of version 2, beside the one inside
          final inner = fromHex(v['pkcs8']!);
          final body = inner.sublist(inner[1] < 0x80 ? 2 : 2 + (inner[1] & 15));
          body[2] = 1;
          List<int> outer(String p) =>
              tlv(0x30, [...body, ...tlv(0x81, fromHex('00$p'))]);
          expect(toHex(k.privateKeyFromDer(outer(point))), v['private']);
          expect(
            () => k.privateKeyFromDer(outer(wrong)),
            throwsEncoding('der', outer(wrong).length,
                'its public key is not the one of its private key'),
          );
        }
      }
    });
  });

  group('Key encoding rejection', () {
    test('a key of another algorithm or curve', () {
      for (final k in allKeys) {
        final own = keysOf.entries.firstWhere((e) => e.value.contains(k)).key;
        for (final v in keyEncodingVectors) {
          if (v['name'] == own) continue;
          final spki = fromHex(v['spki']!), pkcs8 = fromHex(v['pkcs8']!);
          final message = 'not a key of $own';
          expect(() => k.publicKeyFromDer(spki),
              throwsEncoding('der', spki.length, message));
          expect(() => k.publicKeyFromPem(v['spkiPem']!),
              throwsEncoding('pem', spki.length, message));
          expect(() => k.privateKeyFromDer(pkcs8),
              throwsEncoding('der', pkcs8.length, message));
          expect(() => k.privateKeyFromPem(v['pkcs8Pem']!),
              throwsEncoding('pem', pkcs8.length, message));
          final sec1 = v['sec1'];
          if (k.ec && sec1 != null) {
            // the scalar of another curve has another length, and where it
            // has not, as on P-256 and secp256k1, the name is another
            final der = fromHex(sec1);
            final sameSize = v['private']!.length == 2 * k.privateKeySize;
            expect(
                () => k.privateKeyFromDer(der),
                throwsEncoding('der', der.length,
                    sameSize ? message : 'not a valid encoding'));
          }
        }
      }
    });

    test('the ECPrivateKey of a curve of the same size', () {
      // SEC 1 of P-256 with the name of P-384
      const ecdh = ECDH.p256();
      final v = vectorOf('P-256');
      final der = fromHex(v['sec1NoPublic']!
          .replaceFirst('a00a06082a8648ce3d030107', 'a00706052b81040022'));
      der[1] -= 3;
      expect(() => ecdh.privateKeyFromDer(der),
          throwsEncoding('der', der.length, 'not a key of P-256'));
      // and with no name at all, which the object gives
      final bare = fromHex(
          v['sec1NoPublic']!.replaceFirst('a00a06082a8648ce3d030107', ''));
      bare[1] -= 12;
      expect(toHex(ecdh.privateKeyFromDer(bare)), v['private']);
    });

    test('an ECPrivateKey of another version', () {
      for (final name in ecNames) {
        final v = vectorOf(name);
        for (final k in keysOf[name]!) {
          for (final form in ['sec1NoPublic', 'sec1']) {
            final der = fromHex(v[form]!);
            // SEQUENCE, then INTEGER 1
            final at = der.indexOf(2) + 2;
            expect(der.sublist(at - 2, at + 1), [2, 1, 1]);
            for (final version in [0, 2]) {
              final changed = Uint8List.fromList(der)..[at] = version;
              expect(() => k.privateKeyFromDer(changed),
                  throwsEncoding('der', der.length, 'not a valid encoding'),
                  reason: '$name $form version $version');
            }
          }
        }
      }
    });

    test('a PEM block of another kind', () {
      for (final k in allKeys) {
        final pair = k.keygen();
        final public = k.publicKeyToPem(pair.publicKey);
        final private = k.privateKeyToPem(pair.privateKey);
        expect(() => k.publicKeyFromPem(private),
            throwsEncoding('pem', private.length, 'not a public key'));
        expect(() => k.privateKeyFromPem(public),
            throwsEncoding('pem', public.length, 'not a private key'));
        for (final label in [
          'ENCRYPTED PRIVATE KEY',
          'RSA PRIVATE KEY',
          if (!k.ec) 'EC PRIVATE KEY',
          'private key',
        ]) {
          final text = private.replaceAll('PRIVATE KEY', label);
          expect(() => k.privateKeyFromPem(text),
              throwsEncoding('pem', text.length, 'not a private key'),
              reason: label);
        }
        final text = public.replaceAll('PUBLIC KEY', 'CERTIFICATE');
        expect(() => k.publicKeyFromPem(text),
            throwsEncoding('pem', text.length, 'not a public key'));
        if (k.ec) {
          // each form under the label of the other
          final sec1 = k.sec1ToPem!(pair.privateKey);
          expect(
              () => k.privateKeyFromPem(
                  sec1.replaceAll('EC PRIVATE KEY', 'PRIVATE KEY')),
              throwsArgumentError);
          expect(
              () => k.privateKeyFromPem(
                  private.replaceAll('PRIVATE KEY', 'EC PRIVATE KEY')),
              throwsArgumentError);
        }
        for (final bad in ['', 'MIIB', '$public$public', 'key:\n$public']) {
          expect(() => k.publicKeyFromPem(bad),
              throwsEncoding('pem', bad.length, 'not a valid PEM text'));
          expect(() => k.privateKeyFromPem(bad),
              throwsEncoding('pem', bad.length, 'not a valid PEM text'));
        }
      }
    });

    test('an encoding cut short, or with a byte after it', () {
      for (final k in allKeys) {
        final pair = k.keygen();
        final forms = <(Uint8List Function(List<int>), Uint8List)>[
          (k.publicKeyFromDer, k.publicKeyToDer(pair.publicKey)),
          (k.privateKeyFromDer, k.privateKeyToDer(pair.privateKey)),
          if (k.ec) (k.privateKeyFromDer, k.sec1ToDer!(pair.privateKey)),
        ];
        for (final (read, der) in forms) {
          for (int n = 0; n < der.length; ++n) {
            expect(() => read(der.sublist(0, n)), throwsArgumentError,
                reason: '${k.name}: $n of ${der.length}');
          }
          expect(() => read([...der, 0]),
              throwsEncoding('der', der.length + 1, 'not a valid encoding'));
        }
      }
    });

    test('any one byte changed gives the key, another key or ArgumentError',
        () {
      for (final k in allKeys) {
        final pair = k.keygen();
        final forms = <(Uint8List Function(List<int>), Uint8List)>[
          (k.publicKeyFromDer, k.publicKeyToDer(pair.publicKey)),
          (k.privateKeyFromDer, k.privateKeyToDer(pair.privateKey)),
          if (k.ec) (k.privateKeyFromDer, k.sec1ToDer!(pair.privateKey)),
        ];
        for (final (read, der) in forms) {
          // each byte of the first 48, which hold the structure, and every
          // fifth of the key after them: every 25th on the web, where each
          // changed key costs a slow multiplication on its curve
          int refused = 0;
          final step = ec.onWeb ? 25 : 5;
          for (int i = 0; i < der.length; i += i < 48 ? 1 : step) {
            final changed = Uint8List.fromList(der)..[i] ^= i.isEven ? 1 : 0x80;
            try {
              read(changed);
            } on ArgumentError catch (e) {
              // the name and a length, never the bytes
              expect(e.name, 'der');
              final value = e.invalidValue;
              expect(value == null || value is int, isTrue);
              refused++;
            }
          }
          // at least every byte before the key
          expect(refused, greaterThanOrEqualTo(12), reason: k.name);
        }
      }
    });

    test('a scalar of 0, of n or of another length', () {
      final orders = {for (final c in ec.curves) c.name: toHex(c.n)};
      orders.forEach((name, n) {
        final v = vectorOf(name);
        final private = v['private']!;
        for (final k in keysOf[name]!) {
          for (final scalar in ['00' * (n.length ~/ 2), n]) {
            final der =
                fromHex(v['sec1NoPublic']!.replaceFirst(private, scalar));
            expect(() => k.privateKeyFromDer(der),
                throwsEncoding('der', der.length, 'not a valid encoding'));
            expect(
                () => k.privateKeyToDer(fromHex(scalar)), throwsArgumentError);
            expect(() => k.sec1ToPem!(fromHex(scalar)), throwsArgumentError);
          }
          // n - 1 is the last
          final last = n.substring(0, n.length - 2) +
              (int.parse(n.substring(n.length - 2), radix: 16) - 1)
                  .toRadixString(16)
                  .padLeft(2, '0');
          final der = fromHex(v['sec1NoPublic']!.replaceFirst(private, last));
          expect(toHex(k.privateKeyFromDer(der)), last);
          expect(toHex(k.privateKeyFromDer(k.privateKeyToDer(fromHex(last)))),
              last);
          // without its leading zero byte
          final short = tlv(0x30, [
            0x02, 0x01, 0x01, //
            ...tlv(0x04, fromHex(last).sublist(1)),
          ]);
          expect(() => k.privateKeyFromDer(short),
              throwsEncoding('der', short.length, 'not a valid encoding'));
          expect(
            () => k.privateKeyToDer(fromHex(last).sublist(1)),
            throwsA(isA<ArgumentError>()
                .having((e) => e.name, 'name', 'privateKey')),
          );
        }
      });
    });

    test('a point that is not on the curve, or not a point', () {
      for (final name in ecNames) {
        final v = vectorOf(name);
        final point = v['public']!;
        for (final k in keysOf[name]!) {
          final last = point.length - 2;
          final off = point.replaceRange(
              last, null, point.substring(last) == '00' ? '01' : '00');
          final der = fromHex(v['spki']!.replaceFirst(point, off));
          expect(
            () => k.publicKeyFromDer(der),
            throwsA(isA<ArgumentError>()
                .having((e) => e.name, 'name', 'der')
                .having(
                    (e) => e.message, 'message', 'not a point on the curve')),
          );
          expect(
            () => k.publicKeyToDer(fromHex(off)),
            throwsA(isA<ArgumentError>()
                .having((e) => e.name, 'name', 'publicKey')
                .having(
                    (e) => e.message, 'message', 'not a point on the curve')),
          );
          expect(() => k.publicKeyToPem(fromHex(off)), throwsArgumentError);
          // another first byte, another length, and unused bits
          final spki = fromHex(v['spki']!);
          final at = spki.length - fromHex(point).length;
          expect(
            () => k.publicKeyFromDer(Uint8List.fromList(spki)..[at] = 5),
            throwsA(isA<ArgumentError>().having((e) => e.name, 'name', 'der')),
          );
          expect(
            () => k.publicKeyFromDer(Uint8List.fromList(spki)..[at - 1] = 1),
            throwsEncoding('der', spki.length, 'not a valid encoding'),
          );
          final cut = tlv(0x30, [
            ...spki.sublist(spki[1] < 0x80 ? 2 : 2 + (spki[1] & 15), at - 3),
            ...tlv(0x03, [0, ...fromHex(point).sublist(0, 40)]),
          ]);
          expect(() => k.publicKeyFromDer(cut),
              throwsEncoding('der', cut.length, 'not a valid encoding'));
          expect(
            () => k.publicKeyToDer(fromHex(point).sublist(0, 40)),
            throwsA(isA<ArgumentError>()
                .having((e) => e.name, 'name', 'publicKey')),
          );
        }
      }
    });

    test('Ed25519 and X25519 keys of another length', () {
      for (final name in ['Ed25519', 'X25519']) {
        final v = vectorOf(name);
        for (final k in keysOf[name]!) {
          final spki = fromHex(v['spki']!);
          final long = [...spki, 0]
            ..[1] += 1
            ..[10] += 1;
          expect(() => k.publicKeyFromDer(long),
              throwsEncoding('der', long.length, 'not a valid encoding'));
          final unused = Uint8List.fromList(spki)..[11] = 1;
          expect(() => k.publicKeyFromDer(unused),
              throwsEncoding('der', unused.length, 'not a valid encoding'));
          // parameters, which RFC 8410 leaves out
          final nul = [
            0x30, spki[1] + 2, 0x30, 0x07, ...spki.sublist(4, 9), //
            0x05, 0x00, ...spki.sublist(9),
          ];
          expect(() => k.publicKeyFromDer(nul),
              throwsEncoding('der', nul.length, 'not a valid encoding'));
          for (final n in [0, 31, 33, 64]) {
            expect(
              () => k.publicKeyToDer(Uint8List(n)),
              throwsA(isA<ArgumentError>()
                  .having((e) => e.name, 'name', 'publicKey')
                  .having((e) => e.invalidValue, 'value', n)),
            );
            expect(() => k.publicKeyToPem(Uint8List(n)), throwsArgumentError);
            if (n == 64 && name == 'Ed25519') continue;
            expect(
              () => k.privateKeyToDer(Uint8List(n)),
              throwsA(isA<ArgumentError>()
                  .having((e) => e.name, 'name', 'privateKey')
                  .having((e) => e.invalidValue, 'value', n)),
            );
            expect(() => k.privateKeyToPem(Uint8List(n)), throwsArgumentError);
          }
        }
      }
    });

    test('an Ed25519 public key that verify refuses', () {
      const ed = Ed25519();
      final spki = fromHex(vectorOf('Ed25519')['spki']!);
      Uint8List with32(List<int> key) =>
          Uint8List.fromList([...spki.sublist(0, 12), ...key]);
      // y = 1, the neutral point; y = p, not canonical; and a y off the curve
      final neutral = Uint8List(32)..[0] = 1;
      final p = Uint8List(32)
        ..fillRange(0, 32, 0xff)
        ..[0] = 0xed
        ..[31] = 0x7f;
      final off = Uint8List(32)..[0] = 2;
      final cases = <(Uint8List, String)>[
        (neutral, 'a point of small order'),
        (p, 'not the canonical encoding of a point'),
        (off, 'not a point on the curve'),
      ];
      for (final (key, message) in cases) {
        for (final (name, call) in <(String, void Function())>[
          ('der', () => ed.publicKeyFromDer(with32(key))),
          ('pem', () => ed.publicKeyFromPem(pemOf('PUBLIC KEY', with32(key)))),
          ('publicKey', () => ed.publicKeyToDer(key)),
          ('publicKey', () => ed.publicKeyToPem(key)),
          ('publicKey', () => ed.verify(key, const [], Uint8List(64))),
        ]) {
          expect(
            call,
            throwsA(isA<ArgumentError>()
                .having((e) => e.name, 'name', name)
                .having((e) => e.message, 'message', message)),
            reason: '$name: $message',
          );
        }
      }
    });
  });
}
