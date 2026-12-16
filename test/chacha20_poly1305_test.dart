// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show poly1305auth;
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'aead_chunked_contract.dart';
import 'aead_contract.dart';
import 'fixtures/chacha20_family_vectors.dart';
import 'utils.dart';

List<int> seq(int n, int mul, int add) =>
    List.generate(n, (i) => (i * mul + add) & 0xFF);

/// [n] as 8 bytes, least significant first
List<int> le64(int n) => [for (int i = 0; i < 64; i += 8) (n >>> i) & 0xFF];

/// The zeros that pad [n] bytes to a multiple of 16
List<int> pad16(int n) => List.filled((16 - n % 16) % 16, 0);

const cases = [(0, 0), (1, 12), (63, 17), (64, 0), (65, 12), (200, 17)];

const sunscreen = "Ladies and Gentlemen of the class of '99: "
    "If I could offer you only one tip for the future, "
    "sunscreen would be it.";

void main() {
  final key = fromHex(
    "808182838485868788898a8b8c8d8e8f"
    "909192939495969798999a9b9c9d9e9f",
  );

  expectAEADContract(
    name: 'ChaCha20/Poly1305',
    nonceSize: 12,
    tagSize: 16,
    create: () => ChaCha20Poly1305(key),
    dispose: (aead) => (aead as ChaCha20Poly1305).dispose(),
  );

  expectAEADStreamContract(
    name: 'ChaCha20/Poly1305',
    nonceSize: 12,
    maxLength: 274877906880,
    create: () => ChaCha20Poly1305(key),
    encryptor: (aead) => (aead as ChaCha20Poly1305).encryptor,
    unverifiedDecryptor: (aead) =>
        (aead as ChaCha20Poly1305).unverifiedDecryptor,
    dispose: (aead) => (aead as ChaCha20Poly1305).dispose(),
  );

  expectAEADContract(
    name: 'ChaCha20/Poly1305/original',
    nonceSize: 8,
    tagSize: 16,
    create: () => ChaCha20Poly1305.original(key),
    dispose: (aead) => (aead as ChaCha20Poly1305).dispose(),
    canSeal: false,
  );

  expectAEADStreamContract(
    name: 'ChaCha20/Poly1305/original',
    nonceSize: 8,
    maxLength: -1,
    create: () => ChaCha20Poly1305.original(key),
    encryptor: (aead) => (aead as ChaCha20Poly1305).encryptor,
    unverifiedDecryptor: (aead) =>
        (aead as ChaCha20Poly1305).unverifiedDecryptor,
    dispose: (aead) => (aead as ChaCha20Poly1305).dispose(),
  );

  expectAEADChunkedContract(
    name: 'ChaCha20-Poly1305',
    streamName: 'ChaCha20-Poly1305',
    key: key,
    create: () => ChaCha20Poly1305(key),
    chunkCipher: ChaCha20Poly1305.new,
    nonceSize: 12,
    dispose: (aead) => (aead as ChaCha20Poly1305).dispose(),
  );

  test('ChaCha20Poly1305.original has no chunked stream', () {
    final aead = ChaCha20Poly1305.original(key);
    final refused = throwsWith<UnsupportedError>(
        'Unsupported operation: ChaCha20Poly1305.original has no sealer or '
        'opener: use ChaCha20Poly1305 or XChaCha20Poly1305');
    expect(() => aead.sealer(), refused);
    expect(() => aead.opener(aad: [1]), refused);
  });

  group('ChaCha20-Poly1305 known answers', () {
    // https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8.2
    group('RFC 8439 2.8.2', () {
      final nonce = fromHex("070000004041424344454647");
      final aad = fromHex("50515253c0c1c2c3c4c5c6c7");
      final cipherText = fromHex(
        "d31a8d34648e60db7b86afbc53ef7ec2"
        "a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b"
        "1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58"
        "fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b"
        "6116",
      );
      final tag = fromHex('1ae10b594f09e26a7e902ecbd0600691');
      final message = sunscreen.codeUnits;

      test('encrypt and decrypt', () {
        final aead = ChaCha20Poly1305(key);
        final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
        expect(sealed, equals([...cipherText, ...tag]));
        expect(aead.decrypt(sealed, nonce: nonce, aad: aad), equals(message));
        expect(aead.open([...nonce, ...sealed], aad: aad), equals(message));
      });

      test('detached', () {
        final aead = ChaCha20Poly1305(key);
        final res = aead.encryptDetached(message, nonce: nonce, aad: aad);
        expect(res.cipherText, equals(cipherText));
        expect(res.tag, equals(tag));
        expect(aead.decrypt(cipherText, nonce: nonce, aad: aad, tag: tag),
            equals(message));
      });

      test('streams', () async {
        final aead = ChaCha20Poly1305(key);
        expect(
            await joined(aead.encryptor(nonce: nonce, aad: aad),
                chunked(message, [7, 64, 3])),
            equals([...cipherText, ...tag]));
        expect(
            await joined(aead.unverifiedDecryptor(nonce: nonce, aad: aad),
                chunked([...cipherText, ...tag], [100, 3])),
            equals(message));
      });

      // libsodium crypto_aead_chacha20poly1305_ietf_encrypt (PyNaCl 1.6.2)
      test('without aad', () {
        final sealed = ChaCha20Poly1305(key).encrypt(message, nonce: nonce);
        expect(toHex(sealed.sublist(sealed.length - 16)),
            equals('6a23a4681fd59456aea1d29f82477216'));
      });
    });

    // https://github.com/jedisct1/libsodium/blob/master/test/default/aead_chacha20poly1305.c,
    // the first vector
    test('libsodium original form', () {
      final aead = ChaCha20Poly1305.original(fromHex(
          '4290bcb154173531f314af57f3be3b5006da371ece272afa1b5dbdd1100a1007'));
      final nonce = fromHex('cd7cf67be39c794a');
      final aad = fromHex('87e229d4500845a079c0');
      final message = fromHex('86d09974840bded2a5ca');
      final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
      expect(toHex(sealed),
          equals('e3e446f7ede9a19b62a4677dabf4e3d24b876bb284753896e1d6'));
      expect(aead.decrypt(sealed, nonce: nonce, aad: aad), equals(message));
    });

    // See fixtures/chacha20_family_vectors.dart for the sources.
    group('libsodium and Go', () {
      for (final (m, a) in cases) {
        final message = seq(m, 7, 3);
        final aad = a == 0 ? null : seq(a, 13, 5);
        for (final (form, nonceHex) in [
          ('ietf', '070000004041424344454647'),
          ('orig', '4041424344454647'),
        ]) {
          test('$form, $m bytes, $a of aad', () async {
            final nonce = fromHex(nonceHex);
            final expected =
                fromHex(chacha20FamilyVectors['aead_${form}_${m}_$a']!);
            final aead = form == 'ietf'
                ? ChaCha20Poly1305(key)
                : ChaCha20Poly1305.original(key);
            expect(aead.encrypt(message, nonce: nonce, aad: aad),
                equals(expected));
            expect(aead.decrypt(expected, nonce: nonce, aad: aad),
                equals(message));
            expect(
                await joined(aead.encryptor(nonce: nonce, aad: aad),
                    chunked(message, [33])),
                equals(expected));
            expect(
                await joined(aead.unverifiedDecryptor(nonce: nonce, aad: aad),
                    chunked(expected, [33])),
                equals(message));
            if (form == 'ietf') {
              expect(aead.open([...nonce, ...expected], aad: aad),
                  equals(message));
            }
          });
        }
      }
    });
  });

  group('ChaCha20-Poly1305 construction', () {
    // Block 0 of ChaCha20 under the nonce makes the Poly1305 key, and the
    // message starts at block 1. The IETF form pads the additional data
    // and the ciphertext to 16 bytes and ends with both lengths; the
    // original form follows each with its length, and pads nothing.
    for (final n in [12, 8]) {
      test('${n == 12 ? 'IETF' : 'original'} form', () {
        final chacha = ChaCha20(key);
        final aead =
            n == 12 ? ChaCha20Poly1305(key) : ChaCha20Poly1305.original(key);
        for (final (m, a) in cases) {
          final nonce = randomBytes(n);
          final message = randomBytes(m);
          final aad = randomBytes(a);
          final otk = chacha.encrypt(Uint8List(32), nonce: nonce);
          final cipherText = chacha.encrypt(message, nonce: nonce, counter: 1);
          final covered = n == 12
              ? [
                  ...aad,
                  ...pad16(a),
                  ...cipherText,
                  ...pad16(m),
                  ...le64(a),
                  ...le64(m),
                ]
              : [...aad, ...le64(a), ...cipherText, ...le64(m)];
          final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
          expect(sealed.sublist(0, m), equals(cipherText), reason: '$m, $a');
          expect(sealed.sublist(m), equals(poly1305auth(covered, otk).bytes),
              reason: '$m, $a');
        }
      });
    }
  });

  group('ChaCha20-Poly1305 keys', () {
    test('a key of the wrong length', () {
      for (int i = 0; i < 70; ++i) {
        if (i == 32) continue;
        for (final make in [ChaCha20Poly1305.new, ChaCha20Poly1305.original]) {
          expect(
              () => make(Uint8List(i)),
              throwsWith<ArgumentError>(
                  'Invalid argument (key): length must be 32 bytes: $i'),
              reason: 'length $i');
        }
      }
    });

    test('input types agree: key', () {
      final nonce = randomBytes(12);
      final message = randomBytes(50);
      final expected = ChaCha20Poly1305(key).encrypt(message, nonce: nonce);
      final original = ChaCha20Poly1305.original(key)
          .encrypt(message, nonce: nonce.sublist(4));
      inputTypes(key).forEach((type, value) {
        expect(ChaCha20Poly1305(value).encrypt(message, nonce: nonce),
            equals(expected),
            reason: 'key as $type');
        expect(
            ChaCha20Poly1305.original(value)
                .encrypt(message, nonce: nonce.sublist(4)),
            equals(original),
            reason: 'key as $type');
      });
    });

    test('keeps its own copy of the key', () {
      final k = Uint8List.fromList(key);
      final aead = ChaCha20Poly1305(k);
      final nonce = randomBytes(12);
      final expected = aead.encrypt([1, 2, 3], nonce: nonce);
      k[0] ^= 0xFF;
      expect(aead.encrypt([1, 2, 3], nonce: nonce), equals(expected));
      final before = Uint8List.fromList(k);
      aead.dispose();
      expect(k, equals(before), reason: 'dispose zeroes its own copy only');
    });
  });
}
