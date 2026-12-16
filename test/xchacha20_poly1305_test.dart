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
import 'fixtures/xchacha20_vectors.dart';
import 'utils.dart';

List<int> seq(int n, int mul, int add) =>
    List.generate(n, (i) => (i * mul + add) & 0xFF);

/// [n] as 8 bytes, least significant first
List<int> le64(int n) => [for (int i = 0; i < 64; i += 8) (n >>> i) & 0xFF];

/// The zeros that pad [n] bytes to a multiple of 16
List<int> pad16(int n) => List.filled((16 - n % 16) % 16, 0);

const cases = [(0, 0), (1, 12), (63, 17), (64, 0), (65, 12), (200, 17)];

void main() {
  final key = fromHex(
    '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
  );

  expectAEADContract(
    name: 'XChaCha20/Poly1305',
    nonceSize: 24,
    tagSize: 16,
    create: () => XChaCha20Poly1305(key),
    dispose: (aead) => (aead as XChaCha20Poly1305).dispose(),
  );

  expectAEADStreamContract(
    name: 'XChaCha20/Poly1305',
    nonceSize: 24,
    maxLength: 274877906880,
    create: () => XChaCha20Poly1305(key),
    encryptor: (aead) => (aead as XChaCha20Poly1305).encryptor,
    unverifiedDecryptor: (aead) =>
        (aead as XChaCha20Poly1305).unverifiedDecryptor,
    dispose: (aead) => (aead as XChaCha20Poly1305).dispose(),
  );

  expectAEADChunkedContract(
    name: 'XChaCha20-Poly1305',
    streamName: 'XChaCha20-Poly1305',
    key: key,
    create: () => XChaCha20Poly1305(key),
    chunkCipher: XChaCha20Poly1305.new,
    nonceSize: 24,
    dispose: (aead) => (aead as XChaCha20Poly1305).dispose(),
  );

  group('XChaCha20-Poly1305 known answers', () {
    // https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03
    group('draft-irtf-cfrg-xchacha-03 A.3.1', () {
      final nonce = fromHex(
        '404142434445464748494a4b4c4d4e4f5051525354555657',
      );
      final aad = fromHex('50515253c0c1c2c3c4c5c6c7');
      final plain = fromHex(
        '4c616469657320616e642047656e746c656d656e206f662074686520636c6173'
        '73206f66202739393a204966204920636f756c64206f6666657220796f75206f'
        '6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73'
        '637265656e20776f756c642062652069742e',
      );
      final cipherText = fromHex(
        'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb'
        '731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452'
        '2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9'
        '21f9664c97637da9768812f615c68b13b52e',
      );
      final tag = fromHex('c0875924c1c7987947deafd8780acf49');

      test('encrypt and decrypt', () {
        final aead = XChaCha20Poly1305(key);
        final sealed = aead.encrypt(plain, nonce: nonce, aad: aad);
        expect(sealed, equals([...cipherText, ...tag]));
        expect(aead.decrypt(sealed, nonce: nonce, aad: aad), equals(plain));
        expect(aead.open([...nonce, ...sealed], aad: aad), equals(plain));
      });

      test('detached', () {
        final aead = XChaCha20Poly1305(key);
        final res = aead.encryptDetached(plain, nonce: nonce, aad: aad);
        expect(res.cipherText, equals(cipherText));
        expect(res.tag, equals(tag));
        expect(aead.decrypt(cipherText, nonce: nonce, aad: aad, tag: tag),
            equals(plain));
      });

      test('streams', () async {
        final aead = XChaCha20Poly1305(key);
        expect(
            await joined(aead.encryptor(nonce: nonce, aad: aad),
                chunked(plain, [7, 64, 3])),
            equals([...cipherText, ...tag]));
        expect(
            await joined(aead.unverifiedDecryptor(nonce: nonce, aad: aad),
                chunked([...cipherText, ...tag], [100, 3])),
            equals(plain));
      });
    });

    // https://github.com/golang/crypto/blob/master/chacha20poly1305/chacha20poly1305_vectors_test.go
    test('golang-crypto test vectors', () {
      for (final item in xchacha20Vectors) {
        final plain = fromHex(item['plain']!);
        final aad = fromHex(item['aad']!);
        final aead = XChaCha20Poly1305(fromHex(item['key']!));
        final nonce = fromHex(item['nonce']!);
        final out = item['out']!;
        expect(toHex(aead.encrypt(plain, nonce: nonce, aad: aad)), equals(out));
        expect(
            aead.decrypt(fromHex(out), nonce: nonce, aad: aad), equals(plain));
      }
    });

    // See fixtures/chacha20_family_vectors.dart for the sources.
    group('libsodium and Go', () {
      final nonce = List.generate(24, (i) => 0x40 + i);
      for (final (m, a) in cases) {
        test('$m bytes, $a of aad', () async {
          final message = seq(m, 7, 3);
          final aad = a == 0 ? null : seq(a, 13, 5);
          final expected = fromHex(chacha20FamilyVectors['aead_x_${m}_$a']!);
          final aead = XChaCha20Poly1305(key);
          expect(
              aead.encrypt(message, nonce: nonce, aad: aad), equals(expected));
          expect(
              aead.decrypt(expected, nonce: nonce, aad: aad), equals(message));
          expect(aead.open([...nonce, ...expected], aad: aad), equals(message));
          expect(
              await joined(aead.encryptor(nonce: nonce, aad: aad),
                  chunked(message, [33])),
              equals(expected));
          expect(
              await joined(aead.unverifiedDecryptor(nonce: nonce, aad: aad),
                  chunked(expected, [33])),
              equals(message));
        });
      }
    });
  });

  group('XChaCha20-Poly1305 construction', () {
    // Block 0 of XChaCha20 under the nonce makes the Poly1305 key, and the
    // message starts at block 1. The additional data and the ciphertext
    // are padded to 16 bytes, and both lengths end what the tag covers.
    test('the one-time key, the keystream and the padded layout', () {
      final xchacha = XChaCha20(key);
      final aead = XChaCha20Poly1305(key);
      for (final (m, a) in cases) {
        final nonce = randomBytes(24);
        final message = randomBytes(m);
        final aad = randomBytes(a);
        final otk = xchacha.encrypt(Uint8List(32), nonce: nonce);
        final cipherText = xchacha.encrypt(message, nonce: nonce, counter: 1);
        final covered = [
          ...aad,
          ...pad16(a),
          ...cipherText,
          ...pad16(m),
          ...le64(a),
          ...le64(m),
        ];
        final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
        expect(sealed.sublist(0, m), equals(cipherText), reason: '$m, $a');
        expect(sealed.sublist(m), equals(poly1305auth(covered, otk).bytes),
            reason: '$m, $a');
      }
    });
  });

  group('XChaCha20-Poly1305 keys', () {
    test('a key of the wrong length', () {
      for (int i = 0; i < 70; ++i) {
        if (i == 32) continue;
        expect(
            () => XChaCha20Poly1305(Uint8List(i)),
            throwsWith<ArgumentError>(
                'Invalid argument (key): length must be 32 bytes: $i'),
            reason: 'length $i');
      }
    });

    test('input types agree: key', () {
      final nonce = randomBytes(24);
      final message = randomBytes(50);
      final expected = XChaCha20Poly1305(key).encrypt(message, nonce: nonce);
      inputTypes(key).forEach((type, value) {
        expect(XChaCha20Poly1305(value).encrypt(message, nonce: nonce),
            equals(expected),
            reason: 'key as $type');
      });
    });

    test('keeps its own copy of the key', () {
      final k = Uint8List.fromList(key);
      final aead = XChaCha20Poly1305(k);
      final nonce = randomBytes(24);
      final expected = aead.encrypt([1, 2, 3], nonce: nonce);
      k[0] ^= 0xFF;
      expect(aead.encrypt([1, 2, 3], nonce: nonce), equals(expected));
      final before = Uint8List.fromList(k);
      aead.dispose();
      expect(k, equals(before), reason: 'dispose zeroes its own copy only');
    });
  });
}
