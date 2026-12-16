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
import 'fixtures/secretbox_vectors.dart';
import 'utils.dart';

void main() {
  final key = fromHex(
    '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
  );

  expectAEADContract(
    name: 'XSalsa20/Poly1305',
    nonceSize: 24,
    tagSize: 16,
    create: () => XSalsa20Poly1305(key),
    dispose: (aead) => (aead as XSalsa20Poly1305).dispose(),
    takesAAD: false,
    tagFirst: true,
  );

  expectAEADChunkedContract(
    name: 'XSalsa20-Poly1305',
    streamName: 'XSalsa20-Poly1305',
    key: key,
    create: () => XSalsa20Poly1305(key),
    chunkCipher: XSalsa20Poly1305.new,
    nonceSize: 24,
    dispose: (aead) => (aead as XSalsa20Poly1305).dispose(),
    takesAAD: false,
  );

  group('XSalsa20-Poly1305 known answers', () {
    // https://github.com/jedisct1/libsodium/blob/master/test/default/secretbox_easy.c
    // and its .exp file: the tag, then the ciphertext.
    group('libsodium secretbox_easy', () {
      final key = fromHex(
        '1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389',
      );
      final nonce = fromHex('69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37');
      final plain = fromHex(
        'be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc'
        'e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31'
        '0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde'
        '048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f937763848645e0705',
      );
      const tag = 'f3ffc7703f9400e52a7dfb4b3d3305d9';
      const cipherText =
          '8e993b9f48681273c29650ba32fc76ce48332ea7164d96a4476fb8c531a1186a'
          'c0dfc17c98dce87b4da7f011ec48c97271d2c20f9b928fe2270d6fb863d51738'
          'b48eeee314a7cc8ab932164548e526ae90224368517acfeabd6bb3732bc0e9da'
          '99832b61ca01b6de56244a9e88d5f9b37973f622a43d14a6599b1f654cb45a74'
          'e355a5';

      test('encrypt gives the tag, then the ciphertext', () {
        final box = XSalsa20Poly1305(key);
        expect(
            toHex(box.encrypt(plain, nonce: nonce)), equals(tag + cipherText));
        final detached = box.encryptDetached(plain, nonce: nonce);
        expect(toHex(detached.tag), equals(tag));
        expect(toHex(detached.cipherText), equals(cipherText));
      });

      test('decrypt and open', () {
        final box = XSalsa20Poly1305(key);
        expect(box.decrypt(fromHex(tag + cipherText), nonce: nonce),
            equals(plain));
        expect(
            box.decrypt(fromHex(cipherText), nonce: nonce, tag: fromHex(tag)),
            equals(plain));
        expect(
            box.open([...nonce, ...fromHex(tag + cipherText)]), equals(plain));
      });
    });

    group('libsodium crypto_secretbox', () {
      final nonce = fromHex('404142434445464748494a4b4c4d4e4f5051525354555657');
      secretboxVectors.forEach((n, expected) {
        test('$n bytes', () {
          final message = [for (int i = 0; i < n; ++i) (i * 7 + 3) & 0xFF];
          final box = XSalsa20Poly1305(key);
          expect(toHex(box.encrypt(message, nonce: nonce)), equals(expected));
          expect(box.decrypt(fromHex(expected), nonce: nonce), equals(message));
          expect(box.open([...nonce, ...fromHex(expected)]), equals(message));
        });
      });
    });
  });

  group('XSalsa20-Poly1305 construction', () {
    test('the first 32 bytes of the keystream are the Poly1305 key', () {
      for (final n in [0, 1, 31, 32, 33, 150]) {
        final nonce = randomBytes(24);
        final message = randomBytes(n);
        final stream = XSalsa20(key).encrypt(Uint8List(32 + n), nonce: nonce);
        final cipherText = [
          for (int i = 0; i < n; ++i) stream[32 + i] ^ message[i],
        ];
        final sealed = XSalsa20Poly1305(key).encrypt(message, nonce: nonce);
        expect(sealed.sublist(16), equals(cipherText), reason: 'length $n');
        expect(sealed.sublist(0, 16),
            equals(poly1305auth(cipherText, stream.sublist(0, 32)).bytes),
            reason: 'length $n');
      }
    });
  });

  group('XSalsa20-Poly1305 inputs', () {
    test('input types agree: key', () {
      final nonce = randomBytes(24);
      final message = randomBytes(50);
      final expected = XSalsa20Poly1305(key).encrypt(message, nonce: nonce);
      inputTypes(key).forEach((type, value) {
        expect(XSalsa20Poly1305(value).encrypt(message, nonce: nonce),
            equals(expected),
            reason: 'key as $type');
      });
    });

    test('keeps its own copy of the key', () {
      final k = Uint8List.fromList(key);
      final box = XSalsa20Poly1305(k);
      final nonce = randomBytes(24);
      final expected = box.encrypt([1, 2, 3], nonce: nonce);
      k[0] ^= 0xFF;
      expect(box.encrypt([1, 2, 3], nonce: nonce), equals(expected));
      final before = Uint8List.fromList(k);
      box.dispose();
      expect(k, equals(before), reason: 'dispose zeroes its own copy only');
    });
  });

  group('XSalsa20-Poly1305 rejection', () {
    test('a key of the wrong length', () {
      for (int i = 0; i < 70; ++i) {
        if (i == 32) continue;
        expect(
            () => XSalsa20Poly1305(Uint8List(i)),
            throwsWith<ArgumentError>(
                'Invalid argument (key): length must be 32 bytes: $i'),
            reason: 'length $i');
      }
    });

    test('additional data is refused in every call', () {
      const refused = 'Invalid argument(s) (aad): '
          'XSalsa20Poly1305 takes no additional data';
      final box = XSalsa20Poly1305(key);
      final nonce = randomBytes(24);
      final sealed = box.encrypt([1, 2, 3], nonce: nonce);
      final (:cipherText, :tag) = box.encryptDetached([1], nonce: nonce);
      final sealedBox = box.seal([1, 2, 3]);
      const aad = [1];
      final calls = <String, Object? Function()>{
        'encrypt': () => box.encrypt([1], nonce: nonce, aad: aad),
        'encryptDetached': () =>
            box.encryptDetached([1], nonce: nonce, aad: aad),
        'decrypt': () => box.decrypt(sealed, nonce: nonce, aad: aad),
        'decrypt, detached': () =>
            box.decrypt(cipherText, nonce: nonce, aad: aad, tag: tag),
        'seal': () => box.seal([1], aad: aad),
        'open': () => box.open(sealedBox, aad: aad),
        'sealString': () => box.sealString('a', aad: aad),
        'openString': () => box.openString(sealedBox, aad: aad),
      };
      calls.forEach((label, call) {
        expect(call, throwsWith<ArgumentError>(refused), reason: label);
      });
      expect(box.open(sealedBox, aad: []), equals([1, 2, 3]));
    });
  });
}
