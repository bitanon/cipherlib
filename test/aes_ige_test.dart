// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';
import 'package:cipherlib/codecs.dart';
import 'package:test/test.dart';

import 'utils.dart';

void main() {
  final key = Uint8List(32);
  final iv = Uint8List(32);
  final input = Uint8List(64);
  group('AES-IGE parameters', () {
    test("name is correct", () {
      expect(AES(key).ige(padding: Padding.none).name, "AES/IGE/NoPadding");
      expect(AES(key).ige(padding: Padding.ansi).name, "AES/IGE/ANSI");
      expect(AES(key).ige(padding: Padding.byte).name, "AES/IGE/Byte");
      expect(AES(key).ige().name, "AES/IGE/PKCS7");
    });

    test("padding is correct", () {
      expect(AES(key).ige(padding: Padding.none).padding, Padding.none);
      expect(AES(key).ige(padding: Padding.ansi).padding, Padding.ansi);
      expect(AES(key).ige(padding: Padding.byte).padding, Padding.byte);
      expect(AES(key).ige().padding, Padding.pkcs7);
    });

    test("takes the IV in each call", () {
      expect(() => AES(key).ige().encrypt(input, iv: iv), returnsNormally);
    });
  });

  // https://github.com/openssl/openssl/blob/master/test/igetest.c
  // The 32-byte IV is the ciphertext block before the first block, then the
  // plaintext block before it.
  group('AES-IGE known answers: OpenSSL igetest.c', () {
    group('test vector 0', () {
      var key = fromHex('000102030405060708090a0b0c0d0e0f');
      var iv = fromHex(
        '000102030405060708090a0b0c0d0e0f'
        '101112131415161718191a1b1c1d1e1f',
      );
      var plain = Uint8List(32);
      var cipher = fromHex(
        '1a8519a6557be652e9da8e43da4ef445'
        '3cf456b4ca488aa383c79c98b34797cb',
      );
      var aes = AES(key).ige(padding: Padding.none);
      test('encrypt', () {
        var actual = aes.encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    // OpenSSL runs this one as a decryption: its input is the ciphertext
    group('test vector 1', () {
      var key = fromHex('5468697320697320616e20696d706c65');
      var iv = fromHex(
        '6d656e746174696f6e206f6620494745'
        '206d6f646520666f72204f70656e5353',
      );
      var cipher = fromHex(
        '4c2e204c6574277320686f70652042656e'
        '20676f74206974207269676874210a',
      );
      var plain = fromHex(
        '99706487a1cde613bc6de0b6f24b1c7a'
        'a448c8b9c3403e3467a8cad89340f53b',
      );
      var aes = AES(key).ige(padding: Padding.none);
      test('encrypt', () {
        var actual = aes.encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
  });

  group('AES-IGE empty message', () {
    var aes = AES(Uint8List(32)).ige(padding: Padding.none);
    test('encrypt', () {
      var actual = aes.encrypt([], iv: Uint8List(32));
      expect(toHex(actual), equals(toHex([])));
    });
    test('decrypt', () {
      var reverse = aes.decrypt([], iv: Uint8List(32));
      expect(toHex(reverse), equals(toHex([])));
    });
  });

  group('AES-IGE 16-byte IV', () {
    test('is the ciphertext block before the first, after a zero block', () {
      var aes = AES(randomBytes(16)).ige();
      var iv = randomBytes(16);
      var full = [...iv, ...Uint8List(16)];
      for (int j = 0; j < 50; j++) {
        var inp = randomBytes(j);
        var cipher = aes.encrypt(inp, iv: iv);
        expect(cipher, equals(aes.encrypt(inp, iv: full)),
            reason: '[size: $j]');
        expect(aes.decrypt(cipher, iv: iv), equals(inp), reason: '[size: $j]');
      }
    });
  });

  group('AES-IGE paths agree', () {
    test('a new IV for each message', () {
      var key = randomBytes(24);
      var aes = AES(key).ige();
      for (int j = 0; j < 100; j++) {
        var iv = randomBytes(32);
        var inp = randomBytes(j);
        var cipher = aes.encrypt(inp, iv: iv);
        var plain = aes.decrypt(cipher, iv: iv);
        expect(toHex(plain), equals(toHex(inp)), reason: '[size: $j]');
      }
    });

    test('encryptor stream matches encrypt with chunked input', () async {
      final key = randomBytes(32);
      final iv = randomBytes(32);
      final plain = randomBytes(47);
      final aes = AES(key).ige();
      final actual =
          await joined(aes.encryptor(iv: iv), chunked(plain, [5, 17, 17, 8]));

      expect(actual, equals(aes.encrypt(plain, iv: iv)));
    });

    test('decryptor stream matches decrypt with chunked input', () async {
      final key = randomBytes(32);
      final iv = randomBytes(32);
      final plain = randomBytes(47);
      final aes = AES(key).ige();
      final cipher = aes.encrypt(plain, iv: iv);
      final actual =
          await joined(aes.decryptor(iv: iv), chunked(cipher, [3, 18, 20, 7]));

      expect(actual, equals(aes.decrypt(cipher, iv: iv)));
      expect(actual, equals(plain));
    });

    test('encryptor stream throws on incomplete final block with no padding',
        () async {
      final aes = AES(Uint8List(32)).ige(padding: Padding.none);
      await expectLater(
        joined(aes.encryptor(iv: Uint8List(32)), [
          [1, 2, 3],
          [4, 5],
        ]),
        throwsWith<StateError>('Bad state: Invalid input size'),
      );
    });

    test('decryptor stream throws on incomplete ciphertext block', () async {
      final aes = AES(Uint8List(32)).ige();
      await expectLater(
        joined(aes.decryptor(iv: Uint8List(32)), [
          [1, 2, 3],
          [4, 5],
        ]),
        throwsWith<StateError>('Bad state: Invalid input size'),
      );
    });

    test('input types agree: AES(Uint8List(16)).ige().encrypt(b, iv: iv)', () {
      expectInputTypesAgree(
          (b) => AES(Uint8List(16)).ige().encrypt(b, iv: Uint8List(32)));
    });
  });

  group('AES-IGE rejection', () {
    test('throws error on invalid input size', () {
      var aes = AES(Uint8List(16)).ige(padding: Padding.none);
      var iv = Uint8List(32);
      expect(() => aes.encrypt(Uint8List(10), iv: iv),
          throwsWith<StateError>('Bad state: Invalid input size'));
      expect(() => aes.decrypt(Uint8List(10), iv: iv),
          throwsWith<StateError>('Bad state: Invalid input size'));
      expect(() => aes.encrypt(Uint8List(17), iv: iv),
          throwsWith<StateError>('Bad state: Invalid input size'));
      expect(() => aes.decrypt(Uint8List(17), iv: iv),
          throwsWith<StateError>('Bad state: Invalid input size'));
    });

    test('IV must be 16 or 32 bytes', () {
      var aes = AES(Uint8List(16));
      const message = 'Invalid argument (iv): length must be one of [16, 32]';
      for (int i = 0; i < 40; ++i) {
        if (i == 16 || i == 32) {
          expect(() => aes.ige().encrypt([], iv: Uint8List(i)), returnsNormally,
              reason: 'length: $i');
          continue;
        }
        expect(() => aes.ige().encrypt([0], iv: Uint8List(i)),
            throwsWith<ArgumentError>('$message bytes: $i'),
            reason: 'length: $i');
        expect(() => aes.ige().decrypt([0], iv: Uint8List(i)),
            throwsWith<ArgumentError>('$message bytes: $i'),
            reason: 'length: $i');
      }
      expect(aes.ige().encrypt([], iv: Uint8List(16)).length, 16);
    });
  });
}
