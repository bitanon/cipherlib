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
  final iv = Uint8List(16);
  final input = Uint8List(64);
  group('AES-OFB parameters', () {
    test("name is correct", () {
      expect(AES(key).ofb().name, "AES/OFB/NoPadding");
      expect(AES(key).ofb8().name, "AES/OFB/NoPadding");
    });

    test("sbyte is correct", () {
      expect(AES(key).ofb().sbyte, 16);
      expect(AES(key).ofb(sbyte: 5).sbyte, 5);
      expect(AES(key).ofb8().sbyte, 1);
      expect(AES(key).ofb64().sbyte, 8);
      expect(AES(key).ofb128().sbyte, 16);
    });

    test("takes the IV in each call", () {
      expect(() => AES(key).ofb().encrypt(input, iv: iv), returnsNormally);
    });

    test("the default sbyte is a whole block", () {
      expect(
        toHex(AES(key).ofb().encrypt(input, iv: iv)),
        equals(toHex(AES(key).ofb128().encrypt(input, iv: iv))),
      );
    });
  });

  group('AES-OFB known answers: NIST SP 800-38A', () {
    // https://csrc.nist.gov/pubs/sp/800/38/a/final
    group('F4.1 OFB-AES128.Encrypt', () {
      var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      var iv = fromHex('000102030405060708090a0b0c0d0e0f');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        '3b3fd92eb72dad20333449f8e83cfb4a'
        '7789508d16918f03f53c52dac54ed825'
        '9740051e9c5fecf64344f7a82260edcc'
        '304c6528f659c77866a510d9c1d6ae5e',
      );
      test('encryption', () {
        var actual = AES(key).ofb().encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decryption', () {
        var reverse = AES(key).ofb().decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F4.3 OFB-AES192.Encrypt', () {
      var key = fromHex('8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b');
      var iv = fromHex('000102030405060708090a0b0c0d0e0f');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        'cdc80d6fddf18cab34c25909c99a4174'
        'fcc28b8d4c63837c09e81700c1100401'
        '8d9a9aeac0f6596f559c6d4daf59a5f2'
        '6d9f200857ca6c3e9cac524bd9acc92a',
      );
      test('encryption', () {
        var actual = AES(key).ofb().encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decryption', () {
        var reverse = AES(key).ofb().decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F4.5 OFB-AES256.Encrypt', () {
      var key = fromHex(
        '603deb1015ca71be2b73aef0857d7781'
        '1f352c073b6108d72d9810a30914dff4',
      );
      var iv = fromHex('000102030405060708090a0b0c0d0e0f');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        'dc7e84bfda79164b7ecd8486985d3860'
        '4febdc6740d20b3ac88f6ad82a4fb08d'
        '71ab47a086e86eedf39d1c5bba97c408'
        '0126141d67f37be8538f5a8be740e484',
      );
      test('encryption', () {
        var actual = AES(key).ofb().encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decryption', () {
        var reverse = AES(key).ofb().decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
  });

  group('AES-OFB empty message', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = fromHex('000102030405060708090a0b0c0d0e0f');
    var plain = Uint8List(0);
    var cipher = Uint8List(0);
    var aes = AES(key).ofb();
    test('encrypt', () {
      var actual = aes.encrypt(plain, iv: iv);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher, iv: iv);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-OFB non block', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = fromHex('000102030405060708090a0b0c0d0e0f');
    var plain = fromHex('6bc1');
    var cipher = fromHex('3b3f');
    var aes = AES(key).ofb();
    test('encrypt', () {
      var actual = aes.encrypt(plain, iv: iv);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher, iv: iv);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-OFB Zero IV', () {
    group('AES128', () {
      var key = 'abcdefghijklmnop'.codeUnits;
      var iv = Uint8List(16);
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromBase64('tEUQSPkqjLK6MZkW7O9DuhzVOQWbL5OPWg==');
      var aes = AES(key).ofb();
      test('encrypt', () {
        var actual = aes.encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES192', () {
      var key = 'abcdefghijklmnopqrstuvwx'.codeUnits;
      var iv = Uint8List(16);
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromBase64('umoiqsbvbhRFB+FVYdGju6c2xItTtn1qmA==');
      var aes = AES(key).ofb();
      test('encrypt', () {
        var actual = aes.encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES256', () {
      var key = 'abcdefghijklmnopqrstuvwxyz012345'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var iv = Uint8List(16);
      var cipher = fromBase64('gQOajlfwdgmrSB/mIVYUl6vcinEjJLLfdQ==');
      var aes = AES(key).ofb();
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

  group('AES-OFB paths agree', () {
    test('a new IV for each message', () {
      var key = randomBytes(24);
      var aes = AES(key).ofb();
      for (int j = 0; j < 100; j++) {
        var iv = randomBytes(16);
        var inp = randomBytes(j);
        var cipher = aes.encrypt(inp, iv: iv);
        var plain = aes.decrypt(cipher, iv: iv);
        expect(toHex(plain), equals(toHex(inp)), reason: '[size: $j]');
      }
    });

    test('encryptor stream matches encrypt for chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51',
      );
      final aes = AES(key).ofb8();
      final actual =
          await joined(aes.encryptor(iv: iv), chunked(plain, [4, 11, 14, 3]));

      expect(actual, equals(aes.encrypt(plain, iv: iv)));
    });

    test('decryptor stream matches decrypt for chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51',
      );
      final aes = AES(key).ofb8();
      final cipher = aes.encrypt(plain, iv: iv);
      final actual =
          await joined(aes.decryptor(iv: iv), chunked(cipher, [2, 12, 13, 5]));

      expect(actual, equals(aes.decrypt(cipher, iv: iv)));
      expect(actual, equals(plain));
    });

    test('every segment size: streams match encrypt', () async {
      final aes = AES(randomBytes(16));
      final iv = randomBytes(16);
      final plain = randomBytes(203);
      for (int s = 1; s <= 16; ++s) {
        final ofb = aes.ofb(sbyte: s);
        final cipher = ofb.encrypt(plain, iv: iv);
        expect(ofb.decrypt(cipher, iv: iv), equals(plain), reason: 's: $s');
        // chunks that end inside a segment, and off a word
        for (final sizes in [
          [1],
          [3, 5],
          [4, 9, 8],
          [16, 17],
        ]) {
          expect(await joined(ofb.encryptor(iv: iv), chunked(plain, sizes)),
              equals(cipher),
              reason: '[s: $s, sizes: $sizes]');
          expect(await joined(ofb.decryptor(iv: iv), chunked(cipher, sizes)),
              equals(plain),
              reason: '[s: $s, sizes: $sizes]');
        }
      }
    });

    test('input types agree: AES(Uint8List(16)).ofb().encrypt(b, iv: iv)', () {
      expectInputTypesAgree(
          (b) => AES(Uint8List(16)).ofb().encrypt(b, iv: Uint8List(16)));
    });
  });

  group('AES-OFB rejection', () {
    test("sbyte must be between 1 and 16", () {
      for (int i = -10; i < 20; ++i) {
        if (i >= 1 && i <= 16) {
          expect(() => AES(key).ofb(sbyte: i), returnsNormally,
              reason: 'sbyte: $i');
        } else {
          expect(
              () => AES(key).ofb(sbyte: i),
              throwsWith<RangeError>('RangeError (sbyte): Invalid value: '
                  'Not in inclusive range 1..16: $i'),
              reason: 'sbyte: $i');
        }
      }
    });

    test('IV must be exactly 16 bytes', () {
      final ofb = AES(Uint8List(16)).ofb();
      for (int i = 0; i < 40; ++i) {
        final iv = Uint8List(i);
        final calls = <String, Object? Function()>{
          'encrypt': () => ofb.encrypt([0], iv: iv),
          'decrypt': () => ofb.decrypt([0], iv: iv),
          'encryptor': () => ofb.encryptor(iv: iv),
          'decryptor': () => ofb.decryptor(iv: iv),
        };
        calls.forEach((name, call) {
          if (i == 16) {
            expect(call, returnsNormally, reason: '$name, length: $i');
          } else {
            expect(
                call,
                throwsWith<ArgumentError>(
                    'Invalid argument (iv): length must be 16 bytes: $i'),
                reason: '$name, length: $i');
          }
        });
      }
    });
  });
}
