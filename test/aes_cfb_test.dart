// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/aes.dart';
import 'package:test/test.dart';

import 'utils.dart';

void main() {
  final key = Uint8List(32);
  final iv = Uint8List(16);
  final input = Uint8List(64);
  group('AES-CFB parameters', () {
    test("name is correct", () {
      expect(AES(key).cfb(iv).name, "AES/CFB/NoPadding");
    });

    test("accepts null IV", () {
      expect(() => AESInCFBMode(key).encrypt(input), returnsNormally);
    });

    test("encryptor name is correct", () {
      expect(AES(key).cfb(iv).encryptor.name, "AES#encrypt/CFB/NoPadding");
    });

    test("decryptor name is correct", () {
      expect(AES(key).cfb(iv).decryptor.name, "AES#decrypt/CFB/NoPadding");
    });
  });

  group('AES-CFB known answers: NIST SP 800-38A', () {
    // https://csrc.nist.gov/pubs/sp/800/38/a/final
    group('F3.7 CFB8-AES128.Encrypt', () {
      var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      var iv = fromHex('000102030405060708090a0b0c0d0e0f');
      var plain = fromHex('6bc1bee22e409f96e93d7e117393172aae2d');
      var cipher = fromHex('3b79424c9c0dd436bace9e0ed4586a4f32b9');
      var aes = AES(key).cfb8(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F3.9 CFB8-AES192.Encrypt', () {
      var key = fromHex('8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b');
      var iv = fromHex('000102030405060708090a0b0c0d0e0f');
      var plain = fromHex('6bc1bee22e409f96e93d7e117393172aae2d');
      var cipher = fromHex('cda2521ef0a905ca44cd057cbf0d47a0678a');
      var aes = AES(key).cfb8(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F3.11 CFB8-AES256.Encrypt', () {
      var key = fromHex(
        '603deb1015ca71be2b73aef0857d7781'
        '1f352c073b6108d72d9810a30914dff4',
      );
      var iv = fromHex('000102030405060708090a0b0c0d0e0f');
      var plain = fromHex('6bc1bee22e409f96e93d7e117393172aae2d');
      var cipher = fromHex('dc1f1a8520a64db55fcc8ac554844e889700');
      var aes = AES(key).cfb8(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F3.13 CFB128-AES128.Encrypt', () {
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
        'c8a64537a0b3a93fcde3cdad9f1ce58b'
        '26751f67a3cbb140b1808cf187a4f4df'
        'c04b05357c5d1c0eeac4c66f9ff7f2e6',
      );
      var aes = AES(key).cfb(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F3.15 CFB128-AES192.Encrypt', () {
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
        '67ce7f7f81173621961a2b70171d3d7a'
        '2e1e8a1dd59b88b1c8e60fed1efac4c9'
        'c05f9f9ca9834fa042ae8fba584b09ff',
      );
      var aes = AES(key).cfb(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F3.17 CFB128-AES256.Encrypt', () {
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
        '39ffed143b28b1c832113c6331e5407b'
        'df10132415e54b92a13ed0a8267ae2f9'
        '75a385741ab9cef82031623d55b1e471',
      );
      var aes = AES(key).cfb(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
  });

  group('AES-CFB known answers: CFB64-AES128', () {
    group('single block', () {
      var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      var iv = fromHex('000102030405060708090a0b0c0d0e0f');
      var plain = fromHex(
        '6bc1bee22e409f96',
      );
      var cipher = fromHex(
        '3b3fd92eb72dad20',
      );
      var aes = AES(key).cfb64(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('multi block', () {
      var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      var iv = fromHex('000102030405060708090a0b0c0d0e0f');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a',
      );
      var cipher = fromHex(
        '3b3fd92eb72dad20764bc8b40ee0de40',
      );
      var aes = AES(key).cfb64(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
  });

  group('AES-CFB empty message', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = fromHex('000102030405060708090a0b0c0d0e0f');
    var plain = Uint8List(0);
    var cipher = Uint8List(0);
    var aes = AES(key).cfb(iv);
    test('encrypt', () {
      var actual = aes.encrypt(plain);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-CFB non block', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = fromHex('000102030405060708090a0b0c0d0e0f');
    var plain = fromHex(
      '6bc1',
    );
    var cipher = fromHex(
      '3b3f',
    );
    var aes = AES(key).cfb(iv);
    test('encrypt', () {
      var actual = aes.encrypt(plain);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-CFB Zero IV', () {
    group('AES128', () {
      var key = 'abcdefghijklmnop'.codeUnits;
      var iv = Uint8List(16);
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromBase64('tEUQSPkqjLK6MZkW7O9DujeXuxsUiJtfyA==');
      var aes = AES.pkcs7(key).cfb(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES192', () {
      var key = 'abcdefghijklmnopqrstuvwx'.codeUnits;
      var iv = Uint8List(16);
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromBase64('umoiqsbvbhRFB+FVYdGjuwfCo5rQFz/uQw==');
      var aes = AES.pkcs7(key).cfb(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES256', () {
      var key = 'abcdefghijklmnopqrstuvwxyz012345'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var iv = Uint8List(16);
      var cipher = fromBase64('gQOajlfwdgmrSB/mIVYUl1zCxL6F050zRw==');
      var aes = AES.pkcs7(key).cfb(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
  });

  group('AES-CFB paths agree', () {
    test('reset iv', () {
      var iv = randomBytes(16);
      var key = randomBytes(24);
      var aes = AES(key).cfb(iv);
      for (int j = 0; j < 100; j++) {
        aes.resetIV();
        var inp = randomBytes(j);
        var cipher = aes.encrypt(inp);
        var plain = aes.decrypt(cipher);
        expect(toHex(plain), equals(toHex(inp)), reason: '[size: $j]');
      }
    });

    test('encryptor bind matches convert for chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51',
      );
      final aes = AES(key).cfb8(iv);
      final chunked = <List<int>>[
        plain.sublist(0, 4),
        plain.sublist(4, 17),
        plain.sublist(17, 29),
        plain.sublist(29),
      ];

      final actual = await aes.encryptor
          .bind(Stream<List<int>>.fromIterable(chunked))
          .expand((x) => x)
          .toList();

      expect(actual, equals(aes.encrypt(plain)));
    });

    test('decryptor bind matches convert for chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51',
      );
      final aes = AES(key).cfb8(iv);
      final cipher = aes.encrypt(plain);
      final chunked = <List<int>>[
        cipher.sublist(0, 1),
        cipher.sublist(1, 14),
        cipher.sublist(14, 31),
        cipher.sublist(31),
      ];

      final actual = await aes.decryptor
          .bind(Stream<List<int>>.fromIterable(chunked))
          .expand((x) => x)
          .toList();

      expect(actual, equals(aes.decrypt(cipher)));
      expect(actual, equals(plain));
    });

    test('input types agree: AES(Uint8List(16)).cfb(Uint8List(16)).encrypt(b)',
        () {
      expectInputTypesAgree(
          (b) => AES(Uint8List(16)).cfb(Uint8List(16)).encrypt(b));
    });
  });

  group('AES-CFB rejection', () {
    test("key must be 16, 24, or 32 bytes", () {
      for (int i = 0; i < 40; ++i) {
        if (i == 16 || i == 24 || i == 32) {
          expect(() => AESInCFBMode(Uint8List(i), iv: iv), returnsNormally,
              reason: 'length: $i');
        } else {
          expect(
              () => AESInCFBMode(Uint8List(i), iv: iv),
              throwsWith<StateError>(
                  'Bad state: Key must be 16, 24, or 32 bytes'),
              reason: 'length: $i');
        }
      }
    });

    test('a key that is a view into a larger buffer is accepted', () {
      final backing = Uint8List.fromList(List<int>.generate(64, (i) => i));
      final view = Uint8List.sublistView(backing, 2, 34);
      final copy = Uint8List.fromList(view);
      expect(
        toHex(AESInCFBMode(view, iv: iv).encrypt(input)),
        equals(toHex(AESInCFBMode(copy, iv: iv).encrypt(input))),
      );
    });

    test('the key buffer is copied, not aliased', () {
      final callerKey = Uint8List.fromList(List<int>.generate(32, (i) => i));
      final cipher = AESInCFBMode(callerKey, iv: iv);
      final before = toHex(cipher.encrypt(input));
      callerKey[0] ^= 0xFF;
      expect(toHex(cipher.encrypt(input)), equals(before));
    });

    test("sbyte must be between 1 and 16", () {
      for (int i = -10; i < 20; ++i) {
        if (i >= 1 && i <= 16) {
          AES(key).cfb(iv, i);
        } else {
          expect(
              () => AES(key).cfb(iv, i),
              throwsWith<StateError>(
                  'Bad state: sbyte must be between 1 and 16'));
        }
      }
    });

    test("iv must be exactly 16-bytes", () {
      expect(() => AES(key).cfb(Uint8List(0)),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
      expect(() => AES(key).cfb(Uint8List(15)),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
      expect(() => AES(key).cfb(Uint8List(16)), returnsNormally);
      expect(() => AES(key).cfb(Uint8List(17)),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
      expect(() => AES(key).cfb(Uint8List(32)),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
      expect(() => AES(key).cfb(Uint8List(33)),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
    });

    test('throws error on invalid salt size', () {
      var aes = AES(Uint8List(16));
      expect(() => aes.cfb(Uint8List(15)).encrypt([0]),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
      expect(() => aes.cfb(Uint8List(8)).decrypt([0]),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
    });
  });
}
