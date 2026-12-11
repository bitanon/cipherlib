// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/aes.dart';
import 'package:cipherlib/src/algorithms/padding.dart';
import 'package:test/test.dart';

import 'utils.dart';

void main() {
  final key = Uint8List(32);
  final iv = Uint8List(16);
  final input = Uint8List(64);
  group('AES-CBC parameters', () {
    test("name is correct", () {
      expect(AES.noPadding(key).cbc(iv).name, "AES/CBC/NoPadding");
      expect(AES.ansi(key).cbc(iv).name, "AES/CBC/ANSI");
      expect(AES.byte(key).cbc(iv).name, "AES/CBC/Byte");
      expect(AES.pkcs7(key).cbc(iv).name, "AES/CBC/PKCS7");
    });

    test("padding is correct", () {
      expect(AES.noPadding(key).cbc(iv).padding, Padding.none);
      expect(AES.ansi(key).cbc(iv).padding, Padding.ansi);
      expect(AES.byte(key).cbc(iv).padding, Padding.byte);
      expect(AES.pkcs7(key).cbc(iv).padding, Padding.pkcs7);
    });

    test("accepts null IV", () {
      expect(() => AESInCBCMode(key).encrypt(input), returnsNormally);
    });

    test("encryptor name is correct", () {
      expect(AES.noPadding(key).cbc(iv).encryptor.name,
          "AES#encrypt/CBC/NoPadding");
      expect(AES.ansi(key).cbc(iv).encryptor.name, "AES#encrypt/CBC/ANSI");
      expect(AES.byte(key).cbc(iv).encryptor.name, "AES#encrypt/CBC/Byte");
      expect(AES.pkcs7(key).cbc(iv).encryptor.name, "AES#encrypt/CBC/PKCS7");
    });

    test("decryptor name is correct", () {
      expect(AES.noPadding(key).cbc(iv).decryptor.name,
          "AES#decrypt/CBC/NoPadding");
      expect(AES.ansi(key).cbc(iv).decryptor.name, "AES#decrypt/CBC/ANSI");
      expect(AES.byte(key).cbc(iv).decryptor.name, "AES#decrypt/CBC/Byte");
      expect(AES.pkcs7(key).cbc(iv).decryptor.name, "AES#decrypt/CBC/PKCS7");
    });
  });

  group('AES-CBC known answers: NIST SP 800-38A', () {
    // https://csrc.nist.gov/pubs/sp/800/38/a/final
    group('F2.1 CBC-AES128', () {
      var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      var iv = fromHex('000102030405060708090a0b0c0d0e0f');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        '7649abac8119b246cee98e9b12e9197d'
        '5086cb9b507219ee95db113a917678b2'
        '73bed6b8e3c1743b7116e69e22229516'
        '3ff1caa1681fac09120eca307586e1a7',
      );
      var aes = AES.noPadding(key).cbc(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F2.3 CBC-AES192', () {
      var key = fromHex('8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b');
      var iv = fromHex('000102030405060708090a0b0c0d0e0f');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        '4f021db243bc633d7178183a9fa071e8'
        'b4d9ada9ad7dedf4e5e738763f69145a'
        '571b242012fb7ae07fa9baac3df102e0'
        '08b0e27988598881d920a9e64f5615cd',
      );
      var aes = AES.noPadding(key).cbc(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F2.5 CBC-AES256', () {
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
        'f58c4c04d6e5f1ba779eabfb5f7bfbd6'
        '9cfc4e967edb808d679f777bc6702c7d'
        '39f23369a9d9bacfa530e26304231461'
        'b2eb05e2c39be9fcda6c19078c6a9d1b',
      );
      var aes = AES.noPadding(key).cbc(iv);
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

  group('AES-CBC empty message', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = fromHex('000102030405060708090a0b0c0d0e0f');
    var plain = Uint8List(0);
    var cipher = Uint8List(0);
    var aes = AES.noPadding(key).cbc(iv);
    test('encrypt', () {
      var actual = aes.encrypt(plain);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-CBC non block', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = fromHex('000102030405060708090a0b0c0d0e0f');
    var plain = fromHex('6bc1');
    var cipher = fromHex('a727b3bfaec6ed7521595fb326cdf5ca');
    var aes = AES(key).cbc(iv);
    test('encrypt', () {
      var actual = aes.encrypt(plain);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-CBC PKCS#7 padding', () {
    group('AES128', () {
      var key = 'abcdefghijklmnop'.codeUnits;
      var iv = 'lka9JLKasljkdPsd'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
          '07FD872F06478F991FFFCA2C649F4D5C1C7F769E4001541ACCF97639B9C8D750');
      var aes = AES.pkcs7(key).cbc(iv);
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
      var iv = 'lka9JLKasljkdPsd'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
          '1FAF5E6B855A8F48A38BA6F0C68260EF22CA50E3E00D9F567149F7D66E8981E5');
      var aes = AES.pkcs7(key).cbc(iv);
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
      var iv = 'lka9JLKasljkdPsd'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
          '55D9375493876E2DE608BFFDE6AFF486A4FF0671B84BB39A0A62D8312D5B631A');
      var aes = AES.pkcs7(key).cbc(iv);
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

  group('AES-CBC paths agree', () {
    test('reset iv', () {
      var iv = randomBytes(16);
      var key = randomBytes(24);
      var aes = AES(key).cbc(iv);
      for (int j = 0; j < 100; j++) {
        aes.resetIV();
        var inp = randomBytes(j);
        var cipher = aes.encrypt(inp);
        var plain = aes.decrypt(cipher);
        expect(toHex(plain), equals(toHex(inp)), reason: '[size: $j]');
      }
    });

    test('input types agree: AES(Uint8List(16)).cbc(Uint8List(16)).encrypt(b)',
        () {
      expectInputTypesAgree(
          (b) => AES(Uint8List(16)).cbc(Uint8List(16)).encrypt(b));
    });
  });

  group('AES-CBC paths agree: stream encryptor', () {
    test('bind matches convert with chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      final aes = AES.pkcs7(key).cbc(iv);

      final chunked = <List<int>>[
        plain.sublist(0, 5),
        plain.sublist(5, 19),
        plain.sublist(19, 39),
        plain.sublist(39),
      ];

      final actual = await aes.encryptor
          .bind(Stream<List<int>>.fromIterable(chunked))
          .expand((x) => x)
          .toList();

      expect(actual, equals(aes.encrypt(plain)));
      expect(aes.decrypt(actual), equals(plain));
    });

    test('bind throws on incomplete final block with no padding', () async {
      final aes = AES.noPadding(Uint8List(16)).cbc(Uint8List(16));

      expect(
        aes.encryptor
            .bind(Stream<List<int>>.fromIterable([
              [1, 2, 3],
              [4, 5],
            ]))
            .drain<void>(),
        throwsWith<StateError>('Bad state: Invalid input size'),
      );
    });
  });

  group('AES-CBC paths agree: stream decryptor', () {
    test('bind matches convert with chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      final aes = AES.pkcs7(key).cbc(iv);
      final cipher = aes.encrypt(plain);

      final chunked = <List<int>>[
        cipher.sublist(0, 3),
        cipher.sublist(3, 21),
        cipher.sublist(21, 46),
        cipher.sublist(46),
      ];

      final actual = await aes.decryptor
          .bind(Stream<List<int>>.fromIterable(chunked))
          .expand((x) => x)
          .toList();

      expect(actual, equals(aes.decrypt(cipher)));
      expect(actual, equals(plain));
    });

    test('bind throws on incomplete final ciphertext block', () async {
      final aes = AES.pkcs7(Uint8List(16)).cbc(Uint8List(16));

      expect(
        aes.decryptor
            .bind(Stream<List<int>>.fromIterable([
              [1, 2, 3],
              [4, 5],
            ]))
            .drain<void>(),
        throwsWith<StateError>('Bad state: Invalid input size'),
      );
    });
  });

  group('AES-CBC rejection', () {
    test("key must be 16, 24, or 32 bytes", () {
      for (int i = 0; i < 40; ++i) {
        if (i == 16 || i == 24 || i == 32) {
          expect(() => AESInCBCMode(Uint8List(i), iv: iv), returnsNormally,
              reason: 'length: $i');
        } else {
          expect(
              () => AESInCBCMode(Uint8List(i), iv: iv),
              throwsWith<StateError>(
                  'Bad state: Key must be 16, 24, or 32 bytes'),
              reason: 'length: $i');
        }
      }
    });

    test('throws error on invalid input size', () {
      var aes = AES.noPadding(Uint8List(16)).cbc(Uint8List(16));
      expect(() => aes.encrypt(Uint8List(10)),
          throwsWith<StateError>('Bad state: Invalid input size'));
      expect(() => aes.decrypt(Uint8List(10)),
          throwsWith<StateError>('Bad state: Invalid input size'));
      expect(() => aes.encrypt(Uint8List(17)),
          throwsWith<StateError>('Bad state: Invalid input size'));
      expect(() => aes.decrypt(Uint8List(17)),
          throwsWith<StateError>('Bad state: Invalid input size'));
    });

    test('throws error on invalid salt size', () {
      var aes = AES(Uint8List(16));
      expect(() => aes.cbc(Uint8List(15)).encrypt([0]),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
      expect(() => aes.cbc(Uint8List(8)).decrypt([0]),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
      expect(aes.cbc(Uint8List(16)).encrypt([]).length, 16);
    });
  });
}
