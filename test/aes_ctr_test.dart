// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'utils.dart';

void main() {
  final key = Uint8List(32);
  final iv = Uint8List(16);
  final input = Uint8List(64);
  group('AES-CTR parameters', () {
    test("name is correct", () {
      expect(AES(key).ctr(iv).name, "AES/CTR/NoPadding");
    });

    test("accepts null IV", () {
      expect(() => AESInCTRMode(key).encrypt(input), returnsNormally);
    });

    test("encryptor and decryptor is the same", () {
      var aes = AES(key).ctr(iv);
      expect(aes.encryptor, aes.decryptor);
    });

    test("encryptor name is correct", () {
      expect(AES(key).ctr(iv).encryptor.name, "AES#cipher/CTR/NoPadding");
    });

    test("decryptor name is correct", () {
      expect(AES(key).ctr(iv).decryptor.name, "AES#cipher/CTR/NoPadding");
    });

    test('iv constructor accepts null nonce and counter', () {
      final out = AESInCTRMode.iv(key).encrypt(const [1, 2, 3, 4]);
      expect(out.length, equals(4));
    });

    test('counter carry paths for 33, 65, and 97 bits', () {
      final key = Uint8List(16);
      final message = Uint8List(32);

      final iv33 = fromHex('000000000000000000000000ffffffff');
      final aes33 = AESInCTRMode(key, iv33, 33);
      expect(aes33.decrypt(aes33.encrypt(message)), equals(message));

      final iv65 = fromHex('0000000000000000ffffffffffffffff');
      final aes65 = AESInCTRMode(key, iv65, 65);
      expect(aes65.decrypt(aes65.encrypt(message)), equals(message));

      final iv97 = fromHex('00000000ffffffffffffffffffffffff');
      final aes97 = AESInCTRMode(key, iv97, 97);
      expect(aes97.decrypt(aes97.encrypt(message)), equals(message));
    });

    test('counter merge path for 32-bit counter', () {
      final key = Uint8List(16);
      final iv = fromHex('000000000000000000000000ffffffff');
      final aes = AESInCTRMode(key, iv, 32);
      final msg = Uint8List(32);
      expect(aes.decrypt(aes.encrypt(msg)), equals(msg));
    });
  });

  // https://csrc.nist.gov/pubs/sp/800/38/a/final
  group('AES-CTR known answers: NIST SP 800-38A', () {
    group('F5.1 CTR-AES128.Encrypt', () {
      var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      var iv = fromHex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        '874d6191b620e3261bef6864990db6ce'
        '9806f66b7970fdff8617187bb9fffdff'
        '5ae4df3edbd5d35e5b4f09020db03eab'
        '1e031dda2fbe03d1792170a0f3009cee',
      );
      var aes = AES.noPadding(key).ctr(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F5.3 CTR-AES192.Encrypt', () {
      var key = fromHex('8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b');
      var iv = fromHex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        '1abc932417521ca24f2b0459fe7e6e0b'
        '090339ec0aa6faefd5ccc2c6f4ce8e94'
        '1e36b26bd1ebc670d1bd1d665620abf7'
        '4f78a7f6d29809585a97daec58c6b050',
      );
      var aes = AES.noPadding(key).ctr(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F5.5 CTR-AES256.Encrypt', () {
      var key = fromHex(
        '603deb1015ca71be2b73aef0857d7781'
        '1f352c073b6108d72d9810a30914dff4',
      );
      var iv = fromHex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        '601ec313775789a5b7a7f504bbf3d228'
        'f443e3ca4d62b59aca84e990cacaf5c5'
        '2b0930daa23de94ce87017ba2d84988d'
        'dfc9c58db67aada613c2dd08457941a6',
      );
      var aes = AES.noPadding(key).ctr(iv);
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

  group('AES-CTR empty message', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = fromHex('000102030405060708090a0b0c0d0e0f');
    var plain = Uint8List(0);
    var cipher = Uint8List(0);
    var aes = AES(key).ctr(iv);
    test('encrypt', () {
      var actual = aes.encrypt(plain);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-CTR non block', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = fromHex('000102030405060708090a0b0c0d0e0f');
    var plain = fromHex('6bc1');
    var cipher = fromHex('3b3f');
    var aes = AES(key).ctr(iv);
    test('encrypt', () {
      var actual = aes.encrypt(plain);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-CTR PKCS#7 padding', () {
    group('AES128', () {
      var key = 'abcdefghijklmnop'.codeUnits;
      var iv = 'lka9JLKasljkdPsd'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher =
          fromHex('047B37EBDE11A491CB3F7842E48E54F8326E293619E69BE24B');
      var aes = AES.pkcs7(key).ctr(iv);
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
      var cipher =
          fromHex('A85734374F88C90877C39D7A4C78177F5F80290F7E2F4B4B15');
      var aes = AES.pkcs7(key).ctr(iv);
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
      var cipher =
          fromHex('05A2F1FF79461F903C9E9DE82FF710244D36E35AF3AA8B6695');
      var aes = AES.pkcs7(key).ctr(iv);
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

  group('AES-CTR paths agree', () {
    test('reset iv', () {
      var iv = randomBytes(16);
      var key = randomBytes(24);
      var aes = AES(key).ctr(iv);
      for (int j = 0; j < 100; j++) {
        aes.resetIV();
        var inp = randomBytes(j);
        var cipher = aes.encrypt(inp);
        var plain = aes.decrypt(cipher);
        expect(toHex(plain), equals(toHex(inp)), reason: '[size: $j]');
      }
    });

    test('bind matches convert with chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      final aes = AES.pkcs7(key).ctr(iv);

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

    test('bind matches convert with chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      final aes = AES.pkcs7(key).ctr(iv);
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

    test('input types agree: AES(Uint8List(16)).ctr(Uint8List(16)).encrypt(b)',
        () {
      expectInputTypesAgree(
          (b) => AES(Uint8List(16)).ctr(Uint8List(16)).encrypt(b));
    });
  });

  group('AES-CTR rejection', () {
    test("key must be 16, 24, or 32 bytes", () {
      for (int i = 0; i < 40; ++i) {
        if (i == 16 || i == 24 || i == 32) {
          expect(() => AESInCTRMode(Uint8List(i), iv), returnsNormally,
              reason: 'length: $i');
        } else {
          expect(
              () => AESInCTRMode(Uint8List(i), iv),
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
        toHex(AESInCTRMode(view, iv).encrypt(input)),
        equals(toHex(AESInCTRMode(copy, iv).encrypt(input))),
      );
    });

    test('throws error on invalid salt size', () {
      var aes = AES(Uint8List(16));
      expect(() => aes.ctr(Uint8List(15)).encrypt([0]),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
      expect(() => aes.ctr(Uint8List(17)).encrypt([0]),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
      expect(() => aes.ctr(Uint8List(8)).decrypt([0]),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
    });

    test('throws error on invalid counter bits', () {
      expect(
          () => AESInCTRMode(key, iv, 0),
          throwsWith<StateError>(
              'Bad state: Counter bits must be between 1 and 128'));
      expect(
          () => AESInCTRMode(key, iv, 129),
          throwsWith<StateError>(
              'Bad state: Counter bits must be between 1 and 128'));
    });
  });
}
