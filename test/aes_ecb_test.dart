// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:test/test.dart';

import 'utils.dart';

void main() {
  final key = Uint8List(32);
  final input = Uint8List(64);
  group('AES-ECB parameters', () {
    test("name is correct", () {
      expect(AES(key).ecb(padding: Padding.none).name, "AES/ECB/NoPadding");
      expect(AES(key).ecb(padding: Padding.ansi).name, "AES/ECB/ANSI");
      expect(AES(key).ecb(padding: Padding.byte).name, "AES/ECB/Byte");
      expect(AES(key).ecb().name, "AES/ECB/PKCS7");
    });

    test("padding is correct", () {
      expect(AES(key).ecb(padding: Padding.none).padding, Padding.none);
      expect(AES(key).ecb(padding: Padding.ansi).padding, Padding.ansi);
      expect(AES(key).ecb(padding: Padding.byte).padding, Padding.byte);
      expect(AES(key).ecb().padding, Padding.pkcs7);
    });

    test("takes no IV", () {
      expect(() => AES(key).ecb().encrypt(input), returnsNormally);
    });
  });

  // https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf
  group('AES-ECB known answers: NIST.FIPS.197-upd1 AES128', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var plain = fromHex('3243f6a8885a308d313198a2e0370734');
    var cipher = fromHex('3925841d02dc09fbdc118597196a0b32');
    var aes = AES(key).ecb(padding: Padding.none);
    test('encrypt', () {
      var actual = aes.encrypt(plain);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-ECB known answers: NIST SP 800-38A', () {
    // https://csrc.nist.gov/pubs/sp/800/38/a/final
    group('F2.1 ECB-AES128', () {
      var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        '3ad77bb40d7a3660a89ecaf32466ef97'
        'f5d3d58503b9699de785895a96fdbaaf'
        '43b1cd7f598ece23881b00e3ed030688'
        '7b0c785e27e8ad3f8223207104725dd4',
      );
      var aes = AES(key).ecb(padding: Padding.none);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F2.3 ECB-AES192', () {
      var key = fromHex('8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        'bd334f1d6e45f25ff712a214571fa5cc'
        '974104846d0ad3ad7734ecb3ecee4eef'
        'ef7afd2270e2e60adce0ba2face6444e'
        '9a4b41ba738d6c72fb16691603c18e0e',
      );
      var aes = AES(key).ecb(padding: Padding.none);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F2.5 ECB-AES256', () {
      var key = fromHex(
        '603deb1015ca71be2b73aef0857d7781'
        '1f352c073b6108d72d9810a30914dff4',
      );
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        'f3eed1bdb5d2a03c064b5a7e3db181f8'
        '591ccb10d410ed26dc5ba74a31362870'
        'b6ed21b99ca6f4f9f153e7b1beafed1d'
        '23304b7a39f9f3ff067d8d8f9e24ecc7',
      );
      var aes = AES(key).ecb(padding: Padding.none);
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

  group('AES-ECB empty message', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var plain = Uint8List(0);
    var cipher = Uint8List(0);
    var aes = AES(key).ecb(padding: Padding.none);
    test('encrypt', () {
      var actual = aes.encrypt(plain);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-ECB non block', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var plain = fromHex('6bc1');
    var cipher = fromHex('3dd9b756926018faf1fe43ab6545256c');
    var aes = AES(key).ecb();
    test('encrypt', () {
      var actual = aes.encrypt(plain);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-ECB PKCS#7 padding', () {
    group('AES128', () {
      var key = 'abcdefghijklmnop'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
          '9224d7a1b18964d1184f5e93b0ebebd2a26031ef0e1c7f271298cbec4351abe8');
      var aes = AES(key).ecb();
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
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
          '4520a2df64b588535d95d14625fe6f66e36c07bfb712b1f1dbf9e88f9c4ec2db');
      var aes = AES(key).ecb();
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
      var cipher = fromHex(
          '09f1ff0aeb92b79274ac55abdc074a0198e1a6fb59c3177fb56ed1d75bc424e3');
      var aes = AES(key).ecb();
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

  group('AES-ECB paths agree', () {
    final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    final plain = fromHex(
      '6bc1bee22e409f96e93d7e117393172a'
      'ae2d8a571e03ac9c9eb76fac45af8e51'
      '30c81c46a35ce411e5fbc1191a0a52ef',
    );

    test('encryptor stream matches encrypt with chunked input', () async {
      final aes = AES(key).ecb();
      final actual =
          await joined(aes.encryptor(), chunked(plain, [5, 18, 16, 9]));
      expect(actual, equals(aes.encrypt(plain)));
    });

    test('decryptor stream matches decrypt with chunked input', () async {
      final aes = AES(key).ecb();
      final cipher = aes.encrypt(plain);
      final actual =
          await joined(aes.decryptor(), chunked(cipher, [3, 18, 26, 17]));
      expect(actual, equals(aes.decrypt(cipher)));
      expect(actual, equals(plain));
    });

    test('encryptor stream throws on incomplete final block with no padding',
        () async {
      final aes = AES(Uint8List(16)).ecb(padding: Padding.none);
      await expectLater(
        joined(aes.encryptor(), [
          [1, 2, 3],
          [4, 5],
        ]),
        throwsWith<StateError>('Bad state: Invalid input size'),
      );
    });

    test('decryptor stream throws on incomplete ciphertext block', () async {
      final aes = AES(Uint8List(16)).ecb();
      await expectLater(
        joined(aes.decryptor(), [
          [1, 2, 3],
          [4, 5],
        ]),
        throwsWith<StateError>('Bad state: Invalid input size'),
      );
    });

    test('input types agree: AES(Uint8List(16)).ecb().encrypt(b)', () {
      expectInputTypesAgree((b) => AES(Uint8List(16)).ecb().encrypt(b));
    });

    test('input types agree: decrypt', () {
      final ecb = AES(Uint8List(16)).ecb(padding: Padding.none);
      expectInputTypesAgree(
        (b) => (b.length & 15) == 0 ? ecb.decrypt(b) : null,
      );
    });
  });

  group('AES-ECB rejection', () {
    test('throws error on invalid input size', () {
      var aes = AES(Uint8List(16)).ecb(padding: Padding.none);
      expect(() => aes.encrypt(Uint8List(10)),
          throwsWith<StateError>('Bad state: Invalid input size'));
      expect(() => aes.decrypt(Uint8List(10)),
          throwsWith<StateError>('Bad state: Invalid input size'));
      expect(() => aes.encrypt(Uint8List(17)),
          throwsWith<StateError>('Bad state: Invalid input size'));
      expect(() => aes.decrypt(Uint8List(17)),
          throwsWith<StateError>('Bad state: Invalid input size'));
    });
  });
}
