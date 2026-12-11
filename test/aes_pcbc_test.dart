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
  group('AES-PCBC parameters', () {
    test("name is correct", () {
      expect(AES.noPadding(key).pcbc(iv).name, "AES/PCBC/NoPadding");
      expect(AES.ansi(key).pcbc(iv).name, "AES/PCBC/ANSI");
      expect(AES.byte(key).pcbc(iv).name, "AES/PCBC/Byte");
      expect(AES.pkcs7(key).pcbc(iv).name, "AES/PCBC/PKCS7");
    });

    test("padding is correct", () {
      expect(AES.noPadding(key).pcbc(iv).padding, Padding.none);
      expect(AES.ansi(key).pcbc(iv).padding, Padding.ansi);
      expect(AES.byte(key).pcbc(iv).padding, Padding.byte);
      expect(AES.pkcs7(key).pcbc(iv).padding, Padding.pkcs7);
    });

    test("accepts null IV", () {
      expect(() => AESInPCBCMode(key).encrypt(input), returnsNormally);
    });

    test("encryptor name is correct", () {
      expect(AES.noPadding(key).pcbc(iv).encryptor.name,
          "AES#encrypt/PCBC/NoPadding");
      expect(AES.ansi(key).pcbc(iv).encryptor.name, "AES#encrypt/PCBC/ANSI");
      expect(AES.byte(key).pcbc(iv).encryptor.name, "AES#encrypt/PCBC/Byte");
      expect(AES.pkcs7(key).pcbc(iv).encryptor.name, "AES#encrypt/PCBC/PKCS7");
    });

    test("decryptor name is correct", () {
      expect(AES.noPadding(key).pcbc(iv).decryptor.name,
          "AES#decrypt/PCBC/NoPadding");
      expect(AES.ansi(key).pcbc(iv).decryptor.name, "AES#decrypt/PCBC/ANSI");
      expect(AES.byte(key).pcbc(iv).decryptor.name, "AES#decrypt/PCBC/Byte");
      expect(AES.pkcs7(key).pcbc(iv).decryptor.name, "AES#decrypt/PCBC/PKCS7");
    });

    test('no padding returns exact block length', () {
      final plain = Uint8List.fromList(List<int>.generate(16, (i) => i));
      final out = AES.noPadding(key).pcbc(iv).encrypt(plain);
      expect(out.length, equals(16));
    });
  });

  // No published standard vectors exist for PCBC. These expected values come
  // from an independent reference: the AES block primitive from Python's
  // pyca/cryptography 50.0.1 (OpenSSL) with PCBC chaining written per
  // https://en.wikipedia.org/wiki/Block_cipher_mode_of_operation#Propagating_cipher_block_chaining_(PCBC)
  //   C_i = E_K(P_i ^ P_(i-1) ^ C_(i-1)),  P_0 ^ C_0 = IV
  // Key, IV and plaintext are from NIST SP 800-38A, Appendix F.2. The first
  // block must equal the CBC first block of F.2.1/F.2.3/F.2.5.
  group('AES-PCBC known answers: known inputs (independent reference)', () {
    final iv = fromHex('000102030405060708090a0b0c0d0e0f');
    final plain = fromHex(
      '6bc1bee22e409f96e93d7e117393172a'
      'ae2d8a571e03ac9c9eb76fac45af8e51'
      '30c81c46a35ce411e5fbc1191a0a52ef'
      'f69f2445df4f9b17ad2b417be66c3710',
    );
    final vectors = {
      'AES128': [
        '2b7e151628aed2a6abf7158809cf4f3c',
        '7649abac8119b246cee98e9b12e9197d'
            '9e8baff12ad5270a0d1eef93d7037994'
            '5700b39803779fa35a3c600a49a163c0'
            '33ae199f27379f21be6dd57d295cc87d',
      ],
      'AES192': [
        '8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b',
        '4f021db243bc633d7178183a9fa071e8'
            '1acaac3d3dcad4c817a0d242174e1459'
            '3981c337de3e3fad8743ee4c8c6c86dd'
            'bc1cbb499b805e0956a2f58bc3289059',
      ],
      'AES256': [
        '603deb1015ca71be2b73aef0857d7781'
            '1f352c073b6108d72d9810a30914dff4',
        'f58c4c04d6e5f1ba779eabfb5f7bfbd6'
            'e9b49d86e04ec7b4c4e3ddd45dec395a'
            '189ce8209083344cce2e02f3b6d8edae'
            'b135724f867f99dc38420d4621f59b2d',
      ],
    };
    vectors.forEach((name, v) {
      final key = fromHex(v[0]);
      final cipher = fromHex(v[1]);
      group(name, () {
        test('encrypt', () {
          final aes = AES.noPadding(key).pcbc(iv);
          expect(toHex(aes.encrypt(plain)), equals(toHex(cipher)));
        });
        test('decrypt', () {
          final aes = AES.noPadding(key).pcbc(iv);
          expect(toHex(aes.decrypt(cipher)), equals(toHex(plain)));
        });
      });
    });
    group('AES128 PKCS#7 (30-byte message)', () {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final message = plain.sublist(0, 30);
      final cipher = fromHex(
        '7649abac8119b246cee98e9b12e9197d'
        'd220d44bffd51f1ffb4a684586c12f89',
      );
      test('encrypt', () {
        final aes = AES.pkcs7(key).pcbc(iv);
        expect(toHex(aes.encrypt(message)), equals(toHex(cipher)));
      });
      test('decrypt', () {
        final aes = AES.pkcs7(key).pcbc(iv);
        expect(toHex(aes.decrypt(cipher)), equals(toHex(message)));
      });
    });
  });

  group('AES-PCBC paths agree', () {
    test('reset iv', () {
      var iv = randomBytes(16);
      var key = randomBytes(24);
      var aes = AES(key).pcbc(iv);
      for (int j = 0; j < 100; j++) {
        aes.resetIV();
        var inp = randomBytes(j);
        var cipher = aes.encrypt(inp);
        var plain = aes.decrypt(cipher);
        expect(toHex(plain), equals(toHex(inp)), reason: '[size: $j]');
      }
    });

    test('encryptor bind matches convert with chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef',
      );
      final aes = AES.pkcs7(key).pcbc(iv);
      final chunked = <List<int>>[
        plain.sublist(0, 7),
        plain.sublist(7, 23),
        plain.sublist(23, 44),
        plain.sublist(44),
      ];

      final actual = await aes.encryptor
          .bind(Stream<List<int>>.fromIterable(chunked))
          .expand((x) => x)
          .toList();

      expect(actual, equals(aes.encrypt(plain)));
    });

    test('decryptor bind matches convert with chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef',
      );
      final aes = AES.pkcs7(key).pcbc(iv);
      final cipher = aes.encrypt(plain);
      final chunked = <List<int>>[
        cipher.sublist(0, 5),
        cipher.sublist(5, 19),
        cipher.sublist(19, 41),
        cipher.sublist(41),
      ];

      final actual = await aes.decryptor
          .bind(Stream<List<int>>.fromIterable(chunked))
          .expand((x) => x)
          .toList();

      expect(actual, equals(aes.decrypt(cipher)));
      expect(actual, equals(plain));
    });

    test('encryptor bind throws on incomplete final block with no padding',
        () async {
      final aes = AES.noPadding(Uint8List(16)).pcbc(Uint8List(16));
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

    test('decryptor bind throws on incomplete ciphertext block', () async {
      final aes = AES.pkcs7(Uint8List(16)).pcbc(Uint8List(16));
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

    test('input types agree: AES(Uint8List(16)).pcbc(Uint8List(16)).encrypt(b)',
        () {
      expectInputTypesAgree(
          (b) => AES(Uint8List(16)).pcbc(Uint8List(16)).encrypt(b));
    });
  });

  group('AES-PCBC rejection', () {
    test("key must be 16, 24, or 32 bytes", () {
      for (int i = 0; i < 40; ++i) {
        if (i == 16 || i == 24 || i == 32) {
          expect(() => AESInPCBCMode(Uint8List(i), iv: iv), returnsNormally,
              reason: 'length: $i');
        } else {
          expect(
              () => AESInPCBCMode(Uint8List(i), iv: iv),
              throwsWith<StateError>(
                  'Bad state: Key must be 16, 24, or 32 bytes'),
              reason: 'length: $i');
        }
      }
    });

    test('throws error on invalid input size', () {
      var aes = AES.noPadding(Uint8List(16)).pcbc(Uint8List(16));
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
      expect(() => aes.pcbc(Uint8List(15)).encrypt([0]),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
      expect(() => aes.pcbc(Uint8List(8)).decrypt([0]),
          throwsWith<StateError>('Bad state: IV must be exactly 16-bytes'));
      expect(aes.pcbc(Uint8List(16)).encrypt([]).length, 16);
    });
  });
}
