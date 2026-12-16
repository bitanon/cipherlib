// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256;
import 'package:test/test.dart';

import 'stream_cipher_contract.dart';

/// [n] bytes of `(i * seed + 11) & 0xFF`
Uint8List bytes(int n, int seed) =>
    Uint8List.fromList(List.generate(n, (i) => (i * seed + 11) & 0xFF));

/// The 64-byte blocks of [data] XORed together
Uint8List blockXor(Uint8List data) {
  final out = Uint8List(64);
  for (int i = 0; i < data.length; i += 64) {
    for (int j = 0; j < 64; ++j) {
      out[j] ^= data[i + j];
    }
  }
  return out;
}

void main() {
  expectStreamCipherContract(
    name: 'Salsa20',
    keySizes: {16, 32},
    nonceSize: 8,
    longNonceSize: 16,
    longNonce: (nonce, counter) => [...nonce, ...counter],
    create: (key) {
      final salsa = Salsa20(key);
      return StreamCipherUnderTest(
        name: salsa.name,
        encrypt: salsa.encrypt,
        decrypt: salsa.decrypt,
        encryptor: salsa.encryptor,
        decryptor: salsa.decryptor,
        dispose: salsa.dispose,
      );
    },
  );

  group('Salsa20 known answers', () {
    // https://cr.yp.to/snuffle/spec.pdf: the 16-byte nonce holds the nonce
    // 101..108 and the counter 109..116.
    test('Specification example (32-byte key)', () {
      final key = [
        ...List.generate(16, (i) => i + 1),
        ...List.generate(16, (i) => i + 201),
      ];
      final nonce = List.generate(16, (i) => i + 101);
      final output = [
        69, 37, 68, 39, 41, 15, 107, 193, 255, 139, 122, 6, 170, 233, 217, //
        98, 89, 144, 182, 106, 21, 51, 200, 65, 239, 49, 222, 34, 215, 114, 40,
        126, 104, 197, 7, 225, 197, 153, 31, 2, 102, 78, 76, 176, 84, 245, 246,
        184, 177, 160, 133, 130, 6, 72, 149, 119, 192, 195, 132, 236, 234, 103,
        246, 74
      ];
      expect(Salsa20(key).encrypt(Uint8List(64), nonce: nonce), equals(output));
    });

    test('Specification example (16-byte key)', () {
      final key = List.generate(16, (i) => i + 1);
      final nonce = List.generate(16, (i) => i + 101);
      final output = [
        39, 173, 46, 248, 30, 200, 82, 17, 48, 67, 254, 239, 37, 18, 13, //
        247, 241, 200, 61, 144, 10, 55, 50, 185, 6, 47, 246, 253, 143, 86, 187,
        225, 134, 85, 110, 246, 161, 163, 43, 235, 231, 94, 171, 51, 145, 214,
        112, 29, 14, 232, 5, 16, 151, 140, 183, 141, 171, 9, 122, 181, 104, 182,
        177, 193
      ];
      expect(Salsa20(key).encrypt(Uint8List(64), nonce: nonce), equals(output));
    });

    // https://github.com/golang/crypto/blob/master/salsa20/salsa20_test.go:
    // the 64-byte blocks of the keystream of 131072 bytes, XORed together.
    final goTests = [
      (
        '0053A6F94C9FF24598EB3E91E4378ADD3083D6297CCF2275C81B6EC11467BA0D',
        '0D74DB42A91077DE',
        'C349B6A51A3EC9B712EAED3F90D8BCEE69B7628645F251A996F55260C62EF31F'
            'D6C6B0AEA94E136C9D984AD2DF3578F78E457527B03A0450580DD874F63B1AB9',
      ),
      (
        '0558ABFE51A4F74A9DF04396E93C8FE23588DB2E81D4277ACD2073C6196CBF12',
        '167DE44BB21980E7',
        'C3EAAF32836BACE32D04E1124231EF47E101367D6305413A0EEB07C60698A287'
            '6E4D031870A739D6FFDDD208597AFF0A47AC17EDB0167DD67EBA84F1883D4DFD',
      ),
      (
        '0A5DB00356A9FC4FA2F5489BEE4194E73A8DE03386D92C7FD22578CB1E71C417',
        '1F86ED54BB2289F0',
        '3CD23C3DC90201ACC0CF49B440B6C417F0DC8D8410A716D5314C059E14B1A8D9'
            'A9FB8EA3D9C8DAE12B21402F674AA95C67B1FC514E994C9D3F3A6E41DFF5BBA6',
      ),
      (
        '0F62B5085BAE0154A7FA4DA0F34699EC3F92E5388BDE3184D72A7DD02376C91C',
        '288FF65DC42B92F9',
        'E00EBCCD70D69152725F9987982178A2E2E139C7BCBE04CA8A0E99E318D9AB76'
            'F988C8549F75ADD790BA4F81C176DA653C1A043F11A958E169B6D2319F4EEC1A',
      ),
    ];
    for (int t = 0; t < goTests.length; ++t) {
      final (key, nonce, expected) = goTests[t];
      test('Go crypto test #${t + 1}', () {
        final output = Salsa20(fromHex(key))
            .encrypt(Uint8List(131072), nonce: fromHex(nonce));
        expect(blockXor(output), equals(fromHex(expected)));
      });
    }
  });

  // Forms no outside vector covers: SHA-256 of the output for 200 bytes of
  // `bytes(200, 7)`, the key `bytes(k, 13)` and the nonce `bytes(8, 29)`,
  // recorded from cipherlib 0.9. The 16-byte nonce ends in the counter
  // 2^64 - 4, four blocks before the wrap.
  group('Salsa20 matches 0.9', () {
    final near = [0xFC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    final cases = [
      (
        16,
        null,
        0,
        '9abbffc93c2ffb13e7a5431b9f1cb192'
            'e455d7d8685d038393af140adff13f88'
      ),
      (
        16,
        null,
        0x10000000000,
        'fec8b2549cbb8fa19ba574e744b14fdf'
            '73edcadf19668c88ab7df47503559f15'
      ),
      (
        32,
        null,
        0xFFFFFFFF,
        'b4f5ff4b1a9b61872f96ec0a458fc2a1'
            '6526dd30d0d4cadacc6e86d7cf6f2ca2'
      ),
      (
        16,
        near,
        null,
        '2dfc0d5c7e84d0591ec420fc4e75e524'
            '92c7c5b2d705232b4b6869ce4c387fd8'
      ),
      (
        32,
        near,
        null,
        '1980fcc36ca04b3c537692d10b63750c'
            '74db663fd6dab7b71196d75db79a20ab'
      ),
    ];
    for (final (k, tail, counter, digest) in cases) {
      test(
          '$k-byte key, ${tail == null ? 'counter $counter' : '16-byte nonce'}',
          () {
        final nonce = [...bytes(8, 29), ...?tail];
        final out = Salsa20(bytes(k, 13))
            .encrypt(bytes(200, 7), nonce: nonce, counter: counter);
        expect(sha256.convert(out).hex(), equals(digest));
      });
    }
  });
}
