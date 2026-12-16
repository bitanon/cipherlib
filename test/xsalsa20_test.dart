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

void main() {
  expectStreamCipherContract(
    name: 'XSalsa20',
    keySizes: {16, 32},
    nonceSize: 24,
    longNonceSize: 32,
    longNonce: (nonce, counter) => [...nonce, ...counter],
    create: (key) {
      final xsalsa = XSalsa20(key);
      return StreamCipherUnderTest(
        name: xsalsa.name,
        encrypt: xsalsa.encrypt,
        decrypt: xsalsa.decrypt,
        encryptor: xsalsa.encryptor,
        decryptor: xsalsa.decryptor,
        dispose: xsalsa.dispose,
      );
    },
  );

  group('XSalsa20 known answers', () {
    // https://github.com/golang/crypto/blob/master/salsa20/salsa20_test.go
    test('Test 1', () {
      final key = 'this is 32-byte key for xsalsa20'.codeUnits;
      final nonce = '24-byte nonce for xsalsa'.codeUnits;
      final plain = 'Hello world!'.codeUnits;
      const cipher = '002d4513843fc240c401e541';
      final xsalsa = XSalsa20(key);
      expect(toHex(xsalsa.encrypt(plain, nonce: nonce)), equals(cipher));
      expect(xsalsa.decrypt(fromHex(cipher), nonce: nonce), equals(plain));
    });

    test('Test 2', () {
      final key = 'this is 32-byte key for xsalsa20'.codeUnits;
      final nonce = '24-byte nonce for xsalsa'.codeUnits;
      final plain = Uint8List(64);
      const cipher =
          '4848297feb1fb52fb66d81609bd547fabcbe7026edc8b5e5e449d088bfa69c08'
          '8f5d8da1d791267c2c195a7f8cae9c4b4050d08ce6d3a151ec265f3a58e47648';
      final xsalsa = XSalsa20(key);
      expect(toHex(xsalsa.encrypt(plain, nonce: nonce)), equals(cipher));
      expect(xsalsa.decrypt(fromHex(cipher), nonce: nonce), equals(plain));
    });

    test('Test 3', () {
      final key = fromHex(
        '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
      );
      final nonce = '@ABCDEFGHIJKLMNOPQRSTUVW'.codeUnits;
      final plain =
          "Ladies and Gentlemen of the class of '99: If I could offer "
          "you only one tip for the future, sunscreen would be it.";
      const cipher =
          'f19dd4a85bbc672fac7ba3fed500022ef550d633721cea0ee4a241ebe57c3a549'
          '1855bab6a8df5a62cd6d942874931652431fb0512fdc1f83dfbc66e83b5a4f642'
          '7a817ce982d4f269d043468dbf30222d7a17ccdd05d65568e90f81c1b06ee9ff8'
          '3df1f1acaaa5e9bba43e4c99ac3094e2e';
      final xsalsa = XSalsa20(key);
      expect(
          toHex(xsalsa.encrypt(plain.codeUnits, nonce: nonce)), equals(cipher));
      expect(
          String.fromCharCodes(xsalsa.decrypt(fromHex(cipher), nonce: nonce)),
          equals(plain));
    });

    test('Test 4', () {
      final key = fromHex(
        '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
      );
      final nonce = '@ABCDEFGHIJKLMNOPQRSTUVW'.codeUnits;
      final plain = Uint8List(128);
      const cipher =
          'bdfcb0c13ecf474ec21f83b9b06e7642903db35d52738c2e90ca24cb86105b27'
          'e2a534cd4aaacc9f16f69024a70011064b4497613292a79e5889e617ecc08499'
          '2c16f85c86ecb1d21db93366ebd04202591272ecbb70a2201a8c23a1b2c5009a'
          '9cf1ba7a74eadd31eed627c4abffe3603a00a019c3db0622439287d951e3c685';
      final xsalsa = XSalsa20(key);
      expect(toHex(xsalsa.encrypt(plain, nonce: nonce)), equals(cipher));
      expect(xsalsa.decrypt(fromHex(cipher), nonce: nonce), equals(plain));
    });
  });

  // Forms no outside vector covers: SHA-256 of the output for 200 bytes of
  // `bytes(200, 7)`, the key `bytes(k, 13)` and the nonce `bytes(24, 31)`,
  // recorded from cipherlib 0.9. The 32-byte nonce ends in the counter
  // 2^64 - 4, four blocks before the wrap.
  group('XSalsa20 matches 0.9', () {
    final near = [0xFC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    final cases = [
      (
        16,
        null,
        0,
        '147e4e63def7b28d7c2d534641fe3afd'
            '90d473f85c02730bfd163bfadf2dcd38'
      ),
      (
        16,
        null,
        0xFFFFFFFF,
        '84509363f4bda416934209d37a3c6e1c'
            '0d66da026c61a04f615602f06c5c7470'
      ),
      (
        32,
        null,
        0x10000000000,
        '848f5a1591de43d18b0eff1e343e2876'
            '50c2049075efa9d53bb2caa3c5056561'
      ),
      (
        16,
        near,
        null,
        '8a3e33b08a85ea45774c35f47c08cf1c'
            'bfed6efd224f13d53bcd7cbf18c2505b'
      ),
      (
        32,
        near,
        null,
        '0ec98608e626bc92b9577d9d192e2efa'
            '0d9ad5233fb59836745173ccb0cc783b'
      ),
    ];
    for (final (k, tail, counter, digest) in cases) {
      test(
          '$k-byte key, ${tail == null ? 'counter $counter' : '32-byte nonce'}',
          () {
        final nonce = [...bytes(24, 31), ...?tail];
        final out = XSalsa20(bytes(k, 13))
            .encrypt(bytes(200, 7), nonce: nonce, counter: counter);
        expect(sha256.convert(out).hex(), equals(digest));
      });
    }
  });
}
