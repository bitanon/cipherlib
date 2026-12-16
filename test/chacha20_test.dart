// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256;
import 'package:test/test.dart';

import 'fixtures/chacha20_family_vectors.dart';
import 'stream_cipher_contract.dart';

/// [n] bytes of `(i * seed + 11) & 0xFF`
Uint8List bytes(int n, int seed) =>
    Uint8List.fromList(List.generate(n, (i) => (i * seed + 11) & 0xFF));

const sunscreen = "Ladies and Gentlemen of the class of '99: "
    "If I could offer you only one tip for the future, "
    "sunscreen would be it.";

void main() {
  expectStreamCipherContract(
    name: 'ChaCha20',
    keySizes: {16, 32},
    nonceSize: 8,
    longNonceSize: 16,
    longNonce: (nonce, counter) => [...counter, ...nonce],
    nonce32Size: 12,
    longNonce32: (nonce, counter) => [...counter, ...nonce],
    create: (key) {
      final chacha = ChaCha20(key);
      return StreamCipherUnderTest(
        name: chacha.name,
        encrypt: chacha.encrypt,
        decrypt: chacha.decrypt,
        encryptor: chacha.encryptor,
        decryptor: chacha.decryptor,
        dispose: chacha.dispose,
      );
    },
  );

  group('ChaCha20 known answers', () {
    final rfcKey = fromHex(
      "000102030405060708090a0b0c0d0e0f"
      "101112131415161718191a1b1c1d1e1f",
    );

    // https://www.rfc-editor.org/rfc/rfc8439.html#section-2.3.2
    test('RFC 8439 2.3.2: the block function', () {
      final nonce = fromHex("000000090000004a00000000");
      final expected = fromHex(
        "10f1e7e4d13b5915500fdd1fa32071c4"
        "c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2"
        "b5129cd1de164eb9cbd083e8a2503c4e",
      );
      expect(ChaCha20(rfcKey).encrypt(Uint8List(64), nonce: nonce, counter: 1),
          equals(expected));
    });

    // https://www.rfc-editor.org/rfc/rfc8439.html#section-2.4.2
    test('RFC 8439 2.4.2: encryption', () {
      final nonce = fromHex("000000000000004a00000000");
      final cipherText = fromHex(
        "6e2e359a2568f98041ba0728dd0d6981"
        "e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b357"
        "1639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e"
        "52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42"
        "874d",
      );
      final chacha = ChaCha20(rfcKey);
      expect(chacha.encrypt(sunscreen.codeUnits, nonce: nonce, counter: 1),
          equals(cipherText));
      expect(chacha.decrypt(cipherText, nonce: nonce, counter: 1),
          equals(sunscreen.codeUnits));
    });

    // https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8.2: the
    // ciphertext of the AEAD, which starts at block 1
    test('RFC 8439 2.8.2: the ciphertext of the AEAD example', () {
      final key = fromHex(
        "808182838485868788898a8b8c8d8e8f"
        "909192939495969798999a9b9c9d9e9f",
      );
      final nonce = fromHex("070000004041424344454647");
      final cipherText = fromHex(
        "d31a8d34648e60db7b86afbc53ef7ec2"
        "a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b"
        "1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58"
        "fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b"
        "6116",
      );
      expect(
          ChaCha20(key).encrypt(sunscreen.codeUnits, nonce: nonce, counter: 1),
          equals(cipherText));
    });

    // Python `cryptography` (OpenSSL), with the key and nonce of RFC 8439
    // section 2.3.2: the last two blocks of the 32-bit counter.
    test('the last blocks of the 32-bit counter', () {
      final nonce = fromHex("000000090000004a00000000");
      final expected = fromHex(
        "bed7e9fb1985cf676d5b3eee7cdd7412"
        "82a8e6703109423c0c15c551a64d374f"
        "8a897645cf2688709dc061487d111682"
        "e4be93a05f18df4a1d292f8ca8b5f460"
        "ff2941b8d740f6cbb50936bf997ebd52"
        "18cb108dc53f41c64841d0218167430c"
        "a03b770ca74ccb642a28194d1dedd2ed"
        "13151e25ec5d7faeb6d060bfb7e6b146",
      );
      expect(
          ChaCha20(rfcKey)
              .encrypt(Uint8List(128), nonce: nonce, counter: 0xFFFFFFFE),
          equals(expected));
    });

    // See fixtures/chacha20_family_vectors.dart for the sources.
    group('Go, OpenSSL and the libsodium state', () {
      final key = List.generate(32, (i) => 0x80 + i);
      final message = List.generate(200, (i) => (i * 7 + 3) & 0xFF);
      for (final c in [0, 7]) {
        test('12-byte nonce from counter $c', () {
          final nonce = fromHex('070000004041424344454647');
          final out = ChaCha20(key)
              .encrypt(message, nonce: nonce, counter: c == 0 ? null : c);
          expect(toHex(out), equals(chacha20FamilyVectors['raw_ietf_c$c']));
        });
        test('8-byte nonce from counter $c', () {
          final nonce = fromHex('4041424344454647');
          final out = ChaCha20(key)
              .encrypt(message, nonce: nonce, counter: c == 0 ? null : c);
          expect(toHex(out), equals(chacha20FamilyVectors['raw_orig_c$c']));
        });
      }
    });

    // https://datatracker.ietf.org/doc/html/draft-strombergson-chacha-test-vectors-01
    // with a 128-bit key and 20 rounds: two blocks of keystream from counter
    // 0, with the 8-byte nonce.
    group('draft-strombergson-chacha-test-vectors-01', () {
      final cases = [
        (
          'TC1',
          '00000000000000000000000000000000',
          '0000000000000000',
          '89670952608364fd00b2f90936f031c8e756e15dba04b8493d00429259b20f46'
              'cc04f111246b6c2ce066be3bfb32d9aa0fddfbc12123d4b9e44f34dca05a103f'
              '6cd135c2878c832b5896b134f6142a9d4d8d0d8f1026d20a0a81512cbce6e975'
              '8a7143d021978022a384141a80cea3062f41f67a752e66ad3411984c787e30ad',
        ),
        (
          'TC7',
          '00112233445566778899aabbccddeeff',
          '0f1e2d3c4b5a6978',
          'd1abf630467eb4f67f1cfb47cd626aae8afedbbe4ff8fc5fe9cfae307e74ed45'
              '1f1404425ad2b54569d5f18148939971abb8fafc88ce4ac7fe1c3d1f7a1eb7ca'
              'e76ca87b61a9713541497760dd9ae059350cad0dcedfaa80a883119a1a6f987f'
              'd1ce91fd8ee0828034b411200a9745a285554475d12afc04887fef3516d12a2c',
        ),
        (
          'TC8',
          'c46ec1b18ce8a878725a37e780dfb735',
          '1ada31d5cf688221',
          '826abdd84460e2e9349f0ef4af5b179b426e4b2d109a9c5bb44000ae51bea90a'
              '496beeef62a76850ff3f0402c4ddc99f6db07f151c1c0dfac2e56565d6289625'
              '5b23132e7b469c7bfb88fa95d44ca5ae3e45e848a4108e98bad7a9eb15512784'
              'a6a9e6e591dce674120acaf9040ff50ff3ac30ccfb5e14204f5e4268b90a8804',
        ),
      ];
      for (final (name, key, nonce, keystream) in cases) {
        test('$name, 16-byte key', () {
          final out = ChaCha20(fromHex(key))
              .encrypt(Uint8List(128), nonce: fromHex(nonce));
          expect(toHex(out), equals(keystream));
        });
      }
    });
  });

  // Forms no outside vector covers: SHA-256 of the output for 200 bytes of
  // `bytes(200, 7)`, the key `bytes(k, 13)` and the nonce `bytes(n, 29)`,
  // recorded from cipherlib 0.9 with the same counter. The 16-byte nonce
  // starts with the counter 2^64 - 4, four blocks before the wrap.
  group('ChaCha20 matches 0.9', () {
    final near = [0xFC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    final cases = [
      (
        16,
        8,
        0,
        'e2c449e9c95b08af16dfdbf24b7e8e79'
            'af00b5a2bd784218ece26b67a94324d3'
      ),
      (
        16,
        8,
        0x10000000000,
        '207c08a34a613e690586a85482f6b721'
            '21771fdf68a4e8baea378010d7e8e477'
      ),
      (
        32,
        8,
        0xFFFFFFFF,
        'e9788844d329f01847a686044f38e638'
            'a9b40e27a0242d1fbcf4eedf98d964f2'
      ),
      (
        16,
        12,
        1,
        'f3cc5bce100917f10b8b891ff269a1e3'
            '9810dbb7e499ac1762550ed2bcddcf54'
      ),
      (
        32,
        12,
        0xFFFFFFF0,
        '298eed8acf778798891740f6bdb9b7a5'
            '35fb13287c031c89d42cf27136b39cb5'
      ),
      (
        16,
        16,
        null,
        'b7123dae0ee0046151f6a117d941a006'
            '0585c21f3dce68e987a76911196b994b'
      ),
      (
        32,
        16,
        null,
        'b77d4189b7b670c381e401ed2fdf1c9b'
            '303b1bbe3fa4634a4a3bd2330d322946'
      ),
    ];
    for (final (k, n, counter, digest) in cases) {
      test('$k-byte key, $n-byte nonce${n == 16 ? '' : ', counter $counter'}',
          () {
        final nonce = n == 16 ? [...near, ...bytes(8, 29)] : bytes(n, 29);
        final out = ChaCha20(bytes(k, 13))
            .encrypt(bytes(200, 7), nonce: nonce, counter: counter);
        expect(sha256.convert(out).hex(), equals(digest));
      });
    }
  });
}
