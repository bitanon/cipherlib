// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256;
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'fixtures/chacha20_family_vectors.dart';
import 'fixtures/xchacha20_vectors.dart';
import 'stream_cipher_contract.dart';

/// [n] bytes of `(i * seed + 11) & 0xFF`
Uint8List bytes(int n, int seed) =>
    Uint8List.fromList(List.generate(n, (i) => (i * seed + 11) & 0xFF));

/// The [counter] bytes between the first 16 bytes of the [nonce] and the
/// rest
List<int> withCounter(List<int> nonce, List<int> counter) =>
    [...nonce.sublist(0, 16), ...counter, ...nonce.sublist(16)];

void main() {
  expectStreamCipherContract(
    name: 'XChaCha20',
    keySizes: {16, 32},
    nonceSize: 24,
    longNonceSize: 32,
    longNonce: withCounter,
    nonce32Size: 28,
    longNonce32: withCounter,
    create: (key) {
      final xchacha = XChaCha20(key);
      return StreamCipherUnderTest(
        name: xchacha.name,
        encrypt: xchacha.encrypt,
        decrypt: xchacha.decrypt,
        encryptor: xchacha.encryptor,
        decryptor: xchacha.decryptor,
        dispose: xchacha.dispose,
      );
    },
  );

  group('XChaCha20 known answers', () {
    final key = fromHex(
      '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
    );

    // https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03
    // section 2.2.1: HChaCha20 of the key and the first 16 bytes of the
    // nonce gives the key of ChaCha20, which takes the rest of the nonce.
    test('HChaCha20 subkey', () {
      final key = fromHex(
        '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
      );
      final head = fromHex('000000090000004a0000000031415927');
      final subkey = fromHex(
        '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc',
      );
      final message = randomBytes(150);
      for (final n in [8, 12]) {
        final tail = randomBytes(n);
        expect(
            XChaCha20(key)
                .encrypt(message, nonce: [...head, ...tail], counter: 3),
            equals(ChaCha20(subkey).encrypt(message, nonce: tail, counter: 3)),
            reason: '${16 + n}-byte nonce');
      }
    });

    // https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03
    group('draft-irtf-cfrg-xchacha-03 A.3.1', () {
      final iv = fromHex(
        '404142434445464748494a4b4c4d4e4f5051525354555657',
      );
      final plain = fromHex(
        '4c616469657320616e642047656e746c656d656e206f662074686520636c6173'
        '73206f66202739393a204966204920636f756c64206f6666657220796f75206f'
        '6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73'
        '637265656e20776f756c642062652069742e',
      );
      final cipher = fromHex(
        'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb'
        '731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452'
        '2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9'
        '21f9664c97637da9768812f615c68b13b52e',
      );

      // the ciphertext of the AEAD, which starts at block 1
      test('encrypt and decrypt', () {
        final xchacha = XChaCha20(key);
        expect(xchacha.encrypt(plain, nonce: iv, counter: 1), equals(cipher));
        expect(xchacha.decrypt(cipher, nonce: iv, counter: 1), equals(plain));
      });
    });

    group('draft-irtf-cfrg-xchacha-03 A.3.2', () {
      final iv = fromHex(
        '404142434445464748494a4b4c4d4e4f5051525354555658',
      );
      final plain = fromHex(
        '5468652064686f6c65202870726f6e6f756e6365642022646f6c652229206973'
        '20616c736f206b6e6f776e2061732074686520417369617469632077696c6420'
        '646f672c2072656420646f672c20616e642077686973746c696e6720646f672e'
        '2049742069732061626f7574207468652073697a65206f662061204765726d61'
        '6e20736865706865726420627574206c6f6f6b73206d6f7265206c696b652061'
        '206c6f6e672d6c656767656420666f782e205468697320686967686c7920656c'
        '757369766520616e6420736b696c6c6564206a756d70657220697320636c6173'
        '736966696564207769746820776f6c7665732c20636f796f7465732c206a6163'
        '6b616c732c20616e6420666f78657320696e20746865207461786f6e6f6d6963'
        '2066616d696c792043616e696461652e',
      );
      final cases = [
        (
          0,
          '4559abba4e48c16102e8bb2c05e6947f50a786de162f9b0b7e592a9b53d0d4e9'
              '8d8d6410d540a1a6375b26d80dace4fab52384c731acbf16a5923c0c48d3575d'
              '4d0d2c673b666faa731061277701093a6bf7a158a8864292a41c48e3a9b4c0da'
              'ece0f8d98d0d7e05b37a307bbb66333164ec9e1b24ea0d6c3ffddcec4f68e744'
              '3056193a03c810e11344ca06d8ed8a2bfb1e8d48cfa6bc0eb4e2464b74814240'
              '7c9f431aee769960e15ba8b96890466ef2457599852385c661f752ce20f9da0c'
              '09ab6b19df74e76a95967446f8d0fd415e7bee2a12a114c20eb5292ae7a349ae'
              '577820d5520a1f3fb62a17ce6a7e68fa7c79111d8860920bc048ef43fe84486c'
              'cb87c25f0ae045f0cce1e7989a9aa220a28bdd4827e751a24a6d5c62d790a663'
              '93b93111c1a55dd7421a10184974c7c5',
        ),
        (
          1,
          '7d0a2e6b7f7c65a236542630294e063b7ab9b555a5d5149aa21e4ae1e4fbce87'
              'ecc8e08a8b5e350abe622b2ffa617b202cfad72032a3037e76ffdcdc4376ee05'
              '3a190d7e46ca1de04144850381b9cb29f051915386b8a710b8ac4d027b8b050f'
              '7cba5854e028d564e453b8a968824173fc16488b8970cac828f11ae53cabd201'
              '12f87107df24ee6183d2274fe4c8b1485534ef2c5fbc1ec24bfc3663efaa08bc'
              '047d29d25043532db8391a8a3d776bf4372a6955827ccb0cdd4af403a7ce4c63'
              'd595c75a43e045f0cce1f29c8b93bd65afc5974922f214a40b7c402cdb91ae73'
              'c0b63615cdad0480680f16515a7ace9d39236464328a37743ffc28f4ddb324f4'
              'd0f5bbdc270c65b1749a6efff1fbaa09536175ccd29fb9e6057b307320d31683'
              '8a9c71f70b5b5907a66f7ea49aadc409',
        ),
      ];
      for (final (counter, cipherText) in cases) {
        test('A.3.2.${counter + 1}: block counter $counter', () {
          final xchacha = XChaCha20(key);
          expect(toHex(xchacha.encrypt(plain, nonce: iv, counter: counter)),
              equals(cipherText));
          expect(
              xchacha.decrypt(fromHex(cipherText), nonce: iv, counter: counter),
              equals(plain));
        });
      }
    });

    // https://github.com/golang/crypto/blob/master/chacha20poly1305/chacha20poly1305_vectors_test.go:
    // the ciphertext of the AEAD, which starts at block 1
    test('golang-crypto test vectors for XChaCha20', () {
      for (final item in xchacha20Vectors) {
        final inp = fromHex(item['plain']!);
        final key = fromHex(item['key']!);
        final iv = fromHex(item['nonce']!);
        final out = fromHex(item['out']!).take(inp.length).toList();
        final res = XChaCha20(key).encrypt(inp, nonce: iv, counter: 1);
        expect(toHex(res), equals(toHex(out)));
      }
    });

    // See fixtures/chacha20_family_vectors.dart for the sources.
    for (final c in [0, 7]) {
      test('Go golang.org/x/crypto/chacha20 from counter $c', () {
        final nonce = List.generate(24, (i) => 0x40 + i);
        final message = List.generate(200, (i) => (i * 7 + 3) & 0xFF);
        final out = XChaCha20(key)
            .encrypt(message, nonce: nonce, counter: c == 0 ? null : c);
        expect(toHex(out), equals(chacha20FamilyVectors['raw_x_c$c']));
      });
    }
  });

  // Forms no outside vector covers: SHA-256 of the output for 200 bytes of
  // `bytes(200, 7)`, the key `bytes(k, 13)` and the nonce `bytes(n, 31)`,
  // recorded from cipherlib 0.9 with the same counter. The 32-byte nonce
  // holds the counter 2^64 - 4, four blocks before the wrap, after its first
  // 16 bytes.
  group('XChaCha20 matches 0.9', () {
    final near = [0xFC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    final cases = [
      (
        16,
        24,
        0,
        'f1317692b879d563c67b4c614e2b1531'
            'b7ee168ec01315ee485833e97f1f8e64'
      ),
      (
        32,
        24,
        0x10000000000,
        '9b9a976188ef140e87268aab0f16d9fb'
            '0a67a42c526e94379bc715e3843e590a'
      ),
      (
        16,
        28,
        1,
        'a46c7979a89d61bf5135e105d889c1a1'
            '039dbcf26a8f7eb7be735c682b3c1897'
      ),
      (
        32,
        28,
        0xFFFFFFF0,
        'a3bfb58da79f1f3677cf04c847f9d3ce'
            'a04563cc0c241551c1259e9cbf49e70d'
      ),
      (
        16,
        32,
        null,
        '398ceacd0c39da841b82d38d07dfd75c'
            '17b57a3ac952e749d5771ed7d4c71ae2'
      ),
      (
        32,
        32,
        null,
        '4f07d4a0c6cb1d7e92bde341bc50ae29'
            '1d3e7c6b599a524e2982f315727ad835'
      ),
    ];
    for (final (k, n, counter, digest) in cases) {
      test('$k-byte key, $n-byte nonce${n == 32 ? '' : ', counter $counter'}',
          () {
        final nonce = n == 32 ? withCounter(bytes(24, 31), near) : bytes(n, 31);
        final out = XChaCha20(bytes(k, 13))
            .encrypt(bytes(200, 7), nonce: nonce, counter: counter);
        expect(sha256.convert(out).hex(), equals(digest));
      });
    }
  });
}
