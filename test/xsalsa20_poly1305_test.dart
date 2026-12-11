// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'utils.dart';

void main() {
  group('XSalsa20-Poly1305 parameters', () {
    test('name', () {
      expect(XSalsa20(Uint8List(32)).poly1305().name, "XSalsa20/Poly1305");
    });

    test('accepts empty message', () {
      final key = randomNumbers(32);
      final res = xsalsa20poly1305([], key);
      expect(res.data, equals([]));
      expect(res.mac.bytes.length, equals(16));
      final out = xsalsa20poly1305([], key, nonce: res.iv, mac: res.mac.bytes);
      expect(out.data, equals([]));
      expect(out.mac.hex(), equals(res.mac.hex()));
    });

    test('returns the original nonce', () {
      final key = Uint8List(32);
      final nonce = List.filled(32, 1);
      final algo = XSalsa20(key, nonce).poly1305();
      expect(algo.cipher.iv, equals(nonce));
    });

    test('iv getter forwards nonce from cipher', () {
      final key = Uint8List(32);
      final nonce = List.filled(24, 7);
      final algo = XSalsa20(key, nonce).poly1305();
      expect(algo.iv, equals(algo.cipher.iv));
      expect(algo.iv, equals(nonce));
    });

    test('random nonce is used if nonce is null, ', () {
      var key = randomNumbers(32);
      var text = randomBytes(100);
      var out = xsalsa20poly1305(text, key);
      expect(out.data, isNotEmpty);
      expect(out.data, isNot(equals(text)));
      var out2 = xsalsa20poly1305(text, key);
      expect(out2, isNot(equals(out)));
    });

    test('subkey is same as internal key', () {
      var x = XSalsa20(Uint8List(32)).poly1305();
      expect(x.cipher.subkey, equals(x.cipher.internal.key));
    });

    test('subnonce is same as internal iv', () {
      var x = XSalsa20(Uint8List(32)).poly1305();
      expect(x.cipher.subnonce, equals(x.cipher.internal.iv));
    });
  });

  group('XSalsa20-Poly1305 known answers', () {
    // https://github.com/jedisct1/libsodium/blob/master/test/default/secretbox_easy.c
    // and its .exp file. libsodium's secretbox seals the message with the
    // keystream from byte 32 of block 0; the one-time key is bytes 0..31.
    group('libsodium secretbox_easy', () {
      final key = fromHex(
        '1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389',
      );
      final nonce = fromHex('69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37');
      final plain = fromHex(
        'be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc'
        'e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31'
        '0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde'
        '048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f937763848645e0705',
      );
      final cipher = fromHex(
        '8e993b9f48681273c29650ba32fc76ce48332ea7164d96a4476fb8c531a1186a'
        'c0dfc17c98dce87b4da7f011ec48c97271d2c20f9b928fe2270d6fb863d51738'
        'b48eeee314a7cc8ab932164548e526ae90224368517acfeabd6bb3732bc0e9da'
        '99832b61ca01b6de56244a9e88d5f9b37973f622a43d14a6599b1f654cb45a74'
        'e355a5',
      );
      // The libsodium tag is Poly1305 over the bare ciphertext.
      final tag = fromHex('f3ffc7703f9400e52a7dfb4b3d3305d9');

      test('ciphertext', () {
        final res = xsalsa20poly1305(plain, key, nonce: nonce);
        expect(res.data, equals(cipher));
      });

      test('one-time key and libsodium tag', () {
        final algo = XSalsa20(key, nonce).poly1305();
        // The Poly1305 key is the first 32 bytes of the block-0 keystream.
        expect(
          algo.algo.keypair,
          equals(XSalsa20(key, nonce).convert(Uint8List(32))),
        );
        // Recompute the tag the way libsodium does: Poly1305 over the bare
        // ciphertext, no padding and no length block. cipherlib's own tag adds
        // those, so it differs by design.
        expect(poly1305auth(cipher, algo.algo.keypair).bytes, equals(tag));
        expect(algo.sign(cipher).mac.bytes, isNot(equals(tag)));
      });

      test('open', () {
        final opened = xsalsa20poly1305(
          cipher,
          key,
          nonce: nonce,
          mac: xsalsa20poly1305(plain, key, nonce: nonce).mac.bytes,
        );
        expect(opened.data, equals(plain));
      });
    });
  });

  group('XSalsa20-Poly1305 round trip', () {
    test('sign and verify', () {
      for (int i = 1; i < 100; ++i) {
        final key = randomBytes(32);
        final iv = randomBytes(24);
        final aad = randomBytes(key[0]);
        final message = randomBytes(i);
        final res = xsalsa20poly1305(
          message,
          key,
          nonce: iv,
          aad: aad,
        );
        final verify = xsalsa20poly1305(
          res.data,
          key,
          nonce: iv,
          aad: aad,
          mac: res.mac.bytes,
        );
        expect(verify.data, equals(message));
        expect(res.mac.hex(), isNot(equals(verify.mac.hex())));
        expect(
            () => xsalsa20poly1305(
                  res.data,
                  key,
                  nonce: iv,
                  aad: aad,
                  mac: verify.mac.bytes,
                ),
            throwsWith<StateError>(
                'Bad state: Message authenticity check failed'));
      }
    });
  });

  group('XSalsa20-Poly1305 paths agree', () {
    test('reset iv', () {
      var x = XSalsa20(Uint8List(32)).poly1305();
      var iv = [...x.cipher.iv];
      var key = [...x.cipher.key];
      var hkey = [...x.algo.keypair];
      var subkey = [...x.cipher.subkey];
      var subnonce = [...x.cipher.subnonce];

      var tag1 = x.sign(const [1, 2, 3, 4]).mac.bytes;
      x.resetIV();

      expect(key, equals(x.cipher.key));
      expect(iv, isNot(equals(x.cipher.iv)));
      expect(subnonce, isNot(equals(x.cipher.subnonce)));
      expect(subkey, isNot(equals(x.cipher.subkey)));
      expect(hkey, isNot(equals(x.algo.keypair)));

      var tag2 = x.sign(const [1, 2, 3, 4]).mac.bytes;
      expect(tag1, isNot(equals(tag2)));
    });
  });

  group('XSalsa20-Poly1305 rejection', () {
    test('The key should be either 16 or 32 bytes', () {
      for (int i = 0; i < 100; ++i) {
        void cb() => xsalsa20poly1305([1], Uint8List(i));
        if (i == 16 || i == 32) {
          expect(() => cb(), returnsNormally, reason: 'length: $i');
        } else {
          expect(
              cb,
              throwsWith<ArgumentError>(
                  'Invalid argument(s): The key should be either 16 or 32 bytes'),
              reason: 'length: $i');
        }
      }
    });

    test('Counter is not expected with 32-byte nonce', () {
      final key = Uint8List(32);
      final iv = Uint8List(32);
      final c = Nonce64.zero();
      expect(
          () => XSalsa20(key, iv, c).poly1305(),
          throwsWith<ArgumentError>(
              'Invalid argument(s): Counter is not expected with 32-byte nonce'));
    });

    test('The nonce should be either 24 or 32 bytes', () {
      var key = Uint8List(32);
      for (int i = 0; i < 100; ++i) {
        void cb() => xsalsa20poly1305([1], key, nonce: Uint8List(i));
        if (i == 24 || i == 32) {
          expect(() => cb(), returnsNormally, reason: 'length: $i');
        } else {
          expect(
              cb,
              throwsWith<ArgumentError>(
                  'Invalid argument(s): The nonce should be either 24 or 32 bytes'),
              reason: 'length: $i');
        }
      }
    });
  });
}
