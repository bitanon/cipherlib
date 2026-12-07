// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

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
            throwsA(isA<StateError>()));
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
          expect(cb, throwsArgumentError, reason: 'length: $i');
        }
      }
    });

    test('Counter is not expected with 32-byte nonce', () {
      final key = Uint8List(32);
      final iv = Uint8List(32);
      final c = Nonce64.zero();
      expect(() => XSalsa20(key, iv, c).poly1305(), throwsArgumentError);
    });

    test('The nonce should be either 24 or 32 bytes', () {
      var key = Uint8List(32);
      for (int i = 0; i < 100; ++i) {
        void cb() => xsalsa20poly1305([1], key, nonce: Uint8List(i));
        if (i == 24 || i == 32) {
          expect(() => cb(), returnsNormally, reason: 'length: $i');
        } else {
          expect(cb, throwsArgumentError, reason: 'length: $i');
        }
      }
    });
  });
}
