// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'utils.dart';

void main() {
  group('Salsa20-Poly1305 parameters', () {
    test('name', () {
      expect(Salsa20(Uint8List(32)).poly1305().name, "Salsa20/Poly1305");
    });

    test('accepts empty message', () {
      final key = randomNumbers(32);
      final res = salsa20poly1305([], key);
      expect(res.data, equals([]));
      expect(res.mac.bytes.length, equals(16));
      final out = salsa20poly1305([], key, nonce: res.iv, mac: res.mac.bytes);
      expect(out.data, equals([]));
      expect(out.mac.hex(), equals(res.mac.hex()));
    });

    test('returns the original nonce', () {
      final key = Uint8List(32);
      final nonce = List.filled(16, 1);
      final algo = Salsa20(key, nonce).poly1305();
      expect(algo.cipher.iv, equals(nonce));
    });

    test('random nonce is used if nonce is null, ', () {
      var key = randomNumbers(32);
      var text = randomBytes(100);
      var out = salsa20poly1305(text, key);
      expect(out.data, isNotEmpty);
      expect(out.data, isNot(equals(text)));
      var out2 = salsa20poly1305(text, key);
      expect(out2, isNot(equals(out)));
    });

    test('sign and verify', () {
      for (int i = 0; i < 100; ++i) {
        final key = randomBytes(32);
        final iv = randomBytes(16);
        final aad = randomBytes(key[0]);
        final message = randomBytes(i);
        final instance = Salsa20(key, iv).poly1305();
        final res = instance.sign(message, aad);
        expect(instance.verify(res.data, res.mac.bytes, aad), isTrue);
      }
    });

    // secretbox layout: the Poly1305 key is bytes 0..31 of block 0 and the
    // message is encrypted from byte 32 of the same block, so the key can
    // never be recovered from the ciphertext.
    test('message keystream starts at byte 32 of block 0', () {
      for (final nonceSize in [8, 16]) {
        final key = randomBytes(32);
        final nonce = randomBytes(nonceSize);
        final seen = randomBytes(96);

        final cipher = Salsa20(key, nonce);
        // 32 bytes of Poly1305 key, then 96 bytes of message keystream.
        final keystream = cipher.convert(Uint8List(32 + 96));
        final sealed = cipher.poly1305().sign(seen);

        // Ciphertext = keystream[32..] XOR plaintext.
        for (int i = 0; i < seen.length; ++i) {
          expect(sealed.data[i], keystream[32 + i] ^ seen[i],
              reason: '[nonce: $nonceSize, i: $i]');
        }
        // The Poly1305 one-time key is exactly keystream[0..32].
        expect(cipher.poly1305().algo.keypair, keystream.sublist(0, 32));
      }
    });

    // The ciphertext must not share a buffer with the keystream prefix that
    // becomes the Poly1305 key, or `result.data.buffer` would hand it out.
    test('ciphertext does not expose the one-time key through its buffer', () {
      for (final nonceSize in [8, 16]) {
        for (final length in [0, 10, 32, 100]) {
          final key = randomBytes(32);
          final nonce = randomBytes(nonceSize);
          final cipher = Salsa20(key, nonce);
          final otk = cipher.poly1305().algo.keypair;

          final res = cipher.poly1305().sign(randomBytes(length));
          expect(res.data, hasLength(length),
              reason: '[nonce: $nonceSize, length: $length]');
          // The whole buffer is the ciphertext: no hidden prefix.
          expect(res.data.offsetInBytes, 0,
              reason: '[nonce: $nonceSize, length: $length]');
          expect(res.data.buffer.lengthInBytes, length,
              reason: '[nonce: $nonceSize, length: $length]');
          // The first 32 keystream bytes are the Poly1305 key; the buffer
          // must never start with them.
          if (length > 0) {
            final head = length < 32 ? length : 32;
            expect(
              res.data.buffer.asUint8List(0, head),
              isNot(equals(otk.sublist(0, head))),
              reason: '[nonce: $nonceSize, length: $length]',
            );
          }
        }
      }
    });
  });

  group('Salsa20-Poly1305 paths agree', () {
    // The stream path starts the keystream 32 bytes into block 0 too, so it
    // must seal exactly what the one-shot path seals, at every boundary.
    test('bind output matches convert output across uneven chunks', () async {
      for (final nonceSize in [8, 16]) {
        for (final length in [0, 1, 31, 32, 33, 63, 64, 65, 95, 96, 127, 200]) {
          final key = randomBytes(32);
          final nonce = randomBytes(nonceSize);
          final message = randomBytes(length);
          final aad = randomBytes(5);
          final reason = '[nonce: $nonceSize, length: $length]';

          final chunks = <List<int>>[];
          for (int i = 0; i < length; i += 7) {
            chunks.add(message.sublist(i, i + 7 < length ? i + 7 : length));
          }

          final oneShot = Salsa20(key, nonce).poly1305().sign(message, aad);
          final stream = Salsa20(key, nonce).poly1305().signStream(
                Stream<List<int>>.fromIterable(chunks),
                aad,
              );
          final output = await stream.toList();

          expect(output.expand((c) => c), equals(oneShot.data), reason: reason);
          expect((await stream.mac).bytes, equals(oneShot.mac.bytes),
              reason: reason);

          // Chunks are copies, never the reused keystream block.
          for (int i = 1; i < output.length; ++i) {
            expect(identical(output[i - 1], output[i]), isFalse,
                reason: reason);
          }
        }
      }
    });

    test('reset iv', () {
      var x = Salsa20(Uint8List(32)).poly1305();
      var iv = [...x.iv];
      var key1 = [...x.cipher.key];
      var key2 = [...x.algo.keypair];
      var tag1 = x.sign(const [1, 2, 3, 4]).mac.bytes;
      x.resetIV();
      expect(iv, isNot(equals(x.iv)));
      expect(key1, equals(x.cipher.key));
      expect(key2, isNot(equals(x.algo.keypair)));
      var tag2 = x.sign(const [1, 2, 3, 4]).mac.bytes;
      expect(tag1, isNot(equals(tag2)));
    });
  });

  group('Salsa20-Poly1305 rejection', () {
    test('The key should be either 16 or 32 bytes', () {
      for (int i = 0; i < 100; ++i) {
        void cb() => salsa20poly1305([1], Uint8List(i));
        if (i == 16 || i == 32) {
          expect(() => cb(), returnsNormally, reason: 'length: $i');
        } else {
          expect(
              cb,
              throwsWith<ArgumentError>(
                  'Invalid argument (key): length must be one of [16, 32] bytes: $i'),
              reason: 'length: $i');
        }
      }
    });

    test('Counter is not expected with 32-byte nonce', () {
      final key = Uint8List(32);
      final iv = Uint8List(32);
      final c = Nonce64.zero();
      expect(
          () => Salsa20(key, iv, c).poly1305(),
          throwsWith<ArgumentError>(
              'Invalid argument (nonce): length must be one of [8, 16] bytes: 32'));
    });

    test('The nonce should be either 8 or 16 bytes', () {
      var key = Uint8List(32);
      for (int i = 0; i < 100; ++i) {
        void cb() => salsa20poly1305([1], key, nonce: Uint8List(i));
        if (i == 8 || i == 16) {
          expect(() => cb(), returnsNormally, reason: 'length: $i');
        } else {
          expect(
              cb,
              throwsWith<ArgumentError>(
                  'Invalid argument (nonce): length must be one of [8, 16] bytes: $i'),
              reason: 'length: $i');
        }
      }
    });

    test('decrypt with invalid mac', () {
      var key = Uint8List(32);
      var nonce = Uint8List(16);
      var sample = Uint8List(150);
      var aad = Uint8List(16);
      var res = salsa20poly1305(
        sample,
        key,
        nonce: nonce,
        aad: aad,
      );
      expect(
        () => salsa20poly1305(
          res.data,
          key,
          mac: Uint8List(16),
          nonce: nonce,
          aad: aad,
        ),
        throwsWith<StateError>('Bad state: Message authenticity check failed'),
      );
    });
  });
}
