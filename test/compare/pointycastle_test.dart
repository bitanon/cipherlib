// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

@Tags(['vm-only'])
library;

import 'dart:typed_data' show Uint8List;

import 'package:cipherlib/cipherlib.dart' as my;
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:pointycastle/block/aes.dart';
import 'package:pointycastle/block/modes/ccm.dart';
import 'package:pointycastle/macs/cmac.dart';
import 'package:pointycastle/export.dart' show GCMBlockCipher;
import 'package:pointycastle/pointycastle.dart' as pc;
import 'package:pointycastle/stream/eax.dart';
import 'package:test/test.dart';

void main() {
  group('ChaCha20', () {
    test('pointycastle: ChaCha20/20', () {
      var key = randomBytes(32);
      var nonce = randomBytes(8);
      for (int j = 0; j < 100; ++j) {
        var text = randomBytes(j);
        var result = my.ChaCha20(key).encrypt(text, nonce: nonce, counter: 0);
        var instance = pc.StreamCipher('ChaCha20/20');
        instance.init(
          true,
          pc.ParametersWithIV(pc.KeyParameter(key), nonce),
        );
        var out = instance.process(text);
        expect(out, equals(result), reason: '[text: $j]');
      }
    });
    test('pointycastle: ChaCha7539/20', () {
      var key = randomBytes(32);
      var nonce = randomBytes(12);
      for (int j = 0; j < 100; ++j) {
        var text = randomBytes(j);
        var result = my.ChaCha20(key).encrypt(text, nonce: nonce, counter: 0);
        var instance = pc.StreamCipher('ChaCha7539/20');
        instance.init(
          true,
          pc.ParametersWithIV(pc.KeyParameter(key), nonce),
        );
        var out = instance.process(text);
        expect(out, equals(result), reason: '[text: $j]');
      }
    });
    test('pointycastle: ChaCha20/20: 16-byte key', () {
      var key = randomBytes(16);
      var nonce = randomBytes(8);
      for (int j = 0; j < 100; ++j) {
        var text = randomBytes(j);
        var result = my.ChaCha20(key).encrypt(text, nonce: nonce, counter: 0);
        var instance = pc.StreamCipher('ChaCha20/20');
        instance.init(
          true,
          pc.ParametersWithIV(pc.KeyParameter(key), nonce),
        );
        var out = instance.process(text);
        expect(out, equals(result), reason: '[text: $j]');
      }
    });
  });

  group('ChaCha20/Poly1305', () {
    test('cryptography: encryption + tag', () async {
      var key = randomBytes(32);
      for (int j = 0; j < 300; ++j) {
        var nonce = randomBytes(12);
        var text = randomBytes(j);

        var aad = randomBytes(key[0]);
        var result = my.ChaCha20Poly1305(key)
            .encryptDetached(text, nonce: nonce, aad: aad);

        var out = await crypto.Chacha20.poly1305Aead().encrypt(
          text,
          secretKey: crypto.SecretKey(key),
          nonce: nonce,
          aad: aad,
        );

        expect(out.cipherText, equals(result.cipherText),
            reason: '[text: $j, aad: ${key[0]}]');
        expect(out.mac.bytes, equals(result.tag),
            reason: '[text: $j, aad: ${key[0]}]]');
      }
    });
  });

  group('XChaCha20/Poly1305', () {
    test('cryptography: encryption + tag', () async {
      final key = randomBytes(32);
      final aead = my.XChaCha20Poly1305(key);
      for (int j = 0; j < 300; j += j < 70 ? 1 : 23) {
        final nonce = randomBytes(24);
        final text = randomBytes(j);
        final aad = randomBytes(j % 40);
        final result = aead.encryptDetached(text, nonce: nonce, aad: aad);

        final out = await crypto.Xchacha20.poly1305Aead().encrypt(
          text,
          secretKey: crypto.SecretKey(key),
          nonce: nonce,
          aad: aad,
        );

        expect(toHex(out.cipherText), equals(toHex(result.cipherText)),
            reason: '[text: $j, aad: ${aad.length}]');
        expect(toHex(out.mac.bytes), equals(toHex(result.tag)),
            reason: '[text: $j, aad: ${aad.length}]');
      }
    });
  });

  group('Salsa20', () {
    test('pointycastle', () {
      for (final k in [16, 32]) {
        var key = randomBytes(k);
        var nonce = randomBytes(8);
        var salsa = my.Salsa20(key);
        for (int j = 0; j < 300; j += j < 70 ? 1 : 23) {
          var text = randomBytes(j);
          var result = salsa.encrypt(text, nonce: nonce);
          var instance = pc.StreamCipher('Salsa20');
          instance.init(
            true,
            pc.ParametersWithIV(pc.KeyParameter(key), nonce),
          );
          var out = instance.process(text);
          expect(toHex(out), equals(toHex(result)),
              reason: '[key: $k, text: $j]');
        }
      }
    });
  });

  group('AES/GCM', () {
    // Every IV length from 1 to 70 bytes, including the lengths that are one
    // to three bytes past a whole 16-byte block (17..19, 33..35, 49..51, 65..67).
    // Those used to crash: the loop over the IV's whole 32-bit words stopped
    // one word short, so the tail loop wrote past the 16-byte counter block.
    test('pointycastle: every IV length', () {
      for (final keyLength in [16, 24, 32]) {
        final key = randomBytes(keyLength);
        final aes = my.AES(key);
        for (final textLength in [0, 1, 15, 16, 17, 40]) {
          final text = randomBytes(textLength);
          final aad = randomBytes(textLength * 2 % 40);
          for (int n = 1; n <= 70; ++n) {
            final iv = randomBytes(n);
            final reason =
                '[key: $keyLength, text: $textLength, aad: ${aad.length}, iv: $n]';

            final result =
                aes.gcm(nonceSize: n).encrypt(text, nonce: iv, aad: aad);

            final encrypter = GCMBlockCipher(AESEngine())
              ..init(
                true,
                pc.AEADParameters(pc.KeyParameter(key), 128, iv, aad),
              );
            final out = encrypter.process(Uint8List.fromList(text));

            expect(toHex(out), equals(toHex(result)), reason: reason);
          }
        }
      }
    });

    // PointyCastle makes 16-byte GCM tags only: a shorter tag is their start
    test('pointycastle: every tag size', () {
      final key = randomBytes(16);
      final aes = my.AES(key);
      for (int tagSize = 12; tagSize <= 16; ++tagSize) {
        final gcm = aes.gcm(tagSize: tagSize);
        for (int j = 0; j < 100; j += j < 40 ? 1 : 13) {
          final nonce = randomBytes(12);
          final aad = randomBytes(j % 20);
          final text = randomBytes(j);
          final result = gcm.encrypt(text, nonce: nonce, aad: aad);

          final encrypter = GCMBlockCipher(AESEngine())
            ..init(
              true,
              pc.AEADParameters(pc.KeyParameter(key), 128, nonce, aad),
            );
          final out = encrypter.process(Uint8List.fromList(text));
          expect(toHex(out.sublist(0, j + tagSize)), equals(toHex(result)),
              reason: '[tag: $tagSize, text: $j]');
        }
      }
    });
  });

  group('AES/CCM', () {
    test('pointycastle: encryption with 128-bit key', () {
      final key = randomBytes(16);
      final ccm = my.AES(key).ccm(nonceSize: 13, tagSize: 8);
      for (int j = 0; j < 200; ++j) {
        final nonce = randomBytes(13);
        final aad = randomBytes((j * 3) % 40);
        final text = randomBytes(j);
        final result = ccm.encrypt(text, nonce: nonce, aad: aad);

        final encrypter = CCMBlockCipher(AESEngine())
          ..init(
            true,
            pc.AEADParameters(pc.KeyParameter(key), 64, nonce, aad),
          );
        final out = encrypter.process(Uint8List.fromList(text));
        expect(out, equals(result), reason: '[size: $j]');

        final decrypter = CCMBlockCipher(AESEngine())
          ..init(
            false,
            pc.AEADParameters(pc.KeyParameter(key), 64, nonce, aad),
          );
        expect(decrypter.process(Uint8List.fromList(result)), equals(text),
            reason: '[size: $j]');
      }
    });

    test('pointycastle: encryption with large aad', () {
      final key = randomBytes(16);
      final nonce = randomBytes(13);
      final text = randomBytes(32);
      final ccm = my.AES(key).ccm(nonceSize: 13);
      // AAD of 0xFF00 bytes and above uses the extended length encoding
      for (final n in [0xFEFF, 0xFF00, 0x10000]) {
        final aad = randomBytes(n);
        final result = ccm.encrypt(text, nonce: nonce, aad: aad);
        final encrypter = CCMBlockCipher(AESEngine())
          ..init(
            true,
            pc.AEADParameters(pc.KeyParameter(key), 128, nonce, aad),
          );
        final out = encrypter.process(Uint8List.fromList(text));
        expect(out, equals(result), reason: '[aad: $n]');
      }
    });

    test('pointycastle: encryption with 192-bit key', () {
      final key = randomBytes(24);
      final ccm = my.AES(key).ccm(nonceSize: 13, tagSize: 10);
      for (int j = 0; j < 200; ++j) {
        final nonce = randomBytes(13);
        final aad = randomBytes((j * 5) % 40);
        final text = randomBytes(j);
        final result = ccm.encrypt(text, nonce: nonce, aad: aad);

        final encrypter = CCMBlockCipher(AESEngine())
          ..init(
            true,
            pc.AEADParameters(pc.KeyParameter(key), 80, nonce, aad),
          );
        final out = encrypter.process(Uint8List.fromList(text));
        expect(out, equals(result), reason: '[size: $j]');

        final decrypter = CCMBlockCipher(AESEngine())
          ..init(
            false,
            pc.AEADParameters(pc.KeyParameter(key), 80, nonce, aad),
          );
        expect(decrypter.process(Uint8List.fromList(result)), equals(text),
            reason: '[size: $j]');
      }
    });

    test('pointycastle: encryption with 256-bit key', () {
      final key = randomBytes(32);
      final ccm = my.AES(key).ccm(nonceSize: 13);
      for (int j = 0; j < 200; ++j) {
        final nonce = randomBytes(13);
        final aad = randomBytes((j * 7) % 40);
        final text = randomBytes(j);
        final result = ccm.encrypt(text, nonce: nonce, aad: aad);

        final encrypter = CCMBlockCipher(AESEngine())
          ..init(
            true,
            pc.AEADParameters(pc.KeyParameter(key), 128, nonce, aad),
          );
        final out = encrypter.process(Uint8List.fromList(text));
        expect(out, equals(result), reason: '[size: $j]');

        final decrypter = CCMBlockCipher(AESEngine())
          ..init(
            false,
            pc.AEADParameters(pc.KeyParameter(key), 128, nonce, aad),
          );
        expect(decrypter.process(Uint8List.fromList(result)), equals(text),
            reason: '[size: $j]');
      }
    });

    test('pointycastle: every nonce and tag size', () {
      final key = randomBytes(16);
      final aes = my.AES(key);
      for (int nonceSize = 7; nonceSize <= 13; ++nonceSize) {
        for (int tagSize = 4; tagSize <= 16; tagSize += 2) {
          final ccm = aes.ccm(nonceSize: nonceSize, tagSize: tagSize);
          for (final j in [0, 1, 16, 33]) {
            final nonce = randomBytes(nonceSize);
            final aad = randomBytes(j % 20);
            final text = randomBytes(j);
            final result = ccm.encrypt(text, nonce: nonce, aad: aad);

            final encrypter = CCMBlockCipher(AESEngine())
              ..init(
                true,
                pc.AEADParameters(
                    pc.KeyParameter(key), tagSize * 8, nonce, aad),
              );
            final out = encrypter.process(Uint8List.fromList(text));
            expect(toHex(out), equals(toHex(result)),
                reason: '[nonce: $nonceSize, tag: $tagSize, text: $j]');
          }
        }
      }
    });
  });

  group('AES/ECB', () {
    test('pointycastle: encryption with 128-bit key', () {
      var key = randomBytes(16);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var result = my.AES(key).ecb(padding: my.Padding.none).encrypt(text);
        var instance = pc.BlockCipher('AES/ECB');
        instance.init(true, pc.KeyParameter(key));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 16) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });
    test('pointycastle: encryption with 192-bit key', () {
      var key = randomBytes(24);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var result = my.AES(key).ecb(padding: my.Padding.none).encrypt(text);
        var instance = pc.BlockCipher('AES/ECB');
        instance.init(true, pc.KeyParameter(key));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 16) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });
    test('pointycastle: encryption with 256-bit key', () {
      var key = randomBytes(32);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var result = my.AES(key).ecb(padding: my.Padding.none).encrypt(text);
        var instance = pc.BlockCipher('AES/ECB');
        instance.init(true, pc.KeyParameter(key));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 16) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });
  });

  group('AES/CBC', () {
    test('pointycastle: encryption with 128-bit key', () {
      var key = randomBytes(16);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var iv = randomBytes(16);
        var result =
            my.AES(key).cbc(padding: my.Padding.none).encrypt(text, iv: iv);
        var instance = pc.BlockCipher('AES/CBC');
        instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 16) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });
    test('pointycastle: encryption with 192-bit key', () {
      var key = randomBytes(24);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var iv = randomBytes(16);
        var result =
            my.AES(key).cbc(padding: my.Padding.none).encrypt(text, iv: iv);
        var instance = pc.BlockCipher('AES/CBC');
        instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 16) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });
    test('pointycastle: encryption with 256-bit key', () {
      var key = randomBytes(32);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var iv = randomBytes(16);
        var result =
            my.AES(key).cbc(padding: my.Padding.none).encrypt(text, iv: iv);
        var instance = pc.BlockCipher('AES/CBC');
        instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 16) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });
  });

  group('AES/IGE', () {
    test('pointycastle: encryption with 128-bit key', () {
      var key = randomBytes(16);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var iv = randomBytes(32);
        var result =
            my.AES(key).ige(padding: my.Padding.none).encrypt(text, iv: iv);
        var instance = pc.BlockCipher('AES/IGE');
        instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 16) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });
    test('pointycastle: encryption with 192-bit key', () {
      var key = randomBytes(24);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var iv = randomBytes(32);
        var result =
            my.AES(key).ige(padding: my.Padding.none).encrypt(text, iv: iv);
        var instance = pc.BlockCipher('AES/IGE');
        instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 16) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });
    test('pointycastle: encryption with 256-bit key', () {
      var key = randomBytes(32);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var iv = randomBytes(32);
        var result =
            my.AES(key).ige(padding: my.Padding.none).encrypt(text, iv: iv);
        var instance = pc.BlockCipher('AES/IGE');
        instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 16) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });
  });

  group('AES/CFB-64', () {
    test('pointycastle: encryption with 128-bit key', () {
      var key = randomBytes(16);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var iv = randomBytes(16);
        var result = my.AES(key).cfb64().encrypt(text, iv: iv);
        var instance = pc.BlockCipher('AES/CFB-64');
        instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 8) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });
    test('pointycastle: encryption with 192-bit key', () {
      var key = randomBytes(24);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var iv = randomBytes(16);
        var result = my.AES(key).cfb64().encrypt(text, iv: iv);
        var instance = pc.BlockCipher('AES/CFB-64');
        instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 8) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });
    test('pointycastle: encryption with 256-bit key', () {
      var key = randomBytes(32);
      for (int j = 16; j < 300; j += 16) {
        var text = randomBytes(j);
        var iv = randomBytes(16);
        var result = my.AES(key).cfb64().encrypt(text, iv: iv);
        var instance = pc.BlockCipher('AES/CFB-64');
        instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
        var out = Uint8List(j);
        for (int i = 0; i < j; i += 8) {
          instance.processBlock(text, i, out, i);
        }
        expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
      }
    });

    group('AES/OFB-64', () {
      test('pointycastle: encryption with 128-bit key', () {
        var key = randomBytes(16);
        for (int j = 16; j < 300; j += 16) {
          var text = randomBytes(j);
          var iv = randomBytes(16);
          var result = my.AES(key).ofb64().encrypt(text, iv: iv);
          var instance = pc.BlockCipher('AES/OFB-64');
          instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
          var out = Uint8List(j);
          for (int i = 0; i < j; i += 8) {
            instance.processBlock(text, i, out, i);
          }
          expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
        }
      });
      test('pointycastle: encryption with 192-bit key', () {
        var key = randomBytes(24);
        for (int j = 16; j < 300; j += 16) {
          var text = randomBytes(j);
          var iv = randomBytes(16);
          var result = my.AES(key).ofb64().encrypt(text, iv: iv);
          var instance = pc.BlockCipher('AES/OFB-64');
          instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
          var out = Uint8List(j);
          for (int i = 0; i < j; i += 8) {
            instance.processBlock(text, i, out, i);
          }
          expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
        }
      });
      test('pointycastle: encryption with 256-bit key', () {
        var key = randomBytes(32);
        for (int j = 16; j < 300; j += 16) {
          var text = randomBytes(j);
          var iv = randomBytes(16);
          var result = my.AES(key).ofb64().encrypt(text, iv: iv);
          var instance = pc.BlockCipher('AES/OFB-64');
          instance.init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
          var out = Uint8List(j);
          for (int i = 0; i < j; i += 8) {
            instance.processBlock(text, i, out, i);
          }
          expect(toHex(out), equals(toHex(result)), reason: '[size: $j]');
        }
      });
    });
  });

  group('AES/CMAC', () {
    // AES-128 only: pointycastle 4.0.0's CMac.init makes its zero IV as long
    // as the key, so it refuses a 24- or 32-byte key.
    test('pointycastle: AES-128, every tag size and length to 300', () {
      final key = randomBytes(16);
      final aes = my.AES(key);
      for (int tagSize = 4; tagSize <= 16; ++tagSize) {
        final cmac = aes.cmac(tagSize: tagSize);
        final mac = CMac(AESEngine(), tagSize * 8)..init(pc.KeyParameter(key));
        for (int n = 0; n <= 300; n += n < 40 ? 1 : 13) {
          final text = randomBytes(n);
          expect(cmac.sign(text).hex(), toHex(mac.process(text)),
              reason: '[tag: $tagSize, text: $n]');
        }
      }
    });
  });

  group('AES/EAX', () {
    // AES-128 only: pointycastle's EAX runs on its CMac, which refuses a
    // 24- or 32-byte key
    test('pointycastle: AES-128, every tag size, nonces and lengths to 300',
        () {
      final key = randomBytes(16);
      final aes = my.AES(key);
      for (int tagSize = 4; tagSize <= 16; ++tagSize) {
        for (final nonceSize in [1, 12, 13, 16, 17, 40]) {
          final eax = aes.eax(nonceSize: nonceSize, tagSize: tagSize);
          for (int n = 0; n <= 300; n += n < 40 ? 1 : 13) {
            final nonce = randomBytes(nonceSize);
            final aad = randomBytes(n * 3 % 41);
            final text = randomBytes(n);
            final result = eax.encrypt(text, nonce: nonce, aad: aad);
            final encrypter = EAX(AESEngine())
              ..init(
                true,
                pc.AEADParameters(
                    pc.KeyParameter(key), tagSize * 8, nonce, aad),
              );
            // Its process leaves out the tag, which doFinal writes
            final out = Uint8List(n + tagSize);
            encrypter.doFinal(out, encrypter.processBytes(text, 0, n, out, 0));
            expect(toHex(result), equals(toHex(out)),
                reason: '[tag: $tagSize, nonce: $nonceSize, text: $n]');
          }
        }
      }
    });
  });
}
