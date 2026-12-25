// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

@Tags(['vm-only'])
library;

import 'dart:typed_data' show Uint8List;

import 'package:cipherlib/cipherlib.dart' as my;
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha1, sha256, sha384, sha512;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/rsa.dart'
    show $rsaPrivate, $rsaPssSign, $rsaPublic;
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:pointycastle/asymmetric/oaep.dart' show OAEPEncoding;
import 'package:pointycastle/block/aes.dart';
import 'package:pointycastle/block/modes/ccm.dart';
import 'package:pointycastle/ecc/ecdh.dart' show ECDHBasicAgreement;
import 'package:pointycastle/macs/cmac.dart';
import 'package:pointycastle/export.dart' show GCMBlockCipher;
import 'package:pointycastle/key_generators/api.dart'
    show RSAKeyGeneratorParameters;
import 'package:pointycastle/pointycastle.dart' as pc;
import 'package:pointycastle/stream/eax.dart';
import 'package:test/test.dart';

import '../rsa_utils.dart' show RsaNumbers;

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

  for (final (name, sec, sha, size, ecdh, det, ecdsa) in const [
    (
      'P-256',
      'secp256r1',
      'SHA-256',
      32,
      my.ECDH.p256(),
      my.ECDSA.p256(deterministic: true),
      my.ECDSA.p256()
    ),
    (
      'P-384',
      'secp384r1',
      'SHA-384',
      48,
      my.ECDH.p384(),
      my.ECDSA.p384(deterministic: true),
      my.ECDSA.p384()
    ),
    (
      'P-521',
      'secp521r1',
      'SHA-512',
      66,
      my.ECDH.p521(),
      my.ECDSA.p521(deterministic: true),
      my.ECDSA.p521()
    ),
    (
      'secp256k1',
      'secp256k1',
      'SHA-256',
      32,
      my.ECDH.secp256k1(),
      my.ECDSA.secp256k1(deterministic: true),
      my.ECDSA.secp256k1()
    ),
    (
      'brainpoolP256r1',
      'brainpoolp256r1',
      'SHA-256',
      32,
      my.ECDH.brainpoolP256r1(),
      my.ECDSA.brainpoolP256r1(deterministic: true),
      my.ECDSA.brainpoolP256r1()
    ),
    (
      'brainpoolP384r1',
      'brainpoolp384r1',
      'SHA-384',
      48,
      my.ECDH.brainpoolP384r1(),
      my.ECDSA.brainpoolP384r1(deterministic: true),
      my.ECDSA.brainpoolP384r1()
    ),
    (
      'brainpoolP512r1',
      'brainpoolp512r1',
      'SHA-512',
      64,
      my.ECDH.brainpoolP512r1(),
      my.ECDSA.brainpoolP512r1(deterministic: true),
      my.ECDSA.brainpoolP512r1()
    ),
  ]) {
    group('ECDH/$name', () {
      test('pointycastle: public keys and shared secrets of random keys', () {
        final params = pc.ECDomainParameters(sec);
        for (int i = 0; i < 6; ++i) {
          final a = ecdh.keygen();
          final b = ecdh.keygen();
          final d = _number(a.privateKey);
          expect(toHex(a.publicKey), toHex((params.G * d)!.getEncoded(false)),
              reason: '[pair: $i]');
          final agreement = ECDHBasicAgreement()
            ..init(pc.ECPrivateKey(d, params));
          final z = agreement.calculateAgreement(
              pc.ECPublicKey(params.curve.decodePoint(b.publicKey), params));
          expect(ecdh.sharedSecret(a.privateKey, b.publicKey).hex(),
              toHex(_bytes(z, size)),
              reason: '[pair: $i]');
        }
      });
    });

    group('ECDSA/$name', () {
      final params = pc.ECDomainParameters(sec);

      test('pointycastle: deterministic signatures, lengths to 300', () {
        // a new key for each, at the lengths around the blocks of the hashes
        for (final n in const [0, 1, 55, 56, 64, 111, 112, 128, 300]) {
          final keys = det.keygen();
          final message = randomBytes(n);
          final signer = pc.Signer('$sha/DET-ECDSA')
            ..init(
                true,
                pc.PrivateKeyParameter(
                    pc.ECPrivateKey(_number(keys.privateKey), params)));
          final rs = signer.generateSignature(message) as pc.ECSignature;
          // on secp256k1 the signature here has the lower of s and n - s
          final other = params.n - rs.s;
          final s = name == 'secp256k1' && other < rs.s ? other : rs.s;
          expect(toHex(det.sign(keys.privateKey, message)),
              toHex([..._bytes(rs.r, size), ..._bytes(s, size)]),
              reason: '[message: $n]');
        }
      });

      test('pointycastle: each verifies the signatures of the other', () {
        final random = pc.SecureRandom('Fortuna')
          ..seed(pc.KeyParameter(randomBytes(32)));
        for (final n in const [0, 1, 64, 300]) {
          final keys = ecdsa.keygen();
          final message = randomBytes(n);
          final q = params.curve.decodePoint(keys.publicKey);
          // signed with a hedged nonce here, verified there
          final mine = ecdsa.sign(keys.privateKey, message);
          final verifier = pc.Signer('$sha/ECDSA')
            ..init(false, pc.PublicKeyParameter(pc.ECPublicKey(q, params)));
          expect(
              verifier.verifySignature(
                  message,
                  pc.ECSignature(_number(mine.sublist(0, size)),
                      _number(mine.sublist(size)))),
              isTrue,
              reason: '[message: $n]');
          // signed there with a random nonce, verified here
          final signer = pc.Signer('$sha/ECDSA')
            ..init(
                true,
                pc.ParametersWithRandom(
                    pc.PrivateKeyParameter(
                        pc.ECPrivateKey(_number(keys.privateKey), params)),
                    random));
          final rs = signer.generateSignature(message) as pc.ECSignature;
          expect(
              ecdsa.verify(keys.publicKey, message,
                  [..._bytes(rs.r, size), ..._bytes(rs.s, size)]),
              isTrue,
              reason: '[message: $n]');
        }
      });
    });
  }

  group('RSA', () {
    // the two operations of a key, RSAEP and RSADP, on numbers below n
    void same(my.RSAPrivateKey key, RsaNumbers v) {
      final public = pc.AsymmetricBlockCipher('RSA')
        ..init(true,
            pc.PublicKeyParameter<pc.RSAPublicKey>(pc.RSAPublicKey(v.n, v.e)));
      final private = pc.AsymmetricBlockCipher('RSA')
        ..init(
            false,
            pc.PrivateKeyParameter<pc.RSAPrivateKey>(
                pc.RSAPrivateKey(v.n, v.d, v.p, v.q)));
      for (int i = 0; i < 4; ++i) {
        final input = _bytes(_number(randomBytes(v.size)) % v.n, v.size);
        expect(_number($rsaPublic(key.publicKey, input)!),
            _number(public.process(input)),
            reason: '[public: $i]');
        expect(
            _number($rsaPrivate(key, input)!), _number(private.process(input)),
            reason: '[private: $i]');
      }
    }

    test('pointycastle: its keys are read here, and give the same results', () {
      final generator = pc.KeyGenerator('RSA')
        ..init(pc.ParametersWithRandom(
            RSAKeyGeneratorParameters(BigInt.from(65537), 2048, 64),
            pc.SecureRandom('Fortuna')
              ..seed(pc.KeyParameter(randomBytes(32)))));
      for (int i = 0; i < 2; ++i) {
        final theirs =
            generator.generateKeyPair().privateKey as pc.RSAPrivateKey;
        final v = RsaNumbers.of(theirs.p!, theirs.q!, theirs.publicExponent!,
            theirs.privateExponent);
        final key = my.RSAPrivateKey.fromDer(v.pkcs1);
        expect(_number(key.publicKey.modulus), theirs.modulus);
        same(key, v);
        key.dispose();
      }
    });

    test('pointycastle: the keys made here give the same results there', () {
      for (final bits in [2048]) {
        final key = my.RSA.keygen(bits: bits).privateKey;
        same(key, RsaNumbers.pkcs1(key.toPkcs1()));
        key.dispose();
      }
    });

    test('pointycastle: the signatures of each verify with the other', () {
      final key = my.RSA.keygen(bits: 2048).privateKey;
      final v = RsaNumbers.pkcs1(key.toPkcs1());
      final private = pc.PrivateKeyParameter<pc.RSAPrivateKey>(
          pc.RSAPrivateKey(v.n, v.d, v.p, v.q));
      final public =
          pc.PublicKeyParameter<pc.RSAPublicKey>(pc.RSAPublicKey(v.n, v.e));
      final random = pc.SecureRandom('Fortuna')
        ..seed(pc.KeyParameter(randomBytes(32)));
      final hashes = {'SHA-256': sha256, 'SHA-384': sha384, 'SHA-512': sha512};
      hashes.forEach((name, hash) {
        final h = hash.convert(const []).bytes.length;
        for (int i = 0; i < 3; ++i) {
          final m = randomBytes(i * 70);
          // RSASSA-PKCS1-v1_5: one signature a message, the same bytes
          final old = my.RSAPKCS1(hash);
          final mine = old.sign(key, m);
          final theirs = (pc.Signer('$name/RSA')..init(true, private))
              .generateSignature(m) as pc.RSASignature;
          expect(mine, theirs.bytes, reason: '[$name pkcs1: $i]');
          expect(old.verify(key.publicKey, m, theirs.bytes), isTrue);
          expect(
              (pc.Signer('$name/RSA')..init(false, public))
                  .verifySignature(m, pc.RSASignature(mine)),
              isTrue);
          // RSASSA-PSS: the same bytes with the same salt, and a random
          // salt of each verifies with the other
          for (final s in [0, 20, h]) {
            final pss = my.RSAPSS(hash, saltLength: s);
            final salt = randomBytes(s);
            final sig = (pc.Signer('$name/PSS')
                  ..init(true, pc.ParametersWithSalt(private, salt)))
                .generateSignature(m) as pc.PSSSignature;
            expect(
                $rsaPssSign(pss, key, hash.convert(m).bytes, salt), sig.bytes,
                reason: '[$name pss $s: $i]');
            expect(pss.verify(key.publicKey, m, sig.bytes), isTrue);
            final signer = pc.Signer('$name/PSS')
              ..init(
                  false, pc.ParametersWithSaltConfiguration(public, random, s));
            expect(signer.verifySignature(m, pc.PSSSignature(pss.sign(key, m))),
                isTrue,
                reason: '[$name pss $s: $i]');
          }
        }
      });
      key.dispose();
    });

    test('pointycastle: RSAES-OAEP of each is opened by the other', () {
      final key = my.RSA.keygen(bits: 2048).privateKey;
      final v = RsaNumbers.pkcs1(key.toPkcs1());
      final private = pc.PrivateKeyParameter<pc.RSAPrivateKey>(
          pc.RSAPrivateKey(v.n, v.d, v.p, v.q));
      final public = pc.ParametersWithRandom(
          pc.PublicKeyParameter<pc.RSAPublicKey>(pc.RSAPublicKey(v.n, v.e)),
          pc.SecureRandom('Fortuna')..seed(pc.KeyParameter(randomBytes(32))));
      final hashes = {'SHA-1': sha1, 'SHA-256': sha256, 'SHA-512': sha512};
      hashes.forEach((name, hash) {
        for (final mgf in [null, 'SHA-1', 'SHA-256']) {
          final oaep =
              my.RSAOAEP(hash, mgf1Hash: mgf == null ? null : hashes[mgf]);
          final max = oaep.maxMessageSize(key.publicKey);
          for (final n in [0, 1, 40, max]) {
            for (final label in [null, randomBytes(21)]) {
              pc.AsymmetricBlockCipher theirs(bool encrypt) {
                final c = OAEPEncoding.withCustomDigest(() => pc.Digest(name),
                    pc.AsymmetricBlockCipher('RSA'), label)
                  ..init(encrypt, encrypt ? public : private);
                if (mgf != null) c.mgf1Hash = pc.Digest(mgf);
                return c;
              }

              final m = randomBytes(n);
              final reason = '[$name, $mgf, $n, ${label?.length}]';
              expect(
                  oaep.decrypt(key, theirs(true).process(m), label: label), m,
                  reason: reason);
              expect(
                  theirs(false)
                      .process(oaep.encrypt(key.publicKey, m, label: label)),
                  m,
                  reason: reason);
            }
          }
        }
      });
      key.dispose();
    });
  });
}

/// The unsigned big-endian number of [bytes].
BigInt _number(List<int> bytes) {
  var v = BigInt.zero;
  for (final b in bytes) {
    v = (v << 8) | BigInt.from(b);
  }
  return v;
}

/// The [size] big-endian bytes of [v].
Uint8List _bytes(BigInt v, int size) {
  final out = Uint8List(size);
  for (int i = size - 1; i >= 0; i--) {
    out[i] = (v & BigInt.from(0xFF)).toInt();
    v >>= 8;
  }
  return out;
}
