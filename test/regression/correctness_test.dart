// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

const R = randomBytes;
const rand = 'random';

class P {
  const P(this._internal);
  final List<dynamic> _internal;
  @override
  String toString() => _internal.map((x) => '$x').join('/');
}

/// A mode that takes an IV, a tweak or a nonce in each call, called with
/// one, for messages of [minLength] to [maxLength] bytes.
class WithIV {
  const WithIV(
    this.name,
    this.encrypt,
    this.decrypt, {
    this.minLength = 0,
    this.maxLength,
  });
  final String name;
  final Uint8List Function(List<int> message) encrypt;
  final Uint8List Function(List<int> cipherText) decrypt;
  final int minLength;
  final int? maxLength;
}

void main() {
  final ciphers = <P, dynamic>{};

  // Test messages
  final messages = [
    ...List.generate(25, (i) => i), // 0 to 24
    16, 44, 64, 256, 2040, 3192, 5050, 124568
  ].map(R).toList();

  // A random block counter below 2^48, exact on every platform
  final counter = R(6).fold<int>(0, (a, b) => a * 256 + b);

  // A random 32-bit block counter below 2^31, which leaves room for the
  // longest message
  final counter32 = R(4).fold<int>(0, (a, b) => a * 256 + b) >>> 1;

  // Additional authenticated data
  final aadsList = [0, 1, 3, 9, 15, 16, 17, 32, 63, 229].map(R).toList();

  // Padding schemes
  final paddingList = [Padding.byte, Padding.ansi, Padding.pkcs7];

  // ------------------------------------------------------------
  // XOR
  // ------------------------------------------------------------
  for (int i = 1; i < 10; i <<= 1) {
    ciphers.addAll({
      P([i]): XOR(R(i << 1)),
    });
  }
  // ------------------------------------------------------------
  // Salsa20
  // ------------------------------------------------------------
  for (final k in [16, 32]) {
    final salsa = Salsa20(R(k));
    final n8 = R(8);
    final n16 = R(16);
    ciphers.addAll({
      P([k, 8, null]): WithIV(
        salsa.name,
        (m) => salsa.encrypt(m, nonce: n8),
        (c) => salsa.decrypt(c, nonce: n8),
      ),
      P([k, 16, null]): WithIV(
        salsa.name,
        (m) => salsa.encrypt(m, nonce: n16),
        (c) => salsa.decrypt(c, nonce: n16),
      ),
      P([k, 8, rand]): WithIV(
        salsa.name,
        (m) => salsa.encrypt(m, nonce: n8, counter: counter),
        (c) => salsa.decrypt(c, nonce: n8, counter: counter),
      ),
    });
  }
  // ------------------------------------------------------------
  // XSalsa20
  // ------------------------------------------------------------
  for (final k in [16, 32]) {
    final xsalsa = XSalsa20(R(k));
    final n24 = R(24);
    final n32 = R(32);
    ciphers.addAll({
      P([k, 24, null]): WithIV(
        xsalsa.name,
        (m) => xsalsa.encrypt(m, nonce: n24),
        (c) => xsalsa.decrypt(c, nonce: n24),
      ),
      P([k, 32, null]): WithIV(
        xsalsa.name,
        (m) => xsalsa.encrypt(m, nonce: n32),
        (c) => xsalsa.decrypt(c, nonce: n32),
      ),
      P([k, 24, rand]): WithIV(
        xsalsa.name,
        (m) => xsalsa.encrypt(m, nonce: n24, counter: counter),
        (c) => xsalsa.decrypt(c, nonce: n24, counter: counter),
      ),
    });
  }
  // ------------------------------------------------------------
  // XSalsa20-Poly1305
  // ------------------------------------------------------------
  ciphers.addAll({
    P([32, 24]): XSalsa20Poly1305(R(32)),
  });
  // ------------------------------------------------------------
  // ChaCha20
  // ------------------------------------------------------------
  for (final k in [16, 32]) {
    final chacha = ChaCha20(R(k));
    final n8 = R(8);
    final n12 = R(12);
    final n16 = R(16);
    ciphers.addAll({
      P([k, 8, null]): WithIV(
        chacha.name,
        (m) => chacha.encrypt(m, nonce: n8),
        (c) => chacha.decrypt(c, nonce: n8),
      ),
      P([k, 12, null]): WithIV(
        chacha.name,
        (m) => chacha.encrypt(m, nonce: n12),
        (c) => chacha.decrypt(c, nonce: n12),
      ),
      P([k, 16, null]): WithIV(
        chacha.name,
        (m) => chacha.encrypt(m, nonce: n16),
        (c) => chacha.decrypt(c, nonce: n16),
      ),
      P([k, 8, rand]): WithIV(
        chacha.name,
        (m) => chacha.encrypt(m, nonce: n8, counter: counter),
        (c) => chacha.decrypt(c, nonce: n8, counter: counter),
      ),
      P([k, 12, rand]): WithIV(
        chacha.name,
        (m) => chacha.encrypt(m, nonce: n12, counter: counter32),
        (c) => chacha.decrypt(c, nonce: n12, counter: counter32),
      ),
    });
  }
  // ------------------------------------------------------------
  // XChaCha20
  // ------------------------------------------------------------
  for (final k in [16, 32]) {
    final xchacha = XChaCha20(R(k));
    final n24 = R(24);
    final n28 = R(28);
    final n32 = R(32);
    ciphers.addAll({
      P([k, 24, null]): WithIV(
        xchacha.name,
        (m) => xchacha.encrypt(m, nonce: n24),
        (c) => xchacha.decrypt(c, nonce: n24),
      ),
      P([k, 28, null]): WithIV(
        xchacha.name,
        (m) => xchacha.encrypt(m, nonce: n28),
        (c) => xchacha.decrypt(c, nonce: n28),
      ),
      P([k, 32, null]): WithIV(
        xchacha.name,
        (m) => xchacha.encrypt(m, nonce: n32),
        (c) => xchacha.decrypt(c, nonce: n32),
      ),
      P([k, 24, rand]): WithIV(
        xchacha.name,
        (m) => xchacha.encrypt(m, nonce: n24, counter: counter),
        (c) => xchacha.decrypt(c, nonce: n24, counter: counter),
      ),
      P([k, 28, rand]): WithIV(
        xchacha.name,
        (m) => xchacha.encrypt(m, nonce: n28, counter: counter32),
        (c) => xchacha.decrypt(c, nonce: n28, counter: counter32),
      ),
    });
  }
  // ------------------------------------------------------------
  // ChaCha20-Poly1305 and XChaCha20-Poly1305
  // ------------------------------------------------------------
  ciphers.addAll({
    P([32, 12]): ChaCha20Poly1305(R(32)),
    P([32, 8]): ChaCha20Poly1305.original(R(32)),
    P([32, 24]): XChaCha20Poly1305(R(32)),
  });
  // ------------------------------------------------------------
  // AES-CBC
  // ------------------------------------------------------------
  for (final p in paddingList) {
    for (final k in [16, 24, 32]) {
      final cbc = AES(R(k)).cbc(padding: p);
      final iv = R(16);
      ciphers.addAll({
        P([k, p.name]): WithIV(
          cbc.name,
          (m) => cbc.encrypt(m, iv: iv),
          (c) => cbc.decrypt(c, iv: iv),
        ),
      });
    }
  }
  // ------------------------------------------------------------
  // AES-CCM
  // ------------------------------------------------------------
  for (final k in [16, 24, 32]) {
    for (final t in [4, 8, 12, 16]) {
      for (final A in [null, ...aadsList]) {
        final ts = 'tag=$t';
        final al = 'aad=${A?.length}';
        ciphers.addAll({
          P([k, 7, ts, al]): AES(R(k)).ccm(R(7), tagSize: t, aad: A),
          P([k, 13, ts, al]): AES(R(k)).ccm(R(13), tagSize: t, aad: A),
        });
      }
    }
  }
  // ------------------------------------------------------------
  // AES-CFB
  // ------------------------------------------------------------
  for (final k in [16, 24, 32]) {
    for (final b in [1, 5, 8, 11, 16]) {
      final cfb = AES(R(k)).cfb(sbyte: b);
      final iv = R(16);
      ciphers.addAll({
        P([k, b]): WithIV(
          cfb.name,
          (m) => cfb.encrypt(m, iv: iv),
          (c) => cfb.decrypt(c, iv: iv),
        ),
      });
    }
  }
  // ------------------------------------------------------------
  // AES-CTR
  // ------------------------------------------------------------
  for (final k in [16, 24, 32]) {
    for (final c in [1, 13, 64, 43, 128]) {
      final ctr = AES(R(k)).ctr(counterBits: c);
      final iv = R(16);
      ciphers.addAll({
        P([k, c]): WithIV(
          ctr.name,
          (m) => ctr.encrypt(m, iv: iv),
          (t) => ctr.decrypt(t, iv: iv),
          // 2^c blocks of 16 bytes
          maxLength: c < 32 ? 16 << c : null,
        ),
      });
    }
  }
  // ------------------------------------------------------------
  // AES-ECB
  // ------------------------------------------------------------
  for (final p in paddingList) {
    for (final k in [16, 24, 32]) {
      ciphers.addAll({
        P([k, p.name]): AES(R(k)).ecb(padding: p),
      });
    }
  }
  // ------------------------------------------------------------
  // AES-GCM
  // ------------------------------------------------------------
  for (final k in [16, 24, 32]) {
    for (final t in [1, 5, 8, 11, 16]) {
      for (final A in [null, ...aadsList]) {
        final ts = 'tag=$t';
        final al = 'aad=${A?.length}';
        ciphers.addAll({
          P([k, 0, ts, al]): AES(R(k)).gcm(R(0), tagSize: t, aad: A),
          P([k, 16, ts, al]): AES(R(k)).gcm(R(16), tagSize: t, aad: A),
          P([k, 32, ts, al]): AES(R(k)).gcm(R(128), tagSize: t, aad: A),
        });
      }
    }
  }
  // ------------------------------------------------------------
  // AES-IGE
  // ------------------------------------------------------------
  for (final p in paddingList) {
    for (final k in [16, 24, 32]) {
      final ige = AES(R(k)).ige(padding: p);
      final iv16 = R(16);
      final iv32 = R(32);
      ciphers.addAll({
        P([k, 16, p.name]): WithIV(
          ige.name,
          (m) => ige.encrypt(m, iv: iv16),
          (c) => ige.decrypt(c, iv: iv16),
        ),
        P([k, 32, p.name]): WithIV(
          ige.name,
          (m) => ige.encrypt(m, iv: iv32),
          (c) => ige.decrypt(c, iv: iv32),
        ),
      });
    }
  }
  // ------------------------------------------------------------
  // AES-OFB
  // ------------------------------------------------------------
  for (final k in [16, 24, 32]) {
    for (final b in [1, 5, 8, 11, 16]) {
      final ofb = AES(R(k)).ofb(sbyte: b);
      final iv = R(16);
      ciphers.addAll({
        P([k, b]): WithIV(
          ofb.name,
          (m) => ofb.encrypt(m, iv: iv),
          (c) => ofb.decrypt(c, iv: iv),
        ),
      });
    }
  }
  // ------------------------------------------------------------
  // AES-PCBC
  // ------------------------------------------------------------
  for (final p in paddingList) {
    for (final k in [16, 24, 32]) {
      final pcbc = AES(R(k)).pcbc(padding: p);
      final iv = R(16);
      ciphers.addAll({
        P([k, p.name]): WithIV(
          pcbc.name,
          (m) => pcbc.encrypt(m, iv: iv),
          (c) => pcbc.decrypt(c, iv: iv),
        ),
      });
    }
  }
  // ------------------------------------------------------------
  // AES-XTS
  // ------------------------------------------------------------
  for (final k in [32, 64]) {
    final xts = AES.xts(R(k));
    final tweak = R(16);
    ciphers.addAll({
      P([k, 16]): WithIV(
        xts.name,
        (m) => xts.encrypt(m, tweak: tweak),
        (c) => xts.decrypt(c, tweak: tweak),
        // a unit is at least one block
        minLength: 16,
      ),
    });
  }
  // ------------------------------------------------------------
  // Blowfish
  // ------------------------------------------------------------
  for (final p in paddingList) {
    for (final k in [4, 16, 56]) {
      final cbc = Blowfish(R(k)).cbc(padding: p);
      final iv = R(8);
      ciphers.addAll({
        P([k, p.name]): Blowfish(R(k)).ecb(padding: p),
        P([k, 8, p.name]): WithIV(
          cbc.name,
          (m) => cbc.encrypt(m, iv: iv),
          (c) => cbc.decrypt(c, iv: iv),
        ),
      });
    }
  }
  for (final k in [4, 16, 56]) {
    for (final c in [1, 13, 64]) {
      final ctr = Blowfish(R(k)).ctr(counterBits: c);
      final iv = R(8);
      ciphers.addAll({
        P([k, 8, c]): WithIV(
          ctr.name,
          (m) => ctr.encrypt(m, iv: iv),
          (t) => ctr.decrypt(t, iv: iv),
          // 2^c blocks of 8 bytes
          maxLength: c < 32 ? 8 << c : null,
        ),
      });
    }
  }
  // ------------------------------------------------------------
  // Twofish
  // ------------------------------------------------------------
  for (final p in paddingList) {
    for (final k in [16, 24, 32]) {
      final cbc = Twofish(R(k)).cbc(padding: p);
      final iv = R(16);
      ciphers.addAll({
        P([k, p.name]): Twofish(R(k)).ecb(padding: p),
        P([k, 16, p.name]): WithIV(
          cbc.name,
          (m) => cbc.encrypt(m, iv: iv),
          (c) => cbc.decrypt(c, iv: iv),
        ),
      });
    }
  }
  for (final k in [16, 24, 32]) {
    for (final c in [1, 64, 128]) {
      final ctr = Twofish(R(k)).ctr(counterBits: c);
      final iv = R(16);
      ciphers.addAll({
        P([k, 16, c]): WithIV(
          ctr.name,
          (m) => ctr.encrypt(m, iv: iv),
          (t) => ctr.decrypt(t, iv: iv),
          // 2^c blocks of 16 bytes
          maxLength: c < 32 ? 16 << c : null,
        ),
      });
    }
  }

  // ------------------------------------------------------------
  // Test all ciphers
  // ------------------------------------------------------------
  for (final entry in ciphers.entries) {
    final cipher = entry.value;
    if (cipher is AEAD) {
      test('seal and open: ${cipher.name}: ${entry.key}', () {
        // secretbox takes no additional data
        final aads = cipher is XSalsa20Poly1305 ? [null] : [null, ...aadsList];
        for (final message in messages) {
          final reason = '[size: ${message.length}]';
          // an 8-byte nonce is too short to seal
          if (cipher.nonceSize >= 12) {
            expect(cipher.open(cipher.seal(message)), equals(message),
                reason: reason);
          }
          final nonce = R(cipher.nonceSize);
          for (final aad in aads) {
            final sealed = cipher.encrypt(message, nonce: nonce, aad: aad);
            expect(
                cipher.decrypt(sealed, nonce: nonce, aad: aad), equals(message),
                reason: '[size: ${message.length}, aad: ${aad?.length}]');
          }
        }
      });
    } else {
      Uint8List encrypted, decrypted;
      test('encrypt <-> decrypt: ${cipher.name}: ${entry.key}', () {
        for (final message in messages) {
          // a CTR counter of c bits takes up to 2^c blocks
          if (cipher is WithIV &&
              (message.length < cipher.minLength ||
                  (cipher.maxLength != null &&
                      message.length > cipher.maxLength!))) {
            continue;
          }
          // RFC 3610 limits the message size to 2^(8 * (15 - nonce length))
          if (cipher is AESInCCMMode &&
              BigInt.from(message.length) >=
                  (BigInt.one << (8 * (15 - cipher.iv.length)))) {
            continue;
          }
          if (cipher is CipherPair ||
              cipher is XOR ||
              cipher is AESECB ||
              cipher is BlowfishECB ||
              cipher is TwofishECB ||
              cipher is WithIV) {
            encrypted = cipher.encrypt(message);
            decrypted = cipher.decrypt(encrypted);
          } else {
            encrypted = cipher.convert(message);
            decrypted = cipher.convert(encrypted);
          }
          expect(decrypted, equals(message),
              reason: '[size: ${message.length}]');
        }
      });
    }
  }
}
