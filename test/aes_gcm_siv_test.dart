// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'aead_chunked_contract.dart';
import 'aead_contract.dart';
import 'fixtures/aes_gcm_siv_vectors.dart';
import 'utils.dart';

/// POLYVAL's modulus, x^128 + x^127 + x^126 + x^121 + 1 (RFC 8452,
/// section 3).
final _modulus = (BigInt.one << 128) |
    (BigInt.one << 127) |
    (BigInt.one << 126) |
    (BigInt.one << 121) |
    BigInt.one;

/// The field element of a 16-byte block: byte i holds the coefficients of
/// x^(8i) to x^(8i + 7), from its least significant bit.
BigInt _toElement(List<int> block) {
  var x = BigInt.zero;
  for (int i = 15; i >= 0; --i) {
    x = (x << 8) | BigInt.from(block[i]);
  }
  return x;
}

Uint8List _fromElement(BigInt x) => Uint8List.fromList([
      for (int i = 0; i < 16; ++i) ((x >> (8 * i)) & BigInt.from(0xFF)).toInt(),
    ]);

/// dot(a, b) = a * b * x^-128 (RFC 8452, section 3): the carry-less
/// product, then 128 divisions by x, each adding the modulus first when
/// the lowest coefficient is set. What is left has a degree under 128.
BigInt _dot(BigInt a, BigInt b) {
  var r = BigInt.zero;
  for (int i = 0; i < 128; ++i) {
    if ((b >> i).isOdd) {
      r ^= a << i;
    }
  }
  for (int i = 0; i < 128; ++i) {
    if (r.isOdd) {
      r ^= _modulus;
    }
    r >>= 1;
  }
  return r;
}

/// POLYVAL(H, X_1, ..., X_s) over the blocks of [input] (RFC 8452,
/// section 3), written from the field definition, not from GHASH.
Uint8List polyval(List<int> h, List<int> input) {
  final key = _toElement(h);
  var s = BigInt.zero;
  for (int i = 0; i < input.length; i += 16) {
    s = _dot(s ^ _toElement(input.sublist(i, i + 16)), key);
  }
  return _fromElement(s);
}

List<int> _pad16(List<int> bytes) =>
    [...bytes, ...List.filled((16 - bytes.length % 16) % 16, 0)];

List<int> _le64(int value) {
  final v = BigInt.from(value);
  return [
    for (int i = 0; i < 8; ++i) ((v >> (8 * i)) & BigInt.from(0xFF)).toInt()
  ];
}

/// AES-GCM-SIV written from RFC 8452, section 4, on top of AES in ECB mode:
/// the ciphertext, then the tag.
Uint8List referenceGCMSIV(
  List<int> key,
  List<int> nonce,
  List<int> aad,
  List<int> plain,
) {
  final keyGenerating = AES(key).ecb(padding: Padding.none);
  List<int> half(int i) =>
      keyGenerating.encrypt([i, 0, 0, 0, ...nonce]).sublist(0, 8);
  final authKey = [...half(0), ...half(1)];
  final encKey = [
    ...half(2),
    ...half(3),
    if (key.length == 32) ...[...half(4), ...half(5)],
  ];
  final enc = AES(encKey).ecb(padding: Padding.none);
  final s = polyval(authKey, [
    ..._pad16(aad),
    ..._pad16(plain),
    ..._le64(aad.length * 8),
    ..._le64(plain.length * 8),
  ]);
  for (int i = 0; i < 12; ++i) {
    s[i] ^= nonce[i];
  }
  s[15] &= 0x7f;
  final tag = enc.encrypt(s);
  // The counter block starts at the tag with its top bit set; its first 4
  // bytes are a little-endian counter that wraps within itself
  final counter = Uint8List.fromList(tag)..[15] |= 0x80;
  final out = Uint8List(plain.length + 16);
  for (int i = 0; i < plain.length; i += 16) {
    final keystream = enc.encrypt(counter);
    for (int j = i; j < i + 16 && j < plain.length; ++j) {
      out[j] = plain[j] ^ keystream[j - i];
    }
    final c = counter[0] +
        counter[1] * 0x100 +
        counter[2] * 0x10000 +
        counter[3] * 0x1000000 +
        1;
    counter[0] = c;
    counter[1] = c ~/ 0x100;
    counter[2] = c ~/ 0x10000;
    counter[3] = c ~/ 0x1000000;
  }
  out.setRange(plain.length, plain.length + 16, tag);
  return out;
}

void main() {
  // The AES object of each AESGCMSIV the contracts make, to dispose it
  final owners = Expando<AES>();
  AESGCMSIV make(List<int> key) {
    final aes = AES(key);
    final siv = aes.gcmSiv();
    owners[siv] = aes;
    return siv;
  }

  void dispose(AEAD aead) => owners[aead]!.dispose();

  for (final n in [16, 32]) {
    final key = randomBytes(n);
    expectAEADContract(
      name: 'AES/GCM-SIV/NoPadding',
      nonceSize: 12,
      tagSize: 16,
      create: () => make(key),
      dispose: dispose,
    );
    expectAEADChunkedContract(
      name: 'AES-GCM-SIV, ${n * 8}-bit key',
      streamName: 'AES-GCM-SIV',
      key: key,
      create: () => make(key),
      chunkCipher: (key) => AES(key).gcmSiv(),
      nonceSize: 12,
      dispose: dispose,
    );
  }

  group('AES-GCM-SIV reference', () {
    // https://www.rfc-editor.org/rfc/rfc8452.html#appendix-A
    test('POLYVAL of the worked example', () {
      final h = fromHex('25629347589242761d31f826ba4b757b');
      final x = fromHex('4f4f95668c83dfb6401762bb2d01a262'
          'd1a24ddd2721d006bbe45f20d3c9f362');
      expect(toHex(polyval(h, x)), equals('f7a3b47b846119fae5b7866cf5e5b77e'));
    });

    // https://www.rfc-editor.org/rfc/rfc8452.html#appendix-C
    test('POLYVAL of every RFC 8452 vector', () {
      for (final v in aesGcmSivVectors) {
        final actual =
            polyval(fromHex(v['authKey']!), fromHex(v['polyvalInput']!));
        expect(toHex(actual), equals(v['polyvalResult']), reason: '$v');
      }
    });

    test('makes every RFC 8452 vector', () {
      for (final v in aesGcmSivVectors) {
        final actual = referenceGCMSIV(
          fromHex(v['key']!),
          fromHex(v['nonce']!),
          fromHex(v['aad']!),
          fromHex(v['plaintext']!),
        );
        expect(toHex(actual), equals(v['result']), reason: '$v');
      }
    });
  });

  // https://www.rfc-editor.org/rfc/rfc8452.html#appendix-C
  group('AES-GCM-SIV known answers: RFC 8452', () {
    for (int i = 0; i < aesGcmSivVectors.length; ++i) {
      final v = aesGcmSivVectors[i];
      final m = v['plaintext']!.length >>> 1;
      final a = v['aad']!.length >>> 1;
      test('${v['section']} #$i: $m-byte message, $a-byte aad', () {
        final siv = AES(fromHex(v['key']!)).gcmSiv();
        final nonce = fromHex(v['nonce']!);
        final aad = fromHex(v['aad']!);
        expect(
            toHex(
                siv.encrypt(fromHex(v['plaintext']!), nonce: nonce, aad: aad)),
            equals(v['result']));
        expect(
            toHex(siv.decrypt(fromHex(v['result']!), nonce: nonce, aad: aad)),
            equals(v['plaintext']));
      });
    }
  });

  // https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/aes_gcm_siv_test.json
  group('AES-GCM-SIV known answers: Wycheproof', () {
    final failed = throwsWith<AuthenticationException>(authFailed);
    for (final v in aesGcmSivWycheproofVectors) {
      test('tcId ${v['tcId']}: ${v['result']} ${v['comment']}', () {
        final siv = AES(fromHex(v['key']!)).gcmSiv();
        final nonce = fromHex(v['iv']!);
        final aad = fromHex(v['aad']!);
        final sealed = fromHex('${v['ct']}${v['tag']}');
        if (v['result'] == 'valid') {
          expect(toHex(siv.encrypt(fromHex(v['msg']!), nonce: nonce, aad: aad)),
              equals(toHex(sealed)));
          expect(toHex(siv.decrypt(sealed, nonce: nonce, aad: aad)),
              equals(v['msg']));
        } else {
          expect(() => siv.decrypt(sealed, nonce: nonce, aad: aad), failed);
        }
      });
    }
  });

  group('AES-GCM-SIV agrees with the reference', () {
    test('for both key sizes, and every additional data and message length',
        () {
      for (final n in [16, 32]) {
        final key = randomBytes(n);
        final siv = AES(key).gcmSiv();
        for (final (a, m) in [
          (0, 0),
          (0, 1),
          (1, 0),
          (15, 15),
          (16, 16),
          (17, 17),
          (5, 31),
          (32, 32),
          (33, 47),
          (40, 70),
          (3, 300),
        ]) {
          final nonce = randomBytes(12);
          final aad = randomBytes(a);
          final message = randomBytes(m);
          final reason = '[key: $n, aad: $a, message: $m]';
          final expected = referenceGCMSIV(key, nonce, aad, message);
          expect(toHex(siv.encrypt(message, nonce: nonce, aad: aad)),
              equals(toHex(expected)),
              reason: reason);
          expect(siv.decrypt(expected, nonce: nonce, aad: aad), equals(message),
              reason: reason);
          final box = siv.seal(message, aad: aad);
          final boxNonce = box.sublist(0, 12);
          expect(toHex(box.sublist(12)),
              equals(toHex(referenceGCMSIV(key, boxNonce, aad, message))),
              reason: reason);
        }
      }
    });
  });

  group('AES-GCM-SIV under a repeated nonce', () {
    test('only the same message and additional data give the same output', () {
      final siv = AES(randomBytes(32)).gcmSiv();
      final nonce = randomBytes(12);
      final message = randomBytes(40);
      final first = siv.encrypt(message, nonce: nonce, aad: [1]);
      expect(siv.encrypt(message, nonce: nonce, aad: [1]), equals(first));
      // A change in the last byte changes the tag, and with it the keystream
      // of every byte
      final changed = Uint8List.fromList(message)..[39] ^= 1;
      final other = siv.encrypt(changed, nonce: nonce, aad: [1]);
      expect(other.sublist(0, 39), isNot(equals(first.sublist(0, 39))));
      expect(
          siv.encrypt(message, nonce: nonce, aad: [2]), isNot(equals(first)));
    });
  });

  group('AES-GCM-SIV key', () {
    test('key must be 16 or 32 bytes', () {
      for (int n = 0; n <= 40; ++n) {
        if (n == 16 || n == 32) {
          expect(() => AES(Uint8List(n)).gcmSiv(), returnsNormally);
        } else if (n == 24) {
          expect(
              () => AES(Uint8List(n)).gcmSiv(),
              throwsWith<UnsupportedError>('Unsupported operation: '
                  'AES-GCM-SIV takes a key of 16 or 32 bytes, not 24'));
        } else {
          expect(
              () => AES(Uint8List(n)).gcmSiv(),
              throwsWith<ArgumentError>('Invalid argument (key): length must '
                  'be one of [16, 24, 32] bytes: $n'),
              reason: '[key: $n]');
        }
      }
    });

    test('dispose stops every AES-GCM-SIV of the key, and gcmSiv', () {
      const disposed = 'Bad state: The cipher is disposed';
      final aes = AES(Uint8List(32));
      final siv = aes.gcmSiv();
      aes.dispose();
      expect(() => siv.encrypt([1], nonce: Uint8List(12)),
          throwsWith<StateError>(disposed));
      expect(() => aes.gcmSiv(), throwsWith<StateError>(disposed));
    });
  });

  group('AES-GCM-SIV limits', () {
    const max = 68719476736;
    final failed = throwsWith<AuthenticationException>(authFailed);
    final siv = AES(Uint8List(16)).gcmSiv();
    final nonce = Uint8List(12);

    test('a message may be up to 2^36 bytes', () {
      // On JavaScript, every list here is longer than one call takes there,
      // which is refused first (test/regression/web_length_test.dart)
      final tooLong = isJS
          ? throwsWebTooLong(max + 1)
          : throwsWith<ArgumentError>(
              'Invalid argument (message): longer than $max bytes: ${max + 1}');
      expect(() => siv.encrypt(HugeList(max + 1), nonce: nonce), tooLong);
      expect(
          () => siv.encryptDetached(HugeList(max + 1), nonce: nonce), tooLong);
      expect(() => siv.seal(HugeList(max + 1)), tooLong);
      expect(() => siv.decrypt(HugeList(max + 17), nonce: nonce),
          isJS ? throwsWebTooLong(max + 17) : failed);
      expect(
          () =>
              siv.decrypt(HugeList(max + 1), nonce: nonce, tag: Uint8List(16)),
          isJS ? throwsWebTooLong(max + 1) : failed);
    });

    test('the additional data may be up to 2^36 bytes', () {
      final aad = HugeList(max + 1);
      final tooLong = throwsWith<ArgumentError>(
          'Invalid argument (aad): longer than $max bytes: ${max + 1}');
      expect(() => siv.encrypt([1], nonce: nonce, aad: aad), tooLong);
      expect(() => siv.encryptDetached([1], nonce: nonce, aad: aad), tooLong);
      expect(() => siv.decrypt(Uint8List(17), nonce: nonce, aad: aad), tooLong);
      expect(() => siv.seal([1], aad: aad), tooLong);
      expect(() => siv.open(Uint8List(29), aad: aad), tooLong);
    });

    test('a cut ciphertext fails', () {
      final sealed = siv.encrypt(Uint8List(16), nonce: nonce);
      expect(siv.decrypt(sealed, nonce: nonce), hasLength(16));
      for (final length in [31, 16, 15, 4, 0]) {
        expect(
            () => siv.decrypt(sealed.sublist(0, length), nonce: nonce), failed,
            reason: '[length: $length]');
      }
    });
  });
}
