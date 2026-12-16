// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'aead_chunked_contract.dart';
import 'aead_contract.dart';
import 'utils.dart';

/// [value] as [n] bytes, the most significant first
List<int> _bigEndian(int value, int n) =>
    [for (int i = n - 1; i >= 0; --i) (value ~/ _pow256(i)) & 0xFF];

int _pow256(int i) => i == 0 ? 1 : 256 * _pow256(i - 1);

/// AES-CCM written from RFC 3610, on top of AES in ECB mode: the
/// ciphertext, then the tag.
Uint8List referenceCCM(
  List<int> key,
  List<int> nonce,
  List<int> aad,
  List<int> message,
  int tagSize,
) {
  final ecb = AES(key).ecb(padding: Padding.none);
  final q = 15 - nonce.length;
  // section 2.2: B_0, the encoded length of the additional data and the
  // additional data, the message, each padded to whole blocks
  final a = aad.length;
  final encodedLength = a == 0
      ? <int>[]
      : a < 0xFF00
          ? _bigEndian(a, 2)
          : [0xFF, 0xFE, ..._bigEndian(a, 4)];
  final header = [...encodedLength, ...aad];
  final input = [
    (a > 0 ? 64 : 0) + 8 * ((tagSize - 2) ~/ 2) + (q - 1),
    ...nonce,
    ..._bigEndian(message.length, q),
    ...header,
    ...List.filled((16 - header.length % 16) % 16, 0),
    ...message,
    ...List.filled((16 - message.length % 16) % 16, 0),
  ];
  var x = Uint8List(16);
  for (int i = 0; i < input.length; i += 16) {
    final block = Uint8List(16);
    for (int j = 0; j < 16; ++j) {
      block[j] = x[j] ^ input[i + j];
    }
    x = ecb.encrypt(block);
  }
  // section 2.3: A_i = flags | nonce | i, and S_i = E(A_i)
  Uint8List s(int i) => ecb.encrypt([q - 1, ...nonce, ..._bigEndian(i, q)]);
  final out = Uint8List(message.length + tagSize);
  for (int i = 0; i < message.length; i += 16) {
    final si = s(i ~/ 16 + 1);
    for (int j = i; j < i + 16 && j < message.length; ++j) {
      out[j] = message[j] ^ si[j - i];
    }
  }
  final s0 = s(0);
  for (int j = 0; j < tagSize; ++j) {
    out[message.length + j] = x[j] ^ s0[j];
  }
  return out;
}

void main() {
  final key = fromHex('c0c1c2c3c4c5c6c7c8c9cacbcccdcecf');
  // The AES object of each AESCCM the contracts make, to dispose it
  final owners = Expando<AES>();
  AESCCM make({int nonceSize = 12, int tagSize = 16}) {
    final aes = AES(key);
    final ccm = aes.ccm(nonceSize: nonceSize, tagSize: tagSize);
    owners[ccm] = aes;
    return ccm;
  }

  void dispose(AEAD aead) => owners[aead]!.dispose();

  expectAEADContract(
    name: 'AES/CCM/NoPadding',
    nonceSize: 12,
    tagSize: 16,
    create: make,
    dispose: dispose,
  );

  expectAEADContract(
    name: 'AES/CCM/NoPadding',
    nonceSize: 13,
    tagSize: 8,
    create: () => make(nonceSize: 13, tagSize: 8),
    dispose: dispose,
  );

  // A short nonce and tag: no seal
  expectAEADContract(
    name: 'AES/CCM/NoPadding',
    nonceSize: 7,
    tagSize: 4,
    create: () => make(nonceSize: 7, tagSize: 4),
    dispose: dispose,
    canSeal: false,
  );

  expectAEADChunkedContract(
    name: 'AES-CCM',
    streamName: 'AES-CCM',
    key: key,
    create: make,
    chunkCipher: (key) => AES(key).ccm(),
    nonceSize: 12,
    dispose: dispose,
  );

  // The nonce and tag sizes of the object do not change the stream
  expectAEADChunkedContract(
    name: 'AES-CCM, 7-byte nonce and 4-byte tag',
    streamName: 'AES-CCM',
    key: key,
    create: () => make(nonceSize: 7, tagSize: 4),
    chunkCipher: (key) => AES(key).ccm(),
    nonceSize: 12,
    dispose: dispose,
  );

  // RFC 3610 test vectors use:
  // - 13-byte nonce (L=2)
  // - clear header as AAD
  // - output packet = header || ciphertext || tag
  group('AES-CCM known answers: RFC 3610 vectors', () {
    const vectors = <String, (String, String, String, String, String, int)>{
      'packet vector #1 (M=8, header=8)': (
        'c0c1c2c3c4c5c6c7c8c9cacbcccdcecf',
        '00000003020100a0a1a2a3a4a5',
        '0001020304050607',
        '08090a0b0c0d0e0f101112131415161718191a1b1c1d1e',
        '588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0',
        8,
      ),
      'packet vector #7 (M=10, header=8)': (
        'c0c1c2c3c4c5c6c7c8c9cacbcccdcecf',
        '00000009080706a0a1a2a3a4a5',
        '0001020304050607',
        '08090a0b0c0d0e0f101112131415161718191a1b1c1d1e',
        '0135d1b2c95f41d5d1d4fec185d166b8094e999dfed96c048c56602c97acbb7490',
        10,
      ),
      'packet vector #13 (M=8, header=8)': (
        'd7828d13b2b0bdc325a76236df93cc6b',
        '00412b4ea9cdbe3c9696766cfa',
        '0be1a88bace018b1',
        '08e8cf97d820ea258460e96ad9cf5289054d895ceac47c',
        '4cb97f86a2a4689a877947ab8091ef5386a6ffbdd080f8e78cf7cb0cddd7b3',
        8,
      ),
    };
    vectors.forEach((name, vector) {
      final (key, nonce, aad, plain, sealed, tagSize) = vector;
      test(name, () {
        final ccm = AES(fromHex(key)).ccm(nonceSize: 13, tagSize: tagSize);
        final n = fromHex(nonce);
        final a = fromHex(aad);
        expect(toHex(ccm.encrypt(fromHex(plain), nonce: n, aad: a)),
            equals(sealed));
        expect(toHex(ccm.decrypt(fromHex(sealed), nonce: n, aad: a)),
            equals(plain));
        expect(toHex(referenceCCM(fromHex(key), n, a, fromHex(plain), tagSize)),
            equals(sealed));
      });
    });
  });

  group('AES-CCM agrees with the reference', () {
    test('for every nonce and tag size, and message length', () {
      for (int nonceSize = 7; nonceSize <= 13; ++nonceSize) {
        for (int tagSize = 4; tagSize <= 16; tagSize += 2) {
          final key = randomBytes(16 + 8 * (tagSize % 3));
          final ccm = AES(key).ccm(nonceSize: nonceSize, tagSize: tagSize);
          for (final (a, m) in [
            (0, 0),
            (1, 15),
            (16, 16),
            (17, 33),
            (40, 70)
          ]) {
            final nonce = randomBytes(nonceSize);
            final aad = randomBytes(a);
            final message = randomBytes(m);
            final reason = '[nonce: $nonceSize, tag: $tagSize, aad: $a, '
                'message: $m]';
            final expected = referenceCCM(key, nonce, aad, message, tagSize);
            expect(toHex(ccm.encrypt(message, nonce: nonce, aad: aad)),
                equals(toHex(expected)),
                reason: reason);
          }
        }
      }
    });

    test('for large additional data', () {
      // AAD of 0xFF00 bytes and above uses the 6-byte length encoding
      final ccm = AES(key).ccm(tagSize: 8);
      final nonce = randomBytes(12);
      final message = randomBytes(24);
      for (final n in [0xFEFF, 0xFF00, 0x10000]) {
        final aad = randomBytes(n);
        final sealed = ccm.encrypt(message, nonce: nonce, aad: aad);
        expect(toHex(sealed),
            equals(toHex(referenceCCM(key, nonce, aad, message, 8))),
            reason: '[aad: $n]');
        expect(ccm.decrypt(sealed, nonce: nonce, aad: aad), equals(message),
            reason: '[aad: $n]');
      }
    });
  });

  group('AES-CCM rejection', () {
    final failed = throwsWith<AuthenticationException>(authFailed);

    test('key must be 16, 24, or 32 bytes', () {
      for (int n = 0; n <= 40; ++n) {
        if (n == 16 || n == 24 || n == 32) {
          expect(() => AES(Uint8List(n)).ccm(), returnsNormally);
        } else {
          expect(
              () => AES(Uint8List(n)).ccm(),
              throwsWith<ArgumentError>('Invalid argument (key): length must '
                  'be one of [16, 24, 32] bytes: $n'),
              reason: '[key: $n]');
        }
      }
    });

    test('nonceSize must be between 7 and 13', () {
      final aes = AES(key);
      for (int i = 0; i < 20; ++i) {
        if (i >= 7 && i <= 13) {
          expect(aes.ccm(nonceSize: i).nonceSize, equals(i));
        } else {
          expect(
              () => aes.ccm(nonceSize: i),
              throwsWith<RangeError>('RangeError (nonceSize): Invalid value: '
                  'Not in inclusive range 7..13: $i'));
        }
      }
    });

    test('tagSize must be even and within 4..16', () {
      final aes = AES(key);
      for (int i = -2; i < 20; ++i) {
        if (i >= 4 && i <= 16 && (i & 1) == 0) {
          expect(aes.ccm(tagSize: i).tagSize, equals(i));
        } else {
          expect(
              () => aes.ccm(tagSize: i),
              throwsWith<ArgumentError>('Invalid argument (tagSize): must be '
                  '4, 6, 8, 10, 12, 14 or 16: $i'));
        }
      }
    });

    test('decrypt fails when input shorter than tag', () {
      final ccm = AES(key).ccm();
      expect(() => ccm.decrypt([1, 2, 3], nonce: Uint8List(12)), failed);
    });

    test('message must fit in the length field', () {
      // RFC 3610: a 13-byte nonce leaves L=2, limiting messages to 2^16 - 1
      final ccm = AES(key).ccm(nonceSize: 13, tagSize: 4);
      final nonce = Uint8List(13);
      expect(ccm.encrypt(Uint8List(65535), nonce: nonce), hasLength(65539));
      final tooLong = throwsWith<ArgumentError>(
          'Invalid argument (message): longer than 65535 bytes: 65536');
      expect(() => ccm.encrypt(Uint8List(65536), nonce: nonce), tooLong);
      expect(
          () => ccm.encryptDetached(Uint8List(65536), nonce: nonce), tooLong);
      expect(() => ccm.seal(Uint8List(65536)), tooLong);
      expect(() => ccm.decrypt(Uint8List(65536 + 4), nonce: nonce), failed);
      expect(
          () => ccm.decrypt(Uint8List(65536), nonce: nonce, tag: Uint8List(4)),
          failed);
    });

    test('each nonce size sets its limit', () {
      for (int n = 9; n <= 13; ++n) {
        final ccm = AES(key).ccm(nonceSize: n);
        final max = _pow256(15 - n) - 1;
        // On JavaScript, a list longer than one call takes there is
        // refused first (test/regression/web_length_test.dart)
        expect(
            () => ccm.encrypt(HugeList(max + 1), nonce: Uint8List(n)),
            isJS && max + 1 > webMaxLength
                ? throwsWebTooLong(max + 1)
                : throwsWith<ArgumentError>('Invalid argument (message): '
                    'longer than $max bytes: ${max + 1}'),
            reason: '[nonce: $n]');
      }
    });
  });
}
