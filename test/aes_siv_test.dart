// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'aead_chunked_contract.dart';
import 'aead_contract.dart';
import 'fixtures/aes_siv_vectors.dart';
import 'utils.dart';

/// dbl(S) of RFC 5297, section 2.3: the block shifted left by one bit, and
/// XORed with 0x87 when its top bit was set.
List<int> _dbl(List<int> s) => [
      for (int i = 0; i < 15; ++i) ((s[i] << 1) | (s[i + 1] >> 7)) & 0xFF,
      ((s[15] << 1) & 0xFF) ^ (s[0] >= 0x80 ? 0x87 : 0),
    ];

List<int> _xor(List<int> a, List<int> b) =>
    [for (int i = 0; i < a.length; ++i) a[i] ^ b[i]];

/// S2V of RFC 5297, section 2.4, with AES-CMAC under [key], over the
/// [strings]: the components of additional data, then the message.
Uint8List s2v(List<int> key, List<List<int>> strings) {
  final cmac = AES(key).cmac();
  List<int> mac(List<int> x) => cmac.convert(x).bytes;
  var d = mac(Uint8List(16));
  for (int i = 0; i < strings.length - 1; ++i) {
    d = _xor(_dbl(d), mac(strings[i]));
  }
  final last = strings.last;
  final n = last.length;
  final t = n >= 16
      ? [...last.sublist(0, n - 16), ..._xor(last.sublist(n - 16), d)]
      : _xor(_dbl(d), [...last, 0x80, ...List.filled(15 - n, 0)]);
  return Uint8List.fromList(mac(t));
}

/// The first counter block of RFC 5297, section 2.5: the synthetic IV [v]
/// with bits 63 and 31 cleared, counted from the right.
Uint8List counterOf(List<int> v) => Uint8List.fromList(v)
  ..[8] &= 0x7F
  ..[12] &= 0x7F;

/// AES-SIV written from RFC 5297, section 2.6, on top of AES in ECB mode:
/// S2V under the first half of the [key], over the [components] and the
/// message, then AES in counter mode under the second half, with a 128-bit
/// counter. Returns the synthetic IV, then the ciphertext.
Uint8List referenceSIV(
  List<int> key,
  List<List<int>> components,
  List<int> plain,
) {
  final half = key.length >>> 1;
  final v = s2v(key.sublist(0, half), [...components, plain]);
  final q = counterOf(v);
  final ctr = AES(key.sublist(half)).ecb(padding: Padding.none);
  final out = Uint8List(16 + plain.length)..setRange(0, 16, v);
  for (int i = 0; i < plain.length; i += 16) {
    final keystream = ctr.encrypt(q);
    for (int j = i; j < i + 16 && j < plain.length; ++j) {
      out[16 + j] = plain[j] ^ keystream[j - i];
    }
    for (int b = 15; b >= 0; --b) {
      q[b] = q[b] + 1;
      if (q[b] != 0) break;
    }
  }
  return out;
}

void main() {
  void dispose(AEAD aead) => (aead as AESSIV).dispose();

  for (final n in [32, 48, 64]) {
    final key = randomBytes(n);
    expectAEADContract(
      name: 'AES/SIV/NoPadding',
      nonceSize: 16,
      tagSize: 16,
      tagFirst: true,
      create: () => AES.siv(key),
      dispose: dispose,
    );
    expectAEADChunkedContract(
      name: 'AES-SIV, ${n * 4}-bit keys',
      streamName: 'AES-SIV',
      key: key,
      create: () => AES.siv(key),
      chunkCipher: (key) => AES.siv(key, nonceSize: 12),
      nonceSize: 12,
      dispose: dispose,
    );
  }

  final key = randomBytes(32);
  for (final nonceSize in [0, 1, 12]) {
    expectAEADContract(
      name: 'AES/SIV/NoPadding',
      nonceSize: nonceSize,
      tagSize: 16,
      tagFirst: true,
      canSeal: nonceSize >= 12,
      create: () => AES.siv(key, nonceSize: nonceSize),
      dispose: dispose,
    );
  }
  expectAEADChunkedContract(
    name: 'AES-SIV without a nonce',
    streamName: 'AES-SIV',
    key: key,
    create: () => AES.siv(key, nonceSize: 0),
    chunkCipher: (key) => AES.siv(key, nonceSize: 12),
    nonceSize: 12,
    dispose: dispose,
  );

  group('AES-SIV reference', () {
    // https://www.rfc-editor.org/rfc/rfc5297#appendix-A.1
    test('makes each step of RFC 5297 A.1', () {
      final v = aesSivRfcVector;
      final key = fromHex(v['key']!);
      final k1 = key.sublist(0, 16);
      final aad = fromHex(v['aad']!);
      final plain = fromHex(v['plaintext']!);
      final cmac = AES(k1).cmac();
      expect(toHex(cmac.convert(Uint8List(16)).bytes), equals(v['cmacZero']));
      expect(toHex(cmac.convert(aad).bytes), equals(v['cmacAad']));
      final iv = s2v(k1, [aad, plain]);
      expect(toHex(iv), equals(v['v']));
      expect(toHex(counterOf(iv)), equals(v['ctr']));
      expect(toHex(referenceSIV(key, [aad], plain)), equals(v['result']));
    });

    // https://www.rfc-editor.org/rfc/rfc5297#appendix-A.2
    test('makes RFC 5297 A.2: two components of additional data, a nonce', () {
      final v = aesSivRfcNonceVector;
      final actual = referenceSIV(
        fromHex(v['key']!),
        [fromHex(v['ad1']!), fromHex(v['ad2']!), fromHex(v['nonce']!)],
        fromHex(v['plaintext']!),
      );
      expect(toHex(actual), equals(v['result']));
    });
  });

  // https://www.rfc-editor.org/rfc/rfc5297#appendix-A.1
  group('AES-SIV known answers: RFC 5297', () {
    test('A.1, without a nonce', () {
      final v = aesSivRfcVector;
      final siv = AES.siv(fromHex(v['key']!), nonceSize: 0);
      final aad = fromHex(v['aad']!);
      expect(toHex(siv.encrypt(fromHex(v['plaintext']!), nonce: [], aad: aad)),
          equals(v['result']));
      expect(toHex(siv.decrypt(fromHex(v['result']!), nonce: [], aad: aad)),
          equals(v['plaintext']));
    });
  });

  final failed = throwsWith<AuthenticationException>(authFailed);

  // https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/aes_siv_cmac_test.json
  // One test for the file: a test a case costs more than the case does.
  test('AES-SIV known answers: Wycheproof, without a nonce', () {
    int valid = 0;
    for (final v in aesSivWycheproofVectors) {
      final reason = 'tcId ${v['tcId']}: ${v['result']} ${v['comment']}';
      final siv = AES.siv(fromHex(v['key']!), nonceSize: 0);
      final aad = fromHex(v['aad']!);
      final sealed = fromHex(v['ct']!);
      if (v['result'] == 'valid') {
        expect(toHex(siv.encrypt(fromHex(v['msg']!), nonce: [], aad: aad)),
            equals(v['ct']),
            reason: reason);
        expect(
            toHex(siv.decrypt(sealed, nonce: [], aad: aad)), equals(v['msg']),
            reason: reason);
        valid++;
      } else {
        expect(() => siv.decrypt(sealed, nonce: [], aad: aad), failed,
            reason: reason);
      }
    }
    expect(valid, greaterThan(0));
    expect(aesSivWycheproofVectors.length, greaterThan(valid));
  });

  // https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/aead_aes_siv_cmac_test.json
  test('AES-SIV known answers: Wycheproof, with a nonce', () {
    int valid = 0;
    for (final v in aesSivAeadWycheproofVectors) {
      final nonce = fromHex(v['iv']!);
      final reason = 'tcId ${v['tcId']}: ${v['result']} ${v['comment']}, '
          '${nonce.length}-byte nonce';
      final siv = AES.siv(fromHex(v['key']!), nonceSize: nonce.length);
      final aad = fromHex(v['aad']!);
      final sealed = fromHex('${v['tag']}${v['ct']}');
      if (v['result'] == 'valid') {
        expect(toHex(siv.encrypt(fromHex(v['msg']!), nonce: nonce, aad: aad)),
            equals(toHex(sealed)),
            reason: reason);
        expect(toHex(siv.decrypt(sealed, nonce: nonce, aad: aad)),
            equals(v['msg']),
            reason: reason);
        valid++;
      } else {
        expect(() => siv.decrypt(sealed, nonce: nonce, aad: aad), failed,
            reason: reason);
      }
    }
    expect(valid, greaterThan(0));
    expect(aesSivAeadWycheproofVectors.length, greaterThan(valid));
  });

  group('AES-SIV agrees with the reference', () {
    test('for every key and nonce size, and additional data and message length',
        () {
      for (final n in [32, 48, 64]) {
        final key = randomBytes(n);
        // A 13-byte nonce puts the ciphertext of seal at byte 29, off a
        // word, where the keystream goes a byte at a time
        for (final nonceSize in [0, 1, 12, 13, 16, 40]) {
          final siv = AES.siv(key, nonceSize: nonceSize);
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
            final nonce = randomBytes(nonceSize);
            final aad = randomBytes(a);
            final message = randomBytes(m);
            final components = [aad, if (nonceSize > 0) nonce];
            final reason = '[key: $n, nonce: $nonceSize, aad: $a, message: $m]';
            final expected = referenceSIV(key, components, message);
            expect(toHex(siv.encrypt(message, nonce: nonce, aad: aad)),
                equals(toHex(expected)),
                reason: reason);
            expect(
                siv.decrypt(expected, nonce: nonce, aad: aad), equals(message),
                reason: reason);
            if (nonceSize >= 12) {
              final box = siv.seal(message, aad: aad);
              final boxNonce = box.sublist(0, nonceSize);
              expect(toHex(box.sublist(nonceSize)),
                  equals(toHex(referenceSIV(key, [aad, boxNonce], message))),
                  reason: reason);
            }
          }
          siv.dispose();
        }
      }
    });
  });

  group('AES-SIV without a nonce', () {
    test('only the same message and additional data give the same output', () {
      final siv = AES.siv(randomBytes(64), nonceSize: 0);
      final message = randomBytes(40);
      final first = siv.encrypt(message, nonce: [], aad: [1]);
      expect(siv.encrypt(message, nonce: [], aad: [1]), equals(first));
      expect(siv.encrypt(message, nonce: [], aad: [2]), isNot(equals(first)));
      final changed = Uint8List.fromList(message)..[39] ^= 1;
      expect(siv.encrypt(changed, nonce: [], aad: [1]), isNot(equals(first)));
    });
  });

  group('AES-SIV under a repeated nonce', () {
    test('only the same message and additional data give the same output', () {
      final siv = AES.siv(randomBytes(32));
      final nonce = randomBytes(16);
      final message = randomBytes(40);
      final first = siv.encrypt(message, nonce: nonce, aad: [1]);
      expect(siv.encrypt(message, nonce: nonce, aad: [1]), equals(first));
      // A change in the last byte changes the tag, and with it the keystream
      // of every byte
      final changed = Uint8List.fromList(message)..[39] ^= 1;
      final other = siv.encrypt(changed, nonce: nonce, aad: [1]);
      expect(other.sublist(16, 55), isNot(equals(first.sublist(16, 55))));
      expect(
          siv.encrypt(message, nonce: nonce, aad: [2]), isNot(equals(first)));
    });
  });

  group('AES-SIV key', () {
    test('key must be 32, 48 or 64 bytes', () {
      for (int n = 0; n <= 80; ++n) {
        if (n == 32 || n == 48 || n == 64) {
          expect(() => AES.siv(Uint8List(n)), returnsNormally);
        } else {
          expect(
              () => AES.siv(Uint8List(n)),
              throwsWith<ArgumentError>('Invalid argument (key): length must '
                  'be one of [32, 48, 64] bytes: $n'),
              reason: '[key: $n]');
        }
      }
    });

    test('nonceSize must not be negative', () {
      expect(
          () => AES.siv(Uint8List(32), nonceSize: -1),
          throwsWith<RangeError>('RangeError (nonceSize): Invalid value: Not '
              'greater than or equal to 0: -1'));
    });

    test('the key is copied', () {
      final key = randomBytes(48);
      final siv = AES.siv(key, nonceSize: 0);
      final sealed = siv.encrypt([1, 2, 3], nonce: []);
      key[0] ^= 1;
      key[47] ^= 1;
      expect(siv.encrypt([1, 2, 3], nonce: []), equals(sealed));
    });
  });

  group('AES-SIV limits', () {
    const max = 34359738368;
    final siv = AES.siv(Uint8List(32));
    final nonce = Uint8List(16);

    test('a message may be up to 2^35 bytes', () {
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
  });
}
