// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/aes.dart' show $eaxAnyNonce;
import 'package:test/test.dart';

import 'aead_chunked_contract.dart';
import 'aead_contract.dart';
import 'fixtures/aes_eax_vectors.dart';
import 'utils.dart';

/// OMAC^t of [data] in the EAX paper, section 3: the CMAC of the block of
/// 15 zero bytes and then [t], followed by [data].
Uint8List omac(AESCMAC cmac, int t, List<int> data) =>
    cmac.convert([...List.filled(15, 0), t, ...data]).bytes;

/// AES-EAX written from the EAX paper, section 3, on top of AES-CMAC and AES
/// in ECB mode, with a 128-bit counter. Returns the ciphertext, then the
/// first [tagSize] bytes of the tag.
Uint8List referenceEAX(
  List<int> key,
  List<int> nonce,
  List<int> aad,
  List<int> plain,
  int tagSize,
) {
  final aes = AES(key);
  final cmac = aes.cmac();
  final ecb = aes.ecb(padding: Padding.none);
  final n = omac(cmac, 0, nonce);
  final h = omac(cmac, 1, aad);
  final q = Uint8List.fromList(n);
  final m = plain.length;
  final out = Uint8List(m + tagSize);
  for (int i = 0; i < m; i += 16) {
    final keystream = ecb.encrypt(q);
    for (int j = i; j < i + 16 && j < m; ++j) {
      out[j] = plain[j] ^ keystream[j - i];
    }
    for (int b = 15; b >= 0; --b) {
      q[b] = q[b] + 1;
      if (q[b] != 0) break;
    }
  }
  final c = omac(cmac, 2, out.sublist(0, m));
  for (int i = 0; i < tagSize; ++i) {
    out[m + i] = n[i] ^ h[i] ^ c[i];
  }
  return out;
}

void main() {
  final key = randomBytes(16);
  // The AES object of each AESEAX the contracts make, to dispose it
  final owners = Expando<AES>();
  AESEAX make({List<int>? k, int nonceSize = 16, int tagSize = 16}) {
    final aes = AES(k ?? key);
    final eax = aes.eax(nonceSize: nonceSize, tagSize: tagSize);
    owners[eax] = aes;
    return eax;
  }

  void dispose(AEAD aead) => owners[aead]!.dispose();
  MakeAEADConverter encryptor(AEAD aead) => (aead as AESEAX).encryptor;
  MakeAEADConverter unverified(AEAD aead) =>
      (aead as AESEAX).unverifiedDecryptor;

  expectAEADContract(
    name: 'AES/EAX/NoPadding',
    nonceSize: 16,
    tagSize: 16,
    create: make,
    dispose: dispose,
  );

  expectAEADStreamContract(
    name: 'AES/EAX/NoPadding',
    nonceSize: 16,
    maxLength: -1,
    create: make,
    encryptor: encryptor,
    unverifiedDecryptor: unverified,
    dispose: dispose,
  );

  // A 12-byte nonce and tag
  expectAEADContract(
    name: 'AES/EAX/NoPadding',
    nonceSize: 12,
    tagSize: 12,
    create: () => make(nonceSize: 12, tagSize: 12),
    dispose: dispose,
  );

  // The shortest nonce and tag: no seal
  expectAEADContract(
    name: 'AES/EAX/NoPadding',
    nonceSize: 1,
    tagSize: 4,
    create: () => make(nonceSize: 1, tagSize: 4),
    dispose: dispose,
    canSeal: false,
  );

  // The stream contract takes a tag of 12 to 16 bytes; 'AES-EAX tag sizes'
  // streams a shorter one
  expectAEADStreamContract(
    name: 'AES/EAX/NoPadding',
    nonceSize: 1,
    maxLength: -1,
    tagSize: 12,
    create: () => make(nonceSize: 1, tagSize: 12),
    encryptor: encryptor,
    unverifiedDecryptor: unverified,
    dispose: dispose,
  );

  // A nonce longer than a block
  expectAEADContract(
    name: 'AES/EAX/NoPadding',
    nonceSize: 40,
    tagSize: 16,
    create: () => make(nonceSize: 40),
    dispose: dispose,
  );

  expectAEADChunkedContract(
    name: 'AES-EAX',
    streamName: 'AES-EAX',
    key: key,
    create: make,
    chunkCipher: (key) => AES(key).eax(nonceSize: 12),
    nonceSize: 12,
    dispose: dispose,
  );

  // The stream key comes from the round keys, for every key size, and the
  // nonce and tag sizes of the object do not change the stream
  final key192 = randomBytes(24);
  expectAEADChunkedContract(
    name: 'AES-192-EAX, 8-byte nonce and tag',
    streamName: 'AES-EAX',
    key: key192,
    create: () => make(k: key192, nonceSize: 8, tagSize: 8),
    chunkCipher: (key) => AES(key).eax(nonceSize: 12),
    nonceSize: 12,
    dispose: dispose,
  );

  group('AES-EAX reference', () {
    // https://web.cs.ucdavis.edu/~rogaway/papers/eax.pdf, appendix
    test('makes every vector of the EAX paper', () {
      for (final v in aesEaxPaperVectors) {
        final actual = referenceEAX(fromHex(v['key']!), fromHex(v['nonce']!),
            fromHex(v['header']!), fromHex(v['msg']!), 16);
        expect(toHex(actual), equals('${v['ct']}${v['tag']}'));
      }
    });
  });

  // https://web.cs.ucdavis.edu/~rogaway/papers/eax.pdf, appendix
  group('AES-EAX known answers: the EAX paper', () {
    for (int i = 0; i < aesEaxPaperVectors.length; ++i) {
      final v = aesEaxPaperVectors[i];
      final eax = AES(fromHex(v['key']!)).eax();
      final nonce = fromHex(v['nonce']!);
      final aad = fromHex(v['header']!);
      final sealed = '${v['ct']}${v['tag']}';
      test('vector ${i + 1}, ${v['msg']!.length >>> 1}-byte message', () {
        expect(toHex(eax.encrypt(fromHex(v['msg']!), nonce: nonce, aad: aad)),
            equals(sealed));
        expect(toHex(eax.decrypt(fromHex(sealed), nonce: nonce, aad: aad)),
            equals(v['msg']));
      });
    }

    test('the streams give the same as encrypt and decrypt', () async {
      final v = aesEaxPaperVectors.last;
      final eax = AES(fromHex(v['key']!)).eax();
      final nonce = fromHex(v['nonce']!);
      final aad = fromHex(v['header']!);
      final sealed = '${v['ct']}${v['tag']}';
      final encryptor = eax.encryptor(nonce: nonce, aad: aad);
      expect(
          toHex(await joined(encryptor, chunked(fromHex(v['msg']!), [3, 16]))),
          equals(sealed));
      final decryptor = eax.unverifiedDecryptor(nonce: nonce, aad: aad);
      expect(toHex(await joined(decryptor, chunked(fromHex(sealed), [5, 17]))),
          equals(v['msg']));
    });
  });

  final failed = throwsWith<AuthenticationException>(authFailed);

  // https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/aes_eax_test.json
  group('AES-EAX known answers: Wycheproof', () {
    for (final v in aesEaxWycheproofVectors) {
      final nonce = fromHex(v['iv']!);
      test(
          'tcId ${v['tcId']}: ${v['result']} ${v['comment']}, '
          '${nonce.length}-byte nonce', () {
        final aes = AES(fromHex(v['key']!));
        // AES.eax refuses an empty nonce
        final eax = nonce.isEmpty
            ? $eaxAnyNonce(aes, 0)
            : aes.eax(nonceSize: nonce.length);
        final aad = fromHex(v['aad']!);
        final sealed = fromHex('${v['ct']}${v['tag']}');
        if (v['result'] == 'valid') {
          expect(toHex(eax.encrypt(fromHex(v['msg']!), nonce: nonce, aad: aad)),
              equals(toHex(sealed)));
          expect(toHex(eax.decrypt(sealed, nonce: nonce, aad: aad)),
              equals(v['msg']));
        } else {
          expect(() => eax.decrypt(sealed, nonce: nonce, aad: aad), failed);
        }
      });
    }
  });

  group('AES-EAX agrees with the reference', () {
    test('for every key, nonce and tag size, and additional data and message',
        () {
      for (final n in [16, 24, 32]) {
        final key = randomBytes(n);
        final aes = AES(key);
        // A 13-byte nonce puts the ciphertext of seal at byte 13, off a
        // word, where the keystream goes a byte at a time
        for (final nonceSize in [1, 12, 13, 16, 17, 40]) {
          for (final tagSize in [4, 13, 16]) {
            final eax = aes.eax(nonceSize: nonceSize, tagSize: tagSize);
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
              final reason = '[key: $n, nonce: $nonceSize, tag: $tagSize, '
                  'aad: $a, message: $m]';
              final expected = referenceEAX(key, nonce, aad, message, tagSize);
              expect(toHex(eax.encrypt(message, nonce: nonce, aad: aad)),
                  equals(toHex(expected)),
                  reason: reason);
              expect(eax.decrypt(expected, nonce: nonce, aad: aad),
                  equals(message),
                  reason: reason);
              if (nonceSize >= 12) {
                final box = eax.seal(message, aad: aad);
                final boxNonce = box.sublist(0, nonceSize);
                expect(
                    toHex(box.sublist(nonceSize)),
                    equals(toHex(
                        referenceEAX(key, boxNonce, aad, message, tagSize))),
                    reason: reason);
              }
            }
          }
        }
      }
    });

    test('for an empty nonce', () {
      final key = randomBytes(16);
      final eax = $eaxAnyNonce(AES(key), 0);
      for (final m in [0, 1, 16, 33]) {
        final aad = randomBytes(m >>> 1);
        final message = randomBytes(m);
        expect(toHex(eax.encrypt(message, nonce: [], aad: aad)),
            equals(toHex(referenceEAX(key, [], aad, message, 16))),
            reason: '[message: $m]');
      }
    });
  });

  group('AES-EAX tag sizes', () {
    test('a shorter tag is the start of the 16-byte one', () {
      final v = aesEaxPaperVectors[4];
      final aes = AES(fromHex(v['key']!));
      final nonce = fromHex(v['nonce']!);
      final aad = fromHex(v['header']!);
      final message = fromHex(v['msg']!);
      final sealed = '${v['ct']}${v['tag']}';
      for (int t = 4; t <= 16; ++t) {
        final eax = aes.eax(tagSize: t);
        final expected = sealed.substring(0, (message.length + t) * 2);
        expect(toHex(eax.encrypt(message, nonce: nonce, aad: aad)),
            equals(expected),
            reason: '[tag: $t]');
        expect(toHex(eax.decrypt(fromHex(expected), nonce: nonce, aad: aad)),
            equals(v['msg']),
            reason: '[tag: $t]');
      }
    });

    test('streams with a 4-byte tag give what encrypt and decrypt give',
        () async {
      final eax = AES(key).eax(nonceSize: 12, tagSize: 4);
      final nonce = randomBytes(12);
      final aad = randomBytes(21);
      final message = randomBytes(70);
      final sealed = eax.encrypt(message, nonce: nonce, aad: aad);
      expect(sealed, hasLength(74));
      final encryptor = eax.encryptor(nonce: nonce, aad: aad);
      expect(await joined(encryptor, chunked(message, [1, 16, 30])),
          equals(sealed));
      final decryptor = eax.unverifiedDecryptor(nonce: nonce, aad: aad);
      // The tag split over the last two chunks
      expect(await joined(decryptor, chunked(sealed, [33, 39, 1])),
          equals(message));
      final bad = Uint8List.fromList(sealed)..[73] ^= 1;
      await expectLater(joined(decryptor, chunked(bad, [33, 39, 1])),
          throwsWith<AuthenticationException>(authFailed));
    });
  });

  group('AES-EAX key', () {
    test('EAX and CMAC share the subkeys, whichever comes first', () {
      final v = aesEaxPaperVectors[6];
      final key = fromHex(v['key']!);
      final nonce = fromHex(v['nonce']!);
      final aad = fromHex(v['header']!);
      final message = fromHex(v['msg']!);
      final sealed = '${v['ct']}${v['tag']}';
      final tag = AES(key).cmac().sign(message).hex();
      final first = AES(key);
      final eax = first.eax();
      expect(first.cmac().sign(message).hex(), equals(tag));
      expect(
          toHex(eax.encrypt(message, nonce: nonce, aad: aad)), equals(sealed));
      final second = AES(key);
      final cmac = second.cmac();
      expect(toHex(second.eax().encrypt(message, nonce: nonce, aad: aad)),
          equals(sealed));
      expect(cmac.sign(message).hex(), equals(tag));
    });

    test('dispose stops every EAX of the key, and eax', () {
      const disposed = 'Bad state: The cipher is disposed';
      final aes = AES(key);
      final eax = aes.eax();
      final nonce = Uint8List(16);
      final encryptor = eax.encryptor(nonce: nonce);
      aes.dispose();
      expect(() => eax.encrypt([1], nonce: nonce),
          throwsWith<StateError>(disposed));
      expect(() => encryptor.convert([1]), throwsWith<StateError>(disposed));
      expect(() => aes.eax(), throwsWith<StateError>(disposed));
      expect(() => $eaxAnyNonce(aes, 0), throwsWith<StateError>(disposed));
    });
  });

  group('AES-EAX rejection', () {
    test('key must be 16, 24, or 32 bytes', () {
      for (int n = 0; n <= 40; ++n) {
        if (n == 16 || n == 24 || n == 32) {
          expect(() => AES(Uint8List(n)).eax(), returnsNormally);
        } else {
          expect(
              () => AES(Uint8List(n)).eax(),
              throwsWith<ArgumentError>('Invalid argument (key): length must '
                  'be one of [16, 24, 32] bytes: $n'),
              reason: '[key: $n]');
        }
      }
    });

    test('tagSize must be between 4 and 16', () {
      final aes = AES(key);
      for (int i = -10; i < 20; ++i) {
        if (i >= 4 && i <= 16) {
          expect(aes.eax(tagSize: i).tagSize, equals(i));
        } else {
          expect(
              () => aes.eax(tagSize: i),
              throwsWith<RangeError>('RangeError (tagSize): Invalid value: '
                  'Not in inclusive range 4..16: $i'));
        }
      }
    });

    test('nonceSize must be 1 or more', () {
      final aes = AES(key);
      for (final i in [-1, 0]) {
        expect(
            () => aes.eax(nonceSize: i),
            throwsWith<RangeError>('RangeError (nonceSize): Invalid value: '
                'Not greater than or equal to 1: $i'));
      }
      expect(aes.eax(nonceSize: 1).nonceSize, equals(1));
      expect(aes.eax(nonceSize: 1000).nonceSize, equals(1000));
    });
  });
}
