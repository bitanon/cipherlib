// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:collection';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'aead_chunked_contract.dart';
import 'aead_contract.dart';
import 'fixtures/aes_ocb_vectors.dart';
import 'utils.dart';

/// double(S) of RFC 7253, section 2: [s] shifted left by one bit, XORed
/// with 0x87 when its first bit was set.
Uint8List dbl(List<int> s) {
  final out = Uint8List(16);
  for (int i = 0; i < 15; ++i) {
    out[i] = (s[i] << 1) | (s[i + 1] >> 7);
  }
  out[15] = (s[15] << 1) ^ ((s[0] >> 7) * 0x87);
  return out;
}

Uint8List xor16(List<int> a, List<int> b) =>
    Uint8List.fromList([for (int i = 0; i < 16; ++i) a[i] ^ b[i]]);

/// The number of trailing zero bits of [i], 1 or more.
int ntz(int i) {
  int z = 0;
  for (; (i & 1) == 0; i >>= 1) {
    ++z;
  }
  return z;
}

/// [data] from [start], 1 to 15 bytes, then a 1 bit and zeros to 16 bytes.
Uint8List padded(List<int> data, int start) {
  final n = data.length - start;
  return Uint8List(16)
    ..setAll(0, data.sublist(start))
    ..[n] = 0x80;
}

/// OCB written from RFC 7253, section 4, on top of AES in ECB mode, one
/// byte list per value. Returns the ciphertext, then the [tagSize] bytes of
/// the tag.
Uint8List referenceOCB(
  List<int> key,
  List<int> nonce,
  List<int> aad,
  List<int> plain,
  int tagSize,
) {
  final ecb = AES(key).ecb(padding: Padding.none);
  final lStar = ecb.encrypt(Uint8List(16));
  final lDollar = dbl(lStar);
  final l = [dbl(lDollar)];
  List<int> lOf(int i) {
    while (l.length <= i) {
      l.add(dbl(l.last));
    }
    return l[i];
  }

  // HASH(K, A), section 4.1
  var sum = Uint8List(16);
  var offset = Uint8List(16);
  int m = aad.length ~/ 16;
  for (int i = 1; i <= m; ++i) {
    offset = xor16(offset, lOf(ntz(i)));
    final a = aad.sublist(16 * (i - 1), 16 * i);
    sum = xor16(sum, ecb.encrypt(xor16(a, offset)));
  }
  if (aad.length > 16 * m) {
    offset = xor16(offset, lStar);
    sum = xor16(sum, ecb.encrypt(xor16(padded(aad, 16 * m), offset)));
  }

  // The nonce, section 4.2
  final n = Uint8List(16);
  n[0] = ((tagSize * 8) % 128) << 1;
  n[15 - nonce.length] |= 1;
  n.setAll(16 - nonce.length, nonce);
  final bottom = n[15] & 63;
  final ktop = ecb.encrypt(Uint8List.fromList(n)..[15] &= 0xC0);
  final stretch = [...ktop, for (int i = 0; i < 8; ++i) ktop[i] ^ ktop[i + 1]];
  offset = Uint8List(16);
  for (int i = 0; i < 128; ++i) {
    final j = i + bottom;
    final bit = (stretch[j >> 3] >> (7 - (j & 7))) & 1;
    offset[i >> 3] |= bit << (7 - (i & 7));
  }

  // The message
  var checksum = Uint8List(16);
  final out = Uint8List(plain.length + tagSize);
  m = plain.length ~/ 16;
  for (int i = 1; i <= m; ++i) {
    offset = xor16(offset, lOf(ntz(i)));
    final p = plain.sublist(16 * (i - 1), 16 * i);
    out.setAll(16 * (i - 1), xor16(offset, ecb.encrypt(xor16(p, offset))));
    checksum = xor16(checksum, p);
  }
  final rest = plain.length - 16 * m;
  if (rest > 0) {
    offset = xor16(offset, lStar);
    final pad = ecb.encrypt(offset);
    for (int j = 0; j < rest; ++j) {
      out[16 * m + j] = plain[16 * m + j] ^ pad[j];
    }
    checksum = xor16(checksum, padded(plain, 16 * m));
  }
  final full = xor16(ecb.encrypt(xor16(xor16(checksum, offset), lDollar)), sum);
  out.setAll(plain.length, full.sublist(0, tagSize));
  return out;
}

/// The iterated test of RFC 7253, Appendix A, for a key of [keySize] and a
/// tag of [tagSize] bytes.
Uint8List iterated(int keySize, int tagSize) {
  final key = Uint8List(keySize)..[keySize - 1] = tagSize * 8;
  final ocb = AES(key).ocb(nonceSize: 12, tagSize: tagSize);
  Uint8List nonce(int i) => Uint8List(12)
    ..[10] = i >>> 8
    ..[11] = i;
  final c = BytesBuilder(copy: false);
  for (int i = 0; i < 128; ++i) {
    final s = Uint8List(i);
    c.add(ocb.encrypt(s, nonce: nonce(3 * i + 1), aad: s));
    c.add(ocb.encrypt(s, nonce: nonce(3 * i + 2)));
    c.add(ocb.encrypt([], nonce: nonce(3 * i + 3), aad: s));
  }
  return ocb.encrypt([], nonce: nonce(385), aad: c.takeBytes());
}

/// A list of the bytes 0, 1, 2, ... whose length is the next of [lengths]
/// at each read, then the last: a `List<int>` may give a new length each
/// time, and a call must index only by the length it read once.
final class _Shifting extends ListBase<int> {
  _Shifting(this.lengths);

  final List<int> lengths;
  int reads = 0;

  @override
  int get length =>
      lengths[reads < lengths.length - 1 ? reads++ : lengths.length - 1];

  @override
  set length(int n) => throw StateError('resized');

  @override
  int operator [](int index) => index & 0xFF;

  @override
  void operator []=(int index, int value) => throw StateError('written');
}

void main() {
  final key = randomBytes(16);
  // The AES object of each AESOCB the contracts make, to dispose it
  final owners = Expando<AES>();
  AESOCB make({List<int>? k, int nonceSize = 15, int tagSize = 16}) {
    final aes = AES(k ?? key);
    final ocb = aes.ocb(nonceSize: nonceSize, tagSize: tagSize);
    owners[ocb] = aes;
    return ocb;
  }

  void dispose(AEAD aead) => owners[aead]!.dispose();

  expectAEADContract(
    name: 'AES/OCB/NoPadding',
    nonceSize: 15,
    tagSize: 16,
    create: make,
    dispose: dispose,
  );

  // The nonce and tag of RFC 7253's named algorithms
  expectAEADContract(
    name: 'AES/OCB/NoPadding',
    nonceSize: 12,
    tagSize: 12,
    create: () => make(nonceSize: 12, tagSize: 12),
    dispose: dispose,
  );

  // The shortest nonce and tag: no seal
  expectAEADContract(
    name: 'AES/OCB/NoPadding',
    nonceSize: 1,
    tagSize: 8,
    create: () => make(nonceSize: 1, tagSize: 8),
    dispose: dispose,
    canSeal: false,
  );

  expectAEADChunkedContract(
    name: 'AES-OCB',
    streamName: 'AES-OCB',
    key: key,
    create: make,
    chunkCipher: (key) => AES(key).ocb(nonceSize: 12),
    nonceSize: 12,
    dispose: dispose,
  );

  // The stream key comes from the round keys, for every key size, and the
  // nonce and tag sizes of the object do not change the stream
  final key256 = randomBytes(32);
  expectAEADChunkedContract(
    name: 'AES-256-OCB, 8-byte nonce and tag',
    streamName: 'AES-OCB',
    key: key256,
    create: () => make(k: key256, nonceSize: 8, tagSize: 8),
    chunkCipher: (key) => AES(key).ocb(nonceSize: 12),
    nonceSize: 12,
    dispose: dispose,
  );

  group('AES-OCB reference', () {
    // https://www.rfc-editor.org/rfc/rfc7253#appendix-A
    test('makes every sample of RFC 7253', () {
      for (final v in aesOcbRfcVectors) {
        final tag = v['tag']!;
        final actual = referenceOCB(fromHex(v['key']!), fromHex(v['nonce']!),
            fromHex(v['aad']!), fromHex(v['msg']!), tag.length >>> 1);
        expect(toHex(actual), equals('${v['ct']}$tag'));
      }
    });
  });

  // https://www.rfc-editor.org/rfc/rfc7253#appendix-A
  group('AES-OCB known answers: RFC 7253', () {
    for (int i = 0; i < aesOcbRfcVectors.length; ++i) {
      final v = aesOcbRfcVectors[i];
      final tag = v['tag']!;
      final ocb =
          AES(fromHex(v['key']!)).ocb(nonceSize: 12, tagSize: tag.length >>> 1);
      final nonce = fromHex(v['nonce']!);
      final aad = fromHex(v['aad']!);
      final sealed = '${v['ct']}$tag';
      test(
          'sample ${i + 1}: ${aad.length}-byte aad, '
          '${v['msg']!.length >>> 1}-byte message, '
          '${tag.length >>> 1}-byte tag', () {
        expect(toHex(ocb.encrypt(fromHex(v['msg']!), nonce: nonce, aad: aad)),
            equals(sealed));
        expect(toHex(ocb.decrypt(fromHex(sealed), nonce: nonce, aad: aad)),
            equals(v['msg']));
      });
    }

    for (final v in aesOcbIteratedVectors) {
      final keySize = int.parse(v['keySize']!);
      final tagSize = int.parse(v['tagSize']!);
      test('iterated test: ${keySize * 8}-bit key, ${tagSize * 8}-bit tag', () {
        expect(toHex(iterated(keySize, tagSize)), equals(v['output']));
      });
    }
  });

  group('AES-OCB agrees with the reference', () {
    test('for every key, nonce and tag size, and additional data and message',
        () {
      for (final n in [16, 24, 32]) {
        final key = randomBytes(n);
        final aes = AES(key);
        // seal puts the ciphertext at byte nonceSize, off a word for 13 or
        // 15
        for (final nonceSize in [1, 7, 12, 13, 15]) {
          for (final tagSize in [8, 13, 16]) {
            final ocb = aes.ocb(nonceSize: nonceSize, tagSize: tagSize);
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
              (130, 129),
              // block 64 takes L_6
              (1030, 1040),
            ]) {
              final nonce = randomBytes(nonceSize);
              final aad = randomBytes(a);
              final message = randomBytes(m);
              final reason = '[key: $n, nonce: $nonceSize, tag: $tagSize, '
                  'aad: $a, message: $m]';
              final expected = referenceOCB(key, nonce, aad, message, tagSize);
              expect(toHex(ocb.encrypt(message, nonce: nonce, aad: aad)),
                  equals(toHex(expected)),
                  reason: reason);
              expect(ocb.decrypt(expected, nonce: nonce, aad: aad),
                  equals(message),
                  reason: reason);
              if (nonceSize >= 12) {
                final box = ocb.seal(message, aad: aad);
                final boxNonce = box.sublist(0, nonceSize);
                expect(
                    toHex(box.sublist(nonceSize)),
                    equals(toHex(
                        referenceOCB(key, boxNonce, aad, message, tagSize))),
                    reason: reason);
                expect(ocb.open(box, aad: aad), equals(message),
                    reason: reason);
              }
            }
          }
        }
      }
    });

    test('for every bottom, the last 6 bits of the nonce', () {
      final ocb = AES(key).ocb(nonceSize: 12);
      final aad = randomBytes(20);
      final message = randomBytes(37);
      for (int bottom = 0; bottom < 64; ++bottom) {
        final nonce = randomBytes(12)
          ..[11] = (randomBytes(1)[0] & 0xC0) | bottom;
        expect(toHex(ocb.encrypt(message, nonce: nonce, aad: aad)),
            equals(toHex(referenceOCB(key, nonce, aad, message, 16))),
            reason: '[bottom: $bottom]');
      }
    });

    test('for additional data and messages from a view off a word', () {
      final ocb = AES(key).ocb(nonceSize: 12);
      final nonce = randomBytes(12);
      final buffer = randomBytes(200);
      for (int start = 1; start < 4; ++start) {
        final aad = Uint8List.sublistView(buffer, start, start + 50);
        final message = Uint8List.sublistView(buffer, start + 50, start + 99);
        final expected = referenceOCB(key, nonce, aad, message, 16);
        expect(toHex(ocb.encrypt(message, nonce: nonce, aad: aad)),
            equals(toHex(expected)),
            reason: '[start: $start]');
        final sealed = Uint8List(expected.length + start)
          ..setAll(start, expected);
        expect(
            ocb.decrypt(Uint8List.sublistView(sealed, start),
                nonce: nonce, aad: aad),
            equals(message),
            reason: '[start: $start]');
      }
    });

    test('for additional data whose length changes from read to read', () {
      // HASH reads the copy whose length sized the offsets
      final ocb = AES(key).ocb();
      final nonce = randomBytes(15);
      const lengths = [16, 32, 64, 128];
      final sealed = ocb.encrypt([], nonce: nonce, aad: _Shifting(lengths));
      expect([
        for (final n in lengths)
          toHex(referenceOCB(
              key, nonce, [for (int i = 0; i < n; ++i) i], [], 16)),
      ], contains(toHex(sealed)));
    });
  });

  group('AES-OCB tag sizes', () {
    test('each tag size changes the whole output', () {
      final aes = AES(key);
      final nonce = randomBytes(15);
      final message = randomBytes(40);
      final seen = <String>{};
      for (int t = 8; t <= 16; ++t) {
        final sealed = aes.ocb(tagSize: t).encrypt(message, nonce: nonce);
        expect(toHex(sealed),
            equals(toHex(referenceOCB(key, nonce, [], message, t))));
        expect(seen.add(toHex(sealed.sublist(0, 16))), isTrue,
            reason: '[tag: $t]');
      }
    });
  });

  group('AES-OCB key', () {
    test('OCB, EAX and CMAC share the subkeys, whichever comes first', () {
      final v = aesOcbRfcVectors[7];
      final key = fromHex(v['key']!);
      final nonce = fromHex(v['nonce']!);
      final aad = fromHex(v['aad']!);
      final message = fromHex(v['msg']!);
      final sealed = '${v['ct']}${v['tag']}';
      final tag = AES(key).cmac().sign(message).hex();
      final eaxed = toHex(
          AES(key).eax(nonceSize: 12).encrypt(message, nonce: nonce, aad: aad));
      final first = AES(key);
      final ocb = first.ocb(nonceSize: 12);
      expect(first.cmac().sign(message).hex(), equals(tag));
      expect(
          toHex(first
              .eax(nonceSize: 12)
              .encrypt(message, nonce: nonce, aad: aad)),
          equals(eaxed));
      expect(
          toHex(ocb.encrypt(message, nonce: nonce, aad: aad)), equals(sealed));
      final second = AES(key);
      final cmac = second.cmac();
      final eax = second.eax(nonceSize: 12);
      expect(
          toHex(second
              .ocb(nonceSize: 12)
              .encrypt(message, nonce: nonce, aad: aad)),
          equals(sealed));
      expect(cmac.sign(message).hex(), equals(tag));
      expect(
          toHex(eax.encrypt(message, nonce: nonce, aad: aad)), equals(eaxed));
    });

    test('dispose stops every OCB of the key, and ocb', () {
      const disposed = 'Bad state: The cipher is disposed';
      final aes = AES(key);
      final ocb = aes.ocb();
      final nonce = Uint8List(15);
      final sealed = ocb.encrypt([1], nonce: nonce);
      final sealer = ocb.sealer();
      aes.dispose();
      expect(() => ocb.encrypt([1], nonce: nonce),
          throwsWith<StateError>(disposed));
      expect(() => ocb.decrypt(sealed, nonce: nonce),
          throwsWith<StateError>(disposed));
      expect(() => sealer.convert([1]), throwsWith<StateError>(disposed));
      expect(() => aes.ocb(), throwsWith<StateError>(disposed));
    });
  });

  group('AES-OCB rejection', () {
    test('key must be 16, 24, or 32 bytes', () {
      for (int n = 0; n <= 40; ++n) {
        if (n == 16 || n == 24 || n == 32) {
          expect(() => AES(Uint8List(n)).ocb(), returnsNormally);
        } else {
          expect(
              () => AES(Uint8List(n)).ocb(),
              throwsWith<ArgumentError>('Invalid argument (key): length must '
                  'be one of [16, 24, 32] bytes: $n'),
              reason: '[key: $n]');
        }
      }
    });

    test('tagSize must be between 8 and 16', () {
      final aes = AES(key);
      for (int i = -10; i < 20; ++i) {
        if (i >= 8 && i <= 16) {
          expect(aes.ocb(tagSize: i).tagSize, equals(i));
        } else {
          expect(
              () => aes.ocb(tagSize: i),
              throwsWith<RangeError>('RangeError (tagSize): Invalid value: '
                  'Not in inclusive range 8..16: $i'));
        }
      }
    });

    test('nonceSize must be between 1 and 15', () {
      final aes = AES(key);
      for (int i = -10; i < 20; ++i) {
        if (i >= 1 && i <= 15) {
          expect(aes.ocb(nonceSize: i).nonceSize, equals(i));
        } else {
          expect(
              () => aes.ocb(nonceSize: i),
              throwsWith<RangeError>('RangeError (nonceSize): Invalid value: '
                  'Not in inclusive range 1..15: $i'));
        }
      }
    });

    test('a nonce whose length changes after its check', () {
      final ocb = AES(key).ocb();
      for (final n in [0, 16, 20]) {
        expect(
            () => ocb.encrypt([1], nonce: _Shifting([15, n])),
            throwsWith<RangeError>('RangeError (nonce): Invalid value: '
                'Not in inclusive range 1..15: $n'),
            reason: '[nonce: $n]');
      }
    });
  });
}
