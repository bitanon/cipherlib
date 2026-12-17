// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'fixtures/aes_cmac_vectors.dart';
import 'utils.dart';

const _disposed = 'Bad state: The cipher is disposed';

/// [bytes] with the bit [bit] of the byte at [i] flipped
Uint8List _flip(List<int> bytes, int i, int bit) =>
    Uint8List.fromList(bytes)..[i] ^= 1 << bit;

void main() {
  final key = Uint8List.fromList(List.generate(32, (i) => i * 5 + 1));

  group('AES-CMAC known answers', () {
    // RFC 4493, section 4
    for (final v in aesCmacRfcVectors) {
      final n = v['message']!.length ~/ 2;
      test('RFC 4493 section 4, $n bytes', () {
        final cmac = AES(fromHex(v['key']!)).cmac();
        final message = fromHex(v['message']!);
        expect(cmac.sign(message).hex(), v['tag']);
        expect(cmac.verify(fromHex(v['tag']!), message), isTrue);
      });
    }

    // RFC 4494, section 5: AES-CMAC-96
    for (final v in aesCmac96RfcVectors) {
      final n = v['message']!.length ~/ 2;
      test('RFC 4494 section 5, $n bytes, 12-byte tag', () {
        final cmac = AES(fromHex(v['key']!)).cmac(tagSize: 12);
        final message = fromHex(v['message']!);
        expect(cmac.sign(message).hex(), v['tag']);
        expect(cmac.verify(fromHex(v['tag']!), message), isTrue);
      });
    }

    // Project Wycheproof, aes_cmac_test.json
    test('Wycheproof, ${aesCmacWycheproofVectors.length} cases', () {
      for (final v in aesCmacWycheproofVectors) {
        final reason = 'tcId ${v['tcId']}: ${v['comment']}';
        final k = fromHex(v['key']!);
        if (v['flags'] == 'InvalidKeySize') {
          expect(() => AES(k), throwsArgumentError, reason: reason);
          continue;
        }
        final cmac = AES(k).cmac();
        final message = fromHex(v['message']!);
        final valid = v['result'] == 'valid';
        if (valid) {
          expect(cmac.sign(message).hex(), v['tag'], reason: reason);
        }
        expect(cmac.verify(fromHex(v['tag']!), message), valid, reason: reason);
      }
    });
  });

  group('AES-CMAC', () {
    test('name and tag size', () {
      final cmac = AES(key).cmac();
      expect(cmac.name, 'AES/CMAC');
      expect(cmac.tagSize, 16);
      expect(cmac.createSink().hashLength, 16);
      expect(AES(key).cmac(tagSize: 5).createSink().hashLength, 5);
    });

    test('a shorter tag is the start of the 16-byte one', () {
      final aes = AES(key);
      for (final n in [0, 1, 16, 17, 50]) {
        final message = randomBytes(n);
        final full = aes.cmac().sign(message).bytes;
        for (int size = 4; size <= 16; ++size) {
          final cmac = aes.cmac(tagSize: size);
          final tag = cmac.sign(message).bytes;
          expect(tag, full.sublist(0, size), reason: '$n bytes, tag $size');
          expect(cmac.verify(tag, message), isTrue);
          if (size < 16) {
            expect(cmac.verify(full, message), isFalse,
                reason: 'a tag of another length');
            expect(aes.cmac().verify(tag, message), isFalse);
          }
        }
      }
    });

    test('refuses a tag size outside 4 to 16', () {
      final aes = AES(key);
      for (final size in [-1, 0, 3, 17, 32]) {
        expect(
            () => aes.cmac(tagSize: size),
            throwsWith<RangeError>('RangeError (tagSize): Invalid value: '
                'Not in inclusive range 4..16: $size'));
      }
    });

    test('takes every list type, each element as its low 8 bits', () {
      for (final size in [16, 24, 32]) {
        final cmac = AES(key.sublist(0, size)).cmac();
        expectInputTypesAgree((input) => cmac.sign(input).hex(),
            maxLength: 100);
      }
      final cmac = AES(key).cmac();
      for (final n in [0, 7, 16, 33]) {
        final message = randomBytes(n);
        final tag = cmac.sign(message).hex();
        expect(cmac.sign([for (final b in message) b - 256]).hex(), tag);
        expect(cmac.sign([for (final b in message) b | 0x300]).hex(), tag);
      }
    });

    test('a sink in chunks of any size gives the same tag', () {
      final cmac = AES(key).cmac(tagSize: 13);
      for (int n = 0; n <= 70; ++n) {
        final message = randomBytes(n);
        final tag = cmac.sign(message).hex();
        for (final sizes in [
          [1],
          [3, 15],
          [16],
          [17, 0, 5],
          [32, 1],
        ]) {
          final sink = cmac.createSink();
          for (final chunk in chunked(message, sizes)) {
            sink.add(chunk);
          }
          expect(sink.digest().hex(), tag, reason: '$n bytes in $sizes');
        }
        final sink = cmac.createSink()..add([0, ...message, 0], 1, n + 1);
        expect(sink.digest().hex(), tag, reason: 'a range of $n bytes');
      }
    });

    test('a stream and a string give the same tag', () async {
      final cmac = AES(key).cmac();
      final message = randomBytes(100);
      final tag = cmac.sign(message).hex();
      final stream = Stream.fromIterable(chunked(message, [7, 30]));
      expect((await cmac.bind(stream).single).hex(), tag);
      expect(cmac.string('hello').hex(), cmac.sign(toUtf8('hello')).hex());
    });

    test('a sink resets, and refuses a chunk after its tag', () {
      final cmac = AES(key).cmac();
      final message = randomBytes(40);
      final sink = cmac.createSink()..add(randomBytes(20));
      sink.reset();
      sink.add(message);
      final tag = sink.digest();
      expect(tag.hex(), cmac.sign(message).hex());
      expect(sink.digest(), same(tag));
      expect(
          () => sink.add([1]),
          throwsWith<StateError>('Bad state: The message-digest is already '
              'closed'));
      sink.reset();
      expect(sink.digest().hex(), cmac.sign([]).hex());
      sink.dispose();
      expect(() => sink.add([1]),
          throwsWith<StateError>('Bad state: The sink is disposed'));
    });

    test('verify refuses a change to any bit of the message or the tag', () {
      final cmac = AES(key).cmac();
      for (final n in [1, 16, 17, 40]) {
        final message = randomBytes(n);
        final tag = cmac.sign(message).bytes;
        for (int i = 0; i < n; ++i) {
          for (final bit in [0, 7]) {
            expect(cmac.verify(tag, _flip(message, i, bit)), isFalse,
                reason: '$n bytes, byte $i, bit $bit');
          }
        }
        for (int i = 0; i < 16; ++i) {
          expect(cmac.verify(_flip(tag, i, 3), message), isFalse,
              reason: 'tag byte $i');
        }
        expect(cmac.verify(tag, [...message, 0]), isFalse);
        expect(cmac.verify(tag, message.sublist(1)), isFalse);
      }
    });

    test('another key gives another tag', () {
      final message = randomBytes(32);
      final tag = AES(key).cmac().sign(message).bytes;
      expect(AES(_flip(key, 31, 0)).cmac().verify(tag, message), isFalse);
      expect(AES(key.sublist(0, 16)).cmac().verify(tag, message), isFalse);
    });

    test('leaves its input as it was', () {
      final cmac = AES(key).cmac();
      final message = randomBytes(37);
      final copy = Uint8List.fromList(message);
      final tag = cmac.sign(message).bytes;
      final tagCopy = Uint8List.fromList(tag);
      cmac.verify(tag, message);
      cmac.createSink()
        ..add(message)
        ..digest();
      expect(message, copy);
      expect(tag, tagCopy);
    });
  });

  test('dispose stops CMAC, its sinks and cmac', () {
    final aes = AES(key);
    final cmac = aes.cmac();
    final message = randomBytes(24);
    final tag = cmac.sign(message).bytes;
    final sink = cmac.createSink()..add(message);
    cmac.dispose();
    expect(cmac.sign(message).bytes, tag, reason: 'the key is the AES one');
    aes.dispose();
    final disposed = throwsWith<StateError>(_disposed);
    expect(() => cmac.sign(message), disposed);
    expect(() => cmac.verify(tag, message), disposed);
    expect(cmac.createSink, disposed);
    expect(() => sink.add(message), disposed);
    expect(sink.digest, disposed);
    expect(aes.cmac, disposed);
  });
}
