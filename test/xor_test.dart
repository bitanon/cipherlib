// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:test/test.dart';

import 'utils.dart';

void main() {
  group('XOR parameters', () {
    test('name', () {
      expect(XOR(Uint8List(1)).name, 'XOR');
    });

    test('allows empty message', () {
      expect(xor([], [1]), equals(<int>[]));
    });
  });

  group('XOR known answers', () {
    test("all zeros", () {
      final key = Uint8List.fromList([0x00]);
      final plain = Uint8List.fromList([0x00, 0x00]);
      final cipher = xor(plain, key);
      expect(cipher, equals([0x00, 0x00]));
    });
    test("all ones", () {
      final key = Uint8List.fromList([0xff]);
      final plain = Uint8List.fromList([0xff, 0xff]);
      final cipher = xor(plain, key);
      expect(cipher, equals([0x00, 0x00]));
    });
    test("both zeros and ones", () {
      final key = Uint8List.fromList([0x00, 0xff]);
      final plain = Uint8List.fromList([0x00, 0xff]);
      final cipher = xor(plain, key);
      final back = xor(cipher, key);
      expect(back, equals(plain));
    });
    test('golden vector', () {
      final key = 'key'.codeUnits;
      final plain = 'plaintext'.codeUnits;
      final expected = fromHex('1b0918020b0d0e1d0d');
      expect(xor(plain, key), equals(expected));
      expect(xor(expected, key), equals(plain));
    });
  });

  group('XOR critical inputs', () {
    test("empty key", () {
      final key = Uint8List.fromList([]);
      final plain = Uint8List.fromList([0x00, 0x00]);
      expect(
          () => xor(plain, key),
          throwsWith<ArgumentError>(
              'Invalid argument (key): must not be empty: 0'));
    });
    test("empty message", () {
      final key = Uint8List.fromList([0x00]);
      final plain = Uint8List.fromList([]);
      expect(xor(plain, key), equals([]));
    });
    test("key longer than message", () {
      final key = Uint8List.fromList([0x00, 0x00]);
      final plain = Uint8List.fromList([0x00]);
      expect(xor(plain, key), equals([0x00]));
    });
    test("message longer than key", () {
      final key = Uint8List.fromList([0x00]);
      final plain = Uint8List.fromList([0x00, 0x00]);
      expect(xor(plain, key), equals([0x00, 0x00]));
    });
    test('does not mutate input', () {
      final key = Uint8List.fromList([0x55]);
      final buf = Uint8List.fromList([0x00, 0xff]);
      final ref = buf;
      XOR(key).convert(buf);
      expect(identical(ref, buf), isTrue);
      expect(buf, equals([0x00, 0xff]));
    });
  });

  group('XOR long messages', () {
    // m[i] ^ key[i % key.length], the definition of the cipher
    List<int> expected(List<int> m, List<int> key) => [
          for (int i = 0; i < m.length; i++)
            (m[i] ^ key[i % key.length]) & 0xFF,
        ];
    final key = [0x13, 0x57, 0x9b, 0xdf, 0x24]; // 5 bytes: a 20-byte period
    for (final n in [40, 41, 103, 1000]) {
      test('Uint8List of $n bytes', () {
        final m = Uint8List.fromList(List.generate(n, (i) => i * 31 + 7));
        expect(XOR(key).convert(m), equals(expected(m, key)));
      });
      test('List<int> of $n bytes, values outside 0..255', () {
        final m = List.generate(n, (i) => i * 31 + 7 - (i.isOdd ? 0x300 : 0));
        expect(XOR(key).convert(m), equals(expected(m, key)));
      });
    }
  });

  group('XOR paths agree', () {
    test('bind preserves key position across chunks', () async {
      final cipher = XOR([1, 2, 3]);
      final stream = Stream<List<int>>.fromIterable([
        [10, 11],
        [12, 13, 14],
      ]);

      final chunks = await cipher.bind(stream).toList();

      expect(chunks, hasLength(2));
      expect(chunks[0], equals([11, 9]));
      expect(chunks[1], equals([15, 12, 12]));
    });

    test('bind wraps key correctly within a large single chunk', () async {
      final cipher = XOR([1, 2, 3]);
      final stream = Stream<List<int>>.fromIterable([
        [10, 11, 12, 13, 14],
      ]);

      final chunks = await cipher.bind(stream).toList();

      expect(chunks, hasLength(1));
      expect(chunks[0], equals([11, 9, 15, 12, 12]));
    });

    for (final kLen in [1, 3, 4, 7, 8]) {
      test('bind == convert, uneven chunks, $kLen-byte key', () async {
        final key = List.generate(kLen, (i) => 31 * i + 7);
        final message = Uint8List.fromList(
          List.generate(337, (i) => (i * 13) & 0xFF),
        );
        final sizes = [1, 2, 3, 5, 17, 40, 64, 100];
        final chunks = <List<int>>[];
        for (int i = 0, k = 0; i < message.length; ++k) {
          final end = i + sizes[k % sizes.length];
          final stop = end < message.length ? end : message.length;
          chunks.add(message.sublist(i, stop));
          i = stop;
        }
        final cipher = XOR(key);
        final streamed = await cipher
            .bind(Stream<List<int>>.fromIterable(chunks))
            .expand((c) => c)
            .toList();
        expect(streamed, equals(cipher.convert(message)));
      });
    }

    test('stream transforms byte stream with custom chunk size', () async {
      final cipher = XOR([1, 2, 3]);
      final input = Stream<int>.fromIterable([10, 11, 12, 13, 14]);

      final output = await cipher.stream(input, 2).toList();

      expect(output, equals([11, 9, 15, 12, 12]));
    });

    test('cast is unsupported for StreamCipher', () {
      final cipher = XOR([1]);
      expect(
        () => cipher.cast<List<int>, Uint8List>(),
        throwsWith<UnsupportedError>(
            'Unsupported operation: StreamCipher does not allow casting'),
      );
    });

    test('input types agree: XOR([1, 2, 3]).convert(b)', () {
      expectInputTypesAgree((b) => XOR([1, 2, 3]).convert(b));
    });
  });

  group('XOR rejection', () {
    test('rejects empty key', () {
      expect(
          () => xor([], []),
          throwsWith<ArgumentError>(
              'Invalid argument (key): must not be empty: 0'));
      expect(
          () => xor([1], []),
          throwsWith<ArgumentError>(
              'Invalid argument (key): must not be empty: 0'));
    });
  });
}
