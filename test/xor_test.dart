// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:async';
import 'dart:convert' show ChunkedConversionSink, Converter;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:test/test.dart';

import 'utils.dart';

/// `m[i] ^ key[i % key.length]`, the definition of the cipher
List<int> expected(List<int> m, List<int> key) => [
      for (int i = 0; i < m.length; i++) (m[i] ^ key[i % key.length]) & 0xFF,
    ];

/// [message] cut into chunks of the [sizes], used in turn
List<List<int>> chunked(Uint8List message, List<int> sizes) {
  final chunks = <List<int>>[];
  for (int i = 0, k = 0; i < message.length; ++k) {
    final end = i + sizes[k % sizes.length];
    final stop = end < message.length ? end : message.length;
    chunks.add(Uint8List.sublistView(message, i, stop));
    i = stop;
  }
  return chunks;
}

/// [chunks] through [converter] as a stream, joined
Future<List<int>> transform(
  Converter<List<int>, List<int>> converter,
  List<List<int>> chunks,
) =>
    Stream<List<int>>.fromIterable(chunks)
        .transform(converter)
        .expand<int>((c) => c)
        .toList();

void main() {
  group('XOR parameters', () {
    test('name', () {
      expect(XOR(Uint8List(1)).name, 'XOR');
    });

    test('allows empty message', () {
      expect(XOR([1]).encrypt([]), equals(<int>[]));
      expect(XOR([1]).decrypt([]), equals(<int>[]));
    });
  });

  group('XOR known answers', () {
    test("all zeros", () {
      final key = Uint8List.fromList([0x00]);
      final plain = Uint8List.fromList([0x00, 0x00]);
      final cipher = XOR(key).encrypt(plain);
      expect(cipher, equals([0x00, 0x00]));
    });
    test("all ones", () {
      final key = Uint8List.fromList([0xff]);
      final plain = Uint8List.fromList([0xff, 0xff]);
      final cipher = XOR(key).encrypt(plain);
      expect(cipher, equals([0x00, 0x00]));
    });
    test("both zeros and ones", () {
      final key = Uint8List.fromList([0x00, 0xff]);
      final plain = Uint8List.fromList([0x00, 0xff]);
      final cipher = XOR(key).encrypt(plain);
      final back = XOR(key).decrypt(cipher);
      expect(back, equals(plain));
    });
    test('golden vector', () {
      final key = 'key'.codeUnits;
      final plain = 'plaintext'.codeUnits;
      final expected = fromHex('1b0918020b0d0e1d0d');
      expect(XOR(key).encrypt(plain), equals(expected));
      expect(XOR(key).decrypt(expected), equals(plain));
    });
  });

  group('XOR critical inputs', () {
    test("empty key", () {
      final key = Uint8List.fromList([]);
      expect(
          () => XOR(key),
          throwsWith<ArgumentError>(
              'Invalid argument (key): must not be empty: 0'));
    });
    test("empty message", () {
      final key = Uint8List.fromList([0x00]);
      final plain = Uint8List.fromList([]);
      expect(XOR(key).encrypt(plain), equals([]));
    });
    test("key longer than message", () {
      final key = Uint8List.fromList([0x00, 0x00]);
      final plain = Uint8List.fromList([0x00]);
      expect(XOR(key).encrypt(plain), equals([0x00]));
    });
    test("message longer than key", () {
      final key = Uint8List.fromList([0x00]);
      final plain = Uint8List.fromList([0x00, 0x00]);
      expect(XOR(key).encrypt(plain), equals([0x00, 0x00]));
    });
    test('does not mutate input', () {
      final key = Uint8List.fromList([0x55]);
      final buf = Uint8List.fromList([0x00, 0xff]);
      final ref = buf;
      XOR(key).encrypt(buf);
      expect(identical(ref, buf), isTrue);
      expect(buf, equals([0x00, 0xff]));
    });
    test('keeps its own copy of the key', () {
      for (final key in [
        Uint8List.fromList([1, 2, 3]),
        [1, 2, 3, 4],
      ]) {
        final cipher = XOR(key);
        final before = cipher.encrypt([0, 0, 0, 0, 0, 0, 0, 0]);
        key[0] = 0xff;
        expect(cipher.encrypt([0, 0, 0, 0, 0, 0, 0, 0]), equals(before));
      }
    });
  });

  group('XOR long messages', () {
    final key = [0x13, 0x57, 0x9b, 0xdf, 0x24]; // 5 bytes: a 20-byte period
    for (final n in [40, 41, 103, 1000]) {
      test('Uint8List of $n bytes', () {
        final m = Uint8List.fromList(List.generate(n, (i) => i * 31 + 7));
        expect(XOR(key).encrypt(m), equals(expected(m, key)));
        expect(XOR(key).decrypt(m), equals(expected(m, key)));
      });
      test('List<int> of $n bytes, values outside 0..255', () {
        final m = List.generate(n, (i) => i * 31 + 7 - (i.isOdd ? 0x300 : 0));
        expect(XOR(key).encrypt(m), equals(expected(m, key)));
      });
    }
  });

  group('XOR paths agree', () {
    test('encryptor keeps the key position across chunks', () async {
      final cipher = XOR([1, 2, 3]);
      final stream = Stream<List<int>>.fromIterable([
        [10, 11],
        [12, 13, 14],
      ]);

      final chunks = await stream.transform(cipher.encryptor()).toList();

      expect(chunks, hasLength(2));
      expect(chunks[0], equals([11, 9]));
      expect(chunks[1], equals([15, 12, 12]));
    });

    test('encryptor wraps the key within a large single chunk', () async {
      final cipher = XOR([1, 2, 3]);
      final stream = Stream<List<int>>.fromIterable([
        [10, 11, 12, 13, 14],
      ]);

      final chunks = await stream.transform(cipher.encryptor()).toList();

      expect(chunks, hasLength(1));
      expect(chunks[0], equals([11, 9, 15, 12, 12]));
    });

    for (final kLen in [1, 3, 4, 7, 8]) {
      test('stream == encrypt, uneven chunks, $kLen-byte key', () async {
        final key = List.generate(kLen, (i) => 31 * i + 7);
        final message = Uint8List.fromList(
          List.generate(337, (i) => (i * 13) & 0xFF),
        );
        final chunks = chunked(message, [1, 2, 3, 5, 17, 40, 64, 100]);
        final cipher = XOR(key);
        expect(await transform(cipher.encryptor(), chunks),
            equals(cipher.encrypt(message)));
        expect(await transform(cipher.decryptor(), chunks),
            equals(cipher.decrypt(message)));
      });
    }

    // Chunks of whole words keep the key position on a word, so every
    // chunk long enough runs word by word from a key position past 0.
    for (final kLen in [1, 3, 5, 6, 8, 100]) {
      test('stream == encrypt, whole-word chunks, $kLen-byte key', () async {
        final key = List.generate(kLen, (i) => 29 * i + 3);
        final message = Uint8List.fromList(
          List.generate(1500, (i) => (i * 7) & 0xFF),
        );
        final chunks = chunked(message, [16, 24, 4, 64, 128, 200, 8]);
        expect(await transform(XOR(key).encryptor(), chunks),
            equals(expected(message, key)));
      });
    }

    test('encryptor.convert == encrypt, decryptor.convert == decrypt', () {
      final cipher = XOR([1, 2, 3]);
      final message = Uint8List.fromList(List.generate(50, (i) => i));
      final cipherText = cipher.encrypt(message);
      expect(cipher.encryptor().convert(message), equals(cipherText));
      expect(cipher.decryptor().convert(cipherText), equals(message));
    });

    test('each message through a converter starts at the key start', () async {
      final cipher = XOR([1, 2, 3]);
      final encryptor = cipher.encryptor();
      final chunks = [
        [10, 11],
        [12, 13, 14],
      ];
      final first = await transform(encryptor, chunks);
      expect(await transform(encryptor, chunks), equals(first));
      expect(encryptor.convert([10, 11, 12, 13, 14]), equals(first));
    });

    test('input types agree: XOR([1, 2, 3]).encrypt(b)', () {
      expectInputTypesAgree((b) => XOR([1, 2, 3]).encrypt(b));
    });

    test('input types agree: XOR([1, 2, 3, 4]).encryptor().convert(b)', () {
      expectInputTypesAgree((b) => XOR([1, 2, 3, 4]).encryptor().convert(b));
    });
  });

  group('XOR dispose', () {
    const disposed = 'Bad state: The cipher is disposed';

    test('every call throws after dispose', () {
      final cipher = XOR([1, 2, 3]);
      final converter = cipher.encryptor();
      cipher.dispose();
      expect(() => cipher.encrypt([1]), throwsWith<StateError>(disposed));
      expect(() => cipher.decrypt([1]), throwsWith<StateError>(disposed));
      expect(() => cipher.encryptor(), throwsWith<StateError>(disposed));
      expect(() => cipher.decryptor(), throwsWith<StateError>(disposed));
      expect(() => converter.convert([1]), throwsWith<StateError>(disposed));
    });

    test('an empty message also throws after dispose', () {
      final cipher = XOR([1])..dispose();
      expect(() => cipher.encrypt([]), throwsWith<StateError>(disposed));
    });

    test('a running conversion throws at its next chunk', () {
      final cipher = XOR([1, 2, 3]);
      final out = <Uint8List>[];
      final sink = cipher.encryptor().startChunkedConversion(
            ChunkedConversionSink<Uint8List>.withCallback(out.addAll),
          );
      sink.add([10, 11]);
      cipher.dispose();
      expect(() => sink.add([12]), throwsWith<StateError>(disposed));
    });

    test('a running stream ends with the error', () async {
      final cipher = XOR([1, 2, 3]);
      final controller = StreamController<List<int>>();
      final result = expectLater(
        controller.stream.transform(cipher.encryptor()).toList(),
        throwsWith<StateError>(disposed),
      );
      controller.add([10, 11]);
      await Future<void>.delayed(Duration.zero);
      cipher.dispose();
      controller.add([12]);
      await controller.close();
      await result;
    });

    test('dispose can be called again', () {
      final cipher = XOR([1, 2, 3])..dispose();
      cipher.dispose();
      expect(() => cipher.encrypt([1]), throwsWith<StateError>(disposed));
    });
  });

  group('XOR rejection', () {
    test('rejects empty key', () {
      expect(
          () => XOR([]),
          throwsWith<ArgumentError>(
              'Invalid argument (key): must not be empty: 0'));
    });
  });
}
