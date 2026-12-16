// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The behavior every raw stream cipher shares: a key in the constructor, a
// nonce in every call, and the block to start from as a counter, or a long
// nonce that holds the counter.

import 'dart:async';
import 'dart:convert' show ChunkedConversionSink, Converter;
import 'dart:typed_data';

import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'utils.dart';

typedef Crypt = Uint8List Function(
  List<int> message, {
  required List<int> nonce,
  int? counter,
});

typedef MakeConverter = Converter<List<int>, Uint8List> Function({
  required List<int> nonce,
  int? counter,
});

/// One keyed raw stream cipher, through its members.
final class StreamCipherUnderTest {
  const StreamCipherUnderTest({
    required this.name,
    required this.encrypt,
    required this.decrypt,
    required this.encryptor,
    required this.decryptor,
    required this.dispose,
  });

  final String name;
  final Crypt encrypt;
  final Crypt decrypt;
  final MakeConverter encryptor;
  final MakeConverter decryptor;
  final void Function() dispose;
}

/// Checks what every raw stream cipher does. [create] makes one for a key
/// of one of the [keySizes]. A call takes a nonce of [nonceSize] bytes with
/// a `counter`, or one of [longNonceSize] bytes that [longNonce] makes from
/// such a nonce and the counter as 8 bytes, least significant first.
void expectStreamCipherContract({
  required String name,
  required Set<int> keySizes,
  required int nonceSize,
  required int longNonceSize,
  required List<int> Function(List<int> nonce, List<int> counter) longNonce,
  required StreamCipherUnderTest Function(List<int> key) create,
}) {
  const used = 'Bad state: The nonce of this encryptor was already used';
  const disposed = 'Bad state: The cipher is disposed';
  final key = randomBytes(keySizes.last);
  final nonce = randomBytes(nonceSize);
  final message = randomBytes(1000);

  /// [c] as 8 bytes, least significant first; exact up to 2^53.
  List<int> le64(int c) => [
        for (int i = 0; i < 8; ++i) (c ~/ (1 << (i * 8)).toDouble()) & 0xFF,
      ];

  group('$name parameters', () {
    test('name', () {
      expect(create(key).name, equals(name));
    });

    test('an empty message gives an empty one', () {
      final cipher = create(key);
      final long = longNonce(nonce, le64(0));
      expect(cipher.encrypt([], nonce: nonce), isEmpty);
      expect(cipher.decrypt([], nonce: nonce), isEmpty);
      expect(cipher.encrypt([], nonce: long), isEmpty);
      expect(cipher.encryptor(nonce: nonce).convert([]), isEmpty);
    });

    test('decrypt does what encrypt does', () {
      for (final k in keySizes) {
        final cipher = create(randomBytes(k));
        final cipherText = cipher.encrypt(message, nonce: nonce);
        expect(cipherText, isNot(equals(message)));
        expect(cipher.decrypt(message, nonce: nonce), equals(cipherText));
        expect(cipher.decrypt(cipherText, nonce: nonce), equals(message));
      }
    });

    test('the counter starts at 0', () {
      final cipher = create(key);
      final expected = cipher.encrypt(message, nonce: nonce, counter: 0);
      expect(cipher.encrypt(message, nonce: nonce), equals(expected));
      expect(cipher.encrypt(message, nonce: longNonce(nonce, le64(0))),
          equals(expected));
    });

    test('the long nonce holds the counter', () {
      final cipher = create(key);
      for (final c in [1, 255, 256, 0xFFFFFFFF, 0x100000000, 1 << 40]) {
        expect(cipher.encrypt(message, nonce: longNonce(nonce, le64(c))),
            equals(cipher.encrypt(message, nonce: nonce, counter: c)),
            reason: 'counter $c');
      }
    });

    test('the counter counts 64-byte blocks', () {
      final cipher = create(key);
      final zeros = Uint8List(256);
      for (final c in [0, 0xFFFFFFFE, (1 << 48) - 2]) {
        final run = cipher.encrypt(zeros, nonce: nonce, counter: c);
        for (int j = 1; j < 4; ++j) {
          expect(
            run.sublist(64 * j),
            equals(cipher.encrypt(Uint8List(256 - 64 * j),
                nonce: nonce, counter: c + j)),
            reason: 'counter $c, block $j',
          );
        }
      }
    });
  });

  group('$name counter limit', () {
    // 4 blocks before the 64-bit counter wraps
    final near =
        longNonce(nonce, [0xFC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    final last = longNonce(nonce, List.filled(8, 0xFF));
    String tooLong(int n) => 'Invalid argument (message): '
        'needs more blocks than the 64-bit counter has left: $n';

    test('a message may use every block before the wrap', () {
      final cipher = create(key);
      final run = cipher.encrypt(Uint8List(256), nonce: near);
      expect(
          run.sublist(192), equals(cipher.encrypt(Uint8List(64), nonce: last)));
      expect(cipher.decrypt(Uint8List(64), nonce: last), hasLength(64));
    });

    test('a message that needs one more block is refused', () {
      final cipher = create(key);
      final calls = <String, Object? Function()>{
        'encrypt': () => cipher.encrypt(Uint8List(257), nonce: near),
        'decrypt': () => cipher.decrypt(Uint8List(257), nonce: near),
        'encrypt, last block': () => cipher.encrypt(Uint8List(65), nonce: last),
        'encryptor': () => cipher.encryptor(nonce: near).convert(
              Uint8List(257),
            ),
        'decryptor': () => cipher.decryptor(nonce: near).convert(
              Uint8List(257),
            ),
      };
      calls.forEach((label, call) {
        final n = label.endsWith('last block') ? 65 : 257;
        expect(call, throwsWith<ArgumentError>(tooLong(n)), reason: label);
      });
    });

    test('a stream refuses the chunk that crosses it', () {
      final cipher = create(key);
      final m = randomBytes(257);
      final expected = cipher.encrypt(m.sublist(0, 200), nonce: near);
      for (final make in [cipher.encryptor, cipher.decryptor]) {
        final out = <Uint8List>[];
        final sink = make(nonce: near).startChunkedConversion(
          ChunkedConversionSink<Uint8List>.withCallback(out.addAll),
        );
        sink.add(m.sublist(0, 200));
        expect(() => sink.add(m.sublist(200)),
            throwsWith<ArgumentError>(tooLong(257)));
        expect(out, hasLength(0));
        sink.close();
        expect(out.expand((c) => c), equals(expected));
      }
    });

    test('a stream may use every block before the wrap', () async {
      final cipher = create(key);
      final m = randomBytes(256);
      expect(
          await joined(
              cipher.encryptor(nonce: near), chunked(m, [100, 50, 106])),
          equals(cipher.encrypt(m, nonce: near)));
    });
  });

  group('$name streams', () {
    final counter = 0xFFFFFFFE;
    for (final sizes in [
      [1, 2, 3, 5, 17, 40, 64, 100],
      [16, 24, 4, 64, 128, 200, 8],
      [63, 1, 65, 127, 129],
      [1000],
    ]) {
      test('chunks of $sizes give the one-shot output', () async {
        final cipher = create(key);
        final chunks = chunked(message, sizes);
        for (final (n, c) in [
          (nonce, null),
          (nonce, counter),
          (longNonce(nonce, le64(counter)), null),
        ]) {
          final expected = cipher.encrypt(message, nonce: n, counter: c);
          expect(await joined(cipher.encryptor(nonce: n, counter: c), chunks),
              equals(expected));
          expect(
              await joined(cipher.decryptor(nonce: n, counter: c),
                  chunked(expected, sizes)),
              equals(message));
        }
      });
    }

    test('each input chunk gives one output chunk', () async {
      final cipher = create(key);
      final chunks = [
        message.sublist(0, 3),
        <int>[],
        message.sublist(3, 70),
        message.sublist(70, 200),
      ];
      final out = await transform(cipher.encryptor(nonce: nonce), chunks);
      expect(out.map((c) => c.length), equals([3, 67, 130]));
    });

    test('convert does what encrypt and decrypt do', () {
      final cipher = create(key);
      final cipherText = cipher.encrypt(message, nonce: nonce, counter: 7);
      expect(cipher.encryptor(nonce: nonce, counter: 7).convert(message),
          equals(cipherText));
      expect(cipher.decryptor(nonce: nonce, counter: 7).convert(cipherText),
          equals(message));
    });

    test('an encryptor encrypts one message', () async {
      final cipher = create(key);
      final converted = cipher.encryptor(nonce: nonce);
      converted.convert(message);
      expect(() => converted.convert(message), throwsWith<StateError>(used));
      expect(
        () => converted.startChunkedConversion(
          ChunkedConversionSink<Uint8List>.withCallback((_) {}),
        ),
        throwsWith<StateError>(used),
      );
      final streamed = cipher.encryptor(nonce: nonce);
      await joined(streamed, chunked(message, [100]));
      expect(() => streamed.convert(message), throwsWith<StateError>(used));
      await expectLater(joined(streamed, chunked(message, [100])),
          throwsWith<StateError>(used));
    });

    test('a decryptor can be used again', () async {
      final cipher = create(key);
      final cipherText = cipher.encrypt(message, nonce: nonce);
      final decryptor = cipher.decryptor(nonce: nonce);
      for (int round = 0; round < 2; ++round) {
        expect(decryptor.convert(cipherText), equals(message));
        expect(await joined(decryptor, chunked(cipherText, [33, 100])),
            equals(message));
      }
    });
  });

  group('$name inputs', () {
    test('input types agree: message', () {
      final cipher = create(key);
      expectInputTypesAgree((b) => cipher.encrypt(b, nonce: nonce));
      expectInputTypesAgree((b) => cipher.encryptor(nonce: nonce).convert(b));
    });

    test('input types agree: key and nonce', () {
      final expected = create(key).encrypt(message, nonce: nonce);
      inputTypes(key).forEach((type, value) {
        expect(create(value).encrypt(message, nonce: nonce), equals(expected),
            reason: 'key as $type');
      });
      final cipher = create(key);
      inputTypes(nonce).forEach((type, value) {
        expect(cipher.encrypt(message, nonce: value), equals(expected),
            reason: 'nonce as $type');
        expect(
            cipher.encryptor(nonce: value).convert(message), equals(expected),
            reason: 'nonce as $type');
      });
    });

    test('elements are read as their low 8 bits', () {
      final cipher = create(key);
      expect(cipher.encrypt([0x141, -1, 0x2FF, 7], nonce: nonce),
          equals(cipher.encrypt([0x41, 0xFF, 0xFF, 7], nonce: nonce)));
      expect(
          create([for (final b in key) b + 256])
              .encrypt(message, nonce: [for (final b in nonce) b - 256]),
          equals(cipher.encrypt(message, nonce: nonce)));
    });

    test('keeps its own copy of the key and the nonce', () {
      final k = Uint8List.fromList(key);
      final n = Uint8List.fromList(nonce);
      final cipher = create(k);
      final expected = cipher.encrypt(message, nonce: n);
      final encryptor = cipher.encryptor(nonce: n);
      k[0] ^= 0xFF;
      n[0] ^= 0xFF;
      expect(encryptor.convert(message), equals(expected));
      n[0] ^= 0xFF;
      expect(cipher.encrypt(message, nonce: n), equals(expected));
    });

    test('does not change the input', () {
      final cipher = create(key);
      final m = Uint8List.fromList(message);
      cipher.encrypt(m, nonce: nonce);
      cipher.encryptor(nonce: nonce).convert(m);
      expect(m, equals(message));
    });
  });

  group('$name dispose', () {
    test('every call throws after dispose', () {
      final cipher = create(key);
      final converters = [
        cipher.encryptor(nonce: nonce),
        cipher.decryptor(nonce: nonce),
      ];
      cipher.dispose();
      final calls = <String, Object? Function()>{
        'encrypt': () => cipher.encrypt([1], nonce: nonce),
        'decrypt': () => cipher.decrypt([1], nonce: nonce),
        'encrypt, empty': () => cipher.encrypt([], nonce: nonce),
        'encryptor': () => cipher.encryptor(nonce: nonce),
        'decryptor': () => cipher.decryptor(nonce: nonce),
        'encryptor made before': () => converters[0].convert([1]),
        'decryptor made before': () => converters[1].convert([1]),
      };
      calls.forEach((label, call) {
        expect(call, throwsWith<StateError>(disposed), reason: label);
      });
    });

    test('a running conversion throws at its next chunk', () {
      final cipher = create(key);
      final sink = cipher.encryptor(nonce: nonce).startChunkedConversion(
            ChunkedConversionSink<Uint8List>.withCallback((_) {}),
          );
      sink.add([1, 2]);
      cipher.dispose();
      expect(() => sink.add([3]), throwsWith<StateError>(disposed));
    });

    test('a running stream ends with the error', () async {
      final cipher = create(key);
      final controller = StreamController<List<int>>();
      final result = expectLater(
        controller.stream.transform(cipher.encryptor(nonce: nonce)).toList(),
        throwsWith<StateError>(disposed),
      );
      controller.add([1, 2]);
      await Future<void>.delayed(Duration.zero);
      cipher.dispose();
      controller.add([3]);
      await controller.close();
      await result;
    });

    test('dispose can be called again', () {
      final cipher = create(key)..dispose();
      cipher.dispose();
      expect(() => cipher.encrypt([1], nonce: nonce),
          throwsWith<StateError>(disposed));
    });
  });

  group('$name rejection', () {
    test('a key of the wrong length', () {
      final sizes = keySizes.toList()..sort();
      final text = sizes.length == 1
          ? '${sizes[0]} bytes'
          : 'one of [${sizes.join(', ')}] bytes';
      for (int i = 0; i < 70; ++i) {
        if (keySizes.contains(i)) continue;
        expect(
            () => create(Uint8List(i)),
            throwsWith<ArgumentError>(
                'Invalid argument (key): length must be $text: $i'),
            reason: 'length $i');
      }
    });

    test('a nonce of the wrong length', () {
      final cipher = create(key);
      for (int i = 0; i < 40; ++i) {
        if (i == nonceSize || i == longNonceSize) continue;
        final message = 'Invalid argument (nonce): length must be one of '
            '[$nonceSize, $longNonceSize] bytes: $i';
        final n = Uint8List(i);
        final calls = <String, Object? Function()>{
          'encrypt': () => cipher.encrypt([1], nonce: n),
          'decrypt': () => cipher.decrypt([1], nonce: n),
          'encryptor': () => cipher.encryptor(nonce: n),
          'decryptor': () => cipher.decryptor(nonce: n),
        };
        calls.forEach((label, call) {
          expect(call, throwsWith<ArgumentError>(message),
              reason: '$label, length $i');
        });
      }
    });

    test('a counter with the long nonce', () {
      final cipher = create(key);
      final long = longNonce(nonce, le64(0));
      final message = 'Invalid argument(s) (counter): '
          'not expected with a $longNonceSize-byte nonce';
      for (final c in [0, 1]) {
        expect(() => cipher.encrypt([1], nonce: long, counter: c),
            throwsWith<ArgumentError>(message));
        expect(() => cipher.encryptor(nonce: long, counter: c),
            throwsWith<ArgumentError>(message));
      }
    });

    test('a negative counter', () {
      final cipher = create(key);
      const message =
          'RangeError (counter): Invalid value: Not greater than or equal to 0: -1';
      expect(() => cipher.encrypt([1], nonce: nonce, counter: -1),
          throwsWith<RangeError>(message));
      expect(() => cipher.decryptor(nonce: nonce, counter: -1),
          throwsWith<RangeError>(message));
    });
  });
}
