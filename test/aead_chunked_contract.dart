// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The chunked stream of every AEAD: `sealer` and `opener`, checked against
// the format built by hand from the one-shot cipher.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';
import 'package:hashlib/hashlib.dart' show hkdf;
import 'package:test/test.dart';

import 'aead_contract.dart' show authFailed;
import 'utils.dart';

/// The bytes of message in each chunk but the last.
const chunkSize = 65536;

/// One chunk of a stream built by hand: its message, its number and
/// whether it is flagged as the last.
typedef StreamChunk = (List<int> message, int number, bool last);

/// Builds a stream by hand, as the format of `AEAD.sealer` says: the [salt],
/// then each of the [chunks] sealed by [chunkCipher] under the stream key,
/// derived from [key] with HKDF-SHA256, and under the nonce of its number
/// and flag, [nonceSize] bytes long.
Uint8List buildStream({
  required List<int> key,
  required String streamName,
  required AEAD Function(List<int> key) chunkCipher,
  required int nonceSize,
  required List<int> salt,
  required List<StreamChunk> chunks,
  List<int>? aad,
}) {
  final streamKey = hkdf(
    key,
    salt: salt,
    info: 'cipherlib/stream/v1/$streamName'.codeUnits,
    keyLength: key.length,
  ).bytes;
  final aead = chunkCipher(streamKey);
  final out = BytesBuilder()..add(salt);
  for (final (message, number, last) in chunks) {
    final nonce = Uint8List(nonceSize);
    for (int i = nonceSize - 2, n = number; i >= 0; --i, n >>= 8) {
      nonce[i] = n & 0xFF;
    }
    nonce[nonceSize - 1] = last ? 1 : 0;
    out.add(aead.encrypt(message, nonce: nonce, aad: aad));
  }
  return out.toBytes();
}

/// The chunks a sealer makes of [message]: 64 KiB each, the last one
/// shorter, and empty only for an empty message.
List<StreamChunk> chunksOf(List<int> message) {
  final n = message.length;
  final count = n == 0 ? 1 : (n + chunkSize - 1) ~/ chunkSize;
  return [
    for (int i = 0; i < count; ++i)
      (
        message.sublist(
            i * chunkSize, i == count - 1 ? n : (i + 1) * chunkSize),
        i,
        i == count - 1,
      ),
  ];
}

/// The length of a sealed stream of [n] bytes of message.
int sealedLength(int n) =>
    16 + n + 16 * (n == 0 ? 1 : (n + chunkSize - 1) ~/ chunkSize);

/// Collects what a chunked conversion writes.
final class _Out implements Sink<Uint8List> {
  final chunks = <Uint8List>[];
  bool closed = false;

  List<int> get bytes => chunks.expand<int>((c) => c).toList();

  @override
  void add(Uint8List data) => chunks.add(data);

  @override
  void close() => closed = true;
}

/// Checks the chunked stream of an [AEAD]: [create] makes one under the
/// [key], and [dispose] disposes one. [chunkCipher] makes the cipher of
/// the chunks under a key: this algorithm with its nonce of [nonceSize]
/// bytes, 12 or 24, and a 16-byte tag. [streamName] names the algorithm in
/// the key derivation. With [takesAAD] false the cipher refuses additional
/// data.
void expectAEADChunkedContract({
  required String name,
  required String streamName,
  required List<int> key,
  required AEAD Function() create,
  required AEAD Function(List<int> key) chunkCipher,
  required int nonceSize,
  required void Function(AEAD aead) dispose,
  bool takesAAD = true,
}) {
  final failed = throwsWith<AuthenticationException>(authFailed);
  final aad = takesAAD ? randomBytes(19) : null;

  /// The stream of [message] under the salt of [sealed], built by hand
  Uint8List expected(List<int> sealed, List<int> message, {List<int>? aad}) =>
      buildStream(
        key: key,
        streamName: streamName,
        chunkCipher: chunkCipher,
        nonceSize: nonceSize,
        salt: sealed.sublist(0, 16),
        chunks: chunksOf(message),
        aad: aad,
      );

  /// A stream of the [chunks] built by hand under a new salt
  Uint8List build(List<StreamChunk> chunks) => buildStream(
        key: key,
        streamName: streamName,
        chunkCipher: chunkCipher,
        nonceSize: nonceSize,
        salt: randomBytes(16),
        chunks: chunks,
        aad: aad,
      );

  group('$name chunked stream', () {
    test('sealer gives the salt, then each chunk under the stream key', () {
      final aead = create();
      for (final n in [0, 1, 1000, 65535, 65536, 65537, 131072, 140000]) {
        final message = randomBytes(n);
        for (final a in [null, if (takesAAD) aad]) {
          final reason = 'length $n, aad ${a?.length}';
          final sealed = aead.sealer(aad: a).convert(message);
          expect(sealed, hasLength(sealedLength(n)), reason: reason);
          expect(sealed, equals(expected(sealed, message, aad: a)),
              reason: reason);
          expect(aead.opener(aad: a).convert(sealed), equals(message),
              reason: reason);
        }
      }
    });

    test('streams in any chunks agree with convert', () async {
      final aead = create();
      final message = randomBytes(200000);
      for (final sizes in [
        [1, 100, 65536, 70000],
        [65536],
        [65535, 1],
        [131073],
      ]) {
        final reason = 'chunks of $sizes';
        final sealed = Uint8List.fromList(
            await joined(aead.sealer(aad: aad), chunked(message, sizes)));
        expect(sealed, equals(expected(sealed, message, aad: aad)),
            reason: reason);
      }
      final sealed = aead.sealer(aad: aad).convert(message);
      for (final sizes in [
        [1, 15, 16, 17],
        [65551, 65552, 65553],
        [65552],
        [7, 100000],
        [200096],
      ]) {
        expect(await joined(aead.opener(aad: aad), chunked(sealed, sizes)),
            equals(message),
            reason: 'chunks of $sizes');
      }
    });

    test('the opener gives out a chunk only after a byte past it', () {
      final aead = create();
      final message = randomBytes(2 * chunkSize + 10);
      final sealed = aead.sealer(aad: aad).convert(message);
      final out = _Out();
      final sink = aead.opener(aad: aad).startChunkedConversion(out);
      const first = 16 + chunkSize + 16;
      sink.add(sealed.sublist(0, first));
      expect(out.bytes, isEmpty);
      sink.add(sealed.sublist(first, first + 1));
      expect(out.bytes, equals(message.sublist(0, chunkSize)));
      sink.add(sealed.sublist(first + 1));
      expect(out.bytes, equals(message.sublist(0, 2 * chunkSize)));
      expect(out.closed, isFalse);
      sink.close();
      expect(out.bytes, equals(message));
      expect(out.closed, isTrue);
    });

    test('a whole last chunk waits for the end', () {
      final aead = create();
      final message = randomBytes(chunkSize);
      final out = _Out();
      final sink = aead.sealer(aad: aad).startChunkedConversion(out);
      sink.add(message);
      expect(out.bytes, isEmpty);
      sink.close();
      final sealed = Uint8List.fromList(out.bytes);
      expect(sealed, equals(expected(sealed, message, aad: aad)));
    });

    test('each conversion takes a new salt', () {
      final aead = create();
      final sealer = aead.sealer(aad: aad);
      final opener = aead.opener(aad: aad);
      final message = randomBytes(50);
      final salts = <String>{};
      for (int i = 0; i < 100; ++i) {
        final sealed = sealer.convert(message);
        salts.add(String.fromCharCodes(sealed.sublist(0, 16)));
        expect(opener.convert(sealed), equals(message));
      }
      expect(salts, hasLength(100));
    });

    test('elements are read as their low 8 bits, from any list', () {
      final aead = create();
      final sealed = aead.sealer(aad: aad).convert([0x141, -1, 0x2FF, 7]);
      expect(
          aead.opener(aad: aad).convert(sealed), equals([0x41, 0xFF, 0xFF, 7]));
      final message = randomBytes(chunkSize + 40);
      final long = aead.sealer(aad: aad).convert(message);
      inputTypes(long).forEach((type, value) {
        expect(aead.opener(aad: aad).convert(value), equals(message),
            reason: 'sealed as $type');
        expect(aead.opener(aad: aad).convert([for (final b in value) b + 256]),
            equals(message),
            reason: 'sealed as $type, plus 256');
      });
    });

    test('a change anywhere is caught', () async {
      final aead = create();
      final message = randomBytes(chunkSize + 100);
      final sealed = aead.sealer(aad: aad).convert(message);
      for (final i in [
        0,
        15,
        16,
        16 + 100,
        16 + chunkSize,
        16 + chunkSize + 15,
        16 + chunkSize + 16,
        sealed.length - 17,
        sealed.length - 1,
      ]) {
        final bad = Uint8List.fromList(sealed)..[i] ^= 0x01;
        expect(() => aead.opener(aad: aad).convert(bad), failed,
            reason: 'byte $i');
        final out = _Out();
        final sink = aead.opener(aad: aad).startChunkedConversion(out);
        expect(() {
          sink.add(bad);
          sink.close();
        }, failed, reason: 'byte $i, streamed');
        expect(out.closed, isFalse, reason: 'byte $i, streamed');
        // A bad first chunk gives out nothing
        if (i < 16 + chunkSize + 16) {
          expect(out.bytes, isEmpty, reason: 'byte $i, streamed');
        }
      }
    });

    test('a cut is caught', () {
      final aead = create();
      final message = randomBytes(2 * chunkSize);
      final sealed = aead.sealer(aad: aad).convert(message);
      const first = 16 + chunkSize + 16;
      for (final n in [0, 1, 15, 16, 17, 31, first - 1, first, first + 16]) {
        expect(
            () => aead.opener(aad: aad).convert(sealed.sublist(0, n)), failed,
            reason: 'length $n');
      }
      expect(() => aead.opener(aad: aad).convert(sealed.sublist(16)), failed,
          reason: 'no salt');
    });

    test('a chunk moved, added, taken away or flagged wrong is caught', () {
      final aead = create();
      final opener = aead.opener(aad: aad);
      final a = randomBytes(chunkSize);
      final b = randomBytes(chunkSize);
      final c = randomBytes(300);
      // The stream built by hand opens, so the cases below fail for their
      // own change only
      expect(
          opener.convert(build([(a, 0, false), (b, 1, false), (c, 2, true)])),
          equals([...a, ...b, ...c]));
      final cases = <String, List<StreamChunk>>{
        'moved': [(b, 1, false), (a, 0, false), (c, 2, true)],
        'numbered from 1': [(a, 1, false), (b, 2, false), (c, 3, true)],
        'one taken away': [(a, 0, false), (c, 2, true)],
        'no last flag': [(a, 0, false), (b, 1, false), (c, 2, false)],
        'flagged last early': [(a, 0, true), (b, 1, false), (c, 2, true)],
        'a chunk past the last': [(a, 0, false), (c, 1, true), (b, 2, true)],
        'an empty last chunk': [
          (a, 0, false),
          (b, 1, false),
          (<int>[], 2, true)
        ],
        'a short chunk before the last': [(c, 0, false), (a, 1, true)],
      };
      cases.forEach((label, chunks) {
        expect(() => opener.convert(build(chunks)), failed, reason: label);
      });
      // The empty stream is one empty chunk, flagged last
      expect(opener.convert(build([(<int>[], 0, true)])), isEmpty);
      expect(() => opener.convert(build([(<int>[], 0, false)])), failed);
    });

    if (takesAAD) {
      test('the additional data is checked', () {
        final aead = create();
        final sealed = aead.sealer(aad: aad).convert(randomBytes(100));
        final badAAD = Uint8List.fromList(aad!)..[0] ^= 1;
        expect(() => aead.opener(aad: badAAD).convert(sealed), failed);
        expect(() => aead.opener().convert(sealed), failed);
        final plain = aead.sealer().convert([1, 2, 3]);
        expect(aead.opener(aad: []).convert(plain), equals([1, 2, 3]));
      });
    } else {
      test('additional data is refused', () {
        final aead = create();
        final refused = throwsA(isA<ArgumentError>());
        expect(() => aead.sealer(aad: [1]), refused);
        expect(() => aead.opener(aad: [1]), refused);
        expect(aead.opener(aad: []).convert(aead.sealer(aad: []).convert([5])),
            equals([5]));
      });
    }

    test('after a failed check, the opener stream throws again', () {
      final aead = create();
      final sealed = aead.sealer(aad: aad).convert(randomBytes(chunkSize + 5));
      final bad = Uint8List.fromList(sealed)..[20] ^= 1;
      final sink = aead.opener(aad: aad).startChunkedConversion(_Out());
      expect(() => sink.add(bad), failed);
      expect(() => sink.add([1]), failed);
      expect(sink.close, failed);
    });

    // A last chunk after a source failed would make what came before it
    // open as the whole stream.
    test('a source that fails leaves the stream unended', () async {
      final aead = create();
      final (out, errors) = await afterSourceError(aead.sealer(aad: aad), [
        randomBytes(chunkSize + 100)
      ], after: [
        [1]
      ]);
      expect(errors, [
        isA<FormatException>(),
        isA<StateError>().having((e) => '$e', 'toString()',
            'Bad state: The message was already closed'),
      ]);
      expect(out, hasLength(16 + chunkSize + 16));
      expect(() => aead.opener(aad: aad).convert(out), failed);
    });

    test('a source that fails ends the opener without a check', () async {
      final aead = create();
      final sealed = aead.sealer(aad: aad).convert(randomBytes(100));
      final (out, errors) = await afterSourceError(
          aead.opener(aad: aad), [sealed.sublist(0, 50)]);
      expect(errors, [isA<FormatException>()]);
      expect(out, isEmpty);
    });

    test('dispose stops new and running streams', () {
      const disposed = 'Bad state: The cipher is disposed';
      final aead = create();
      final sealer = aead.sealer(aad: aad);
      final opener = aead.opener(aad: aad);
      final sealed = sealer.convert(randomBytes(100));
      final sealing = sealer.startChunkedConversion(_Out())..add([1, 2]);
      final opening = opener.startChunkedConversion(_Out())
        ..add(sealed.sublist(0, 20));
      dispose(aead);
      final calls = <String, Object? Function()>{
        'sealer': () => aead.sealer(aad: aad),
        'opener': () => aead.opener(aad: aad),
        'sealer.convert': () => sealer.convert([1]),
        'opener.convert': () => opener.convert(sealed),
        'a new sealer stream': () => sealer.startChunkedConversion(_Out()),
        'a new opener stream': () => opener.startChunkedConversion(_Out()),
        'a running sealer stream': () => sealing.add([3]),
        'a running sealer stream, closed': sealing.close,
        'a running opener stream': () => opening.add(sealed.sublist(20)),
        'a running opener stream, closed': opening.close,
      };
      calls.forEach((label, call) {
        expect(call, throwsWith<StateError>(disposed), reason: label);
      });
    });
  });
}
