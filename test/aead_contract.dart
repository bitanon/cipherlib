// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The behavior every authenticated cipher shares, through the AEAD
// interface; and the single-tag streams of those whose tag follows the
// ciphertext.

import 'dart:collection' show ListBase;
import 'dart:convert' show Converter;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart' show Charset, toHex;
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'utils.dart';

const authFailed =
    'AuthenticationException: Message authentication check failed';

/// Checks what every [AEAD] does. [create] makes one under a fixed key, and
/// [dispose] disposes one. With [takesAAD] false the cipher refuses
/// additional data, and no check passes any. With [tagFirst] the tag comes
/// in front of the ciphertext. With [canSeal] false the nonce is too short
/// to pick at random, and the seal family refuses every call. A [nonceSize]
/// of 0 is a deterministic cipher, whose calls take an empty nonce.
void expectAEADContract({
  required String name,
  required int nonceSize,
  required int tagSize,
  required AEAD Function() create,
  required void Function(AEAD aead) dispose,
  bool takesAAD = true,
  bool tagFirst = false,
  bool canSeal = true,
}) {
  const disposed = 'Bad state: The cipher is disposed';
  final nonce = randomBytes(nonceSize);
  final aad = takesAAD ? randomBytes(21) : null;
  final aads = [null, <int>[], if (takesAAD) aad];

  /// The ciphertext and the tag in what `encrypt` returns
  ({List<int> cipherText, List<int> tag}) split(Uint8List sealed) {
    final n = sealed.length - tagSize;
    return tagFirst
        ? (cipherText: sealed.sublist(tagSize), tag: sealed.sublist(0, tagSize))
        : (cipherText: sealed.sublist(0, n), tag: sealed.sublist(n));
  }

  group('$name AEAD', () {
    test('name and sizes', () {
      final aead = create();
      expect(aead.name, equals(name));
      expect(aead.nonceSize, equals(nonceSize));
      expect(aead.tagSize, equals(tagSize));
    });

    test('encrypt and decrypt round trip', () {
      final aead = create();
      for (final n in [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 300]) {
        final message = randomBytes(n);
        for (final a in aads) {
          final reason = 'length $n, aad ${a?.length}';
          final sealed = aead.encrypt(message, nonce: nonce, aad: a);
          expect(sealed, hasLength(n + tagSize), reason: reason);
          expect(aead.decrypt(sealed, nonce: nonce, aad: a), equals(message),
              reason: reason);
        }
      }
    });

    test('no additional data is the same as empty', () {
      final aead = create();
      final message = randomBytes(40);
      expect(aead.encrypt(message, nonce: nonce),
          equals(aead.encrypt(message, nonce: nonce, aad: [])));
    });

    test('encryptDetached gives the ciphertext and the tag apart', () {
      final aead = create();
      final message = randomBytes(77);
      final parts = split(aead.encrypt(message, nonce: nonce, aad: aad));
      final (:cipherText, :tag) =
          aead.encryptDetached(message, nonce: nonce, aad: aad);
      expect(cipherText, equals(parts.cipherText));
      expect(tag, equals(parts.tag));
      expect(aead.decrypt(cipherText, nonce: nonce, aad: aad, tag: tag),
          equals(message));
    });

    if (canSeal) {
      test('seal puts a new nonce in front of what encrypt returns', () {
        final aead = create();
        for (final n in [0, 1, 64, 200]) {
          final message = randomBytes(n);
          final box = aead.seal(message, aad: aad);
          expect(box, hasLength(nonceSize + n + tagSize));
          final boxNonce = box.sublist(0, nonceSize);
          expect(box.sublist(nonceSize),
              equals(aead.encrypt(message, nonce: boxNonce, aad: aad)));
          expect(aead.open(box, aad: aad), equals(message));
        }
      });

      test('two seals never share a nonce', () {
        final aead = create();
        final nonces = {
          for (int i = 0; i < 500; ++i)
            toHex(aead.seal([1]).sublist(0, nonceSize)),
        };
        expect(nonces, hasLength(500));
      });

      test('sealString and openString use UTF-8 by default', () {
        const text = 'Grüße, 世界 🔐';
        final aead = create();
        final utf8 = Charset.utf8.encode(text);
        final box = aead.sealString(text, aad: aad);
        expect(box, hasLength(nonceSize + utf8.length + tagSize));
        expect(aead.open(box, aad: aad), equals(utf8));
        expect(aead.openString(box, aad: aad), equals(text));
      });

      test('sealString and openString take another Charset', () {
        const text = 'déjà vu';
        final aead = create();
        final box = aead.sealString(text, aad: aad, encoding: Charset.latin1);
        expect(aead.open(box, aad: aad), equals(text.codeUnits));
        expect(aead.openString(box, aad: aad, encoding: Charset.latin1),
            equals(text));
      });
    } else {
      test('seal, open and their String forms are refused', () {
        final refused = throwsWith<UnsupportedError>(
            'Unsupported operation: A nonce of $nonceSize bytes is too short '
            'to pick at random: pass a nonce to encrypt and decrypt');
        final aead = create();
        final box = [
          ...nonce,
          ...aead.encrypt([1, 2, 3], nonce: nonce)
        ];
        final calls = <String, Object? Function()>{
          'seal': () => aead.seal([1], aad: aad),
          'seal, empty': () => aead.seal([]),
          'open': () => aead.open(box, aad: aad),
          'open, short': () => aead.open([]),
          'sealString': () => aead.sealString('a', aad: aad),
          'openString': () => aead.openString(box, aad: aad),
        };
        calls.forEach((label, call) {
          expect(call, refused, reason: label);
        });
      });
    }

    test('input types agree', () {
      final aead = create();
      expectInputTypesAgree((b) => aead.encrypt(b, nonce: nonce, aad: aad),
          maxLength: 140);
      if (takesAAD) {
        expectInputTypesAgree((b) => aead.encrypt([1, 2], nonce: nonce, aad: b),
            maxLength: 40);
      }
      final message = randomBytes(90);
      final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
      final (:cipherText, :tag) =
          aead.encryptDetached(message, nonce: nonce, aad: aad);
      inputTypes(nonce).forEach((type, value) {
        expect(aead.encrypt(message, nonce: value, aad: aad), equals(sealed),
            reason: 'nonce as $type');
      });
      inputTypes(sealed).forEach((type, value) {
        expect(aead.decrypt(value, nonce: nonce, aad: aad), equals(message),
            reason: 'cipherText as $type');
      });
      if (canSeal) {
        inputTypes([...nonce, ...sealed]).forEach((type, value) {
          expect(aead.open(value, aad: aad), equals(message),
              reason: 'box as $type');
        });
      }
      inputTypes(tag).forEach((type, value) {
        expect(aead.decrypt(cipherText, nonce: nonce, aad: aad, tag: value),
            equals(message),
            reason: 'tag as $type');
      });
    });

    test('elements are read as their low 8 bits', () {
      final aead = create();
      expect(aead.encrypt([0x141, -1, 0x2FF, 7], nonce: nonce),
          equals(aead.encrypt([0x41, 0xFF, 0xFF, 7], nonce: nonce)));
      expect(aead.encrypt([1], nonce: [for (final b in nonce) b + 256]),
          equals(aead.encrypt([1], nonce: nonce)));
      final sealed = aead.encrypt([1, 2, 3], nonce: nonce);
      expect(aead.decrypt([for (final b in sealed) b - 256], nonce: nonce),
          equals([1, 2, 3]));
      if (takesAAD) {
        expect(aead.encrypt([1], nonce: nonce, aad: [0x105, 0x1FF]),
            equals(aead.encrypt([1], nonce: nonce, aad: [5, 0xFF])));
      }
    });

    test('does not change the input', () {
      final aead = create();
      final message = randomBytes(50);
      final m = Uint8List.fromList(message);
      final sealed = aead.encrypt(m, nonce: nonce, aad: aad);
      final s = Uint8List.fromList(sealed);
      aead.decrypt(s, nonce: nonce, aad: aad);
      expect(m, equals(message));
      expect(s, equals(sealed));
    });
  });

  group('$name authentication', () {
    final failed = throwsWith<AuthenticationException>(authFailed);

    test('a change to any byte is caught', () {
      final aead = create();
      final sealed = aead.encrypt(randomBytes(40), nonce: nonce, aad: aad);
      for (int i = 0; i < sealed.length; ++i) {
        final bad = Uint8List.fromList(sealed)..[i] ^= 0x01;
        expect(() => aead.decrypt(bad, nonce: nonce, aad: aad), failed,
            reason: 'byte $i');
      }
    });

    test('a wrong nonce or additional data is caught', () {
      final aead = create();
      final sealed = aead.encrypt(randomBytes(40), nonce: nonce, aad: aad);
      if (nonceSize > 0) {
        final badNonce = Uint8List.fromList(nonce)..[0] ^= 0x80;
        expect(() => aead.decrypt(sealed, nonce: badNonce, aad: aad), failed);
      }
      if (takesAAD) {
        final badAAD = Uint8List.fromList(aad!)..[20] ^= 0x01;
        expect(() => aead.decrypt(sealed, nonce: nonce, aad: badAAD), failed);
        expect(() => aead.decrypt(sealed, nonce: nonce), failed);
      }
    });

    test('a cut input is caught', () {
      final aead = create();
      final sealed = aead.encrypt([1, 2, 3], nonce: nonce, aad: aad);
      for (int n = 0; n < sealed.length; ++n) {
        expect(() => aead.decrypt(sealed.sublist(0, n), nonce: nonce, aad: aad),
            failed,
            reason: 'length $n');
      }
    });

    test('a wrong detached tag is caught', () {
      final aead = create();
      final (:cipherText, :tag) = aead.encryptDetached([1, 2, 3], nonce: nonce);
      final badTag = Uint8List.fromList(tag)..[tagSize - 1] ^= 0x01;
      expect(() => aead.decrypt(cipherText, nonce: nonce, tag: badTag), failed);
      final badText = Uint8List.fromList(cipherText)..[0] ^= 0x01;
      expect(() => aead.decrypt(badText, nonce: nonce, tag: tag), failed);
    });

    test('a detached tag of the wrong size is refused', () {
      final aead = create();
      final (:cipherText, :tag) = aead.encryptDetached([1, 2, 3], nonce: nonce);
      for (final n in [0, 1, tagSize - 1, tagSize + 1, 32]) {
        expect(
            () => aead.decrypt(cipherText, nonce: nonce, tag: Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (tag): length must be $tagSize bytes: $n'),
            reason: 'length $n');
      }
    });

    if (canSeal) {
      test('open catches a change or a cut', () {
        final aead = create();
        final box = aead.seal(randomBytes(30), aad: aad);
        for (int i = 0; i < box.length; ++i) {
          final bad = Uint8List.fromList(box)..[i] ^= 0x01;
          expect(() => aead.open(bad, aad: aad), failed, reason: 'byte $i');
        }
        for (int n = 0; n < box.length; ++n) {
          expect(() => aead.open(box.sublist(0, n), aad: aad), failed,
              reason: 'length $n');
        }
        expect(() => aead.openString(box.sublist(1), aad: aad), failed);
        if (takesAAD) {
          expect(() => aead.open(box), failed);
        }
      });
    }
  });

  group('$name rejection', () {
    test('a nonce of the wrong length', () {
      final aead = create();
      for (int i = 0; i < 40; ++i) {
        if (i == nonceSize) continue;
        final n = Uint8List(i);
        final message =
            'Invalid argument (nonce): length must be $nonceSize bytes: $i';
        final calls = <String, Object? Function()>{
          'encrypt': () => aead.encrypt([1], nonce: n),
          'encryptDetached': () => aead.encryptDetached([1], nonce: n),
          'decrypt': () => aead.decrypt(Uint8List(20), nonce: n),
        };
        calls.forEach((label, call) {
          expect(call, throwsWith<ArgumentError>(message),
              reason: '$label, length $i');
        });
      }
    });
  });

  group('$name dispose', () {
    test('every call throws after dispose', () {
      final aead = create();
      final sealed = aead.encrypt([1, 2, 3], nonce: nonce);
      final box = canSeal ? aead.seal([1, 2, 3]) : null;
      final (:cipherText, :tag) = aead.encryptDetached([1], nonce: nonce);
      dispose(aead);
      final calls = <String, Object? Function()>{
        'encrypt': () => aead.encrypt([1], nonce: nonce),
        'encrypt, empty': () => aead.encrypt([], nonce: nonce),
        'encryptDetached': () => aead.encryptDetached([1], nonce: nonce),
        'decrypt': () => aead.decrypt(sealed, nonce: nonce),
        'decrypt, detached': () =>
            aead.decrypt(cipherText, nonce: nonce, tag: tag),
        if (box != null) ...{
          'seal': () => aead.seal([1]),
          'open': () => aead.open(box),
          'sealString': () => aead.sealString('a'),
          'openString': () => aead.openString(box),
        },
      };
      calls.forEach((label, call) {
        expect(call, throwsWith<StateError>(disposed), reason: label);
      });
    });

    test('dispose can be called again', () {
      final aead = create();
      dispose(aead);
      dispose(aead);
      expect(
          canSeal
              ? () => aead.seal([1])
              : () => aead.encrypt([1], nonce: nonce),
          throwsWith<StateError>(disposed));
    });
  });
}

/// Makes the encryptor or the unverified decryptor of an [AEAD].
typedef MakeAEADConverter = Converter<List<int>, List<int>> Function({
  required List<int> nonce,
  List<int>? aad,
});

/// A list that claims [length] bytes without holding them, to reach a
/// length limit before any allocation.
final class HugeList extends ListBase<int> {
  HugeList(this.length);

  @override
  int length;

  @override
  int operator [](int index) => 0;

  @override
  void operator []=(int index, int value) {}
}

/// A sink that keeps each chunk as it comes, and whether it was closed.
final class _Collect implements Sink<Uint8List> {
  final chunks = <Uint8List>[];
  bool closed = false;

  /// Every chunk so far, joined.
  List<int> get bytes => chunks.expand((c) => c).toList();

  @override
  void add(Uint8List data) => chunks.add(data);

  @override
  void close() => closed = true;
}

/// Checks the single-tag streams of an [AEAD] whose tag follows the
/// ciphertext: what [encryptor] and [unverifiedDecryptor] make for a cipher
/// that [create] makes, and [dispose] disposes. A message may be up to
/// [maxLength] bytes, or any length when it is -1. The tag has [tagSize]
/// bytes, from 12 to 16.
void expectAEADStreamContract({
  required String name,
  required int nonceSize,
  required int maxLength,
  required AEAD Function() create,
  required MakeAEADConverter Function(AEAD aead) encryptor,
  required MakeAEADConverter Function(AEAD aead) unverifiedDecryptor,
  required void Function(AEAD aead) dispose,
  int tagSize = 16,
}) {
  const used = 'Bad state: The nonce of this encryptor was already used';
  const disposed = 'Bad state: The cipher is disposed';
  final failed = throwsWith<AuthenticationException>(authFailed);
  final nonce = randomBytes(nonceSize);
  final aad = randomBytes(21);
  final message = randomBytes(70);
  // The index of the last byte of the tag, after the 70-byte message
  final last = 69 + tagSize;

  group('$name encryptor', () {
    test('each chunk gives its ciphertext, and the tag comes last', () async {
      final aead = create();
      final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
      for (final sizes in [
        [70],
        [1],
        [16],
        [63, 1, 6],
        [5, 150],
      ]) {
        final chunks = chunked(message, sizes);
        final out =
            await transform(encryptor(aead)(nonce: nonce, aad: aad), chunks);
        expect(out, hasLength(chunks.length + 1), reason: '$sizes');
        expect(out.map((c) => c.length).take(chunks.length),
            equals(chunks.map((c) => c.length)),
            reason: '$sizes');
        expect(out.last, equals(sealed.sublist(70)), reason: '$sizes');
        expect(out.expand((c) => c), equals(sealed), reason: '$sizes');
      }
    });

    // A chunk that starts inside a block XORs its whole blocks unaligned.
    test('chunks that start inside a block', () async {
      final aead = create();
      final long = randomBytes(300);
      final sealed = aead.encrypt(long, nonce: nonce, aad: aad);
      for (final sizes in [
        [5, 145, 150],
        [63, 137, 100],
        [1, 2, 3, 127, 167],
      ]) {
        expect(
            await joined(
                encryptor(aead)(nonce: nonce, aad: aad), chunked(long, sizes)),
            equals(sealed),
            reason: '$sizes');
        expect(
            await joined(unverifiedDecryptor(aead)(nonce: nonce, aad: aad),
                chunked(sealed, sizes)),
            equals(long),
            reason: '$sizes');
      }
    });

    test('an empty message gives the tag alone', () async {
      final aead = create();
      final sealed = aead.encrypt([], nonce: nonce, aad: aad);
      expect(await joined(encryptor(aead)(nonce: nonce, aad: aad), []),
          equals(sealed));
      expect(
          await joined(
              unverifiedDecryptor(aead)(nonce: nonce, aad: aad), [sealed]),
          isEmpty);
    });

    test('convert does what encrypt does', () {
      final aead = create();
      expect(encryptor(aead)(nonce: nonce, aad: aad).convert(message),
          equals(aead.encrypt(message, nonce: nonce, aad: aad)));
      expect(encryptor(aead)(nonce: nonce).convert(message),
          equals(aead.encrypt(message, nonce: nonce)));
    });

    test('it encrypts one message', () async {
      final aead = create();
      final converted = encryptor(aead)(nonce: nonce);
      converted.convert(message);
      expect(() => converted.convert(message), throwsWith<StateError>(used));
      expect(() => converted.startChunkedConversion(_Collect()),
          throwsWith<StateError>(used));
      final streamed = encryptor(aead)(nonce: nonce);
      await joined(streamed, [message]);
      expect(() => streamed.convert(message), throwsWith<StateError>(used));
      await expectLater(
          joined(streamed, [message]), throwsWith<StateError>(used));
    });

    test('keeps its own copy of the nonce and the additional data', () {
      final aead = create();
      final expected = aead.encrypt(message, nonce: nonce, aad: aad);
      final n = Uint8List.fromList(nonce);
      final a = Uint8List.fromList(aad);
      final enc = encryptor(aead)(nonce: n, aad: a);
      final dec = unverifiedDecryptor(aead)(nonce: n, aad: a);
      n[0] ^= 0xFF;
      a[0] ^= 0xFF;
      expect(enc.convert(message), equals(expected));
      expect(dec.convert(expected), equals(message));
    });

    // A tag after a source failed would make what came before it decrypt
    // as the whole message.
    test('a source that fails gives no tag', () async {
      final aead = create();
      final (out, errors) = await afterSourceError(
          encryptor(aead)(nonce: nonce, aad: aad), [message]);
      expect(errors, [isA<FormatException>()]);
      expect(out, hasLength(message.length));
      expect(() => aead.decrypt(out, nonce: nonce, aad: aad), failed);
    });

    test('source errors reach the output', () async {
      final aead = create();
      Stream<List<int>> failing() =>
          Stream<List<int>>.error(const FormatException('source'));
      await expectLater(
          failing().transform(encryptor(aead)(nonce: nonce)).toList(),
          throwsA(isA<FormatException>()));
      await expectLater(
          failing().transform(unverifiedDecryptor(aead)(nonce: nonce)).toList(),
          throwsA(isA<FormatException>()));
    });
  });

  group('$name unverifiedDecryptor', () {
    test('convert checks the tag first', () {
      final aead = create();
      final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
      final dec = unverifiedDecryptor(aead)(nonce: nonce, aad: aad);
      expect(dec.convert(sealed), equals(message));
      for (final i in [0, 69, 70, last]) {
        final bad = Uint8List.fromList(sealed)..[i] ^= 0x01;
        expect(() => dec.convert(bad), failed, reason: 'byte $i');
      }
      for (final n in [0, tagSize - 1, tagSize, last]) {
        expect(() => dec.convert(sealed.sublist(0, n)), failed,
            reason: 'length $n');
      }
      expect(() => unverifiedDecryptor(aead)(nonce: nonce).convert(sealed),
          failed);
    });

    test('a stream gives all but the tag bytes as they come', () {
      final aead = create();
      final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
      final out = _Collect();
      final sink = unverifiedDecryptor(aead)(nonce: nonce, aad: aad)
          .startChunkedConversion(out);
      for (final (from, to) in [(0, 10), (10, 30), (30, 31), (31, 80)]) {
        sink.add(sealed.sublist(from, to));
        final ready = to - tagSize < 0 ? 0 : to - tagSize;
        expect(out.bytes, equals(message.sublist(0, ready)),
            reason: 'after $to bytes');
      }
      sink.add(sealed.sublist(80));
      expect(out.bytes, equals(message));
      sink.close();
      expect(out.bytes, equals(message));
      expect(out.closed, isTrue);
    });

    test('a stream cut anywhere gives the message', () async {
      final aead = create();
      final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
      final dec = unverifiedDecryptor(aead)(nonce: nonce, aad: aad);
      for (int i = 0; i <= sealed.length; ++i) {
        for (final j in [i, i + 1, i + tagSize - 1, i + tagSize, i + 17]) {
          if (j > sealed.length) continue;
          final chunks = [
            sealed.sublist(0, i),
            sealed.sublist(i, j),
            sealed.sublist(j),
          ];
          expect(await joined(dec, chunks), equals(message),
              reason: 'cuts at $i and $j');
        }
      }
      expect(
          await joined(dec, [
            for (final b in sealed) [b]
          ]),
          equals(message));
    });

    test('a changed or cut stream ends with the exception', () async {
      final aead = create();
      final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
      final dec = unverifiedDecryptor(aead)(nonce: nonce, aad: aad);
      for (final i in [0, 35, 69, 70, last]) {
        final bad = Uint8List.fromList(sealed)..[i] ^= 0x01;
        await expectLater(joined(dec, chunked(bad, [40])), failed,
            reason: 'byte $i');
      }
      for (final n in [0, 1, tagSize - 1, tagSize, 50, last]) {
        await expectLater(
            joined(dec, chunked(sealed.sublist(0, n), [40])), failed,
            reason: 'length $n');
      }
      await expectLater(
          joined(unverifiedDecryptor(aead)(nonce: nonce), [sealed]), failed);
    });

    test('the message comes before the check fails', () {
      final aead = create();
      final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
      final bad = Uint8List.fromList(sealed)..[last] ^= 0x01;
      final out = _Collect();
      final sink = unverifiedDecryptor(aead)(nonce: nonce, aad: aad)
          .startChunkedConversion(out);
      sink.add(bad);
      expect(out.bytes, equals(message));
      expect(sink.close, failed);
      expect(out.closed, isFalse);
    });

    test('a source that fails ends without a check', () async {
      final aead = create();
      final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
      final (out, errors) = await afterSourceError(
          unverifiedDecryptor(aead)(nonce: nonce, aad: aad),
          [sealed.sublist(0, 40)]);
      expect(errors, [isA<FormatException>()]);
      expect(out, equals(message.sublist(0, 40 - tagSize)));
    });

    test('it can be used again', () async {
      final aead = create();
      final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
      final dec = unverifiedDecryptor(aead)(nonce: nonce, aad: aad);
      for (int round = 0; round < 2; ++round) {
        expect(dec.convert(sealed), equals(message));
        expect(await joined(dec, chunked(sealed, [33, 100])), equals(message));
      }
    });
  });

  group('$name stream limits and dispose', () {
    if (maxLength >= 0) {
      test('a message past the limit is refused before any work', () {
        final aead = create();
        final message = HugeList(maxLength + 1);
        // the ciphertext also holds the tag
        final cipherText = HugeList(maxLength + tagSize + 1);
        // On JavaScript, both lists are longer than one call takes there,
        // which is refused first (test/regression/web_length_test.dart)
        final tooLong = isJS
            ? throwsWebTooLong(message.length)
            : throwsWith<ArgumentError>(
                'Invalid argument (message): longer than $maxLength bytes: '
                '${maxLength + 1}');
        final cutOff = isJS ? throwsWebTooLong(cipherText.length) : failed;
        final tagged = isJS ? throwsWebTooLong(message.length) : failed;
        expect(() => aead.encrypt(message, nonce: nonce), tooLong);
        expect(() => aead.encryptDetached(message, nonce: nonce), tooLong);
        expect(() => aead.decrypt(cipherText, nonce: nonce), cutOff);
        expect(
            () => aead.decrypt(message, nonce: nonce, tag: Uint8List(tagSize)),
            tagged);
        expect(() => encryptor(aead)(nonce: nonce).convert(message), tooLong);
        expect(
            () => unverifiedDecryptor(aead)(nonce: nonce).convert(cipherText),
            cutOff);
        final enc = encryptor(aead)(nonce: nonce).startChunkedConversion(
          _Collect(),
        );
        expect(() => enc.add(message), tooLong);
        final dec = unverifiedDecryptor(aead)(nonce: nonce)
            .startChunkedConversion(_Collect());
        expect(() => dec.add(cipherText), cutOff);
      });
    }

    test('every converter throws after dispose', () {
      final aead = create();
      final sealed = aead.encrypt(message, nonce: nonce);
      final enc = encryptor(aead)(nonce: nonce);
      final enc2 = encryptor(aead)(nonce: nonce);
      final dec = unverifiedDecryptor(aead)(nonce: nonce);
      dispose(aead);
      final calls = <String, Object? Function()>{
        'encryptor': () => encryptor(aead)(nonce: nonce),
        'unverifiedDecryptor': () => unverifiedDecryptor(aead)(nonce: nonce),
        'encryptor made before': () => enc.convert(message),
        'encryptor made before, chunked': () =>
            enc2.startChunkedConversion(_Collect()),
        'unverifiedDecryptor made before': () => dec.convert(sealed),
        'unverifiedDecryptor made before, chunked': () =>
            dec.startChunkedConversion(_Collect()),
      };
      calls.forEach((label, call) {
        expect(call, throwsWith<StateError>(disposed), reason: label);
      });
    });

    test('a running conversion throws at its next chunk and at close', () {
      for (final make in [encryptor, unverifiedDecryptor]) {
        for (final atClose in [false, true]) {
          final aead = create();
          final sink =
              make(aead)(nonce: nonce).startChunkedConversion(_Collect());
          sink.add(randomBytes(40));
          dispose(aead);
          expect(atClose ? sink.close : () => sink.add([3]),
              throwsWith<StateError>(disposed));
        }
      }
    });
  });
}
