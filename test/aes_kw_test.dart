// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:collection' show ListBase;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'aead_contract.dart' show HugeList;
import 'fixtures/aes_kw_vectors.dart';
import 'utils.dart';

final _refused = throwsWith<AuthenticationException>(
    'AuthenticationException: Message authentication check failed');

const _disposed = 'Bad state: The cipher is disposed';

/// [bytes] with the bit [bit] of the byte at [i] flipped
Uint8List _flip(List<int> bytes, int i, int bit) =>
    Uint8List.fromList(bytes)..[i] ^= 1 << bit;

/// A list that claims [length] bytes, and throws if one is read: a call
/// must refuse it from its length alone.
final class _Unreadable extends ListBase<int> {
  _Unreadable(this.length);

  @override
  int length;

  @override
  int operator [](int index) => throw StateError('read at $index');

  @override
  void operator []=(int index, int value) => throw StateError('written');
}

void main() {
  final kek = Uint8List.fromList(List.generate(32, (i) => i * 7 + 3));

  group('AES-KW known answers', () {
    // RFC 3394, section 4
    for (final v in aesKwRfcVectors) {
      test('RFC 3394 section ${v['section']}', () {
        final kw = AES(fromHex(v['kek']!)).kw();
        expect(toHex(kw.wrap(fromHex(v['key']!))), v['wrapped']);
        expect(toHex(kw.unwrap(fromHex(v['wrapped']!))), v['key']);
      });
    }

    // Project Wycheproof, aes_wrap_test.json
    test('Wycheproof, ${aesKwWycheproofVectors.length} cases', () {
      for (final v in aesKwWycheproofVectors) {
        final reason = 'tcId ${v['tcId']}: ${v['comment']}';
        final kw = AES(fromHex(v['kek']!)).kw();
        final key = fromHex(v['key']!);
        final wrapped = fromHex(v['wrapped']!);
        if (v['result'] == 'valid') {
          expect(toHex(kw.wrap(key)), v['wrapped'], reason: reason);
          expect(toHex(kw.unwrap(wrapped)), v['key'], reason: reason);
          continue;
        }
        // Acceptable only for an 8-byte key, which SP 800-38F does not
        // define, so it is refused both ways.
        if (v['result'] == 'acceptable') {
          expect(v['flags'], 'ShortKey', reason: reason);
        }
        expect(() => kw.unwrap(wrapped), _refused, reason: reason);
        if (key.length < 16 || key.length % 8 != 0) {
          expect(() => kw.wrap(key), throwsArgumentError, reason: reason);
        }
      }
    });
  });

  group('AES-KWP known answers', () {
    // RFC 5649, section 6
    for (final v in aesKwpRfcVectors) {
      final n = v['key']!.length ~/ 2;
      test('RFC 5649 section 6, $n bytes', () {
        final kwp = AES(fromHex(v['kek']!)).kwp();
        expect(toHex(kwp.wrap(fromHex(v['key']!))), v['wrapped']);
        expect(toHex(kwp.unwrap(fromHex(v['wrapped']!))), v['key']);
      });
    }

    // Project Wycheproof, aes_kwp_test.json
    test('Wycheproof, ${aesKwpWycheproofVectors.length} cases', () {
      for (final v in aesKwpWycheproofVectors) {
        final reason = 'tcId ${v['tcId']}: ${v['comment']}';
        final kwp = AES(fromHex(v['kek']!)).kwp();
        final wrapped = fromHex(v['wrapped']!);
        if (v['result'] == 'valid') {
          expect(toHex(kwp.wrap(fromHex(v['key']!))), v['wrapped'],
              reason: reason);
          expect(toHex(kwp.unwrap(wrapped)), v['key'], reason: reason);
        } else {
          expect(() => kwp.unwrap(wrapped), _refused, reason: reason);
        }
      }
    });
  });

  group('AES-KW', () {
    test('name', () {
      expect(AES(kek).kw().name, 'AES/KW');
    });

    test('wraps 16 to 160 bytes under every key size, 8 bytes longer', () {
      for (final size in [16, 24, 32]) {
        final kw = AES(kek.sublist(0, size)).kw();
        for (int m = 16; m <= 160; m += 8) {
          final key = randomBytes(m);
          final wrapped = kw.wrap(key);
          expect(wrapped.length, m + 8, reason: '$size-byte KEK, $m bytes');
          expect(kw.wrap(key), wrapped, reason: 'the same every time');
          expect(kw.unwrap(wrapped), key, reason: '$size-byte KEK, $m bytes');
        }
      }
    });

    test('takes every list type, each element as its low 8 bits', () {
      final kw = AES(kek).kw();
      final key = randomBytes(40);
      final wrapped = kw.wrap(key);
      inputTypes(key).forEach((type, input) {
        expect(kw.wrap(input), wrapped, reason: type);
      });
      inputTypes(wrapped).forEach((type, input) {
        expect(kw.unwrap(input), key, reason: type);
      });
      expect(kw.wrap([for (final b in key) b + 256 * (b & 3) - 512]), wrapped);
      expect(kw.unwrap([for (final b in wrapped) b | -256]), key);
    });

    // RFC 3394, section 4, with the KEK, the key data and the wrapped key
    // each in an Int8List, which reads every byte from 0x80 up as negative
    test('reads an Int8List as its bytes', () {
      for (final v in aesKwRfcVectors) {
        final reason = 'section ${v['section']}';
        final kw = AES(Int8List.fromList(fromHex(v['kek']!))).kw();
        final key = Int8List.fromList(fromHex(v['key']!));
        final wrapped = Int8List.fromList(fromHex(v['wrapped']!));
        expect(toHex(kw.wrap(key)), v['wrapped'], reason: reason);
        expect(toHex(kw.unwrap(wrapped)), v['key'], reason: reason);
      }
    });

    test('leaves its input as it was', () {
      final kw = AES(kek).kw();
      final key = randomBytes(32);
      final copy = Uint8List.fromList(key);
      final wrapped = kw.wrap(key);
      final wrappedCopy = Uint8List.fromList(wrapped);
      kw.unwrap(wrapped);
      expect(key, copy);
      expect(wrapped, wrappedCopy);
      final changed = _flip(wrapped, 9, 0);
      final changedCopy = Uint8List.fromList(changed);
      expect(() => kw.unwrap(changed), _refused);
      expect(changed, changedCopy);
    });

    test('refuses a change to any bit', () {
      final kw = AES(kek).kw();
      for (final m in [16, 24, 40]) {
        final wrapped = kw.wrap(randomBytes(m));
        for (int i = 0; i < wrapped.length; ++i) {
          for (final bit in [0, 7]) {
            expect(() => kw.unwrap(_flip(wrapped, i, bit)), _refused,
                reason: '$m bytes, byte $i, bit $bit');
          }
        }
      }
    });

    test('refuses another key', () {
      final wrapped = AES(kek).kw().wrap(randomBytes(32));
      expect(() => AES(_flip(kek, 31, 0)).kw().unwrap(wrapped), _refused);
      expect(() => AES(kek.sublist(0, 16)).kw().unwrap(wrapped), _refused);
    });

    test('refuses what KWP wrapped, and KWP what it wrapped', () {
      final aes = AES(kek);
      final key = randomBytes(32);
      expect(() => aes.kw().unwrap(aes.kwp().wrap(key)), _refused);
      expect(() => aes.kwp().unwrap(aes.kw().wrap(key)), _refused);
    });

    test('refuses key data that is not a multiple of 8 bytes, at least 16', () {
      final kw = AES(kek).kw();
      for (final n in [0, 1, 7, 8, 9, 15, 17, 23, 31]) {
        expect(
            () => kw.wrap(Uint8List(n)),
            throwsWith<ArgumentError>('Invalid argument (keyData): length '
                'must be a multiple of 8 bytes, at least 16: $n'),
            reason: '$n bytes');
      }
    });

    test('refuses a wrapped length that wrap never gives', () {
      final kw = AES(kek).kw();
      for (final n in [0, 8, 16, 23, 25, 31, 33]) {
        expect(() => kw.unwrap(Uint8List(n)), _refused, reason: '$n bytes');
      }
    });
  });

  group('AES-KWP', () {
    test('name', () {
      expect(AES(kek).kwp().name, 'AES/KWP');
    });

    test('wraps 1 to 100 bytes under every key size, padded', () {
      for (final size in [16, 24, 32]) {
        final kwp = AES(kek.sublist(0, size)).kwp();
        for (int m = 1; m <= 100; ++m) {
          final key = randomBytes(m);
          final wrapped = kwp.wrap(key);
          final padded = (m + 7) ~/ 8 * 8;
          expect(wrapped.length, padded + 8, reason: '$size-byte KEK, $m');
          expect(kwp.wrap(key), wrapped, reason: 'the same every time');
          expect(kwp.unwrap(wrapped), key, reason: '$size-byte KEK, $m');
        }
      }
    });

    test('takes every list type, each element as its low 8 bits', () {
      final kwp = AES(kek).kwp();
      for (final m in [5, 8, 21]) {
        final key = randomBytes(m);
        final wrapped = kwp.wrap(key);
        inputTypes(key).forEach((type, input) {
          expect(kwp.wrap(input), wrapped, reason: '$type, $m bytes');
        });
        inputTypes(wrapped).forEach((type, input) {
          expect(kwp.unwrap(input), key, reason: '$type, $m bytes');
        });
        expect(kwp.wrap([for (final b in key) b - 256]), wrapped);
        expect(kwp.unwrap([for (final b in wrapped) b + 512]), key);
      }
    });

    // RFC 5649, section 6, with the KEK, the key data and the wrapped key
    // each in an Int8List, which reads every byte from 0x80 up as negative
    test('reads an Int8List as its bytes', () {
      for (final v in aesKwpRfcVectors) {
        final reason = '${v['key']!.length ~/ 2} bytes';
        final kwp = AES(Int8List.fromList(fromHex(v['kek']!))).kwp();
        final key = Int8List.fromList(fromHex(v['key']!));
        final wrapped = Int8List.fromList(fromHex(v['wrapped']!));
        expect(toHex(kwp.wrap(key)), v['wrapped'], reason: reason);
        expect(toHex(kwp.unwrap(wrapped)), v['key'], reason: reason);
      }
    });

    test('leaves its input as it was', () {
      final kwp = AES(kek).kwp();
      for (final m in [7, 20]) {
        final key = randomBytes(m);
        final copy = Uint8List.fromList(key);
        final wrapped = kwp.wrap(key);
        final wrappedCopy = Uint8List.fromList(wrapped);
        kwp.unwrap(wrapped);
        expect(key, copy);
        expect(wrapped, wrappedCopy);
        final changed = _flip(wrapped, 3, 5);
        final changedCopy = Uint8List.fromList(changed);
        expect(() => kwp.unwrap(changed), _refused);
        expect(changed, changedCopy);
      }
    });

    test('refuses a change to any bit', () {
      final kwp = AES(kek).kwp();
      for (final m in [1, 8, 9, 16, 20, 33]) {
        final wrapped = kwp.wrap(randomBytes(m));
        for (int i = 0; i < wrapped.length; ++i) {
          for (final bit in [0, 7]) {
            expect(() => kwp.unwrap(_flip(wrapped, i, bit)), _refused,
                reason: '$m bytes, byte $i, bit $bit');
          }
        }
      }
    });

    test('refuses another key', () {
      for (final m in [3, 30]) {
        final wrapped = AES(kek).kwp().wrap(randomBytes(m));
        expect(() => AES(_flip(kek, 0, 7)).kwp().unwrap(wrapped), _refused);
        expect(() => AES(kek.sublist(0, 24)).kwp().unwrap(wrapped), _refused);
      }
    });

    test('refuses empty key data, and more than 2^32 - 1 bytes', () {
      final kwp = AES(kek).kwp();
      expect(
          () => kwp.wrap([]),
          throwsWith<ArgumentError>('Invalid argument (keyData): length '
              'must be 1 to 4294967295 bytes: 0'));
      const n = 4294967296;
      expect(
          () => kwp.wrap(HugeList(n)),
          isJS
              ? throwsWebTooLong(n)
              : throwsWith<ArgumentError>('Invalid argument (keyData): '
                  'length must be 1 to 4294967295 bytes: $n'));
    });

    test('refuses a wrapped length that wrap never gives', () {
      final kwp = AES(kek).kwp();
      for (final n in [0, 1, 8, 15, 17, 23, 25]) {
        expect(() => kwp.unwrap(Uint8List(n)), _refused, reason: '$n bytes');
      }
    });

    // The longest wrap gives 2^32 + 8 bytes; a longer input was copied and
    // decrypted whole before its length was refused
    test('refuses more than 2^32 + 8 bytes before reading them', () {
      const n = 0x100000010;
      expect(() => AES(kek).kwp().unwrap(_Unreadable(n)),
          isJS ? throwsWebTooLong(n) : _refused);
    });
  });

  test('dispose stops KW and KWP, and kw and kwp', () {
    final aes = AES(kek);
    final kw = aes.kw();
    final kwp = aes.kwp();
    final key = randomBytes(24);
    final wrapped = kw.wrap(key);
    final padded = kwp.wrap(key);
    aes.dispose();
    final disposed = throwsWith<StateError>(_disposed);
    expect(() => kw.wrap(key), disposed);
    expect(() => kw.unwrap(wrapped), disposed);
    expect(() => kwp.wrap(key), disposed);
    expect(() => kwp.unwrap(padded), disposed);
    expect(aes.kw, disposed);
    expect(aes.kwp, disposed);
  });
}
