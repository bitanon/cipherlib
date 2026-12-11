// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/src/utils/typed_data.dart';
import 'package:test/test.dart';

import '../utils.dart';

/// [length] bytes with distinct values, all different from their neighbors.
Uint8List sample(int length) =>
    Uint8List.fromList(List.generate(length, (i) => (i * 167 + 13) & 0xFF));

/// Whether [a] and [b] live in the same memory: a byte written through one
/// buffer is read back through the other.
bool sameMemory(TypedData a, TypedData b) {
  final x = Uint8List.view(a.buffer);
  final y = Uint8List.view(b.buffer);
  if (x.isEmpty || x.length != y.length) return false;
  final old = x[0];
  x[0] = old ^ 1;
  final shared = y[0] == x[0];
  x[0] = old;
  return shared;
}

void main() {
  group('typed data conversion', () {
    group('toUint8List', () {
      test('a Uint8List is copied into its own buffer', () {
        final whole = sample(8);
        final part = Uint8List.sublistView(whole, 2, 6);
        for (final bytes in [whole, part]) {
          final result = toUint8List(bytes);
          expect(result, bytes);
          expect(result, isNot(same(bytes)));
          expect(result.offsetInBytes, 0);
          expect(result.buffer.lengthInBytes, bytes.length);
          result[0] ^= 0xFF;
          expect(bytes[0], isNot(result[0]));
        }
      });

      test('typed lists keep the low byte of each element', () {
        final List<List<int>> lists = [
          Int8List.fromList([1, -1, -128, 127, 5]),
          Uint8ClampedList.fromList([0, 300, 7, 255]),
          Uint16List.fromList([0x0102, 0xFEFF, 0x0304]),
          Int16List.fromList([-1, 0x1234, -0x8000]),
          Uint32List.fromList([0x01020304, 0xFFFFFFFF]),
          Int32List.fromList([-2, 0x7F]),
        ];
        for (final list in lists) {
          final result = toUint8List(list);
          expect(result, Uint8List.fromList(list), reason: '$list');
          expect(sameMemory(result, list as TypedData), isFalse);
        }
      });

      test('lists keep the low byte of each element', () {
        const expected = [1, 0, 0xFF, 0xFF, 0x80];
        final values = [1, 0x100, -1, 0x1FF, -128];
        expect(toUint8List(values), expected);
        expect(toUint8List(List.of(values, growable: false)), expected);
        expect(toUint8List('AéĀ'.codeUnits), [0x41, 0xE9, 0x00]);
      });

      test('other iterables are copied', () {
        expect(
            toUint8List(Iterable.generate(3, (i) => 254 + i)), [254, 255, 0]);
        expect(toUint8List({7, 8}), [7, 8]);
      });

      test('empty input', () {
        expect(toUint8List(<int>[]), isEmpty);
        expect(toUint8List(Uint8List(0)), isEmpty);
      });
    });

    test('AES/GCM accepts non-Uint8 typed slices correctly', () {
      final keyBytes = Uint8List.fromList(List.generate(16, (i) => i + 1));
      final ivBytes = Uint8List.fromList(List.generate(12, (i) => i + 20));
      final aadBytes = Uint8List.fromList(List.generate(7, (i) => i + 40));
      final msg = Uint8List.fromList(List.generate(31, (i) => i + 60));

      final keyBacking = Uint8List.fromList([
        200,
        201,
        ...keyBytes,
        202,
        203,
      ]);
      final ivBacking = Uint8List.fromList([101, 102, ...ivBytes, 103, 104]);
      final aadBacking = Uint8List.fromList([11, ...aadBytes, 12, 13]);

      final keyView = Int8List.view(keyBacking.buffer, 2, 16);
      final ivView = Int8List.view(ivBacking.buffer, 2, 12);
      final aadView = Int8List.view(aadBacking.buffer, 1, 7);

      final expected = AES(keyBytes).gcm(ivBytes, aad: aadBytes).encrypt(msg);
      final actual = AES(keyView).gcm(ivView, aad: aadView).encrypt(msg);

      expect(actual, equals(expected));
    });
  });

  group('validateLength', () {
    test('returns Uint8List when length is allowed', () {
      final out = validateLength('key', [1, 2, 3, 4], {4});
      expect(out, equals(Uint8List.fromList([1, 2, 3, 4])));
    });

    test('throws with single-size error message', () {
      expect(
        () => validateLength('nonce', [1, 2, 3], {12}),
        throwsWith<ArgumentError>(
            'Invalid argument (nonce): length must be 12 bytes: 3'),
      );
    });

    test('throws with sorted multi-size error message', () {
      expect(
        () => validateLength('key', [1, 2, 3], {32, 16, 24}),
        throwsWith<ArgumentError>(
            'Invalid argument (key): length must be one of [16, 24, 32] bytes: 3'),
      );
    });

    test('keeps the key out of the error: only its length', () {
      expect(
        () => validateLength('key', [1, 2, 3], {16}),
        throwsA(isA<ArgumentError>()
            .having((e) => e.invalidValue, 'invalidValue', 3)),
      );
    });
  });

  // On the web an int is exact only up to 2^53 and a bit operator keeps 32
  // bits; the expected words are Python's `value >> 32`.
  group('high32', () {
    test('bits 32 to 63 on every platform', () {
      final cases = {
        0: 0,
        5: 0,
        0xFFFFFFFF: 0,
        0x100000000: 1,
        0x100000000 + 5: 1,
        0x000A0B0C * 0x100000000 + 0x0D0E0F10: 0x000A0B0C,
        0x1FFFFFFFFFFFFF: 0x1FFFFF,
        -1: -1,
        -0x100000000: -1,
      };
      cases.forEach((value, high) {
        expect(high32(value), equals(high), reason: '$value');
        expect(
            high32(value) * 0x100000000 + (value & 0xFFFFFFFF), equals(value),
            reason: 'high and low words rebuild $value');
      });
    });
  });
}
