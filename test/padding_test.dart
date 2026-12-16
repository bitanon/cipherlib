// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:test/test.dart';

import 'utils.dart';

void main() {
  group('Padding PaddingScheme.none', () {
    var block = Uint8List.fromList(List.filled(100, 0xFF));
    test('pad <-> unpad', () {
      for (int s = 0; s < 100; ++s) {
        for (int i = 0; i <= s; ++i) {
          expect(Padding.none.pad(block, i, s), false,
              reason: 'pad | pos: $i, size: $s');
          var out = Padding.none.unpad(block, s);
          expect(out, equals(block.take(s)),
              reason: 'unpad | pos: $i, size: $s');
        }
      }
    });

    test('throws RangeError on invalid size', () {
      expect(
          () => Padding.none.unpad(Uint8List(5), -1),
          throwsWith<RangeError>(
              'RangeError (size): Invalid value: Not in inclusive range 0..5: -1'));
      expect(
          () => Padding.none.unpad(Uint8List(5), 6),
          throwsWith<RangeError>(
              'RangeError (size): Invalid value: Not in inclusive range 0..5: 6'));
    });

    test('getPadLength is always zero', () {
      expect(Padding.none.getPadLength(Uint8List(0)), equals(0));
      expect(Padding.none.getPadLength(Uint8List(4), 2), equals(0));
    });
  });

  group('Padding PaddingScheme.zero', () {
    test('pad <-> unpad', () {
      for (int s = 0; s < 100; ++s) {
        for (int i = 0; i < s; ++i) {
          var block = Uint8List.fromList(List.filled(100, 0xFF));
          expect(Padding.zero.pad(block, i, s), true,
              reason: 'pad | pos: $i, size: $s');
          expect(block.skip(i).take(s - i), equals(List.filled(s - i, 0)),
              reason: 'pad-check | pos: $i, size: $s');
          var out = Padding.zero.unpad(block, s);
          expect(out, equals(block.take(i)),
              reason: 'unpad | pos: $i, size: $s');
        }
      }
    });

    test('throws on invalid position or size', () {
      expect(() => Padding.zero.pad(Uint8List(5), -1),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.zero.pad(Uint8List(5), 5),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.zero.pad(Uint8List(5), 6),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(
          () => Padding.zero.pad(Uint8List(5), 0, -1),
          throwsWith<RangeError>(
              'RangeError (size): Invalid value: Not in inclusive range 0..5: -1'));
      expect(
          () => Padding.zero.pad(Uint8List(5), 0, 6),
          throwsWith<RangeError>(
              'RangeError (size): Invalid value: Not in inclusive range 0..5: 6'));
    });

    test('can pad without the size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0xFF]);
      expect(Padding.zero.pad(block, 2), true);
      expect(block, equals([0xFF, 0xFF, 0]));
    });

    test('can get pad length without size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0, 0, 0]);
      expect(Padding.zero.getPadLength(block), 3);
    });

    test('can unpad without the size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0, 0, 0]);
      expect(Padding.zero.unpad(block), equals([0xFF, 0xFF]));
      expect(block, equals([0xFF, 0xFF, 0, 0, 0]));
    });
  });

  group('Padding PaddingScheme.byte', () {
    test('throws StateError on empty block', () {
      expect(() => Padding.byte.pad(Uint8List(10), 10),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.byte.pad(Uint8List(0), 10),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.byte.pad(Uint8List(5), 0, 0),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.byte.pad(Uint8List(5), 3, 3),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.byte.pad(Uint8List(5), 10, 3),
          throwsWith<StateError>('Bad state: No space for padding'));
    });

    test('pad <-> unpad', () {
      for (int s = 1; s < 100; ++s) {
        for (int i = 0; i < s; ++i) {
          var block = Uint8List.fromList(List.filled(100, 0xFF));
          expect(Padding.byte.pad(block, i, s), true,
              reason: 'pad | pos: $i, size: $s');
          var expected = List.filled(s - i, 0);
          expected[0] = 0x80;
          expect(block.skip(i).take(s - i), equals(expected),
              reason: 'pad-check | pos: $i, size: $s');
          var out = Padding.byte.unpad(block, s);
          expect(out, equals(block.take(i)),
              reason: 'unpad | pos: $i, size: $s');
        }
      }
    });

    test('can pad without the size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0xFF]);
      expect(Padding.byte.pad(block, 2), true);
      expect(block, equals([0xFF, 0xFF, 0x80]));
    });

    test('can get pad length without size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0x80, 0, 0]);
      expect(Padding.byte.getPadLength(block), 3);
    });

    test('can unpad without the size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0x80, 0, 0]);
      expect(Padding.byte.unpad(block), equals([0xFF, 0xFF]));
      expect(block, equals([0xFF, 0xFF, 0x80, 0, 0]));
    });

    test('throws when it contains invalid byte', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0x80, 1, 0]);
      expect(() => Padding.byte.getPadLength(block),
          throwsWith<StateError>('Bad state: Invalid padding'));
    });

    test('throws when no sign byte is present', () {
      var block = Uint8List.fromList([0, 0, 0, 0]);
      expect(() => Padding.byte.getPadLength(block),
          throwsWith<StateError>('Bad state: Invalid padding'));
    });
  });

  group('Padding PaddingScheme.ansi', () {
    test('throws StateError on empty block', () {
      expect(() => Padding.ansi.pad(Uint8List(10), 10),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.ansi.pad(Uint8List(0), 10),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.ansi.pad(Uint8List(5), 0, 0),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.ansi.pad(Uint8List(5), 3, 3),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.ansi.pad(Uint8List(5), 10, 3),
          throwsWith<StateError>('Bad state: No space for padding'));
    });

    test('pad <-> unpad', () {
      for (int s = 1; s < 100; ++s) {
        for (int i = 0; i < s; ++i) {
          var block = Uint8List.fromList(List.filled(100, 0xFF));
          expect(Padding.ansi.pad(block, i, s), true,
              reason: 'pad | pos: $i, size: $s');
          expect(
              block.skip(i).take(s - i - 1), equals(List.filled(s - i - 1, 0)),
              reason: 'pad-check-inner | pos: $i, size: $s');
          expect(block[s - 1], equals(s - i),
              reason: 'pad-check-last | pos: $i, size: $s');
          var out = Padding.ansi.unpad(block, s);
          expect(out, equals(block.take(i)),
              reason: 'unpad | pos: $i, size: $s');
        }
      }
    });

    test('can pad without the size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0xFF, 0xFF]);
      expect(Padding.ansi.pad(block, 2), true);
      expect(block, equals([0xFF, 0xFF, 0, 2]));
    });

    test('can get pad length without size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0, 0, 3]);
      expect(Padding.ansi.getPadLength(block), 3);
    });

    test('can unpad without the size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0, 0, 3]);
      expect(Padding.ansi.unpad(block), equals([0xFF, 0xFF]));
      expect(block, equals([0xFF, 0xFF, 0, 0, 3]));
    });

    test('throws when padding count is invalid', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0, 0, 10]);
      expect(() => Padding.ansi.getPadLength(block),
          throwsWith<StateError>('Bad state: Invalid padding'));
    });

    test('throws when sign byte is zero', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0, 0, 0]);
      expect(() => Padding.ansi.getPadLength(block),
          throwsWith<StateError>('Bad state: Invalid padding'));
    });

    test('throws when size is zero', () {
      expect(() => Padding.ansi.getPadLength(Uint8List(0), 0),
          throwsWith<StateError>('Bad state: Invalid padding'));
    });

    test('throws when padding bytes are not valid', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0xFF, 0, 3]);
      expect(() => Padding.ansi.getPadLength(block),
          throwsWith<StateError>('Bad state: Invalid padding'));
    });

    test('max padding size limit is 255', () {
      var block = Uint8List(260);
      expect(
          () => Padding.ansi.pad(block, 0),
          throwsWith<StateError>(
              'Bad state: Padding size must not exceed 255 bytes'));
      expect(
          () => Padding.ansi.pad(block, 1),
          throwsWith<StateError>(
              'Bad state: Padding size must not exceed 255 bytes'));
      expect(
          () => Padding.ansi.pad(block, 2),
          throwsWith<StateError>(
              'Bad state: Padding size must not exceed 255 bytes'));
      expect(
          () => Padding.ansi.pad(block, 3),
          throwsWith<StateError>(
              'Bad state: Padding size must not exceed 255 bytes'));
      expect(
          () => Padding.ansi.pad(block, 4),
          throwsWith<StateError>(
              'Bad state: Padding size must not exceed 255 bytes'));
      Padding.ansi.pad(block, 5);
    });
  });

  group('Padding PaddingScheme.pkcs7', () {
    test('throws StateError on empty block', () {
      expect(() => Padding.pkcs7.pad(Uint8List(10), 10),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.pkcs7.pad(Uint8List(0), 10),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.pkcs7.pad(Uint8List(5), 0, 0),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.pkcs7.pad(Uint8List(5), 3, 3),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.pkcs7.pad(Uint8List(5), 10, 3),
          throwsWith<StateError>('Bad state: No space for padding'));
    });

    test('pad <-> unpad', () {
      for (int s = 1; s < 100; ++s) {
        for (int i = 0; i < s; ++i) {
          var block = Uint8List.fromList(List.filled(100, 0xFF));
          expect(Padding.pkcs7.pad(block, i, s), true,
              reason: 'pad | pos: $i, size: $s');
          expect(block.skip(i).take(s - i), equals(List.filled(s - i, s - i)),
              reason: 'pad-check | pos: $i, size: $s');
          var out = Padding.pkcs7.unpad(block, s);
          expect(out, equals(block.take(i)),
              reason: 'unpad | pos: $i, size: $s');
        }
      }
    });

    test('can pad without the size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0xFF, 0xFF]);
      expect(Padding.pkcs7.pad(block, 2), true);
      expect(block, equals([0xFF, 0xFF, 2, 2]));
    });

    test('can get pad length without size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 3, 3, 3]);
      expect(Padding.pkcs7.getPadLength(block), 3);
    });

    test('can unpad without the size parameter', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 3, 3, 3]);
      expect(Padding.pkcs7.unpad(block), equals([0xFF, 0xFF]));
      expect(block, equals([0xFF, 0xFF, 3, 3, 3]));
    });

    test('max padding size limit is 255', () {
      var block = Uint8List(260);
      expect(
          () => Padding.pkcs7.pad(block, 0),
          throwsWith<StateError>(
              'Bad state: Padding size must not exceed 255 bytes'));
      expect(
          () => Padding.pkcs7.pad(block, 1),
          throwsWith<StateError>(
              'Bad state: Padding size must not exceed 255 bytes'));
      expect(
          () => Padding.pkcs7.pad(block, 2),
          throwsWith<StateError>(
              'Bad state: Padding size must not exceed 255 bytes'));
      expect(
          () => Padding.pkcs7.pad(block, 3),
          throwsWith<StateError>(
              'Bad state: Padding size must not exceed 255 bytes'));
      expect(
          () => Padding.pkcs7.pad(block, 4),
          throwsWith<StateError>(
              'Bad state: Padding size must not exceed 255 bytes'));
      Padding.pkcs7.pad(block, 5);
    });

    test('throws when sign byte is not valid', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 10, 10, 10]);
      expect(() => Padding.pkcs7.getPadLength(block),
          throwsWith<StateError>('Bad state: Invalid padding'));
    });

    test('throws when sign byte is not sequential', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0, 3, 3]);
      expect(() => Padding.pkcs7.getPadLength(block),
          throwsWith<StateError>('Bad state: Invalid padding'));
    });

    test('throws when sign byte is zero', () {
      var block = Uint8List.fromList([0xFF, 0xFF, 0, 0, 0]);
      expect(() => Padding.pkcs7.getPadLength(block),
          throwsWith<StateError>('Bad state: Invalid padding'));
    });

    test('throws when size is zero', () {
      expect(() => Padding.pkcs7.getPadLength(Uint8List(0), 0),
          throwsWith<StateError>('Bad state: Invalid padding'));
    });
  });

  group('Padding PaddingScheme.pkcs5', () {
    test('throws StateError on invalid block size', () {
      expect(() => Padding.pkcs5.pad(Uint8List(10), 2, 9),
          throwsWith<StateError>('Bad state: Block must be exactly 64-bit'));
      expect(() => Padding.pkcs5.pad(Uint8List(10), 2, 7),
          throwsWith<StateError>('Bad state: Block must be exactly 64-bit'));
      expect(() => Padding.pkcs5.pad(Uint8List(9), 2),
          throwsWith<StateError>('Bad state: Block must be exactly 64-bit'));
      expect(() => Padding.pkcs5.pad(Uint8List(7), 2),
          throwsWith<StateError>('Bad state: Block must be exactly 64-bit'));
    });

    test('throws StateError on empty block', () {
      expect(() => Padding.pkcs5.pad(Uint8List(8), 8),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.pkcs5.pad(Uint8List(0), 8),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.pkcs5.pad(Uint8List(10), 8, 8),
          throwsWith<StateError>('Bad state: No space for padding'));
      expect(() => Padding.pkcs5.pad(Uint8List(8), 10),
          throwsWith<StateError>('Bad state: No space for padding'));
    });

    test('pad <-> unpad', () {
      int s = 8;
      for (int i = 0; i < s; ++i) {
        var block = Uint8List.fromList(List.filled(100, 0xFF));
        expect(Padding.pkcs5.pad(block, i, s), true,
            reason: 'pad | pos: $i, size: $s');
        expect(block.skip(i).take(s - i), equals(List.filled(s - i, s - i)),
            reason: 'pad-check | pos: $i, size: $s');
        var out = Padding.pkcs5.unpad(block, s);
        expect(out, equals(block.take(i)), reason: 'unpad | pos: $i, size: $s');
      }
    });
  });

  group('Padding unpad with a block size', () {
    final schemes = [
      Padding.zero,
      Padding.byte,
      Padding.ansi,
      Padding.pkcs7,
      Padding.pkcs5,
    ];
    for (final padding in schemes) {
      test('${padding.name}: reads the pad from the last block', () {
        const b = 8;
        for (int i = 0; i < b; ++i) {
          var message = Uint8List.fromList(List.filled(3 * b, 0xFF));
          padding.pad(Uint8List.sublistView(message, 2 * b), i);
          expect(
              padding.unpad(message, null, b), equals(message.take(2 * b + i)),
              reason: 'pos: $i');
        }
      });
    }

    test('rejects a pad longer than the block', () {
      final message = Uint8List.fromList(List.filled(32, 32));
      expect(Padding.pkcs7.unpad(message), isEmpty);
      expect(() => Padding.pkcs7.unpad(message, null, 16),
          throwsWith<StateError>('Bad state: Invalid padding'));
      final ansi = Uint8List(32)..[31] = 32;
      expect(Padding.ansi.unpad(ansi), isEmpty);
      expect(() => Padding.ansi.unpad(ansi, null, 16),
          throwsWith<StateError>('Bad state: Invalid padding'));
      final byte = Uint8List(32)..[0] = 0x80;
      expect(Padding.byte.unpad(byte), isEmpty);
      expect(() => Padding.byte.unpad(byte, null, 16),
          throwsWith<StateError>('Bad state: Invalid padding'));
    });

    test('strips at most one block of zeros', () {
      expect(Padding.zero.unpad(Uint8List(32)), isEmpty);
      expect(
          Padding.zero.unpad(Uint8List(32), null, 16), equals(Uint8List(16)));
    });

    test('takes the last block before size', () {
      final message = Uint8List.fromList([
        ...List.filled(16, 0xFF),
        ...List.filled(16, 16),
        ...List.filled(8, 0xFF),
      ]);
      expect(Padding.pkcs7.unpad(message, 32, 16), equals(message.take(16)));
    });

    test('a block size beyond size reads the whole block', () {
      final message = Uint8List.fromList([1, 2, 3, 3, 3]);
      expect(Padding.pkcs7.unpad(message, null, 16), equals([1, 2]));
    });

    test('none returns the block itself and ignores the block size', () {
      final message = Uint8List(32);
      for (final b in [16, 0, -1]) {
        expect(identical(Padding.none.unpad(message, null, b), message), isTrue,
            reason: 'blockSize: $b');
      }
    });

    test('throws RangeError on a block size below 1', () {
      for (final padding in schemes) {
        for (final b in [0, -1]) {
          expect(
              () => padding.unpad(Uint8List(16), null, b),
              throwsWith<RangeError>('RangeError (blockSize): Invalid value: '
                  'Not greater than or equal to 1: $b'),
              reason: '${padding.name}, blockSize: $b');
        }
      }
    });

    test('throws RangeError on a size outside the block', () {
      for (final padding in schemes) {
        for (final s in [-1, 17]) {
          final error = throwsWith<RangeError>(
              'RangeError (size): Invalid value: Not in inclusive range 0..16: $s');
          final reason = '${padding.name}, size: $s';
          expect(() => padding.pad(Uint8List(16), 0, s), error, reason: reason);
          expect(() => padding.getPadLength(Uint8List(16), s), error,
              reason: reason);
          expect(() => padding.unpad(Uint8List(16), s, 16), error,
              reason: reason);
        }
      }
    });

    test('rejects a custom pad length outside the last block', () {
      final message = Uint8List(32);
      expect(const _FixedPadding(16).unpad(message, null, 16),
          equals(Uint8List(16)));
      for (final n in [-1, 17]) {
        expect(() => _FixedPadding(n).unpad(message, null, 16),
            throwsWith<StateError>('Bad state: Invalid padding'),
            reason: 'length: $n');
      }
    });

    test('reads a custom pad of a single block in place', () {
      final block = Uint8List(16);
      expect(const _FixedPadding(4).unpad(block), equals(Uint8List(12)));
      expect(
          const _FixedPadding(16).unpad(block, null, 16), equals(Uint8List(0)));
      for (final n in [-1, 17]) {
        expect(() => _FixedPadding(n).unpad(block, null, 16),
            throwsWith<StateError>('Bad state: Invalid padding'),
            reason: 'length: $n');
      }
    });
  });
}

/// A custom scheme that claims a fixed pad length, whatever the block holds.
class _FixedPadding extends Padding {
  final int length;

  const _FixedPadding(this.length);

  @override
  String get name => 'Fixed';

  @override
  bool pad(Uint8List block, int pos, [int? size]) => false;

  @override
  int getPadLength(Uint8List block, [int? size]) => length;
}
