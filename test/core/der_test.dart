// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/src/core/der.dart';
import 'package:test/test.dart';

DerReader reader(List<int> bytes) =>
    DerReader(Uint8List.fromList(bytes), 'der');

final _invalid = throwsA(isA<ArgumentError>()
    .having((e) => e.name, 'name', 'der')
    .having((e) => e.message, 'message', 'not a valid encoding'));

void main() {
  group('DerReader', () {
    test('reads the values of a sequence, one after another', () {
      final top = reader([0x30, 0x06, 0x02, 0x01, 0x05, 0x04, 0x01, 0xAA]);
      expect(top.tag, 0x30);
      final seq = top.read(0x30);
      top.done();
      expect(top.isDone, isTrue);
      expect(top.tag, -1);
      expect(seq.small(), 5);
      final octets = seq.read(0x04);
      expect(octets.end - octets.pos, 1);
      seq.done();
    });

    test('the long form of a length', () {
      final content = List.filled(200, 7);
      final r = reader([0x04, 0x81, 200, ...content]).read(0x04);
      expect(r.end - r.pos, 200);
      // not in the fewest bytes, of no bytes, or for a short length
      expect(
          () => reader([0x04, 0x82, 0, 200, ...content]).read(0x04), _invalid);
      expect(() => reader([0x04, 0x80, ...content]).read(0x04), _invalid);
      expect(() => reader([0x04, 0x81, 5, 1, 2, 3, 4, 5]).read(0x04), _invalid);
      expect(() => reader([0x04, 0x85, 0, 0, 0, 0, 1, 9]).read(0x04), _invalid);
      expect(() => reader([0x04, 0x82, 1]).read(0x04), _invalid);
    });

    test('a value that ends after the one it is in', () {
      // the octet string wants one byte, which lies outside the sequence
      final seq = reader([0x30, 0x02, 0x04, 0x01, 0xAA]).read(0x30);
      expect(() => seq.read(0x04), _invalid);
      expect(() => reader([0x04, 0x02, 0xAA]).read(0x04), _invalid);
      expect(() => reader([0x04]).read(0x04), _invalid);
      expect(() => reader([]).read(0x04), _invalid);
    });

    test('another tag, and bytes left over', () {
      expect(() => reader([0x04, 0x00]).read(0x30), _invalid);
      final top = reader([0x05, 0x00, 0x00]);
      top.read(0x05);
      expect(top.isDone, isFalse);
      expect(top.done, _invalid);
    });

    test('integers: not negative, and in the fewest bytes', () {
      expect(reader([0x02, 0x01, 0x00]).integer(), (2, 1));
      expect(reader([0x02, 0x01, 0x7F]).integer(), (2, 1));
      expect(reader([0x02, 0x02, 0x00, 0x80]).integer(), (3, 1));
      expect(() => reader([0x02, 0x00]).integer(), _invalid);
      expect(() => reader([0x02, 0x01, 0x80]).integer(), _invalid);
      expect(() => reader([0x02, 0x02, 0x00, 0x7F]).integer(), _invalid);
      expect(() => reader([0x02, 0x02, 0x01, 0x00]).small(), _invalid);
    });

    test('a value with the content that is expected', () {
      reader([0x06, 0x02, 1, 2]).expect(0x06, [1, 2]);
      // shorter, with the rest of the content after it; longer; another
      expect(() => reader([0x06, 0x01, 1, 2]).expect(0x06, [1, 2]), _invalid);
      expect(() => reader([0x06, 0x02, 1, 2]).expect(0x06, [1]), _invalid);
      expect(() => reader([0x06, 0x02, 1, 3]).expect(0x06, [1, 2]), _invalid);
    });
  });

  group('DER values', () {
    test('lengths in the short and the long form', () {
      expect(derValue(0x04, [Uint8List(0)]), [0x04, 0]);
      expect(
          derValue(0x30, [
            Uint8List.fromList([1]),
            Uint8List.fromList([2, 3])
          ]),
          [0x30, 3, 1, 2, 3]);
      expect(derValue(0x04, [Uint8List(127)]).sublist(0, 2), [0x04, 127]);
      expect(derValue(0x04, [Uint8List(128)]).sublist(0, 3), [0x04, 0x81, 128]);
      expect(
          derValue(0x04, [Uint8List(256)]).sublist(0, 4), [0x04, 0x82, 1, 0]);
      expect(derValue(0x04, [Uint8List(65536)]).sublist(0, 5),
          [0x04, 0x83, 1, 0, 0]);
    });

    test('unsigned integers', () {
      Uint8List of(List<int> b) => derUnsigned(Uint8List.fromList(b));
      expect(of([]), [0x02, 1, 0]);
      expect(of([0]), [0x02, 1, 0]);
      expect(of([0, 0, 5]), [0x02, 1, 5]);
      expect(of([0x7F]), [0x02, 1, 0x7F]);
      expect(of([0x80]), [0x02, 2, 0, 0x80]);
      expect(of([0, 0xFF, 1]), [0x02, 3, 0, 0xFF, 1]);
    });
  });
}
