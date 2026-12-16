// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/src/core/checks.dart' show disposedError;
import 'package:cipherlib/src/core/converter.dart' show CipherSink;
import 'package:test/test.dart';

import '../utils.dart';

// A CipherSink that adds 1 to each byte and can end with a given block
class TestCipherSink extends CipherSink {
  TestCipherSink(super.output, [this.last]);

  final Uint8List? last;

  @override
  Uint8List $process(List<int> chunk) =>
      Uint8List.fromList([for (final b in chunk) b + 1]);

  @override
  Uint8List? $finish() => last;
}

// Collects what a CipherSink writes
class Collector implements Sink<List<int>> {
  final chunks = <List<int>>[];
  bool closed = false;
  int closes = 0;

  @override
  void add(List<int> data) => chunks.add(data);

  @override
  void close() {
    closed = true;
    closes++;
  }
}

void main() {
  group('CipherSink', () {
    test('add passes one output chunk per input chunk', () {
      final out = Collector();
      TestCipherSink(out)
        ..add([1, 2])
        ..add([3]);
      expect(out.chunks, [
        [2, 3],
        [4],
      ]);
      expect(out.closed, isFalse);
    });

    test('add skips an empty output', () {
      final out = Collector();
      TestCipherSink(out)
        ..add([])
        ..add([5]);
      expect(out.chunks, [
        [6],
      ]);
    });

    test('close passes the last output, then closes', () {
      final out = Collector();
      TestCipherSink(out, Uint8List.fromList([9, 9]))
        ..add([1])
        ..close();
      expect(out.chunks, [
        [2],
        [9, 9],
      ]);
      expect(out.closed, isTrue);
    });

    test('close with no last output only closes', () {
      for (final last in [null, Uint8List(0)]) {
        final out = Collector();
        TestCipherSink(out, last)
          ..add([1])
          ..close();
        expect(out.chunks, [
          [2],
        ]);
        expect(out.closed, isTrue);
      }
    });

    test('refuses a chunk after close, and closes once', () {
      final out = Collector();
      final sink = TestCipherSink(out, Uint8List.fromList([9]))
        ..add([1])
        ..close();
      expect(() => sink.add([2]),
          throwsWith<StateError>('Bad state: The message was already closed'));
      sink.close();
      expect(out.chunks, [
        [2],
        [9],
      ]);
      expect(out.closes, equals(1));
    });

    test('disposedError throws a StateError', () {
      expect(disposedError,
          throwsWith<StateError>('Bad state: The cipher is disposed'));
    });
  });
}
