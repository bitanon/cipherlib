// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:async';
import 'dart:typed_data';

import 'package:cipherlib/src/core/checks.dart' show disposedError;
import 'package:cipherlib/src/core/converter.dart'
    show CipherConverter, CipherSink;
import 'package:test/test.dart';

import '../utils.dart';

// A CipherSink that adds 1 to each byte, can end with a given block or
// fail at the end, and counts its erases
class TestCipherSink extends CipherSink {
  TestCipherSink(super.output, [this.last, this.failAtEnd = false]);

  final Uint8List? last;
  final bool failAtEnd;
  int erased = 0;

  @override
  Uint8List $process(List<int> chunk) =>
      Uint8List.fromList([for (final b in chunk) b + 1]);

  @override
  Uint8List? $finish() {
    if (failAtEnd) throw const FormatException('bad end');
    return last;
  }

  @override
  void $erase() => erased++;
}

// A converter over TestCipherSinks that end with [9], kept in [sinks]
CipherConverter testConverter(
  List<TestCipherSink> sinks, {
  bool failAtEnd = false,
  String? once,
}) =>
    CipherConverter(
      (message) => Uint8List.fromList(message),
      (output) {
        final sink = TestCipherSink(output, Uint8List.fromList([9]), failAtEnd);
        sinks.add(sink);
        return sink;
      },
      once: once,
    );

final closedState = isA<StateError>().having(
    (e) => '$e', 'toString()', 'Bad state: The message was already closed');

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

    test(r'$abort erases once, gives no last output and does not close', () {
      final out = Collector();
      final sink = TestCipherSink(out, Uint8List.fromList([9]))
        ..add([1])
        ..$abort()
        ..$abort();
      expect(sink.erased, equals(1));
      expect(() => sink.add([2]),
          throwsWith<StateError>('Bad state: The message was already closed'));
      sink.close();
      expect(out.chunks, [
        [2],
      ]);
      expect(out.closed, isFalse);
    });

    test(r'$abort after close erases nothing', () {
      final out = Collector();
      final sink = TestCipherSink(out)
        ..add([1])
        ..close()
        ..$abort();
      expect(sink.erased, equals(0));
      expect(out.closes, equals(1));
    });
  });

  group('CipherConverter.bind', () {
    test('a stream that ends gives the last output and erases nothing',
        () async {
      final sinks = <TestCipherSink>[];
      final out = await Stream.fromIterable([
        [1, 2],
        [3],
      ]).transform(testConverter(sinks)).toList();
      expect(out, [
        [2, 3],
        [4],
        [9],
      ]);
      expect(sinks.single.erased, equals(0));
    });

    test('a source that fails ends the message unfinished', () async {
      final sinks = <TestCipherSink>[];
      final (out, errors) = await afterSourceError(testConverter(sinks), [
        [1],
      ], after: [
        [2],
      ]);
      expect(errors, [isA<FormatException>(), closedState]);
      expect(out, [2]);
      expect(sinks.single.erased, equals(1));
    });

    test('a source that fails under cancelOnError cancels the source',
        () async {
      final sinks = <TestCipherSink>[];
      final source = StreamController<List<int>>();
      final errors = <Object>[];
      source.stream
          .transform(testConverter(sinks))
          .listen((_) {}, onError: errors.add, cancelOnError: true);
      source
        ..add([1])
        ..addError(const FormatException('source failed'));
      await pumpEventQueue();
      expect(errors, [isA<FormatException>()]);
      expect(source.hasListener, isFalse);
      expect(sinks.single.erased, equals(1));
    });

    test('a cancel ends the message unfinished', () async {
      final sinks = <TestCipherSink>[];
      final source = StreamController<List<int>>();
      final out = <List<int>>[];
      final sub = source.stream.transform(testConverter(sinks)).listen(out.add);
      source.add([1]);
      await pumpEventQueue();
      await sub.cancel();
      expect(out, [
        [2],
      ]);
      expect(source.hasListener, isFalse);
      expect(sinks.single.erased, equals(1));
    });

    test('an error at the end goes on, then the output ends', () async {
      final sinks = <TestCipherSink>[];
      final out = <int>[];
      final errors = <Object>[];
      final done = Completer<void>();
      Stream.fromIterable([
        [1],
      ])
          .transform(testConverter(sinks, failAtEnd: true))
          .listen(out.addAll, onError: errors.add, onDone: done.complete);
      await done.future;
      expect(out, [2]);
      expect(errors, [
        isA<FormatException>().having((e) => e.message, 'message', 'bad end'),
      ]);
    });

    test('pause and resume reach the source', () async {
      final source = StreamController<List<int>>();
      final sub = source.stream
          .transform(testConverter(<TestCipherSink>[]))
          .listen((_) {});
      sub.pause();
      expect(source.isPaused, isTrue);
      sub.resume();
      expect(source.isPaused, isFalse);
      await sub.cancel();
    });

    test('a broadcast source gives each listener its own message', () async {
      final sinks = <TestCipherSink>[];
      final source = StreamController<List<int>>.broadcast();
      final stream = source.stream.transform(testConverter(sinks));
      expect(stream.isBroadcast, isTrue);
      final a = <List<int>>[];
      final b = <List<int>>[];
      stream
        ..listen(a.add)
        ..listen(b.add);
      source.add([1]);
      await source.close();
      await pumpEventQueue();
      expect(a, [
        [2],
        [9],
      ]);
      expect(b, a);
      expect(sinks, hasLength(2));
      expect(
          StreamController<List<int>>()
              .stream
              .transform(testConverter(sinks))
              .isBroadcast,
          isFalse);
    });

    test('a converter used once refuses a second listen, at the listen', () {
      final source = StreamController<List<int>>.broadcast();
      final stream = source.stream
          .transform(testConverter(<TestCipherSink>[], once: 'nonce'));
      stream.listen((_) {});
      expect(
          () => stream.listen((_) {}),
          throwsWith<StateError>(
              'Bad state: The nonce of this encryptor was already used'));
    });
  });
}
