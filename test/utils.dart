// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Helpers shared by the tests.

import 'dart:async' show Completer, StreamController;
import 'dart:collection' show ListBase;
import 'dart:convert' show Converter;
import 'dart:typed_data';

import 'package:cipherlib/random.dart' show randomBytes;
import 'package:test/test.dart';

/// [message] cut into chunks of the [sizes], used in turn
List<List<int>> chunked(List<int> message, List<int> sizes) {
  final chunks = <List<int>>[];
  for (int i = 0, k = 0; i < message.length; ++k) {
    final end = i + sizes[k % sizes.length];
    final stop = end < message.length ? end : message.length;
    chunks.add(message.sublist(i, stop));
    i = stop;
  }
  return chunks;
}

/// [chunks] through [converter] as a stream, one list per output chunk.
/// Each must be a `Uint8List`, as every cipher's converter gives.
Future<List<Uint8List>> transform(
  Converter<List<int>, List<int>> converter,
  List<List<int>> chunks,
) =>
    Stream<List<int>>.fromIterable(chunks)
        .transform(converter)
        .map((chunk) => chunk as Uint8List)
        .toList();

/// [chunks] through [converter] as a stream, joined
Future<List<int>> joined(
  Converter<List<int>, List<int>> converter,
  List<List<int>> chunks,
) async =>
    (await transform(converter, chunks)).expand<int>((c) => c).toList();

/// [chunks] through [converter] as a stream whose source then fails, gives
/// the chunks [after], and ends, as a listener sees it that keeps its
/// subscription after an error, which is Dart's default. Returns the
/// output, joined, and the errors in order.
Future<(List<int>, List<Object>)> afterSourceError(
  Converter<List<int>, List<int>> converter,
  List<List<int>> chunks, {
  List<List<int>> after = const [],
}) async {
  final source = StreamController<List<int>>();
  final out = <int>[];
  final errors = <Object>[];
  final done = Completer<void>();
  source.stream.transform(converter).listen(
        out.addAll,
        onError: (Object e) => errors.add(e),
        onDone: done.complete,
      );
  chunks.forEach(source.add);
  source.addError(const FormatException('source failed'));
  after.forEach(source.add);
  await source.close();
  await done.future;
  return (out, errors);
}

/// The same [bytes] in every list type an algorithm can get: a `Uint8List`,
/// views into a larger buffer at offsets 1 to 7, a growable `List<int>`, a
/// fixed-length one and an unmodifiable one. Keyed by a name for the
/// failure message.
Map<String, List<int>> inputTypes(List<int> bytes) {
  return {
    'Uint8List': Uint8List.fromList(bytes),
    for (int offset = 1; offset < 8; offset++)
      'view at offset $offset': Uint8List.view(
          (Uint8List(bytes.length + 16)..setAll(offset, bytes)).buffer,
          offset,
          bytes.length),
    'List<int>': List<int>.of(bytes),
    'fixed-length List<int>': List<int>.of(bytes, growable: false),
    'unmodifiable List<int>': List<int>.unmodifiable(bytes),
  };
}

/// Calls [check] once for each list type of [inputTypes], with every list of
/// [lists] in that type, in their order. A call reads each of its lists on
/// its own, so one call with all of them in a type shows what a call for
/// each list would, at a fraction of the cost where a call is slow.
void eachInputType(
  List<List<int>> lists,
  void Function(String type, List<List<int>> inputs) check,
) {
  final typed = [for (final bytes in lists) inputTypes(bytes)];
  for (final type in typed.first.keys) {
    check(type, [for (final t in typed) t[type]!]);
  }
}

/// Checks that [convert] gives the same result for every list type of the
/// same random bytes (see [inputTypes]), for every length up to
/// [maxLength]: past one block of every algorithm here.
void expectInputTypesAgree(
  Object? Function(List<int> input) convert, {
  int maxLength = 300,
  int step = 7,
}) {
  for (int n = 0; n <= maxLength; n += n < 20 ? 1 : step) {
    final bytes = randomBytes(n);
    final expected = convert(Uint8List.fromList(bytes));
    inputTypes(bytes).forEach((type, input) {
      expect(convert(input), expected, reason: '$type of length $n');
    });
  }
}

/// Matches a call that throws a [T] whose `toString()` matches [message].
Matcher throwsWith<T>(Object message) =>
    throwsA(isA<T>().having((e) => '$e', 'toString()', message));

/// A list that gives the length of [real] at its first read of `length` and
/// [later] after it, as a broken `List<int>` can. A length check must hold
/// for the copy it makes, not only for the first read.
class ShrinkingList extends ListBase<int> {
  ShrinkingList(this.real, this.later);

  final List<int> real;
  final int later;
  bool _read = false;

  @override
  int get length {
    if (_read) return later;
    _read = true;
    return real.length;
  }

  @override
  set length(int n) => throw UnsupportedError('fixed length');

  @override
  int operator [](int i) => real[i];

  @override
  void operator []=(int i, int v) => throw UnsupportedError('read only');
}

/// Whether the tests run as JavaScript, where one call or stream chunk
/// takes at most [webMaxLength] bytes.
const bool isJS = identical(1, 1.0);

/// The most bytes one call or stream chunk takes on JavaScript: 2^32 - 2^21.
const int webMaxLength = 4292870144;

/// Matches a call refused on JavaScript for a list [name] of [n] bytes, more
/// than one call or chunk takes there. It is refused before any other
/// length check, so a list past a cipher's own limit gets this error there.
Matcher throwsWebTooLong(int n, [String name = 'message']) =>
    throwsWith<ArgumentError>(
        'Invalid argument ($name): longer than $webMaxLength bytes, '
        'the most a call or chunk takes on the web: $n');
