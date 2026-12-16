import 'dart:typed_data';

import 'package:cipherlib/codecs.dart';

// Shared inputs and helpers of the integration test.
//
// This package is a plain Dart application that depends on cipherlib the way
// a user's project does. It proves that every public feature resolves,
// compiles and runs: each call must finish without throwing, a decryption of
// an encryption must return the input, and two public paths that must agree
// (one-shot and streamed, the helper function and the class) do. Correctness
// is the job of the unit tests in ../test, so no published vectors are
// checked here.
//
// The code stays within Dart 3.0, the package's lowest supported SDK.

const text = 'A not very secret message';

/// 337 bytes: not a multiple of any block size.
final data = Uint8List.fromList(
  List<int>.generate(337, (i) => (i * 167 + 13) & 0xFF),
);

/// Associated data for the AEADs.
final aad = Uint8List.fromList('header: v1'.codeUnits);

/// 70,000 bytes: more than one chunk of 64 KiB of the chunked stream.
final large = bytes(70000, 5);

/// Deterministic bytes of [length], so a failed run can be repeated.
Uint8List bytes(int length, [int seed = 1]) => Uint8List.fromList(
      List<int>.generate(length, (i) => (i * 31 + seed * 97 + 7) & 0xFF),
    );

/// [input] split into chunks of uneven sizes, as a socket delivers it.
Stream<List<int>> chunked(List<int> input) async* {
  const sizes = [1, 7, 16, 33, 100];
  int pos = 0;
  int i = 0;
  while (pos < input.length) {
    final end = pos + sizes[i++ % sizes.length];
    yield input.sublist(pos, end < input.length ? end : input.length);
    pos = end;
  }
}

/// All chunks of [stream] in one list.
Future<Uint8List> collect(Stream<List<int>> stream) async {
  final out = <int>[];
  await for (final chunk in stream) {
    out.addAll(chunk);
  }
  return Uint8List.fromList(out);
}

final failures = <String>[];
int _checks = 0;

/// Number of checks run so far.
int get checkCount => _checks;

void section(String title) {
  print('');
  print('---------- $title ----------');
}

String _show(Object? value) {
  if (value is List<int>) {
    final hex = toHex(value);
    return hex.length > 40 ? '${hex.substring(0, 40)}… (${value.length})' : hex;
  }
  return '$value';
}

/// Runs [body], prints its result, and records a failure if it throws.
T? run<T>(String label, T Function() body) {
  _checks++;
  try {
    final value = body();
    print('$label => ${_show(value)}');
    return value;
  } catch (e, s) {
    print('$label => THREW $e\n$s');
    failures.add(label);
    return null;
  }
}

/// Async [run].
Future<T?> runAsync<T>(String label, Future<T> Function() body) async {
  _checks++;
  try {
    final value = await body();
    print('$label => ${_show(value)}');
    return value;
  } catch (e, s) {
    print('$label => THREW $e\n$s');
    failures.add(label);
    return null;
  }
}

/// Records a failure unless [actual] equals [expected]. Byte lists are
/// compared by content.
void check(String label, Object? actual, Object? expected) {
  _checks++;
  final ok = (actual is List<int> && expected is List<int>)
      ? toHex(actual) == toHex(expected)
      : actual == expected;
  print('$label => ${_show(actual)}'
      '${ok ? '' : '  [MISMATCH: expected ${_show(expected)}]'}');
  if (!ok) failures.add(label);
}

/// Records a failure unless [body] throws a [T].
void checkThrows<T extends Object>(String label, void Function() body) {
  _checks++;
  try {
    body();
  } on T catch (e) {
    print('$label => throws ${e.runtimeType}');
    return;
  } catch (e) {
    print('$label => threw ${e.runtimeType}  [MISMATCH: expected $T]');
    failures.add(label);
    return;
  }
  print('$label => returned  [MISMATCH: expected $T]');
  failures.add(label);
}

/// Async [checkThrows].
Future<void> checkThrowsAsync<T extends Object>(
  String label,
  Future<void> Function() body,
) async {
  _checks++;
  try {
    await body();
  } on T catch (e) {
    print('$label => throws ${e.runtimeType}');
    return;
  } catch (e) {
    print('$label => threw ${e.runtimeType}  [MISMATCH: expected $T]');
    failures.add(label);
    return;
  }
  print('$label => returned  [MISMATCH: expected $T]');
  failures.add(label);
}
