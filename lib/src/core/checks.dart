// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The checks every cipher shares: the length of a list, and a disposed key.

import 'dart:typed_data' show Uint8List;

import 'package:hashlib/codecs.dart' show toUint8List;

/// Throws the [StateError] of a keyed object used after its `dispose()`.
@pragma('vm:never-inline')
Never disposedError() => throw StateError('The cipher is disposed');

/// Returns a copy of [data], each element as its low 8 bits, after checking
/// that its length is one of the [allowedSizes].
///
/// Throws the [ArgumentError] of [lengthError], naming [name], if it is not.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
Uint8List validateLength(String name, List<int> data, Set<int> allowedSizes) {
  if (!allowedSizes.contains(data.length)) {
    lengthError(name, data.length, allowedSizes);
  }
  return toUint8List(data);
}

/// Throws an [ArgumentError] for a list [name] of [length] elements, which
/// is not one of the [allowedSizes], such as
/// `Invalid argument (key): length must be one of [16, 24, 32] bytes: 20`.
@pragma('vm:never-inline')
Never lengthError(String name, int length, Set<int> allowedSizes) {
  final sizes = allowedSizes.toList();
  sizes.sort((a, b) => a - b);
  final text = sizes.length == 1
      ? '${sizes[0]} bytes'
      : 'one of [${sizes.join(', ')}] bytes';
  throw ArgumentError.value(length, name, 'length must be $text');
}
