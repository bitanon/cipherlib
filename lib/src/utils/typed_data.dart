// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

/// Converts a [data] to a [Uint8List].
///
/// This function is optimized for performance and should be used when converting
/// data to a [Uint8List] in hot paths.
///
/// This function will return the original input [data] as is, if it is already
/// a [TypedData] buffer and the view offset is 0 without any slicing.
/// Otherwise, a cloned instance will be returned.
@pragma('vm:prefer-inline')
@pragma('dart2js:tryInline')
Uint8List toUint8List<T extends Iterable<int>>(T data) {
  if (data is Uint8List) {
    if (data.offsetInBytes == 0 && data.length == data.buffer.lengthInBytes) {
      return data;
    }
    return data.sublist(0);
  } else if (data is TypedData) {
    final td = data as TypedData;
    if (td.offsetInBytes == 0 && td.lengthInBytes == td.buffer.lengthInBytes) {
      return Uint8List.view(td.buffer);
    }
    return Uint8List.view(
      td.buffer,
      td.offsetInBytes,
      td.lengthInBytes,
    ).sublist(0);
  }
  final list = data is List<int> ? data : data.toList(growable: false);
  final n = list.length;
  final out = Uint8List(n);
  for (int i = 0; i < n; ++i) {
    out[i] = list[i];
  }
  return out;
}

/// Validates the length of the [key] and throws an [ArgumentError] if it is not
/// in the [allowedSizes].
///
/// Parameters:
/// - [name] : The name of the key.
/// - [key] : The key to validate.
/// - [allowedSizes] : The allowed sizes of the key.
///
/// Returns: The [Uint8List] of the [key].
/// Throws: [ArgumentError] if the length of the [key] is not in the [allowedSizes].
///
/// Example:
/// ```dart
/// validateLength('key', [1, 2, 3], {3});
/// ```
@pragma('vm:prefer-inline')
@pragma('dart2js:tryInline')
Uint8List validateLength(String name, List<int> key, Set<int> allowedSizes) {
  if (!allowedSizes.contains(key.length)) {
    final sizes = allowedSizes.toList();
    sizes.sort((a, b) => a - b);
    final text = sizes.length == 1
        ? '${sizes[0]} bytes'
        : 'one of [${sizes.join(', ')}] bytes';
    throw ArgumentError.value(key, name, 'length must be $text');
  }
  return toUint8List(key);
}

/// Returns the whole 32-bit little-endian words of [data], reading each
/// element as its low byte; the last `length % 4` bytes are left out.
///
/// A [Uint8List] whose offset is a multiple of 4 is viewed in place; any
/// other list is copied once.
@pragma('vm:prefer-inline')
@pragma('dart2js:tryInline')
Uint32List toUint32Words(List<int> data) {
  final n = data.length & ~3;
  if (data is Uint8List) {
    if ((data.offsetInBytes & 3) == 0) {
      return Uint32List.view(data.buffer, data.offsetInBytes, n >>> 2);
    }
    return Uint32List.view((Uint8List(n)..setRange(0, n, data)).buffer);
  }
  final copy = Uint8List(n);
  for (int i = 0; i < n; ++i) {
    copy[i] = data[i];
  }
  return Uint32List.view(copy.buffer);
}
