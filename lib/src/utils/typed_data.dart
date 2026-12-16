// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

/// Returns a new [Uint8List] holding the low 8 bits of each element of
/// [data], like `Uint8List.fromList`, and accepting any [Iterable].
///
/// The result always has its own buffer, starting at offset 0, so changing
/// it never changes [data], and a word view of its whole `buffer` reads
/// exactly its bytes.
///
/// About 1.7-1.8x faster than `Uint8List.fromList` for a plain `List<int>`,
/// and at least as fast for a typed list.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
Uint8List toUint8List(Iterable<int> data) {
  if (data is TypedData) {
    final td = data as TypedData;
    if (td.elementSizeInBytes == 1) {
      final n = data.length;
      return Uint8List(n)..setRange(0, n, data);
    }
  }
  if (data is! List<int>) {
    data = List<int>.of(data);
  }
  final n = data.length;
  final out = Uint8List(n);
  for (int i = 0; i < n; ++i) {
    out[i] = data[i];
  }
  return out;
}

/// Copies `source[start..end)` into [target] from index [at], each element
/// as its low 8 bits.
@pragma('vm:prefer-inline')
@pragma('dart2js:tryInline')
void copyBytes(Uint8List target, int at, List<int> source, int start, int end) {
  if (source is Uint8List) {
    target.setRange(at, at + end - start, source, start);
  } else {
    for (int i = start; i < end; ++i, ++at) {
      target[at] = source[i];
    }
  }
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
    lengthError(name, key.length, allowedSizes);
  }
  return toUint8List(key);
}

/// Throws the [ArgumentError] of [validateLength] for a list [name] of
/// [length] elements, which is not one of the [allowedSizes].
@pragma('vm:never-inline')
Never lengthError(String name, int length, Set<int> allowedSizes) {
  final sizes = allowedSizes.toList();
  sizes.sort((a, b) => a - b);
  final text = sizes.length == 1
      ? '${sizes[0]} bytes'
      : 'one of [${sizes.join(', ')}] bytes';
  throw ArgumentError.value(length, name, 'length must be $text');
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

/// Returns bits 32 to 63 of [value]; its low 32 bits are
/// `value & 0xFFFFFFFF`.
///
/// It divides instead of shifting: on the web a bit operator keeps only the
/// low 32 bits, so `value >>> 32` loses them. Exact for every [value] the
/// platform can hold: any 64-bit `int` on the VM, up to 2^53 on the web.
@pragma('vm:prefer-inline')
@pragma('dart2js:tryInline')
int high32(int value) => (value - (value & 0xFFFFFFFF)) ~/ 0x100000000;
