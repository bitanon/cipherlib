// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The checks every cipher shares: the length of a list, and a disposed key.

import 'dart:typed_data' show Uint8List;

import 'package:hashlib/codecs.dart' show toUint8List;

import '../utils/wipe.dart' show wipe;

/// Whether this runs as JavaScript, where an `int` is a double: the VM and
/// dart2wasm compile the checks on it away.
const bool _isJS = identical(1, 1.0);

/// The most bytes one call or chunk takes on JavaScript: 2^32 - 2^21.
///
/// There, a list position past 2^32 - 1 fails, and a bitwise operator on a
/// length keeps only its low 32 bits. This leaves room for what a call adds
/// to its input, such as a nonce, the tags of a sealed stream, a salt or a
/// pad, so that no list it reads or makes reaches 2^32 bytes.
const int _webMaxLength = 0xFFE00000;

/// Whether a message or chunk of [n] bytes is longer than one call takes on
/// JavaScript: always `false` elsewhere, where it compiles to a constant.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
bool isWebTooLong(int n) {
  if (_isJS) {
    // coverage:ignore-start
    return n > _webMaxLength;
    // coverage:ignore-end
  }
  return false;
}

/// Throws an [ArgumentError], naming [name], on JavaScript if a message or
/// chunk of [n] bytes is longer than one call takes there. Compiled away
/// elsewhere.
///
/// It comes before any element of the list is read, and before a cipher's
/// own length limit: on the web, a longer list fails here first.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
void checkWebLength(int n, [String name = 'message']) {
  if (isWebTooLong(n)) {
    // coverage:ignore-start
    _webTooLong(n, name);
    // coverage:ignore-end
  }
}

// Reached only on JavaScript, which the coverage run does not use
// coverage:ignore-start
@pragma('vm:never-inline')
Never _webTooLong(int n, String name) => throw ArgumentError.value(
      n,
      name,
      'longer than $_webMaxLength bytes, the most a call or chunk takes on '
      'the web',
    );
// coverage:ignore-end

/// Throws the [StateError] of a keyed object used after its `dispose()`.
@pragma('vm:never-inline')
Never disposedError() => throw StateError('The cipher is disposed');

/// Returns a copy of [data], each element as its low 8 bits, after checking
/// that it is [size] elements long. The size is an `int`, not a set: a set
/// literal is built on every call, and even a `const` one costs more to
/// search than a comparison.
///
/// The copy is checked too, as the copy reads the length again: a list whose
/// length changes between reads would give a copy of another size, and code
/// without bounds checks reads the copy as [size] bytes. Such a copy is
/// zeroed before the throw.
///
/// Throws the [ArgumentError] of [lengthError], naming [name], if either is
/// not.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
Uint8List validateLength(String name, List<int> data, int size) {
  if (data.length != size) {
    lengthError(name, data.length, {size});
  }
  final copy = toUint8List(data);
  if (copy.length != size) {
    wipe(copy);
    lengthError(name, copy.length, {size});
  }
  return copy;
}

/// Throws an [ArgumentError] for a list [name] of [length] elements, which
/// is not one of the [allowedSizes], listed in the order given, such as
/// `Invalid argument (key): length must be one of [16, 24, 32] bytes: 20`.
@pragma('vm:never-inline')
Never lengthError(String name, int length, Set<int> allowedSizes) {
  final text = allowedSizes.length == 1
      ? '${allowedSizes.first} bytes'
      : 'one of [${allowedSizes.join(', ')}] bytes';
  throw ArgumentError.value(length, name, 'length must be $text');
}
