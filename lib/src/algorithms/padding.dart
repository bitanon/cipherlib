// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

@pragma('vm:never-inline')
Never _outOfRange(int value, int min, int? max, String name) =>
    throw RangeError.range(value, min, max, name);

@pragma('vm:never-inline')
Never _stateError(String message) => throw StateError(message);

/// Padding is a process to extend the input message to match a specific
/// block size to be used in the cryptographic algorithms.
///
/// Reference: https://en.wikipedia.org/wiki/Padding_(cryptography)
///
/// {@category Block ciphers}
abstract class Padding {
  /// The constructor of a subclass: a padding holds no state, so it can be
  /// a constant.
  const Padding();

  /// The name of the algorithm
  String get name;

  /// Does not apply any padding. The message size is always expected to be
  /// equal to the block size.
  static const none = _NonePadding();

  /// Padding with zeros to match the block size.
  ///
  /// ### Example: ###
  /// 5-bytes message to 8-bytes block:
  /// ```
  /// ... | FA 3D E6 61 1C |
  /// ... | FA 3D E6 61 1C 00 00 00 |
  ///                      ** -- -- |
  /// ```
  static const zero = _ZeroPadding();

  /// This padding has `0x80` as the first byte followed by a sequence of zeros.
  /// It was originally defined as a communication standard for smart cards
  /// containing a file system in [ISO/IEC 7816-4:2005][iso].
  ///
  /// ### Example: ###
  /// 5-bytes message to 8-bytes block:
  /// ```
  /// ... | FA 3D E6 61 1C |
  /// ... | FA 3D E6 61 1C 80 00 00 |
  ///                      ** -- -- |
  /// ```
  ///
  /// [iso]: https://www.iso.org/standard/36134.html
  static const byte = _BytePadding();

  /// This ANSI X9.23 standard padding consists of a sequence of zeros with the
  /// last byte set to the number of padding bytes added, including itself. If
  /// the input size is already a multiple of the block size, an extra block of
  /// padding is added.
  ///
  /// _Limitation: Maximum block size must be less than 256 bytes_
  ///
  /// ### Example: ###
  /// 4-bytes message to 8-bytes block:
  /// ```
  /// ... | FA 3D E6 61 |
  /// ... | FA 3D E6 61 00 00 00 04 |
  ///                   -- -- -- ** |
  /// ```
  static const ansi = _ANSIPadding();

  /// Padding is in whole bytes. The value of each added byte is the number of
  /// bytes that are added. If the input size is already a multiple of the block
  /// size, an extra block of padding is added.
  ///
  /// It is described in [RFC-5652][rfc] a.k.a. Cryptographic Message Syntax (CMS)
  ///
  /// _Limitation: Maximum block size must be less than 256 bytes_
  ///
  /// ### Example: ###
  /// 4-bytes message to 8-bytes block:
  /// ```
  /// ... | FA 3D E6 61 |
  /// ... | FA 3D E6 61 04 04 04 04 |
  ///                   ** -- -- -- |
  /// ```
  ///
  /// [rfc]: https://datatracker.ietf.org/doc/html/rfc5652#section-6.3
  static const pkcs7 = _PKCS7Padding();

  /// Same as [pkcs7] padding scheme, except it is only defined for exactly
  /// 64-bit block. Primarily used with DES and other algorithms with an
  /// 8-byte block size.
  ///
  /// _Limitation: Maximum block size must be exactly 8 bytes_
  ///
  /// ### Example: ###
  /// 4-bytes message to 8-bytes block:
  /// ```
  /// ... | FA 3D E6 61 |
  /// ... | FA 3D E6 61 04 04 04 04 |
  ///                   ** -- -- -- |
  /// ```
  static const pkcs5 = _PKCS5Padding();

  /// Apply the scheme to the input [block]. The padding is applied starting
  /// from the [pos] to the end of the [block].
  ///
  /// Throws [RangeError] if [size] is outside the block, and [StateError] if
  /// block has no space left for padding, or fails matching some constraints
  /// of specific schemes.
  ///
  /// Returns true if the padding was applied, false otherwise.
  bool pad(Uint8List block, int pos, [int? size]);

  /// Returns the padding length from the [block] according to the scheme.
  ///
  /// Throws [RangeError] if [size] is outside the block, and [StateError] on
  /// malformatted block.
  int getPadLength(Uint8List block, [int? size]);

  /// Returns the padding length of `block[start..size)`. The schemes of this
  /// library read it in place; any other scheme gets a view, and a length
  /// beyond that view throws.
  @pragma('vm:prefer-inline')
  int _padLength(Uint8List block, int start, int size) {
    int n = start == 0
        ? getPadLength(block, size)
        : getPadLength(Uint8List.sublistView(block, start, size));
    if (n < 0 || n > size - start) {
      _stateError('Invalid padding');
    }
    return n;
  }

  /// Returns the original message after removing padding from the [block]
  /// using the scheme.
  ///
  /// With a [blockSize], [block] may hold a whole message: the pad is read
  /// from its last [blockSize] bytes before [size] only, so it is at most
  /// [blockSize] bytes long. Read from the whole message, a PKCS#7 or ANSI
  /// pad could claim up to 255 bytes and a byte pad could start anywhere,
  /// which accepts more forged messages and tells a padding oracle more.
  /// [Padding.none] reads no pad and ignores [blockSize].
  ///
  /// Throws [RangeError] if [size] is outside the block or [blockSize] is
  /// less than 1, and [StateError] on malformatted block.
  @pragma('vm:prefer-inline')
  Uint8List unpad(Uint8List block, [int? size, int? blockSize]) {
    int start = 0;
    size ??= block.length;
    if (size < 0 || size > block.length) {
      _outOfRange(size, 0, block.length, 'size');
    }
    if (blockSize != null) {
      if (blockSize < 1) {
        _outOfRange(blockSize, 1, null, 'blockSize');
      }
      if (size > blockSize) {
        start = size - blockSize;
      }
    }
    return block.sublist(0, size - _padLength(block, start, size));
  }
}

class _NonePadding extends Padding {
  @override
  final String name = "NoPadding";

  const _NonePadding();

  @override
  @pragma('vm:prefer-inline')
  bool pad(Uint8List block, int pos, [int? size]) => false;

  @override
  @pragma('vm:prefer-inline')
  int getPadLength(Uint8List block, [int? size]) => 0;

  @override
  @pragma('vm:prefer-inline')
  Uint8List unpad(Uint8List block, [int? size, int? blockSize]) {
    if (size == null || size == block.length) {
      return block;
    }
    if (size < 0 || size > block.length) {
      _outOfRange(size, 0, block.length, 'size');
    }
    return block.sublist(0, size);
  }
}

/// A scheme of this library. Each one reads the pad in place in `_readPad`,
/// so [unpad] with a block size makes no view. `_readPad` has no default: a
/// scheme without one does not compile, where inheriting the view fallback
/// of `_padLength` would call [getPadLength] back forever.
abstract class _BuiltInPadding extends Padding {
  const _BuiltInPadding();

  @override
  @pragma('vm:prefer-inline')
  int getPadLength(Uint8List block, [int? size]) {
    size ??= block.length;
    if (size < 0 || size > block.length) {
      _outOfRange(size, 0, block.length, 'size');
    }
    return _readPad(block, 0, size);
  }

  @override
  @pragma('vm:prefer-inline')
  int _padLength(Uint8List block, int start, int size) =>
      _readPad(block, start, size);

  /// Returns the padding length of `block[start..size)`, read in place.
  int _readPad(Uint8List block, int start, int size);
}

class _ZeroPadding extends _BuiltInPadding {
  @override
  final String name = "Zero";

  const _ZeroPadding();

  @override
  @pragma('vm:prefer-inline')
  bool pad(Uint8List block, int pos, [int? size]) {
    size ??= block.length;
    if (size < 0 || size > block.length) {
      _outOfRange(size, 0, block.length, 'size');
    }
    if (pos < 0 || pos >= size) {
      _stateError('No space for padding');
    }
    for (int i = pos; i < size; i++) {
      block[i] = 0;
    }
    return true;
  }

  @override
  @pragma('vm:prefer-inline')
  int _readPad(Uint8List block, int start, int size) {
    int p = size - 1;
    while (p >= start && block[p] == 0) {
      p--;
    }
    return size - 1 - p;
  }
}

class _BytePadding extends _BuiltInPadding {
  @override
  final String name = "Byte";

  const _BytePadding();

  @override
  @pragma('vm:prefer-inline')
  bool pad(Uint8List block, int pos, [int? size]) {
    size ??= block.length;
    if (size < 0 || size > block.length) {
      _outOfRange(size, 0, block.length, 'size');
    }
    if (pos < 0 || pos >= size) {
      _stateError('No space for padding');
    }
    block[pos] = 0x80;
    for (int i = pos + 1; i < size; i++) {
      block[i] = 0;
    }
    return true;
  }

  @override
  @pragma('vm:prefer-inline')
  int _readPad(Uint8List block, int start, int size) {
    for (int p = size - 1; p >= start; p--) {
      int b = block[p];
      if (b == 0x80) {
        return size - p;
      }
      if (b != 0) {
        _stateError('Invalid padding');
      }
    }
    _stateError('Invalid padding');
  }
}

class _ANSIPadding extends _BuiltInPadding {
  @override
  final String name = "ANSI";

  const _ANSIPadding();

  @override
  @pragma('vm:prefer-inline')
  bool pad(Uint8List block, int pos, [int? size]) {
    size ??= block.length;
    if (size < 0 || size > block.length) {
      _outOfRange(size, 0, block.length, 'size');
    }
    if (pos < 0 || pos >= size) {
      _stateError('No space for padding');
    }
    int n = size - pos;
    if (n > 255) {
      _stateError('Padding size must not exceed 255 bytes');
    }
    for (int i = pos; i < size - 1; i++) {
      block[i] = 0;
    }
    block[size - 1] = n;
    return true;
  }

  @override
  @pragma('vm:prefer-inline')
  int _readPad(Uint8List block, int start, int size) {
    if (size == start) {
      _stateError('Invalid padding');
    }
    int n = block[size - 1];
    if (n == 0 || size - start < n) {
      _stateError('Invalid padding');
    }
    int end = size - 1;
    for (int p = size - n; p < end; p++) {
      if (block[p] != 0) {
        _stateError('Invalid padding');
      }
    }
    return n;
  }
}

class _PKCS7Padding extends _BuiltInPadding {
  @override
  String get name => "PKCS7";

  const _PKCS7Padding();

  @override
  @pragma('vm:prefer-inline')
  bool pad(Uint8List block, int pos, [int? size]) {
    size ??= block.length;
    if (size < 0 || size > block.length) {
      _outOfRange(size, 0, block.length, 'size');
    }
    if (pos < 0 || pos >= size) {
      _stateError('No space for padding');
    }
    int n = size - pos;
    if (n > 255) {
      _stateError('Padding size must not exceed 255 bytes');
    }
    for (int i = pos; i < size; i++) {
      block[i] = n;
    }
    return true;
  }

  @override
  @pragma('vm:prefer-inline')
  int _readPad(Uint8List block, int start, int size) {
    if (size == start) {
      _stateError('Invalid padding');
    }
    int n = block[size - 1];
    if (n == 0 || size - start < n) {
      _stateError('Invalid padding');
    }
    for (int p = size - n; p < size; p++) {
      if (block[p] != n) {
        _stateError('Invalid padding');
      }
    }
    return n;
  }
}

class _PKCS5Padding extends _PKCS7Padding {
  @override
  final String name = "PKCS5";

  const _PKCS5Padding();

  @override
  @pragma('vm:prefer-inline')
  bool pad(Uint8List block, int pos, [int? size]) {
    size ??= block.length;
    if (size < 0 || size > block.length) {
      _outOfRange(size, 0, block.length, 'size');
    }
    if (pos < 0 || pos >= size) {
      _stateError('No space for padding');
    }
    if (size != 8) {
      _stateError('Block must be exactly 64-bit');
    }
    int n = size - pos;
    for (int i = pos; i < size; i++) {
      block[i] = n;
    }
    return true;
  }
}
