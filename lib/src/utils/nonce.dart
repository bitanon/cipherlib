// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart'
    show ByteCollector, fromHex, fromNumber, writeUint64;
import 'package:hashlib/random.dart' show randomBytes;

import '../core/checks.dart' show validateLength;

@pragma('vm:prefer-inline')
Uint8List _copyBytes(int size, List<int> data) {
  final result = Uint8List(size);
  if (data.length < size) {
    size = data.length;
  }
  for (int i = 0; i < size; i++) {
    result[i] = data[i];
  }
  return result;
}

@pragma('vm:prefer-inline')
Uint8List _reverseBytes(List<int> data) {
  int size = data.length;
  final result = Uint8List(size);
  for (int i = 0; i < size; i++) {
    result[i] = data[size - i - 1];
  }
  return result;
}

abstract class _NonceBase extends ByteCollector {
  const _NonceBase();

  /// Gets a nonce with reverse order of the underlying bytes
  _NonceBase reverse();
}

/// Random initialization vector builder.
///
/// {@category Stream ciphers}
final class Nonce extends _NonceBase {
  const Nonce._(this.bytes);

  /// Create a nonce with zeros
  factory Nonce.zero(int size) => Nonce._(Uint8List(size));

  /// Create a random salt value
  factory Nonce.random(int size) => Nonce._(randomBytes(size));

  /// Create a nonce from a list of bytes
  factory Nonce.bytes(List<int> data, [int? size]) =>
      Nonce._(_copyBytes(size ?? data.length, data));

  /// Create a nonce from a list of bytes
  factory Nonce(List<int> data, [int? size]) => Nonce.bytes(data, size);

  /// Create a nonce from a Base-16 encoded string
  factory Nonce.hex(String data, [int? size]) =>
      Nonce.bytes(fromHex(data), size);

  @override
  final Uint8List bytes;

  /// Get the size of this nonce in bits
  @pragma('vm:prefer-inline')
  int get lengthInBits => bytes.length << 3;

  @override
  @pragma('vm:prefer-inline')
  Nonce reverse() => Nonce._(_reverseBytes(bytes));

  /// Adds [padLength] bytes at the start filled with zeros.
  @pragma('vm:prefer-inline')
  Nonce padLeft(int padLength) {
    return Nonce._(copyInto(Uint8List(length + padLength), padLength));
  }

  /// Adds [padLength] bytes at the end filled with zeros.
  @pragma('vm:prefer-inline')
  Nonce padRight(int padLength) {
    return Nonce._(copyInto(Uint8List(length + padLength)));
  }

  /// Adds [padLength] bytes at the start and end filled with zeros.
  @pragma('vm:prefer-inline')
  Nonce pad(int padLength) {
    return Nonce._(copyInto(Uint8List(length + (padLength << 1)), padLength));
  }

  /// Copies the bytes of this nonce into the [buffer] starting at the [offset].
  ///
  /// Parameters:
  /// - [buffer] : The buffer to copy the bytes into.
  /// - [offset] : The offset at which to start copying the bytes. (Default: 0)
  /// - [length] : The length of the bytes to copy. (Default: entire nonce)
  ///
  /// Returns: The [buffer] with the bytes copied into it.
  /// Throws: [RangeError] if the [offset] is negative or the [length]
  /// is greater than the length of the [buffer] minus the [offset].
  @pragma('vm:prefer-inline')
  Uint8List copyInto(Uint8List buffer, [int offset = 0, int? length]) {
    length ??= bytes.length;
    for (int i = 0; i < length; i++) {
      buffer[offset + i] = bytes[i];
    }
    return buffer;
  }
}

/// The 64-bit initialization vector builder.
///
/// {@category Stream ciphers}
final class Nonce64 extends Nonce {
  const Nonce64._(super.bytes) : super._();

  /// Create a 64-bit nonce with zeros
  factory Nonce64.zero() => Nonce64._(Uint8List(8));

  /// Create a random 64-bit nonce
  factory Nonce64.random() => Nonce64._(randomBytes(8));

  /// Create a 64-bit nonce from a copy of the 8 bytes in [data].
  ///
  /// Throws an [ArgumentError] if [data] is not 8 bytes long.
  factory Nonce64.bytes(List<int> data) =>
      Nonce64._(validateLength('data', data, const {8}));

  /// Create a 64-bit nonce from a copy of the 8 bytes in [data].
  ///
  /// Throws an [ArgumentError] if [data] is not 8 bytes long.
  factory Nonce64(List<int> data) => Nonce64.bytes(data);

  /// Create a 64-bit nonce from 16 Base-16 digits.
  ///
  /// Throws an [ArgumentError] if [data] does not hold 8 bytes.
  factory Nonce64.hex(String data) => Nonce64.bytes(fromHex(data));

  /// Create 64-bit nonce from a 64-bit integer in little-endian order
  ///
  /// To get it in big-endian order use the [reverse] method.
  factory Nonce64.int64(int value) => Nonce64._(fromNumber(value, 8));

  /// Create 64-bit nonce from two 32-bit integers in little-endian order.
  ///
  /// Parameters:
  /// - [low] is the least-significant 32-bit bytes
  /// - [high] is the most-significant 32-bit bytes
  ///
  /// Example:
  /// ```
  /// 64-bit number: 0x0102030405060708
  ///   32-bit high: 0x01020304
  ///   32-bit  low: 0x05060708
  /// ```
  ///
  /// To get it in big-endian order use the [reverse] method.
  factory Nonce64.int32(int low, [int high = 0]) => Nonce64._(
        Uint8List.fromList([
          low,
          low >>> 8,
          low >>> 16,
          low >>> 24,
          high,
          high >>> 8,
          high >>> 16,
          high >>> 24,
        ]),
      );

  @override
  Nonce64 reverse() => Nonce64._(_reverseBytes(bytes));
}

/// The 128-bit initialization vector builder.
///
/// {@category Stream ciphers}
final class Nonce128 extends Nonce {
  const Nonce128._(super.bytes) : super._();

  /// Create a 128-bit nonce with zeros
  factory Nonce128.zero() => Nonce128._(Uint8List(16));

  /// Create a random 128-bit nonce
  factory Nonce128.random() => Nonce128._(randomBytes(16));

  /// Create a 128-bit nonce from a copy of the 16 bytes in [data].
  ///
  /// Throws an [ArgumentError] if [data] is not 16 bytes long.
  factory Nonce128.bytes(List<int> data) =>
      Nonce128._(validateLength('data', data, const {16}));

  /// Create a 128-bit nonce from a copy of the 16 bytes in [data].
  ///
  /// Throws an [ArgumentError] if [data] is not 16 bytes long.
  factory Nonce128(List<int> data) => Nonce128.bytes(data);

  /// Create a 128-bit nonce from 32 Base-16 digits.
  ///
  /// Throws an [ArgumentError] if [data] does not hold 16 bytes.
  factory Nonce128.hex(String data) => Nonce128.bytes(fromHex(data));

  /// Create 128-bit nonce from two 64-bit integers in little-endian order.
  ///
  /// Parameters:
  /// - [low] is the least-significant 64-bit bytes
  /// - [high] is the most-significant 64-bit bytes
  ///
  /// Example:
  /// ```
  /// 128-bit number: 0x0102030405060708090A0B0C0D0E0F10
  ///    64-bit high: 0x0102030405060708
  ///    64-bit  low: 0x090A0B0C0D0E0F10
  /// ```
  ///
  /// To get it in big-endian order use the [reverse] method.
  factory Nonce128.int64(int low, [int high = 0]) {
    final bytes = Uint8List(16);
    writeUint64(bytes, 0, low);
    writeUint64(bytes, 8, high);
    return Nonce128._(bytes);
  }

  /// Create 128-bit nonce from four 32-bit integers in little-endian order.
  ///
  ///
  /// Parameters:
  /// - [ll] is the least-significant 32-bit bytes
  /// - [lh] is the second least-significant 32-bit bytes
  /// - [hl] is the second most-significant 32-bit bytes
  /// - [hh] is the most-significant 32-bit bytes
  ///
  /// Example:
  /// ```
  /// 128-bit number: 0x0102030405060708090A0B0C0D0E0F10
  ///    64-bit high: 0x0102030405060708
  ///      32-bit hh: 0x01020304
  ///      32-bit hl: 0x05060708
  ///    64-bit  low: 0x090A0B0C0D0E0F10
  ///      32-bit lh: 0x090A0B0C
  ///      32-bit ll: 0x0D0E0F10
  /// ```
  ///
  /// To get it in big-endian order use the [reverse] method.
  factory Nonce128.int32(
    int ll, [
    int lh = 0,
    int hl = 0,
    int hh = 0,
  ]) =>
      Nonce128._(
        Uint8List.fromList([
          ll,
          ll >>> 8,
          ll >>> 16,
          ll >>> 24,
          lh,
          lh >>> 8,
          lh >>> 16,
          lh >>> 24,
          hl,
          hl >>> 8,
          hl >>> 16,
          hl >>> 24,
          hh,
          hh >>> 8,
          hh >>> 16,
          hh >>> 24,
        ]),
      );

  @override
  Nonce128 reverse() => Nonce128._(_reverseBytes(bytes));
}
