// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import '../core/cipher.dart';
import '../utils/typed_data.dart';

/// XOR (exclusive or) cipher is a simple and lightweight method of encrypting
/// data. It is often used for basic data obfuscation.
///
/// **WARNING**: This cipher is not intended to be used for security purposes.
///
/// This implementation is based on [XOR cipher][wiki] from Wikipedia.
///
/// [wiki]: https://en.wikipedia.org/wiki/XOR_cipher
final class XOR extends StreamCipher {
  @override
  final String name = "XOR";

  /// Key for the cipher
  final Uint8List key;

  /// The key repeated to a whole number of 32-bit words
  final Uint8List _pad;

  const XOR._(this.key, this._pad);

  /// Creates a [XOR] with `List<int>` [key], transforming every elements to
  /// unsigned 8-bit numbers.
  factory XOR(List<int> key) {
    if (key.isEmpty) {
      throw ArgumentError.value(key.length, 'key', 'must not be empty');
    }

    // The key repeated to a whole number of 32-bit words
    final key8 = toUint8List(key);
    final n = key8.length;
    if ((n & 3) == 0) {
      return XOR._(key8, key8); // already whole words
    }

    // lcm([len], 4)
    final w = n << (1 + (n & 1));
    final pad = Uint8List(w);
    for (int i = 0; i < w; i += n) {
      pad.setRange(i, i + n, key8);
    }
    return XOR._(key8, pad);
  }

  @override
  Uint8List convert(List<int> message, [int kPos = 0]) {
    int i, j;
    final kLen = _pad.length;
    final mLen = message.length;
    final output = Uint8List(mLen);

    // Copy the message
    if (message is Uint8List) {
      output.setRange(0, mLen, message);
    } else {
      for (i = 0; i < mLen; ++i) {
        output[i] = message[i];
      }
    }

    // XOR the key into 32-bit list view
    i = 0;
    j = kPos;
    if (mLen >= kLen) {
      final output32 = Uint32List.view(output.buffer, 0, mLen >>> 2);
      final pad32 = Uint32List.view(_pad.buffer);
      final n = pad32.length;
      for (; i < output32.length; ++i, ++j) {
        if (j == n) {
          j = 0;
        }
        output32[i] ^= pad32[j];
      }
      i <<= 2;
      j <<= 2;
    }

    // XOR the remaining into 8-bit list view
    for (; i < mLen; ++i, ++j) {
      if (j == kLen) {
        j = 0;
      }
      output[i] ^= _pad[j];
    }

    return output;
  }

  @override
  Stream<Uint8List> bind(Stream<List<int>> stream) async* {
    int i, k = 0;
    final kLen = key.length;
    await for (final chunk in stream) {
      final mLen = chunk.length;
      final result = Uint8List(mLen);
      for (i = 0; i < mLen; ++i, ++k) {
        if (k == kLen) {
          k = 0;
        }
        result[i] = chunk[i] ^ key[k];
      }
      yield result;
    }
  }
}
