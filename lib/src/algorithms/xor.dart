// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../xor.dart';

/// XOR (exclusive or) cipher is a simple and lightweight method of encrypting
/// data. It is often used for basic data obfuscation.
///
/// Each message byte is XORed with the key, repeated as often as the message
/// needs, so [encrypt] and [decrypt] are the same operation.
///
/// ```dart
/// final cipher = XOR(key);
/// final masked = cipher.encrypt(message);
/// final unmasked = cipher.decrypt(masked);
/// cipher.dispose();
/// ```
///
/// **WARNING**: This cipher is not intended to be used for security purposes.
///
/// This implementation is based on [XOR cipher][wiki] from Wikipedia.
///
/// [wiki]: https://en.wikipedia.org/wiki/XOR_cipher
///
/// {@category Stream ciphers}
final class XOR {
  /// The key repeated to a whole number of 32-bit words, then one byte that
  /// [dispose] sets to 1.
  final Uint8List _pad;

  const XOR._(this._pad);

  /// Creates a [XOR] cipher with a copy of [key], each element taken as its
  /// low 8 bits.
  ///
  /// Throws [ArgumentError] if [key] is empty.
  factory XOR(List<int> key) {
    final n = key.length;
    if (n == 0) {
      throw ArgumentError.value(n, 'key', 'must not be empty');
    }

    // The key repeated to lcm(n, 4) bytes, a whole number of words
    final w = (n & 3) == 0 ? n : n << (1 + (n & 1));
    final pad = Uint8List(w + 1);
    if (key is Uint8List) {
      pad.setRange(0, n, key);
    } else {
      for (int i = 0; i < n; ++i) {
        pad[i] = key[i];
      }
    }
    for (int i = n; i < w; i += n) {
      pad.setRange(i, i + n, pad);
    }
    return XOR._(pad);
  }

  /// The name of the algorithm.
  String get name => 'XOR';

  /// Returns the [message] XORed with the key.
  ///
  /// Throws [StateError] after [dispose].
  @pragma('vm:prefer-inline')
  Uint8List encrypt(List<int> message) => _convert(message, 0);

  /// Returns the [cipherText] XORed with the key: the message it came from.
  ///
  /// Throws [StateError] after [dispose].
  @pragma('vm:prefer-inline')
  Uint8List decrypt(List<int> cipherText) => _convert(cipherText, 0);

  /// Returns a converter that does what [encrypt] does. In a stream, the
  /// key carries on from one chunk to the next, and each input chunk gives
  /// one output chunk.
  ///
  /// The converter can be used again: each message starts at the beginning
  /// of the key.
  ///
  /// Throws [StateError] after [dispose], and so does a stream that is
  /// still running when [dispose] is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor() {
    if (_pad[_pad.length - 1] != 0) disposedError();
    return _XORConverter(this);
  }

  /// Returns a converter that does what [decrypt] does, in the same way as
  /// [encryptor].
  Converter<List<int>, List<int>> decryptor() => encryptor();

  /// Zeroes this cipher's copy of the key. Every later call throws a
  /// [StateError].
  void dispose() {
    wipe(_pad);
    _pad[_pad.length - 1] = 1;
  }

  /// Returns [message] XORed with the repeated key, starting at byte [k] of
  /// the key pattern.
  @pragma('vm:unsafe:no-bounds-checks')
  Uint8List _convert(List<int> message, int k) {
    int i, j;
    final pad = _pad;
    final p = pad.length - 1;
    if (pad[p] != 0) disposedError();
    final n = message.length;
    checkWebLength(n);
    final output = Uint8List(n);

    // Copy the message
    if (message is Uint8List) {
      output.setRange(0, n, message);
    } else {
      for (i = 0; i < n; ++i) {
        output[i] = message[i];
      }
    }

    // XOR the key into 32-bit list view, when the key position is a whole
    // word: always for a message given whole, and in a stream as long as
    // every chunk is a whole number of words
    i = 0;
    if ((k & 3) == 0 && n >= p) {
      final output32 = Uint32List.view(output.buffer, 0, n >>> 2);
      final pad32 = Uint32List.view(pad.buffer, 0, p >>> 2);
      final w = pad32.length;
      for (j = k >>> 2; i < output32.length; ++i, ++j) {
        if (j == w) {
          j = 0;
        }
        output32[i] ^= pad32[j];
      }
      i <<= 2;
      k = j << 2;
    }

    // XOR the remaining into 8-bit list view
    for (; i < n; ++i, ++k) {
      if (k == p) {
        k = 0;
      }
      output[i] ^= pad[k];
    }

    return output;
  }
}

/// [XOR.encryptor] and [XOR.decryptor].
final class _XORConverter extends Converter<List<int>, List<int>> {
  const _XORConverter(this._cipher);

  final XOR _cipher;

  @override
  Uint8List convert(List<int> input) => _cipher._convert(input, 0);

  @override
  Sink<List<int>> startChunkedConversion(Sink<List<int>> sink) =>
      _XORSink(_cipher, sink);
}

/// One message run through [_XORConverter] in chunks.
final class _XORSink extends CipherSink {
  _XORSink(this._cipher, super.output);

  final XOR _cipher;

  /// The position in the key pattern where the next chunk starts.
  int _k = 0;

  @override
  Uint8List $process(List<int> chunk) {
    final out = _cipher._convert(chunk, _k);
    _k = (_k + chunk.length) % (_cipher._pad.length - 1);
    return out;
  }
}
