// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of 'salsa20.dart';

/// XSalsa20 is [Salsa20] with a 24-byte nonce, long enough to pick at
/// random for every message. It derives a key for each nonce with HSalsa20,
/// then runs Salsa20 under it.
///
/// ```dart
/// final xsalsa = XSalsa20(key);
/// final nonce = randomBytes(24);
/// final cipherText = xsalsa.encrypt(message, nonce: nonce);
/// final plainText = xsalsa.decrypt(cipherText, nonce: nonce);
/// xsalsa.dispose();
/// ```
///
/// Every call takes a 24-byte nonce, and the block to start from as
/// `counter`, 0 by default; or a 32-byte nonce that holds both: the nonce,
/// then the counter as 64 bits, least significant byte first. Never use one
/// nonce for two messages under one key.
///
/// It has no tag, so a change to the ciphertext goes unnoticed. For
/// authenticated encryption, use [XSalsa20Poly1305], but never with a key
/// used here: under one nonce, the first 32 bytes of this keystream are the
/// AEAD's one-time Poly1305 key, and the bytes after them encrypt the
/// AEAD's message.
///
/// The key derivation follows [libsodium's core_hsalsa20][git].
///
/// [git]: https://github.com/jedisct1/libsodium/blob/a3d7bc0/src/libsodium/crypto_core/hsalsa20/ref2/core_hsalsa20_ref2.c
///
/// {@category Stream ciphers}
final class XSalsa20 {
  const XSalsa20._(this._state);

  /// Creates an XSalsa20 cipher with a copy of the [key] of 16 or 32 bytes
  /// (128 or 256 bits), each element taken as its low 8 bits.
  ///
  /// Throws [ArgumentError] if [key] is not 16 or 32 bytes long.
  factory XSalsa20(List<int> key) => XSalsa20._(_salsaState(key));

  /// The input block of HSalsa20 with the constants and the key, and the
  /// nonce words zero; then word 16, which [dispose] sets to 1.
  final Uint32List _state;

  /// The name of the algorithm.
  String get name => 'XSalsa20';

  /// Returns the [message] XORed with the keystream of the [nonce], from
  /// the block [counter].
  ///
  /// The [nonce] is 24 bytes, with the [counter] 0 when it is not given, or
  /// 32 bytes, which hold the counter, with no [counter]. On the web a
  /// [counter] is exact up to 2^53.
  ///
  /// Throws [ArgumentError] if the [nonce] is not 24 or 32 bytes, if a
  /// [counter] comes with a 32-byte nonce, or if the [message] needs more
  /// blocks than the counter has left before it wraps; [RangeError] if the
  /// [counter] is negative; and [StateError] after [dispose].
  Uint8List encrypt(
    List<int> message, {
    required List<int> nonce,
    int? counter,
  }) =>
      _salsaRun(_xsalsaInput(_state, nonce, counter), message);

  /// Returns the [cipherText] XORed with the keystream of the [nonce], from
  /// the block [counter]: the message it came from. It does what [encrypt]
  /// does.
  Uint8List decrypt(
    List<int> cipherText, {
    required List<int> nonce,
    int? counter,
  }) =>
      _salsaRun(_xsalsaInput(_state, nonce, counter), cipherText);

  /// Returns a converter that does what [encrypt] does. In a stream, the
  /// keystream carries on from one chunk to the next, and each input chunk
  /// gives one output chunk.
  ///
  /// The converter can be used once: one nonce must never encrypt two
  /// messages. A second use throws [StateError].
  ///
  /// Throws what [encrypt] throws for the [nonce] and the [counter], and
  /// [StateError] after [dispose]; so does a stream that is still running
  /// when [dispose] is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({
    required List<int> nonce,
    int? counter,
  }) =>
      _salsaConverter(_state, _xsalsaInput, nonce, counter, 'nonce');

  /// Returns a converter that does what [decrypt] does, as [encryptor]
  /// does, except that it can be used again: each message starts from the
  /// [nonce] and the [counter].
  Converter<List<int>, List<int>> decryptor({
    required List<int> nonce,
    int? counter,
  }) =>
      _salsaConverter(_state, _xsalsaInput, nonce, counter, null);

  /// Zeroes this cipher's copy of the key. Every later call throws a
  /// [StateError].
  void dispose() => _salsaDispose(_state);
}
