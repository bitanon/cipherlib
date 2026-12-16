// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of 'chacha20.dart';

/// XChaCha20 is [ChaCha20] with a 24-byte nonce, long enough to pick at
/// random for every message. It derives a key for each nonce with
/// HChaCha20, then runs ChaCha20 under it.
///
/// ```dart
/// final xchacha = XChaCha20(key);
/// final nonce = randomBytes(24);
/// final cipherText = xchacha.encrypt(message, nonce: nonce);
/// final plainText = xchacha.decrypt(cipherText, nonce: nonce);
/// xchacha.dispose();
/// ```
///
/// Every call takes a nonce, and the block to start from as `counter`, 0 by
/// default:
/// - a 24-byte nonce, with a 64-bit counter, as libsodium's
///   `crypto_stream_xchacha20` and Go's `chacha20` take it;
/// - a 28-byte nonce, with a 32-bit counter: HChaCha20 of the first 16
///   bytes, then the IETF form of ChaCha20 with the last 12;
/// - or a 32-byte nonce that holds both: 16 bytes for HChaCha20, then the
///   counter as 64 bits, least significant byte first, then 8 more bytes of
///   nonce.
///
/// Never use one nonce for two messages under one key.
///
/// It has no tag, so a change to the ciphertext goes unnoticed. For
/// authenticated encryption, use [XChaCha20Poly1305], but never with a key
/// used here: under one 24-byte nonce, block 0 of this keystream is the
/// AEAD's one-time Poly1305 key, and the blocks after it encrypt the AEAD's
/// message.
///
/// This implementation is based on [draft-irtf-cfrg-xchacha-03][rfc].
///
/// [rfc]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03
///
/// {@category Stream ciphers}
final class XChaCha20 {
  const XChaCha20._(this._state);

  /// Creates an XChaCha20 cipher with a copy of the [key] of 16 or 32 bytes
  /// (128 or 256 bits), each element taken as its low 8 bits.
  ///
  /// Throws [ArgumentError] if [key] is not 16 or 32 bytes long.
  factory XChaCha20(List<int> key) => XChaCha20._(_chachaState(key));

  /// The input block of HChaCha20 with the constants and the key, and the
  /// nonce words zero; then word 16, which [dispose] sets to 1.
  final Uint32List _state;

  /// The name of the algorithm.
  String get name => 'XChaCha20';

  /// Returns the [message] XORed with the keystream of the [nonce], from
  /// the block [counter].
  ///
  /// The [nonce] is 24 bytes, with a 64-bit [counter], or 28 bytes, with a
  /// 32-bit [counter], 0 when it is not given; or 32 bytes, which hold the
  /// counter, with no [counter]. On the web a [counter] is exact up to
  /// 2^53.
  ///
  /// Throws [ArgumentError] if the [nonce] is not 24, 28 or 32 bytes, if a
  /// [counter] comes with a 32-byte nonce, or if the [message] needs more
  /// blocks than the counter has left before it wraps; [RangeError] if the
  /// [counter] is negative or, with a 28-byte nonce, past 32 bits; and
  /// [StateError] after [dispose].
  Uint8List encrypt(
    List<int> message, {
    required List<int> nonce,
    int? counter,
  }) =>
      _chachaRun(_xchachaInput(_state, nonce, counter), message);

  /// Returns the [cipherText] XORed with the keystream of the [nonce], from
  /// the block [counter]: the message it came from. It does what [encrypt]
  /// does.
  Uint8List decrypt(
    List<int> cipherText, {
    required List<int> nonce,
    int? counter,
  }) =>
      _chachaRun(_xchachaInput(_state, nonce, counter), cipherText);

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
      _chachaConverter(_state, _xchachaInput, nonce, counter, 'nonce');

  /// Returns a converter that does what [decrypt] does, as [encryptor]
  /// does, except that it can be used again: each message starts from the
  /// [nonce] and the [counter].
  Converter<List<int>, List<int>> decryptor({
    required List<int> nonce,
    int? counter,
  }) =>
      _chachaConverter(_state, _xchachaInput, nonce, counter, null);

  /// Zeroes this cipher's copy of the key. Every later call throws a
  /// [StateError].
  void dispose() => _chachaDispose(_state);
}
