// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of 'chacha20.dart';

/// XChaCha20-Poly1305 is [ChaCha20Poly1305] with a 24-byte nonce, long
/// enough to pick at random for any practical number of messages under one
/// key:
/// [XChaCha20] encrypts the message and Poly1305 makes its 16-byte tag, so a
/// changed message is refused before any byte of it is returned.
///
/// ```dart
/// final aead = XChaCha20Poly1305(key);
/// final sealed = aead.seal(message, aad: header);
/// // Throws AuthenticationException if sealed or header was changed
/// final opened = aead.open(sealed, aad: header);
/// aead.dispose();
/// ```
///
/// Its output is the same as libsodium's
/// `crypto_aead_xchacha20poly1305_ietf` and Go's `chacha20poly1305.NewX`:
/// [encrypt] returns the ciphertext, then the tag, and [seal] puts the
/// nonce in front of that. The tag covers the additional data and the
/// ciphertext. A message may be up to 2^38 - 64 bytes long.
///
/// This implementation is based on [draft-irtf-cfrg-xchacha-03][rfc].
///
/// [rfc]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03
///
/// {@category Authenticated encryption}
final class XChaCha20Poly1305 implements AEAD {
  const XChaCha20Poly1305._(this._box);

  /// Creates the cipher with a copy of the 32-byte [key], each element taken
  /// as its low 8 bits.
  ///
  /// Throws [ArgumentError] if [key] is not 32 bytes long.
  factory XChaCha20Poly1305(List<int> key) => XChaCha20Poly1305._(
      _ChaChaBox(_aeadState(key), 24, Poly1305Layout.padded));

  final _ChaChaBox _box;

  @override
  String get name => 'XChaCha20/Poly1305';

  @override
  int get nonceSize => 24;

  @override
  int get tagSize => 16;

  /// Returns the [message] encrypted under the 24-byte [nonce], then its
  /// tag.
  ///
  /// Throws [ArgumentError] if the [nonce] is not 24 bytes or the [message]
  /// is longer than 2^38 - 64 bytes, and [StateError] after [dispose].
  @override
  Uint8List encrypt(
    List<int> message, {
    required List<int> nonce,
    List<int>? aad,
  }) =>
      _box.encrypt(message, nonce, aad);

  /// Returns the [message] encrypted under the 24-byte [nonce], and its tag
  /// apart.
  ///
  /// Throws what [encrypt] throws.
  @override
  ({Uint8List cipherText, Uint8List tag}) encryptDetached(
    List<int> message, {
    required List<int> nonce,
    List<int>? aad,
  }) =>
      _box.encryptDetached(message, nonce, aad);

  /// Checks the tag, then returns the message. The [cipherText] ends with
  /// the tag, as [encrypt] returns it, unless the [tag] is given apart.
  ///
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [cipherText] is shorter than a tag; [ArgumentError] if the [nonce] is
  /// not 24 bytes or a [tag] is not 16 bytes; and [StateError] after
  /// [dispose].
  @override
  Uint8List decrypt(
    List<int> cipherText, {
    required List<int> nonce,
    List<int>? aad,
    List<int>? tag,
  }) =>
      _box.decrypt(cipherText, nonce, aad, tag);

  /// Returns a new random 24-byte nonce, then what [encrypt] returns for it:
  /// the ciphertext and the tag.
  ///
  /// Throws [ArgumentError] if the [message] is longer than 2^38 - 64
  /// bytes, and [StateError] after [dispose].
  @override
  Uint8List seal(List<int> message, {List<int>? aad}) =>
      _box.seal(message, aad);

  /// Checks and decrypts the [box] that [seal] made, and returns the
  /// message.
  ///
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [box] is shorter than a nonce and a tag, and [StateError] after
  /// [dispose].
  @override
  Uint8List open(List<int> box, {List<int>? aad}) => _box.open(box, aad);

  @override
  Uint8List sealString(
    String text, {
    List<int>? aad,
    Charset encoding = Charset.utf8,
  }) =>
      _box.seal(encoding.encode(text), aad);

  @override
  String openString(
    List<int> box, {
    List<int>? aad,
    Charset encoding = Charset.utf8,
  }) =>
      encoding.decode(_box.open(box, aad));

  /// Returns a converter that does what [encrypt] does. In a stream, each
  /// input chunk gives its ciphertext, and the tag comes when the stream
  /// ends, so the output is what [encrypt] returns.
  ///
  /// The converter can be used once: one nonce must never encrypt two
  /// messages. A second use throws [StateError].
  ///
  /// Throws what [encrypt] throws for the [nonce], and [StateError] after
  /// [dispose]; so does a stream that is still running when [dispose] is
  /// called, at its next chunk. A stream that grows longer than 2^38 - 64
  /// bytes throws [ArgumentError].
  Converter<List<int>, List<int>> encryptor({
    required List<int> nonce,
    List<int>? aad,
  }) =>
      _box.encryptor(nonce, aad);

  /// Returns a converter that decrypts what [encrypt] or [encryptor] made.
  ///
  /// Its `convert` checks the tag first, as [decrypt] does. A stream
  /// cannot: it gives out the message of each chunk before it has the tag,
  /// holding back the last 16 bytes, and checks the tag when it ends. A
  /// stream that does not end cleanly, ending with an
  /// [AuthenticationException], gave out a message that may have been
  /// changed: use none of it until the stream is done. For data that you
  /// encrypt yourself, prefer [seal] and [open].
  ///
  /// The converter can be used again: each message starts from the
  /// [nonce].
  ///
  /// Throws what [decrypt] throws for the [nonce], and [StateError] after
  /// [dispose]; so does a stream that is still running when [dispose] is
  /// called, at its next chunk.
  Converter<List<int>, List<int>> unverifiedDecryptor({
    required List<int> nonce,
    List<int>? aad,
  }) =>
      _box.unverifiedDecryptor(nonce, aad);

  /// Returns a converter that encrypts data of any size in chunks of 64
  /// KiB, each checked on its own by [opener], in the format that
  /// [AEAD.sealer] describes. It can be used again.
  ///
  /// Throws [ArgumentError] if the data grows longer than 2^48 bytes, and
  /// [StateError] after [dispose]; so does a stream that is still running
  /// when it is called, at its next chunk.
  @override
  Converter<List<int>, List<int>> sealer({List<int>? aad}) => _box.sealer(aad);

  /// Returns a converter that decrypts what [sealer] made: each chunk goes
  /// out only once its tag matches. It can be used again.
  ///
  /// Throws [AuthenticationException] if a chunk was changed, moved, cut,
  /// added or taken away, or the stream ends early, and [StateError] after
  /// [dispose]; so does a stream that is still running when it is called,
  /// at its next chunk.
  @override
  Converter<List<int>, List<int>> opener({List<int>? aad}) => _box.opener(aad);

  /// Zeroes this cipher's copy of the key. Every later call throws a
  /// [StateError].
  void dispose() => _chachaDispose(_box._state);
}
