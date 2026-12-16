// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of 'chacha20.dart';

/// ChaCha20-Poly1305 is the authenticated cipher of [RFC 8439][rfc], used by
/// TLS and WireGuard: [ChaCha20] encrypts the message and Poly1305 makes its
/// 16-byte tag, so a changed message is refused before any byte of it is
/// returned.
///
/// ```dart
/// final aead = ChaCha20Poly1305(key);
/// final sealed = aead.seal(message, aad: header);
/// // Throws AuthenticationException if sealed or header was changed
/// final opened = aead.open(sealed, aad: header);
/// aead.dispose();
/// ```
///
/// Its output is the same as libsodium's `crypto_aead_chacha20poly1305_ietf`
/// and Go's `chacha20poly1305`: [encrypt] returns the ciphertext, then the
/// tag, and [seal] puts the nonce in front of that. The tag covers the
/// additional data and the ciphertext. A message may be up to 2^38 - 64
/// bytes long.
///
/// [seal] picks a random 12-byte nonce for each message. Random nonces of
/// this size may repeat after about 2^32 messages under one key, and a
/// repeated nonce exposes both messages: for more messages, use
/// [XChaCha20Poly1305].
///
/// [ChaCha20Poly1305.original] makes the original form of libsodium, with an
/// 8-byte nonce.
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc8439.html
///
/// {@category Authenticated encryption}
final class ChaCha20Poly1305 implements AEAD {
  const ChaCha20Poly1305._(this._box);

  /// Creates the cipher of RFC 8439, with a 12-byte nonce, and a copy of
  /// the 32-byte [key], each element taken as its low 8 bits.
  ///
  /// Throws [ArgumentError] if [key] is not 32 bytes long.
  factory ChaCha20Poly1305(List<int> key) => ChaCha20Poly1305._(
      _ChaChaBox(_aeadState(key), 12, Poly1305Layout.padded));

  /// Creates the original ChaCha20-Poly1305, libsodium's
  /// `crypto_aead_chacha20poly1305`, with an 8-byte nonce and a copy of the
  /// 32-byte [key], each element taken as its low 8 bits. Its tag covers
  /// the additional data, its length, the ciphertext and its length, with
  /// no padding.
  ///
  /// An 8-byte nonce is too short to pick at random, so [seal], [open],
  /// [sealString] and [openString] throw an [UnsupportedError]: pass a
  /// nonce that never repeats under the key, such as a message counter, to
  /// [encrypt] and [decrypt].
  ///
  /// Throws [ArgumentError] if [key] is not 32 bytes long.
  factory ChaCha20Poly1305.original(List<int> key) => ChaCha20Poly1305._(
      _ChaChaBox(_aeadState(key), 8, Poly1305Layout.unpadded));

  final _ChaChaBox _box;

  @override
  String get name =>
      _box.nonceSize == 8 ? 'ChaCha20/Poly1305/original' : 'ChaCha20/Poly1305';

  /// The length of a nonce in bytes: 12, or 8 for
  /// [ChaCha20Poly1305.original].
  @override
  int get nonceSize => _box.nonceSize;

  @override
  int get tagSize => 16;

  /// Returns the [message] encrypted under the [nonce], then its tag.
  ///
  /// Throws [ArgumentError] if the [nonce] is not [nonceSize] bytes or the
  /// [message] is longer than 2^38 - 64 bytes, and [StateError] after
  /// [dispose].
  @override
  Uint8List encrypt(
    List<int> message, {
    required List<int> nonce,
    List<int>? aad,
  }) =>
      _box.encrypt(message, nonce, aad);

  /// Returns the [message] encrypted under the [nonce], and its tag apart.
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
  /// not [nonceSize] bytes or a [tag] is not 16 bytes; and [StateError]
  /// after [dispose].
  @override
  Uint8List decrypt(
    List<int> cipherText, {
    required List<int> nonce,
    List<int>? aad,
    List<int>? tag,
  }) =>
      _box.decrypt(cipherText, nonce, aad, tag);

  /// Returns a new random 12-byte nonce, then what [encrypt] returns for it:
  /// the ciphertext and the tag.
  ///
  /// Throws [ArgumentError] if the [message] is longer than 2^38 - 64
  /// bytes, [UnsupportedError] for [ChaCha20Poly1305.original], and
  /// [StateError] after [dispose].
  @override
  Uint8List seal(List<int> message, {List<int>? aad}) =>
      _box.seal(message, aad);

  /// Checks and decrypts the [box] that [seal] made, and returns the
  /// message.
  ///
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [box] is shorter than a nonce and a tag, [UnsupportedError] for
  /// [ChaCha20Poly1305.original], and [StateError] after [dispose].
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
  /// Throws [ArgumentError] if the data grows longer than 2^48 bytes,
  /// [UnsupportedError] for [ChaCha20Poly1305.original], and [StateError]
  /// after [dispose]; so does a stream that is still running when it is
  /// called, at its next chunk.
  @override
  Converter<List<int>, List<int>> sealer({List<int>? aad}) => _box.sealer(aad);

  /// Returns a converter that decrypts what [sealer] made: each chunk goes
  /// out only once its tag matches. It can be used again.
  ///
  /// Throws [AuthenticationException] if a chunk was changed, moved, cut,
  /// added or taken away, or the stream ends early; [UnsupportedError] for
  /// [ChaCha20Poly1305.original]; and [StateError] after [dispose]; so does
  /// a stream that is still running when it is called, at its next chunk.
  @override
  Converter<List<int>, List<int>> opener({List<int>? aad}) => _box.opener(aad);

  /// Zeroes this cipher's copy of the key. Every later call throws a
  /// [StateError].
  void dispose() => _chachaDispose(_box._state);
}

/// Returns the state of a ChaCha20 AEAD for the 32-byte [key].
///
/// Throws [ArgumentError] if [key] is not 32 bytes long.
Uint32List _aeadState(List<int> key) {
  if (key.length != 32) {
    lengthError('key', key.length, const {32});
  }
  return _chachaState(key);
}

/// The work of a [ChaCha20Poly1305] or [XChaCha20Poly1305].
final class _ChaChaBox extends Poly1305AEAD {
  const _ChaChaBox(this._state, this.nonceSize, this.layout);

  /// The state of the key, as [ChaCha20] keeps it.
  final Uint32List _state;

  @override
  final int nonceSize;

  @override
  final Poly1305Layout layout;

  /// From block 1, a 32-bit counter has 2^32 - 1 blocks of 64 bytes. The
  /// 64-bit counter of an 8-byte nonce has more than any message.
  @override
  int get maxLength => nonceSize == 8 ? -1 : 274877906880;

  @override
  void check() {
    if (_state[16] != 0) {
      disposedError();
    }
  }

  @override
  String get streamName =>
      nonceSize == 24 ? 'XChaCha20-Poly1305' : 'ChaCha20-Poly1305';

  /// The key, from words 4 to 11 of the state.
  @override
  Uint8List streamKey() {
    final key = Uint8List(32);
    for (int i = 0; i < 32; ++i) {
      key[i] = _state[4 + (i >>> 2)] >>> ((i & 3) << 3);
    }
    return key;
  }

  @override
  AEADCore streamCore(Uint8List key) =>
      _ChaChaBox(_aeadState(key), nonceSize, Poly1305Layout.padded);

  @override
  void eraseKey() => _chachaDispose(_state);

  /// The chunked stream is defined for the nonces of 12 and 24 bytes.
  @override
  void checkStream() {
    if (nonceSize == 8) {
      _noStream();
    }
  }

  @pragma('vm:never-inline')
  static Never _noStream() => throw UnsupportedError(
      'ChaCha20Poly1305.original has no sealer or opener: '
      'use ChaCha20Poly1305 or XChaCha20Poly1305');

  /// Block 0 makes the one-time key, and the message starts at block 1.
  ///
  /// XChaCha20-Poly1305 takes the 32-bit counter and the 4 zero bytes of
  /// nonce after it as a 64-bit counter, as libsodium does: the same
  /// keystream for every message up to its limit.
  @override
  Keystream start(Uint8List nonce, Uint8List otk) {
    final stream = _ChaChaStream(nonceSize == 24
        ? _xchachaInput(_state, nonce, null)
        : _chachaInput(_state, nonce, null));
    stream._oneTimeKey(otk);
    return stream;
  }
}
