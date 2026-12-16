// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of 'salsa20.dart';

/// XSalsa20-Poly1305 is NaCl's `crypto_secretbox`: [XSalsa20] encrypts the
/// message and Poly1305 makes its 16-byte tag, so a changed message is
/// refused before any byte of it is returned.
///
/// ```dart
/// final box = XSalsa20Poly1305(key);
/// final sealed = box.seal(message);
/// // Throws AuthenticationException if sealed was changed
/// final opened = box.open(sealed);
/// box.dispose();
/// ```
///
/// It is the same as libsodium's secretbox. The first 32 bytes of the
/// keystream are the Poly1305 key, and the message is encrypted from the
/// byte after them. The tag covers the ciphertext alone, and comes in front
/// of it: [encrypt] returns the tag, then the ciphertext, which is what
/// `crypto_secretbox_easy` returns, and [seal] puts the nonce in front of
/// that. It authenticates no additional data, so every call refuses an
/// `aad` that is not empty.
///
/// The 24-byte nonce is long enough to pick at random, as [seal] does, for
/// any practical number of messages under one key.
///
/// {@category Authenticated encryption}
final class XSalsa20Poly1305 implements AEAD {
  const XSalsa20Poly1305._(this._box);

  /// Creates the cipher with a copy of the 32-byte [key], each element taken
  /// as its low 8 bits.
  ///
  /// Throws [ArgumentError] if [key] is not 32 bytes long.
  factory XSalsa20Poly1305(List<int> key) {
    if (key.length != 32) {
      lengthError('key', key.length, const {32});
    }
    return XSalsa20Poly1305._(_Secretbox(_salsaState(key)));
  }

  final _Secretbox _box;

  @override
  String get name => 'XSalsa20/Poly1305';

  @override
  int get nonceSize => 24;

  @override
  int get tagSize => 16;

  /// Returns the tag, then the [message] encrypted under the 24-byte
  /// [nonce].
  ///
  /// Throws [ArgumentError] if the [nonce] is not 24 bytes or [aad] is not
  /// empty, and [StateError] after [dispose].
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
  /// Throws [ArgumentError] if the [nonce] is not 24 bytes or [aad] is not
  /// empty, and [StateError] after [dispose].
  @override
  ({Uint8List cipherText, Uint8List tag}) encryptDetached(
    List<int> message, {
    required List<int> nonce,
    List<int>? aad,
  }) =>
      _box.encryptDetached(message, nonce, aad);

  /// Checks the tag, then returns the message. The [cipherText] starts with
  /// the tag, as [encrypt] returns it, unless the [tag] is given apart.
  ///
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [cipherText] is shorter than a tag; [ArgumentError] if the [nonce] is
  /// not 24 bytes, a [tag] is not 16 bytes or [aad] is not empty; and
  /// [StateError] after [dispose].
  @override
  Uint8List decrypt(
    List<int> cipherText, {
    required List<int> nonce,
    List<int>? aad,
    List<int>? tag,
  }) =>
      _box.decrypt(cipherText, nonce, aad, tag);

  /// Returns a new random 24-byte nonce, then what [encrypt] returns for it:
  /// the tag and the ciphertext.
  ///
  /// Throws [ArgumentError] if [aad] is not empty, and [StateError] after
  /// [dispose].
  @override
  Uint8List seal(List<int> message, {List<int>? aad}) =>
      _box.seal(message, aad);

  /// Checks and decrypts the [box] that [seal] made, and returns the
  /// message.
  ///
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [box] is shorter than a nonce and a tag; [ArgumentError] if [aad] is
  /// not empty; and [StateError] after [dispose].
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

  /// Returns a converter that encrypts data of any size in chunks of 64
  /// KiB, each checked on its own by [opener], in the format that
  /// [AEAD.sealer] describes: each chunk is a secretbox, the tag then the
  /// ciphertext. It can be used again.
  ///
  /// Throws [ArgumentError] if [aad] is not empty or the data grows longer
  /// than 2^48 bytes, and [StateError] after [dispose]; so does a stream
  /// that is still running when it is called, at its next chunk.
  @override
  Converter<List<int>, List<int>> sealer({List<int>? aad}) => _box.sealer(aad);

  /// Returns a converter that decrypts what [sealer] made: each chunk goes
  /// out only once its tag matches. It can be used again.
  ///
  /// Throws [AuthenticationException] if a chunk was changed, moved, cut,
  /// added or taken away, or the stream ends early; [ArgumentError] if
  /// [aad] is not empty; and [StateError] after [dispose]; so does a stream
  /// that is still running when it is called, at its next chunk.
  @override
  Converter<List<int>, List<int>> opener({List<int>? aad}) => _box.opener(aad);

  /// Zeroes this cipher's copy of the key. Every later call throws a
  /// [StateError].
  void dispose() => _salsaDispose(_box._state);
}

/// The secretbox of an [XSalsa20Poly1305].
final class _Secretbox extends Poly1305AEAD {
  const _Secretbox(this._state);

  /// The state of the XSalsa20 key, as [XSalsa20] keeps it.
  final Uint32List _state;

  @override
  int get nonceSize => 24;

  @override
  Poly1305Layout get layout => Poly1305Layout.secretbox;

  @override
  void check() {
    if (_state[16] != 0) {
      disposedError();
    }
  }

  @override
  void checkAAD(List<int>? aad) {
    if (aad != null && aad.isNotEmpty) {
      _aadError();
    }
  }

  @override
  String get streamName => 'XSalsa20-Poly1305';

  /// The key, from words 1 to 4 and 11 to 14 of the state.
  @override
  Uint8List streamKey() {
    final key = Uint8List(32);
    for (int i = 0; i < 32; ++i) {
      final w = (i < 16 ? 1 : 7) + (i >>> 2);
      key[i] = _state[w] >>> ((i & 3) << 3);
    }
    return key;
  }

  @override
  AEADCore streamCore(Uint8List key) => _Secretbox(_salsaState(key));

  @override
  void eraseKey() => _salsaDispose(_state);

  @pragma('vm:never-inline')
  static Never _aadError() =>
      throw ArgumentError('XSalsa20Poly1305 takes no additional data', 'aad');

  /// The first 32 bytes of block 0 are the one-time key, and the message
  /// starts from the byte after them, in the same block.
  @override
  Keystream start(Uint8List nonce, Uint8List otk) {
    final stream = _SalsaStream(_xsalsaInput(_state, nonce, null));
    stream._next();
    final b = stream._block;
    for (int i = 0; i < 32; ++i) {
      otk[i] = b[i >>> 2] >>> ((i & 3) << 3);
    }
    stream._pos = 32;
    return stream;
  }
}
