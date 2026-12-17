// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES-SIV, made by [AES.siv]: an authenticated mode that resists the
/// reuse of a nonce, and can do without one. S2V, a chain of CMACs under
/// the first half of the key, reads the additional data, the nonce and the
/// message to make the synthetic IV, which is the tag; the tag starts AES
/// in counter mode under the second half, which encrypts the message.
///
/// ```dart
/// final siv = AES.siv(key);
/// final sealed = siv.seal(message, aad: header);
/// // Throws AuthenticationException if sealed or header was changed
/// final opened = siv.open(sealed, aad: header);
/// siv.dispose();
/// ```
///
/// [encrypt] returns the 16-byte tag, then the ciphertext, as RFC 5297 lays
/// them out, and [seal] puts the nonce in front of that. A message may be
/// up to 2^35 bytes long; the additional data and the nonce have no limit,
/// but on the web each takes at most 4292870144 bytes, as a message does.
///
/// With a [nonceSize] of 0, AES-SIV is deterministic: the same message and
/// additional data always give the same output, which shows when a message
/// repeats and nothing else. That suits keys and other random, unique data.
/// With a nonce, a repeated nonce shows only whether the two messages under
/// it, with their additional data, are the same. Either way, RFC 5297
/// advises at most 2^48 messages under one key.
///
/// The tag is made from the whole message before any of it is encrypted,
/// so AES-SIV has no single-tag stream: encrypt and decrypt in memory, or
/// use [sealer] and [opener] for data too large for memory.
///
/// This implementation follows the specification from [RFC 5297 -
/// Synthetic Initialization Vector (SIV) Authenticated Encryption Using the
/// Advanced Encryption Standard (AES)][spec], with S2V over the additional
/// data, the nonce if there is one, then the message.
///
/// [spec]: https://www.rfc-editor.org/rfc/rfc5297
///
/// {@category Authenticated encryption}
final class AESSIV implements AEAD {
  const AESSIV._(this._box);

  final _SIVBox _box;

  @override
  String get name => "AES/SIV/${Padding.none.name}";

  /// The length of a nonce in bytes, 16 by default; 0 for the deterministic
  /// form, whose calls take an empty nonce.
  @override
  int get nonceSize => _box.nonceSize;

  /// The length of a tag in bytes: 16.
  @override
  int get tagSize => 16;

  /// Returns the tag, then the [message] encrypted under the [nonce].
  ///
  /// Throws [ArgumentError] if the [nonce] is not [nonceSize] bytes or the
  /// [message] is longer than 2^35 bytes, and [StateError] after [dispose].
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

  /// Checks the tag, then returns the message. The [cipherText] starts with
  /// the tag, as [encrypt] returns it, unless the [tag] is given apart.
  ///
  /// The tag covers the message, so it is decrypted first, and zeroed
  /// before the [AuthenticationException] if the tag does not match.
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

  /// Returns a new random nonce of [nonceSize] bytes, then what [encrypt]
  /// returns for it: the tag and the ciphertext.
  ///
  /// Throws [UnsupportedError] if [nonceSize] is under 12, too short to
  /// pick at random; [ArgumentError] if the [message] is longer than 2^35
  /// bytes; and [StateError] after [dispose].
  @override
  Uint8List seal(List<int> message, {List<int>? aad}) =>
      _box.seal(message, aad);

  /// Checks and decrypts the [box] that [seal] made, and returns the
  /// message.
  ///
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [box] is shorter than a nonce and a tag; [UnsupportedError] if
  /// [nonceSize] is under 12; and [StateError] after [dispose].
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
  /// [AEAD.sealer] describes, with a 12-byte nonce whatever the
  /// [nonceSize]. It can be used again.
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

  /// Zeroes the round keys of both halves of the key, the CMAC subkeys and
  /// dbl(CMAC(0)), the first step of S2V.
  /// Every later call on this object, or on a converter made from it,
  /// throws a [StateError], and so does a stream that is still running, at
  /// its next chunk.
  void dispose() => _box.eraseKey();
}

/// The work of an [AESSIV].
final class _SIVBox extends AEADCore {
  const _SIVBox._(
    this._mac,
    this._ctr,
    this._k,
    this._d0,
    this.nonceSize,
  );

  /// Makes the CMAC subkeys of [mac], which it keeps, and the first step of
  /// S2V.
  factory _SIVBox(AES mac, AES ctr, int nonceSize) {
    final rk = mac._enc;
    final k = mac._subkeys;
    AESCMAC._makeSubkeys(k, rk);
    mac._state[AES._keyed] = 1;
    // The CMAC of a whole block of zeros is AES(K1)
    final d0 = Uint32List(4)
      ..[0] = k[0]
      ..[1] = k[1]
      ..[2] = k[2]
      ..[3] = k[3];
    AESCore.$encrypt(d0, rk);
    AESCMAC._double(d0, 0, 0);
    return _SIVBox._(mac, ctr, k, d0, nonceSize);
  }

  /// The [AES] object of the first half of the key, for S2V.
  final AES _mac;

  /// The [AES] object of the second half of the key, for the counter mode.
  final AES _ctr;

  /// The CMAC subkeys of [_mac], which it keeps.
  final Uint32List _k;

  /// dbl(CMAC(zero)), the first step of S2V, as big-endian words.
  final Uint32List _d0;

  @override
  final int nonceSize;

  @override
  int get tagSize => 16;

  /// 2^31 blocks, so that the low word of the counter, which starts below
  /// 2^31, never wraps (RFC 5297, section 5).
  @override
  int get maxLength => 34359738368;

  @override
  bool get tagFirst => true;

  @override
  bool get macsMessage => true;

  @override
  void check() => _mac._check();

  /// S2V reads the additional data a word at a time, through a view whose
  /// length a shift gives, so on the web it is refused past the length of
  /// a message.
  @override
  void checkAAD(List<int>? aad) {
    if (aad != null) {
      checkWebLength(aad.length, 'aad');
    }
  }

  @override
  String get streamName => 'AES-SIV';

  @override
  Uint8List streamKey() {
    final a = _mac._key();
    final b = _ctr._key();
    final key = Uint8List(a.length << 1)
      ..setRange(0, a.length, a)
      ..setRange(a.length, a.length << 1, b);
    wipe(a);
    wipe(b);
    return key;
  }

  @override
  AEADCore streamCore(Uint8List key) => AES.siv(key, nonceSize: 12)._box;

  @override
  void eraseKey() {
    _mac.dispose();
    _ctr.dispose();
    wipe(_d0);
  }

  /// Runs S2V over the additional data, a component even when empty, then
  /// the nonce, if there is one (RFC 5297, section 2.4).
  @override
  AEADMessage begin(Uint8List nonce, List<int>? aad, int length) {
    final rk = _mac._enc;
    final k = _k;
    final d0 = _d0;
    final x = Uint32List(4);
    final data = aad ?? const <int>[];
    _cmac(x, rk, k, data, 0, data.length);
    // D = dbl(CMAC(zero)) XOR CMAC(aad)
    final d = Uint32List(4)
      ..[0] = d0[0] ^ x[0]
      ..[1] = d0[1] ^ x[1]
      ..[2] = d0[2] ^ x[2]
      ..[3] = d0[3] ^ x[3];
    if (nonceSize > 0) {
      x[0] = 0;
      x[1] = 0;
      x[2] = 0;
      x[3] = 0;
      _cmac(x, rk, k, nonce, 0, nonce.length);
      // D = dbl(D) XOR CMAC(nonce)
      AESCMAC._double(d, 0, 0);
      d[0] ^= x[0];
      d[1] ^= x[1];
      d[2] ^= x[2];
      d[3] ^= x[3];
    }
    wipe(x);
    return _SIVMessage(rk, k, _ctr._enc, d);
  }

  /// Writes to [x], all zero, the CMAC of [data] from [start] to [end], as
  /// big-endian words.
  static void _cmac(
    Uint32List x,
    Uint32List rk,
    Uint32List k,
    List<int> data,
    int start,
    int end,
  ) {
    // Every whole block but the last 1 to 16 bytes
    final n = end - start;
    final m = n == 0 ? start : start + (n - 1) - ((n - 1) & 15);
    AESCMAC._absorb(x, rk, data, start, m);
    AESCMAC._last(x, rk, k, data, m, end);
  }
}

/// One message of an [AESSIV]: the end of S2V over the message, which
/// makes the tag, and the counter blocks from the tag, which make the
/// keystream. It takes the whole message in one call of each method, as
/// [AEADCore] gives it.
final class _SIVMessage extends AEADMessage {
  _SIVMessage(this._rk, this._k, this._ctr, this._d);

  /// The round keys of the first half of the key, for S2V.
  final Uint32List _rk;

  /// The CMAC subkeys of the first half of the key.
  final Uint32List _k;

  /// The round keys of the second half of the key, for the counter mode.
  final Uint32List _ctr;

  /// D of S2V after the additional data and the nonce, as big-endian words.
  final Uint32List _d;

  /// The synthetic IV, which is the tag, as big-endian words.
  final Uint32List _v = Uint32List(4);

  /// The counter block of the next keystream block, as big-endian words.
  final Uint32List _counter = Uint32List(4);

  /// The current block of keystream, as little-endian words.
  final Uint32List _block = Uint32List(4);

  /// The bytes of message fed to S2V.
  @override
  int length = 0;

  /// Starts the counter blocks at the tag, given as big-endian words, with
  /// the top bits of its last two words cleared (RFC 5297, section 2.5).
  void _start(int v0, int v1, int v2, int v3) {
    final c = _counter;
    c[0] = v0;
    c[1] = v1;
    c[2] = v2 & 0x7FFFFFFF;
    c[3] = v3 & 0x7FFFFFFF;
  }

  /// Makes the next block of keystream: encrypts the counter block, and
  /// moves the counter on. Its low word never wraps: it starts below 2^31,
  /// and a message has at most 2^31 blocks.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  void _next() {
    final c = _counter;
    final b = _block;
    b[0] = c[0];
    b[1] = c[1];
    b[2] = c[2];
    b[3] = c[3];
    c[3] = b[3] + 1;
    AESCore.$encrypt(b, _ctr);
    b[0] = AESCore.$swap32(b[0]);
    b[1] = AESCore.$swap32(b[1]);
    b[2] = AESCore.$swap32(b[2]);
    b[3] = AESCore.$swap32(b[3]);
  }

  /// XORs the keystream into [data] from [start] to [end].
  @override
  void xor(Uint8List data, int start, int end) {
    final b = _block;
    int i = start;

    // Whole blocks, a word at a time
    if (i + 16 <= end && (i & 3) == 0) {
      final data32 = Uint32List.view(
        data.buffer,
        data.offsetInBytes,
        data.length >>> 2,
      );
      for (int j = i >>> 2; i + 16 <= end; i += 16, j += 4) {
        _next();
        data32[j] ^= b[0];
        data32[j + 1] ^= b[1];
        data32[j + 2] ^= b[2];
        data32[j + 3] ^= b[3];
      }
    }

    // The bytes left, a byte at a time
    for (int k = 16; i < end; ++i, ++k) {
      if (k == 16) {
        _next();
        k = 0;
      }
      data[i] ^= b[k >>> 2] >>> ((k & 3) << 3);
    }
  }

  /// Ends S2V with the message in [data] from [start] to [end], and keeps
  /// the result, the synthetic IV.
  @override
  void authenticate(Uint8List data, int start, int end) {
    final n = end - start;
    length += n;
    final v = _v;
    final d = _d;
    final k = _k;
    if (n >= 16) {
      // T = the message with D XORed into its last 16 bytes, in place, and
      // taken out again after its CMAC
      _xorEnd(data, end, d);
      _SIVBox._cmac(v, _rk, k, data, start, end);
      _xorEnd(data, end, d);
      return;
    }
    // T = dbl(D) XOR the message padded with 0x80 and zeros: a whole block,
    // whose CMAC is AES(T XOR K1)
    AESCMAC._double(d, 0, 0);
    v[0] = d[0] ^ k[0];
    v[1] = d[1] ^ k[1];
    v[2] = d[2] ^ k[2];
    v[3] = d[3] ^ k[3];
    for (int i = 0; i < n; ++i) {
      v[i >>> 2] ^= data[start + i] << ((3 - (i & 3)) << 3);
    }
    v[n >>> 2] ^= 0x80 << ((3 - (n & 3)) << 3);
    AESCore.$encrypt(v, _rk);
  }

  /// XORs D, the big-endian words [d], into the 16 bytes of [data] before
  /// [end].
  static void _xorEnd(Uint8List data, int end, Uint32List d) {
    for (int i = 0, j = end - 16; i < 16; ++i, ++j) {
      data[j] ^= d[i >>> 2] >>> ((3 - (i & 3)) << 3);
    }
  }

  /// The tag covers the message and starts the keystream, so S2V reads the
  /// whole message first.
  @override
  void encrypt(Uint8List data, int start, int end) {
    authenticate(data, start, end);
    final v = _v;
    _start(v[0], v[1], v[2], v[3]);
    xor(data, start, end);
  }

  /// The keystream starts at the [tag] given, from [t].
  @override
  void decrypt(Uint8List data, int start, int end, List<int> tag, int t) {
    _start(
      readUint32(tag, t, msbFirst: true),
      readUint32(tag, t + 4, msbFirst: true),
      readUint32(tag, t + 8, msbFirst: true),
      readUint32(tag, t + 12, msbFirst: true),
    );
    xor(data, start, end);
    authenticate(data, start, end);
  }

  /// Returns the 16-byte tag.
  @override
  Uint8List finish() {
    final v = _v;
    final tag = Uint8List(16);
    for (int i = 0; i < 16; ++i) {
      tag[i] = v[i >>> 2] >>> ((3 - (i & 3)) << 3);
    }
    return tag;
  }

  /// Zeroes D, the tag, the counter block and the current block of
  /// keystream. The round keys and subkeys belong to the [AESSIV].
  @override
  @pragma('vm:never-inline')
  void erase() {
    wipe(_d);
    wipe(_v);
    wipe(_counter);
    wipe(_block);
  }
}
