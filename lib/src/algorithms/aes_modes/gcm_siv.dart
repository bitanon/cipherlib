// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES-GCM-SIV, made by [AES.gcmSiv]: an authenticated mode that resists
/// the reuse of a nonce. Each nonce derives its own keys from the key;
/// POLYVAL, a multiplication in GF(2^128), reads the additional data and
/// the message to make the tag, and the tag starts AES in counter mode,
/// which encrypts the message.
///
/// ```dart
/// final siv = AES(key).gcmSiv();
/// final sealed = siv.seal(message, aad: header);
/// // Throws AuthenticationException if sealed or header was changed
/// final opened = siv.open(sealed, aad: header);
/// ```
///
/// [encrypt] returns the ciphertext, then the 16-byte tag, as RFC 8452 lays
/// them out, and [seal] puts the 12-byte nonce in front of that. A message
/// and its additional data may each be up to 2^36 bytes long.
///
/// A repeated nonce reveals only whether the two messages under it, with
/// their additional data, are the same; in GCM it exposes both messages
/// and lets anyone forge tags. The random nonces of [seal] stay safe for
/// 2^32 messages of up to 8 GiB under one key, or 2^48 of up to 32 MiB.
///
/// The tag is made from the whole message before any of it is encrypted,
/// so AES-GCM-SIV has no single-tag stream: encrypt and decrypt in memory,
/// or use [sealer] and [opener] for data too large for memory.
///
/// This implementation follows the specification from [RFC 8452 -
/// AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption][spec].
///
/// [spec]: https://www.rfc-editor.org/rfc/rfc8452.html
///
/// {@category Authenticated encryption}
final class AESGCMSIV implements AEAD {
  const AESGCMSIV._(this._box);

  final _GCMSIVBox _box;

  @override
  String get name => "AES/GCM-SIV/${Padding.none.name}";

  /// The length of a nonce in bytes: 12.
  @override
  int get nonceSize => 12;

  /// The length of a tag in bytes: 16.
  @override
  int get tagSize => 16;

  /// Returns the [message] encrypted under the [nonce], then its tag.
  ///
  /// Throws [ArgumentError] if the [nonce] is not 12 bytes or the [message]
  /// or the [aad] is longer than 2^36 bytes, and [StateError] after
  /// [AES.dispose].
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
  /// The tag covers the message, so it is decrypted first, and zeroed
  /// before the [AuthenticationException] if the tag does not match.
  ///
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [cipherText] is shorter than a tag; [ArgumentError] if the [nonce] is
  /// not 12 bytes, a [tag] is not 16 bytes or the [aad] is longer than
  /// 2^36 bytes; and [StateError] after [AES.dispose].
  @override
  Uint8List decrypt(
    List<int> cipherText, {
    required List<int> nonce,
    List<int>? aad,
    List<int>? tag,
  }) =>
      _box.decrypt(cipherText, nonce, aad, tag);

  /// Returns a new random nonce of 12 bytes, then what [encrypt] returns
  /// for it: the ciphertext and the tag.
  ///
  /// Throws [ArgumentError] if the [message] or the [aad] is longer than
  /// 2^36 bytes, and [StateError] after [AES.dispose].
  @override
  Uint8List seal(List<int> message, {List<int>? aad}) =>
      _box.seal(message, aad);

  /// Checks and decrypts the [box] that [seal] made, and returns the
  /// message.
  ///
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [box] is shorter than a nonce and a tag, [ArgumentError] if the [aad]
  /// is longer than 2^36 bytes, and [StateError] after [AES.dispose].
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
  /// [AEAD.sealer] describes. It can be used again.
  ///
  /// Throws [ArgumentError] if the data grows longer than 2^48 bytes or the
  /// [aad] is longer than 2^36 bytes, and [StateError] after [AES.dispose];
  /// so does a stream that is still running when it is called, at its next
  /// chunk.
  @override
  Converter<List<int>, List<int>> sealer({List<int>? aad}) => _box.sealer(aad);

  /// Returns a converter that decrypts what [sealer] made: each chunk goes
  /// out only once its tag matches. It can be used again.
  ///
  /// Throws [AuthenticationException] if a chunk was changed, moved, cut,
  /// added or taken away, or the stream ends early; [ArgumentError] if the
  /// [aad] is longer than 2^36 bytes; and [StateError] after [AES.dispose];
  /// so does a stream that is still running when it is called, at its next
  /// chunk.
  @override
  Converter<List<int>, List<int>> opener({List<int>? aad}) => _box.opener(aad);
}

/// The work of an [AESGCMSIV].
final class _GCMSIVBox extends AEADCore {
  const _GCMSIVBox(this._aes);

  /// The [AES] object that holds the round keys of the key-generating key.
  final AES _aes;

  @override
  int get nonceSize => 12;

  @override
  int get tagSize => 16;

  /// P_MAX of RFC 8452: 2^36 bytes.
  @override
  int get maxLength => 68719476736;

  @override
  bool get macsMessage => true;

  @override
  void check() => _aes._check();

  @override
  String get streamName => 'AES-GCM-SIV';

  @override
  Uint8List streamKey() => _aes._key();

  @override
  AEADCore streamCore(Uint8List key) =>
      AES._from(key, 0, key.length).gcmSiv()._box;

  @override
  void eraseKey() => _aes.dispose();

  /// A_MAX of RFC 8452: 2^36 bytes.
  @override
  void checkAAD(List<int>? aad) {
    if (aad != null && aad.length > 68719476736) {
      _aadTooLong(aad.length);
    }
  }

  @pragma('vm:never-inline')
  static Never _aadTooLong(int n) =>
      throw ArgumentError.value(n, 'aad', 'longer than 68719476736 bytes');

  /// Derives the keys of the [nonce] (section 4 of RFC 8452), and feeds the
  /// additional data to POLYVAL.
  @override
  AEADMessage begin(Uint8List nonce, List<int>? aad, int length) {
    final rk = _aes._encryption();
    final n0 = readUint32(nonce, 0, msbFirst: true);
    final n1 = readUint32(nonce, 4, msbFirst: true);
    final n2 = readUint32(nonce, 8, msbFirst: true);

    // The first 8 bytes of AES(K, le32(i) || nonce) for each i: the
    // message-authentication key from the first two, the message-encryption
    // key from the rest, as big-endian words.
    final count = rk.length == 44 ? 4 : 6;
    final hk = Uint32List(4);
    final ek = Uint32List((count - 2) << 1);
    final block = Uint32List(4);
    for (int i = 0; i < count; ++i) {
      block[0] = i << 24;
      block[1] = n0;
      block[2] = n1;
      block[3] = n2;
      AESCore.$encrypt(block, rk);
      final key = i < 2 ? hk : ek;
      final j = (i < 2 ? i : i - 2) << 1;
      key[j] = block[0];
      key[j + 1] = block[1];
    }

    // POLYVAL with the key H is GHASH with the key mulX_GHASH(ByteReverse(H))
    // over the blocks in reverse, reversed (RFC 8452, Appendix A).
    int v0 = AESCore.$swap32(hk[3]);
    int v1 = AESCore.$swap32(hk[2]);
    int v2 = AESCore.$swap32(hk[1]);
    int v3 = AESCore.$swap32(hk[0]);
    final c = v3 & 1;
    v3 = (v3 >>> 1) | ((v2 & 1) << 31);
    v2 = (v2 >>> 1) | ((v1 & 1) << 31);
    v1 = (v1 >>> 1) | ((v0 & 1) << 31);
    v0 = (v0 >>> 1) ^ (0xE1000000 & -c);
    final h = Uint32List(64);
    _hashTable(h, v0, v1, v2, v3);

    final a = aad?.length ?? 0;
    final message = _GCMSIVMessage(
      AESCore.$expandEncryptionKeyBE(ek),
      h,
      n0,
      n1,
      n2,
      a,
    );
    wipe(hk);
    wipe(ek);
    wipe(block);
    if (a > 0) {
      message._absorbAAD(aad!, a);
    }
    return message;
  }
}

/// One message of an [AESGCMSIV]: POLYVAL over the additional data and the
/// message, which makes the tag, and the counter blocks from the tag, which
/// make the keystream. It takes the whole message in one call of each
/// method, as [AEADCore] gives it.
final class _GCMSIVMessage extends AEADMessage {
  _GCMSIVMessage(
    this._rk,
    this._h,
    this._n0,
    this._n1,
    this._n2,
    this._aadLength,
  );

  /// The round keys of the message-encryption key.
  final Uint32List _rk;

  /// The GHASH table that computes POLYVAL with the message-authentication
  /// key.
  final Uint32List _h;

  /// The nonce, as big-endian words.
  final int _n0, _n1, _n2;

  /// The bytes of additional data.
  final int _aadLength;

  /// POLYVAL so far, as GHASH holds it: each block's bytes in reverse, as
  /// little-endian words.
  final Uint32List _y = Uint32List(4);

  /// The tag, as big-endian words, once it is made.
  Uint32List? _tag;

  /// The counter block of the next keystream block: word 0 holds the 32-bit
  /// counter as its value, which wraps within itself, and words 1 to 3 the
  /// rest as big-endian words.
  final Uint32List _counter = Uint32List(4);

  /// The current block of keystream, as little-endian words.
  final Uint32List _block = Uint32List(4);

  /// The bytes of message fed to POLYVAL.
  @override
  int length = 0;

  /// Feeds the [n] bytes of [aad] to POLYVAL, padded with zeros to a whole
  /// block.
  void _absorbAAD(List<int> aad, int n) {
    final y = _y;
    final h = _h;
    int i = 0;
    for (; i + 16 <= n; i += 16) {
      y[0] ^= readUint32(aad, i + 12, msbFirst: true);
      y[1] ^= readUint32(aad, i + 8, msbFirst: true);
      y[2] ^= readUint32(aad, i + 4, msbFirst: true);
      y[3] ^= readUint32(aad, i, msbFirst: true);
      _multiply128(y, h);
    }
    if (i < n) {
      for (int p = 0; i < n; ++i, ++p) {
        y[3 - (p >>> 2)] ^= (aad[i] & 0xFF) << ((3 - (p & 3)) << 3);
      }
      _multiply128(y, h);
    }
  }

  /// Starts the counter blocks at the tag, given as big-endian words, with
  /// the top bit of its last byte set.
  void _start(int t0, int t1, int t2, int t3) {
    final c = _counter;
    c[0] = AESCore.$swap32(t0);
    c[1] = t1;
    c[2] = t2;
    c[3] = t3 | 0x80;
  }

  /// Makes the next block of keystream: encrypts the counter block, and
  /// moves the counter on.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  void _next() {
    final c = _counter;
    final b = _block;
    b[0] = AESCore.$swap32(c[0]);
    b[1] = c[1];
    b[2] = c[2];
    b[3] = c[3];
    c[0] = (c[0] + 1) & _mask32;
    AESCore.$encrypt(b, _rk);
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

  /// Feeds the message in [data] from [start] to [end] to POLYVAL, padded
  /// with zeros to a whole block.
  @override
  void authenticate(Uint8List data, int start, int end) {
    final y = _y;
    final h = _h;
    int i = start;
    length += end - start;

    // Whole blocks, a word at a time
    if (i + 16 <= end && (i & 3) == 0) {
      final data32 = Uint32List.view(
        data.buffer,
        data.offsetInBytes,
        data.length >>> 2,
      );
      for (int j = i >>> 2; i + 16 <= end; i += 16, j += 4) {
        y[0] ^= AESCore.$swap32(data32[j + 3]);
        y[1] ^= AESCore.$swap32(data32[j + 2]);
        y[2] ^= AESCore.$swap32(data32[j + 1]);
        y[3] ^= AESCore.$swap32(data32[j]);
        _multiply128(y, h);
      }
    }

    // The bytes left, a byte at a time, each block padded with zeros
    while (i < end) {
      final stop = i + 16 < end ? i + 16 : end;
      for (int p = 0; i < stop; ++i, ++p) {
        y[3 - (p >>> 2)] ^= data[i] << ((3 - (p & 3)) << 3);
      }
      _multiply128(y, h);
    }
  }

  /// The tag covers the message and starts the keystream, so POLYVAL reads
  /// the whole message first.
  @override
  void encrypt(Uint8List data, int start, int end) {
    authenticate(data, start, end);
    final t = _makeTag();
    _start(t[0], t[1], t[2], t[3]);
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

  /// Ends POLYVAL with the bit lengths of the additional data and the
  /// message, XORs the nonce into it, clears the top bit of its last byte,
  /// and encrypts it into the tag.
  Uint32List _makeTag() {
    final y = _y;
    // The length block, the bit lengths as 64 little-endian bits each, in
    // reverse: the message's, then the additional data's
    _xor128(y, length, _aadLength);
    _multiply128(y, _h);
    // POLYVAL is y in reverse: its big-endian words are y[3] to y[0]
    final tag = Uint32List(4)
      ..[0] = y[3] ^ _n0
      ..[1] = y[2] ^ _n1
      ..[2] = y[1] ^ _n2
      ..[3] = y[0] & 0xFFFFFF7F;
    AESCore.$encrypt(tag, _rk);
    return _tag = tag;
  }

  /// Returns the 16-byte tag.
  @override
  Uint8List finish() {
    final t = _tag ?? _makeTag();
    final tag = Uint8List(16);
    for (int i = 0; i < 16; ++i) {
      tag[i] = t[i >>> 2] >>> ((3 - (i & 3)) << 3);
    }
    return tag;
  }

  /// Zeroes the round keys of the message-encryption key, the GHASH table
  /// of the message-authentication key, POLYVAL so far, the tag, the
  /// counter block and the current block of keystream.
  @override
  @pragma('vm:never-inline')
  void erase() {
    wipe(_rk);
    wipe(_h);
    wipe(_y);
    final tag = _tag;
    if (tag != null) wipe(tag);
    wipe(_counter);
    wipe(_block);
  }
}
