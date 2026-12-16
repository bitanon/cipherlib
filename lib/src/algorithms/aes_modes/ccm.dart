// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES in Counter with CBC-MAC mode (CCM), made by [AES.ccm]: a CBC-MAC of
/// the message makes its tag, and AES in counter mode encrypts both, so a
/// changed message is refused before any byte of it is returned.
///
/// ```dart
/// final ccm = AES(key).ccm();
/// final sealed = ccm.seal(message, aad: header);
/// // Throws AuthenticationException if sealed or header was changed
/// final opened = ccm.open(sealed, aad: header);
/// ```
///
/// [encrypt] returns the ciphertext, then the tag, as RFC 3610 and NIST
/// SP 800-38C lay them out, and [seal] puts the nonce in front of that. The
/// nonce leaves `15 - nonceSize` bytes for the message length, so a message
/// may be up to 2^(8 * (15 - [nonceSize])) - 1 bytes long: 16 MiB - 1 with
/// the 12-byte default, 65,535 bytes with a 13-byte nonce.
///
/// A guess passes a tag of [tagSize] bytes once in 2^(8 * [tagSize])
/// tries, once in about 4 billion for the shortest, 4 bytes. Keep the
/// 16-byte default unless a protocol fixes a shorter tag.
///
/// CCM needs the length of the message before its MAC can start, so it has
/// no single-tag stream: decrypt in memory, or use [sealer] and [opener]
/// for data too large for memory.
///
/// This implementation follows the specification from
/// [RFC 3610 - Counter with CBC-MAC (CCM)][spec].
///
/// [spec]: https://datatracker.ietf.org/doc/html/rfc3610
///
/// {@category Authenticated encryption}
final class AESCCM implements AEAD {
  const AESCCM._(this._box);

  final _CCMBox _box;

  @override
  String get name => "AES/CCM/${Padding.none.name}";

  /// The length of a nonce in bytes: 7 to 13, 12 by default.
  @override
  int get nonceSize => _box.nonceSize;

  /// The length of a tag in bytes: 4, 6, 8, 10, 12, 14 or 16, 16 by
  /// default.
  @override
  int get tagSize => _box.tagSize;

  /// Returns the [message] encrypted under the [nonce], then its tag.
  ///
  /// Throws [ArgumentError] if the [nonce] is not [nonceSize] bytes, the
  /// [message] is too long for its length field or the [aad] is longer
  /// than 2^32 - 1 bytes, and [StateError] after [AES.dispose].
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
  /// not [nonceSize] bytes, a [tag] is not [tagSize] bytes or the [aad] is
  /// longer than 2^32 - 1 bytes; and [StateError] after [AES.dispose].
  @override
  Uint8List decrypt(
    List<int> cipherText, {
    required List<int> nonce,
    List<int>? aad,
    List<int>? tag,
  }) =>
      _box.decrypt(cipherText, nonce, aad, tag);

  /// Returns a new random nonce of [nonceSize] bytes, then what [encrypt]
  /// returns for it: the ciphertext and the tag.
  ///
  /// Throws what [encrypt] throws, and [UnsupportedError] if [nonceSize] is
  /// under 12 bytes, too short to pick at random.
  @override
  Uint8List seal(List<int> message, {List<int>? aad}) =>
      _box.seal(message, aad);

  /// Checks and decrypts the [box] that [seal] made, and returns the
  /// message.
  ///
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [box] is shorter than a nonce and a tag, [UnsupportedError] if
  /// [nonceSize] is under 12 bytes, and [StateError] after [AES.dispose].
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
  /// [AEAD.sealer] describes. Its chunks take a 12-byte nonce and a 16-byte
  /// tag, whatever the [nonceSize] and [tagSize] of this object. It can be
  /// used again.
  ///
  /// Throws [ArgumentError] if the data grows longer than 2^48 bytes or the
  /// [aad] is longer than 2^32 - 1 bytes, and [StateError] after
  /// [AES.dispose]; so does a stream that is still running when it is
  /// called, at its next chunk.
  @override
  Converter<List<int>, List<int>> sealer({List<int>? aad}) => _box.sealer(aad);

  /// Returns a converter that decrypts what [sealer] made: each chunk goes
  /// out only once its tag matches. It can be used again.
  ///
  /// Throws [AuthenticationException] if a chunk was changed, moved, cut,
  /// added or taken away, or the stream ends early; [ArgumentError] if the
  /// [aad] is longer than 2^32 - 1 bytes; and [StateError] after
  /// [AES.dispose]; so does a stream that is still running when it is
  /// called, at its next chunk.
  @override
  Converter<List<int>, List<int>> opener({List<int>? aad}) => _box.opener(aad);
}

/// The work of an [AESCCM].
final class _CCMBox extends AEADCore {
  const _CCMBox(this._aes, this.nonceSize, this.tagSize);

  /// The [AES] object that holds the round keys.
  final AES _aes;

  @override
  final int nonceSize;

  @override
  final int tagSize;

  /// The length field of `15 - nonceSize` bytes holds up to
  /// 2^(8 * (15 - nonceSize)) - 1. With a nonce of 7 or 8 bytes the limit is
  /// past any list.
  @override
  int get maxLength => switch (nonceSize) {
        9 => 281474976710655,
        10 => 1099511627775,
        11 => 4294967295,
        12 => 16777215,
        13 => 65535,
        _ => -1,
      };

  @override
  bool get macsMessage => true;

  @override
  void check() => _aes._check();

  @override
  String get streamName => 'AES-CCM';

  @override
  Uint8List streamKey() => _aes._key();

  @override
  AEADCore streamCore(Uint8List key) =>
      AES._from(key, 0, key.length).ccm()._box;

  @override
  void eraseKey() => _aes.dispose();

  /// RFC 3610 encodes a length of 2^32 or more in 10 bytes; this
  /// implementation stops at the 6-byte form.
  @override
  void checkAAD(List<int>? aad) {
    if (aad != null && aad.length > 0xFFFFFFFF) {
      _aadTooLong(aad.length);
    }
  }

  @pragma('vm:never-inline')
  static Never _aadTooLong(int n) =>
      throw ArgumentError.value(n, 'aad', 'longer than 4294967295 bytes');

  /// Starts the CBC-MAC with the block B_0 and the additional data, and
  /// the counter blocks A_i.
  @override
  AEADMessage begin(Uint8List nonce, List<int>? aad, int length) {
    final rk = _aes._encryption();
    final n = nonce.length;
    final q = 15 - n;
    final a = aad?.length ?? 0;
    final b = Uint8List(16);

    // A_0: flags | nonce | 0; S_0 = E(A_0) masks the tag
    b[0] = q - 1;
    b.setRange(1, 1 + n, nonce);
    final counter = Uint32List(4);
    for (int i = 0; i < 4; ++i) {
      counter[i] = readUint32(b, i << 2, msbFirst: true);
    }
    final s0 = Uint32List.fromList(counter);
    AESCore.$encrypt(s0, rk);

    // B_0: flags | nonce | message length
    b[0] = (a > 0 ? 0x40 : 0) | (((tagSize - 2) >>> 1) << 3) | (q - 1);
    for (int i = 15, v = length; i > n; --i, v = v ~/ 256) {
      b[i] = v;
    }
    final x = Uint32List(4);
    for (int i = 0; i < 4; ++i) {
      x[i] = readUint32(b, i << 2, msbFirst: true);
    }
    AESCore.$encrypt(x, rk);

    final message = _CCMMessage(rk, x, counter, s0);
    if (a > 0) {
      message._absorbAAD(aad!, a);
    }
    return message;
  }
}

/// One message of an [AESCCM]: the CBC-MAC of the message, and the counter
/// blocks that make its keystream. It takes the whole message in one call
/// of each method, as [AEADCore] gives it.
final class _CCMMessage extends AEADMessage {
  _CCMMessage(this._rk, this._x, this._counter, this._s0);

  /// The round keys for encryption.
  final Uint32List _rk;

  /// The CBC-MAC state X_i, as big-endian words.
  final Uint32List _x;

  /// The counter block A_i of the current keystream block, as big-endian
  /// words.
  final Uint32List _counter;

  /// S_0 = E(A_0), as big-endian words: it masks the tag.
  final Uint32List _s0;

  /// The current block of keystream, as little-endian words.
  final Uint32List _block = Uint32List(4);

  /// The bytes of message fed to the CBC-MAC.
  @override
  int length = 0;

  /// Feeds the length of the additional data, 2 bytes or 0xFFFE and 4
  /// bytes, then its [n] bytes, to the CBC-MAC, padded with zeros to a
  /// whole block.
  void _absorbAAD(List<int> aad, int n) {
    final x = _x;
    int p;
    if (n < 0xFF00) {
      x[0] ^= n << 16;
      p = 2;
    } else {
      x[0] ^= 0xFFFE0000 | (n >>> 16);
      x[1] ^= (n & 0xFFFF) << 16;
      p = 6;
    }
    for (int i = 0; i < n; ++i) {
      x[p >>> 2] ^= (aad[i] & 0xFF) << ((3 - (p & 3)) << 3);
      if (++p == 16) {
        AESCore.$encrypt(x, _rk);
        p = 0;
      }
    }
    if (p != 0) {
      AESCore.$encrypt(x, _rk);
    }
  }

  /// Makes the next block of keystream S_i: moves the counter on, and
  /// encrypts it. The counter field ends the block; a carry past word 3
  /// stays inside it, as the message limit keeps the counter in range.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  void _next() {
    final c = _counter;
    final b = _block;
    c[3] = (c[3] + 1) & _mask32;
    if (c[3] == 0) {
      // Only after 2^32 blocks, 64 GiB, more than a test can encrypt
      // coverage:ignore-start
      c[2] = (c[2] + 1) & _mask32;
      // coverage:ignore-end
    }
    b[0] = c[0];
    b[1] = c[1];
    b[2] = c[2];
    b[3] = c[3];
    AESCore.$encrypt(b, _rk);
    b[0] = AESCore.$swap32(b[0]);
    b[1] = AESCore.$swap32(b[1]);
    b[2] = AESCore.$swap32(b[2]);
    b[3] = AESCore.$swap32(b[3]);
  }

  /// XORs the keystream S_1, S_2, ... into [data] from [start] to [end].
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

  /// Feeds the message in [data] from [start] to [end] to the CBC-MAC,
  /// padded with zeros to a whole block.
  @override
  void authenticate(Uint8List data, int start, int end) {
    final x = _x;
    final rk = _rk;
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
        x[0] ^= AESCore.$swap32(data32[j]);
        x[1] ^= AESCore.$swap32(data32[j + 1]);
        x[2] ^= AESCore.$swap32(data32[j + 2]);
        x[3] ^= AESCore.$swap32(data32[j + 3]);
        AESCore.$encrypt(x, rk);
      }
    }

    // The bytes left, a byte at a time
    int p = 0;
    for (; i < end; ++i) {
      x[p >>> 2] ^= data[i] << ((3 - (p & 3)) << 3);
      if (++p == 16) {
        AESCore.$encrypt(x, rk);
        p = 0;
      }
    }
    if (p != 0) {
      AESCore.$encrypt(x, rk);
    }
  }

  /// The MAC reads the message, so it goes first.
  @override
  void encrypt(Uint8List data, int start, int end) {
    authenticate(data, start, end);
    xor(data, start, end);
  }

  /// Returns the tag, U = T ^ S_0, in 16 bytes.
  @override
  Uint8List finish() {
    final x = _x;
    final s = _s0;
    final tag = Uint8List(16);
    for (int i = 0; i < 16; ++i) {
      tag[i] = (x[i >>> 2] ^ s[i >>> 2]) >>> ((3 - (i & 3)) << 3);
    }
    return tag;
  }

  /// Zeroes the CBC-MAC state, the counter block, the tag mask and the
  /// current block of keystream. The round keys belong to the [AES]
  /// object.
  @override
  @pragma('vm:never-inline')
  void erase() {
    wipe(_x);
    wipe(_counter);
    wipe(_s0);
    wipe(_block);
  }
}
