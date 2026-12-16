// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// True only on the web (dart2js), where an `int` is a JavaScript number;
/// the VM and dart2wasm compile the checks on it away.
const bool _isJS = identical(1, 1.0);

/// The reduction of the 4 bits shifted out by a 4-bit right shift in GHASH:
/// `r * x^128 mod P` for each 4-bit `r`, in the top 16 bits of a word.
/// Same values as `rem_4bit` in OpenSSL's `gcm128.c`.
const List<int> _rem4bit = <int>[
  0x00000000, 0x1C200000, 0x38400000, 0x24600000, //
  0x70800000, 0x6CA00000, 0x48C00000, 0x54E00000,
  0xE1000000, 0xFD200000, 0xD9400000, 0xC5600000,
  0x91800000, 0x8DA00000, 0xA9C00000, 0xB5E00000,
];

/// AES in Galois/Counter Mode (GCM), made by [AES.gcm]: AES in counter mode
/// encrypts the message, and GHASH, a multiplication in GF(2^128), makes
/// its tag, so a changed message is refused before any byte of it is
/// returned.
///
/// ```dart
/// final gcm = AES(key).gcm();
/// final sealed = gcm.seal(message, aad: header);
/// // Throws AuthenticationException if sealed or header was changed
/// final opened = gcm.open(sealed, aad: header);
/// ```
///
/// Its output is the same as Go's `crypto/cipher` GCM and OpenSSL's:
/// [encrypt] returns the ciphertext, then the tag, and [seal] puts the
/// nonce in front of that. The tag covers the additional data and the
/// ciphertext. A message may be up to 2^36 - 32 bytes long.
///
/// [seal] picks a random nonce for each message. Random 12-byte nonces may
/// repeat after about 2^32 messages under one key, and a repeated nonce
/// exposes both messages and lets anyone forge tags under the key.
///
/// The GHASH table of the key is built by the first [AES.gcm], and kept in
/// the [AES] object until [AES.dispose] zeroes it.
///
/// This implementation follows the specification from [(NIST SP 800-38D) -
/// Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode
/// (GCM) and GMAC][spec].
///
/// [spec]: https://csrc.nist.gov/pubs/sp/800/38/d/final
///
/// {@category Authenticated encryption}
final class AESGCM implements AEAD {
  const AESGCM._(this._box);

  final _GCMBox _box;

  @override
  String get name => "AES/GCM/${Padding.none.name}";

  /// The length of a nonce in bytes: 1 or more, 12 by default.
  @override
  int get nonceSize => _box.nonceSize;

  /// The length of a tag in bytes: 12 to 16, 16 by default.
  @override
  int get tagSize => _box.tagSize;

  /// Returns the [message] encrypted under the [nonce], then its tag.
  ///
  /// Throws [ArgumentError] if the [nonce] is not [nonceSize] bytes or the
  /// [message] is longer than 2^36 - 32 bytes, and [StateError] after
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
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [cipherText] is shorter than a tag; [ArgumentError] if the [nonce] is
  /// not [nonceSize] bytes or a [tag] is not [tagSize] bytes; and
  /// [StateError] after [AES.dispose].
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
  /// Throws [ArgumentError] if the [message] is longer than 2^36 - 32
  /// bytes, [UnsupportedError] if [nonceSize] is under 12 bytes, too short
  /// to pick at random, and [StateError] after [AES.dispose].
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

  /// Returns a converter that does what [encrypt] does. In a stream, each
  /// input chunk gives its ciphertext, and the tag comes when the stream
  /// ends, so the output is what [encrypt] returns.
  ///
  /// The converter can be used once: one nonce must never encrypt two
  /// messages. A second use throws [StateError].
  ///
  /// Throws what [encrypt] throws for the [nonce], and [StateError] after
  /// [AES.dispose]; so does a stream that is still running when it is
  /// called, at its next chunk. A stream that grows longer than 2^36 - 32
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
  /// holding back the last [tagSize] bytes, and checks the tag when it
  /// ends. A stream that does not end cleanly, ending with an
  /// [AuthenticationException], gave out a message that may have been
  /// changed: use none of it until the stream is done. For data that you
  /// encrypt yourself, prefer [seal] and [open].
  ///
  /// The converter can be used again: each message starts from the
  /// [nonce].
  ///
  /// Throws what [decrypt] throws for the [nonce], and [StateError] after
  /// [AES.dispose]; so does a stream that is still running when it is
  /// called, at its next chunk.
  Converter<List<int>, List<int>> unverifiedDecryptor({
    required List<int> nonce,
    List<int>? aad,
  }) =>
      _box.unverifiedDecryptor(nonce, aad);

  /// Returns a converter that encrypts data of any size in chunks of 64
  /// KiB, each checked on its own by [opener], in the format that
  /// [AEAD.sealer] describes. Its chunks take a 12-byte nonce and a 16-byte
  /// tag, whatever the [nonceSize] and [tagSize] of this object. It can be
  /// used again.
  ///
  /// Throws [ArgumentError] if the data grows longer than 2^48 bytes, and
  /// [StateError] after [AES.dispose]; so does a stream that is still
  /// running when it is called, at its next chunk.
  @override
  Converter<List<int>, List<int>> sealer({List<int>? aad}) => _box.sealer(aad);

  /// Returns a converter that decrypts what [sealer] made: each chunk goes
  /// out only once its tag matches. It can be used again.
  ///
  /// Throws [AuthenticationException] if a chunk was changed, moved, cut,
  /// added or taken away, or the stream ends early, and [StateError] after
  /// [AES.dispose]; so does a stream that is still running when it is
  /// called, at its next chunk.
  @override
  Converter<List<int>, List<int>> opener({List<int>? aad}) => _box.opener(aad);
}

/// The work of an [AESGCM].
final class _GCMBox extends AEADCore {
  const _GCMBox(this._aes, this.nonceSize, this.tagSize);

  /// The [AES] object that holds the round keys and the GHASH table.
  final AES _aes;

  @override
  final int nonceSize;

  @override
  final int tagSize;

  /// The 32-bit counter of the blocks starts at 2, and must not come back
  /// to the block that masks the tag: 2^32 - 2 blocks of 16 bytes.
  @override
  int get maxLength => 68719476704;

  @override
  void check() => _aes._check();

  @override
  String get streamName => 'AES-GCM';

  @override
  Uint8List streamKey() => _aes._key();

  @override
  AEADCore streamCore(Uint8List key) =>
      AES._from(key, 0, key.length).gcm()._box;

  @override
  void eraseKey() => _aes.dispose();

  /// Derives the first counter block from the nonce, and the block that
  /// masks the tag from it.
  @override
  AEADMessage begin(Uint8List nonce, List<int>? aad, int length) {
    final rk = _aes._encryption();
    final h = _aes._ghash;
    final counter = Uint32List(4);
    final n = nonce.length;
    if (n == 12) {
      // J0 = nonce || 1
      counter[0] = readUint32(nonce, 0, msbFirst: true);
      counter[1] = readUint32(nonce, 4, msbFirst: true);
      counter[2] = readUint32(nonce, 8, msbFirst: true);
      counter[3] = 1;
    } else {
      // J0 = GHASH(nonce || 0-pad || 0^64 || bit length of the nonce)
      _ghashAbsorb(counter, h, nonce, n);
      _xor128(counter, 0, n);
      _multiply128(counter, h);
      counter[0] = AESCore.$swap32(counter[0]);
      counter[1] = AESCore.$swap32(counter[1]);
      counter[2] = AESCore.$swap32(counter[2]);
      counter[3] = AESCore.$swap32(counter[3]);
    }
    // E(K, J0) masks the tag
    final mask = Uint32List(4)
      ..[0] = counter[0]
      ..[1] = counter[1]
      ..[2] = counter[2]
      ..[3] = counter[3];
    AESCore.$encrypt(mask, rk);
    mask[0] = AESCore.$swap32(mask[0]);
    mask[1] = AESCore.$swap32(mask[1]);
    mask[2] = AESCore.$swap32(mask[2]);
    mask[3] = AESCore.$swap32(mask[3]);
    final a = aad?.length ?? 0;
    final message = _GCMMessage(rk, h, counter, mask, a);
    if (a > 0) {
      _ghashAbsorb(message._tag, h, aad!, a);
    }
    return message;
  }
}

/// One message of an [AESGCM]: the counter blocks that make its keystream,
/// and GHASH over the additional data and the ciphertext.
final class _GCMMessage extends AEADMessage {
  _GCMMessage(this._rk, this._h, this._counter, this._mask, this._aadLength);

  /// The round keys for encryption.
  final Uint32List _rk;

  /// The GHASH table of the key.
  final Uint32List _h;

  /// The counter block of the current keystream block, as big-endian
  /// words: word 3 is the 32-bit counter, which wraps within itself.
  final Uint32List _counter;

  /// E(K, J0), as little-endian words: it masks the tag.
  final Uint32List _mask;

  /// The bytes of additional data.
  final int _aadLength;

  /// The current block of keystream, as little-endian words.
  final Uint32List _block = Uint32List(4);

  /// The bytes of [_block] used so far: 16 when the next byte needs a new
  /// block.
  int _k = 16;

  /// GHASH so far, as little-endian words. The ciphertext of a partial
  /// block is XORed into it, and it is multiplied by H once the block is
  /// whole, or when the message ends.
  final Uint32List _tag = Uint32List(4);

  /// The bytes of ciphertext fed to GHASH so far.
  @override
  int length = 0;

  /// Makes the next block of keystream: moves the counter on, and encrypts
  /// it.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  void _next() {
    final c = _counter;
    final b = _block;
    c[3] = (c[3] + 1) & _mask32;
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

  @override
  void xor(Uint8List data, int start, int end) {
    final b = _block;
    int i = start;
    int k = _k;

    // The rest of the current block, a byte at a time
    for (; k < 16 && i < end; ++k, ++i) {
      data[i] ^= b[k >>> 2] >>> ((k & 3) << 3);
    }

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
    for (; i < end; ++i, ++k) {
      if (k == 16) {
        _next();
        k = 0;
      }
      data[i] ^= b[k >>> 2] >>> ((k & 3) << 3);
    }
    _k = k;
  }

  @override
  void authenticate(Uint8List data, int start, int end) {
    final t = _tag;
    final h = _h;
    int i = start;
    int p = length & 15;
    length += end - start;

    // The rest of a partial block
    if (p != 0) {
      for (; p < 16 && i < end; ++p, ++i) {
        t[p >>> 2] ^= data[i] << ((p & 3) << 3);
      }
      if (p < 16) {
        return;
      }
      _multiply128(t, h);
    }

    // Whole blocks, a word at a time
    if (i + 16 <= end && (i & 3) == 0) {
      final data32 = Uint32List.view(
        data.buffer,
        data.offsetInBytes,
        data.length >>> 2,
      );
      for (int j = i >>> 2; i + 16 <= end; i += 16, j += 4) {
        t[0] ^= data32[j];
        t[1] ^= data32[j + 1];
        t[2] ^= data32[j + 2];
        t[3] ^= data32[j + 3];
        _multiply128(t, h);
      }
    }

    // The bytes left, a byte at a time
    for (p = 0; i < end; ++i) {
      t[p >>> 2] ^= data[i] << ((p & 3) << 3);
      if (++p == 16) {
        _multiply128(t, h);
        p = 0;
      }
    }
  }

  /// Encrypts and feeds GHASH in one pass. In an encryption the keystream
  /// and GHASH stand at the same byte of their blocks.
  @override
  void encrypt(Uint8List data, int start, int end) {
    final b = _block;
    final t = _tag;
    final h = _h;
    int i = start;
    int k = _k;
    int c, j, x0, x1, x2, x3;
    length += end - start;

    // The rest of the current block, a byte at a time
    if (k < 16) {
      for (; k < 16 && i < end; ++k, ++i) {
        c = (data[i] ^ (b[k >>> 2] >>> ((k & 3) << 3))) & 0xFF;
        data[i] = c;
        t[k >>> 2] ^= c << ((k & 3) << 3);
      }
      if (k < 16) {
        _k = k;
        return;
      }
      _multiply128(t, h);
    }

    // Whole blocks, a word at a time
    if (i + 16 <= end && (i & 3) == 0) {
      final data32 = Uint32List.view(
        data.buffer,
        data.offsetInBytes,
        data.length >>> 2,
      );
      for (j = i >>> 2; i + 16 <= end; i += 16, j += 4) {
        _next();
        x0 = b[0] ^ data32[j];
        x1 = b[1] ^ data32[j + 1];
        x2 = b[2] ^ data32[j + 2];
        x3 = b[3] ^ data32[j + 3];
        data32[j] = x0;
        data32[j + 1] = x1;
        data32[j + 2] = x2;
        data32[j + 3] = x3;
        t[0] ^= x0;
        t[1] ^= x1;
        t[2] ^= x2;
        t[3] ^= x3;
        _multiply128(t, h);
      }
    }

    // The bytes left, a byte at a time
    for (; i < end; ++i, ++k) {
      if (k == 16) {
        _next();
        k = 0;
      }
      c = (data[i] ^ (b[k >>> 2] >>> ((k & 3) << 3))) & 0xFF;
      data[i] = c;
      t[k >>> 2] ^= c << ((k & 3) << 3);
      if (k == 15) {
        _multiply128(t, h);
      }
    }
    _k = k;
  }

  /// Ends GHASH with the bit lengths of the additional data and the
  /// ciphertext, masks it, and returns the 16-byte tag.
  @override
  Uint8List finish() {
    final t = _tag;
    final h = _h;
    if ((length & 15) != 0) {
      _multiply128(t, h);
    }
    _xor128(t, _aadLength, length);
    _multiply128(t, h);
    final m = _mask;
    final tag = Uint8List(16);
    for (int i = 0; i < 16; ++i) {
      tag[i] = (t[i >>> 2] ^ m[i >>> 2]) >>> ((i & 3) << 3);
    }
    return tag;
  }

  /// Zeroes the counter block, the tag mask, the current block of
  /// keystream and GHASH so far. The round keys and the GHASH table belong
  /// to the [AES] object.
  @override
  @pragma('vm:never-inline')
  void erase() {
    wipe(_counter);
    wipe(_mask);
    wipe(_block);
    wipe(_tag);
  }
}

/// Builds the GHASH table of the round keys [rk] in [h], for H = E(K, 0).
void _ghashTable(Uint32List rk, Uint32List h) {
  final block = Uint32List(4);
  AESCore.$encrypt(block, rk); // H = E(K, 0), big-endian
  _hashTable(h, block[0], block[1], block[2], block[3]);
  wipe(block);
}

/// Builds in [h] the table of the GHASH key H, given as the big-endian
/// words [v0] to [v3]: H * n for every 4-bit n, as big-endian words. The
/// bits of n are, from the highest, the coefficients of x^0, x^1, x^2 and
/// x^3.
void _hashTable(Uint32List h, int v0, int v1, int v2, int v3) {
  int i, j, c;
  h[32] = v0;
  h[33] = v1;
  h[34] = v2;
  h[35] = v3;
  for (i = 16; i >= 4; i >>>= 1) {
    // H * x^k: shift right by one bit, reducing by P
    c = v3 & 1;
    v3 = (v3 >>> 1) | ((v2 & 1) << 31);
    v2 = (v2 >>> 1) | ((v1 & 1) << 31);
    v1 = (v1 >>> 1) | ((v0 & 1) << 31);
    v0 = (v0 >>> 1) ^ (0xE1000000 & -c);
    h[i] = v0;
    h[i + 1] = v1;
    h[i + 2] = v2;
    h[i + 3] = v3;
  }
  for (i = 8; i <= 32; i <<= 1) {
    for (j = 4; j < i; j += 4) {
      h[i + j] = h[i] ^ h[j];
      h[i + j + 1] = h[i + 1] ^ h[j + 1];
      h[i + j + 2] = h[i + 2] ^ h[j + 2];
      h[i + j + 3] = h[i + 3] ^ h[j + 3];
    }
  }
}

/// Feeds the first [n] bytes of [data], each as its low 8 bits, to the
/// GHASH state [y], in 16-byte blocks, the last one padded with zeros.
void _ghashAbsorb(Uint32List y, Uint32List h, List<int> data, int n) {
  int i, p;
  for (i = 0; i + 16 <= n; i += 16) {
    y[0] ^= readUint32(data, i);
    y[1] ^= readUint32(data, i + 4);
    y[2] ^= readUint32(data, i + 8);
    y[3] ^= readUint32(data, i + 12);
    _multiply128(y, h);
  }
  if (i < n) {
    for (p = 0; i < n; ++i, ++p) {
      y[p >>> 2] ^= (data[i] & 0xFF) << ((p & 3) << 3);
    }
    _multiply128(y, h);
  }
}

/// XORs the bit lengths `a << 3` and `b << 3`, each as 64 big-endian bits,
/// into [T], whose words are little-endian.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
void _xor128(Uint32List T, int a, int b) {
  if (_isJS) {
    // coverage:ignore-start
    T[0] ^= AESCore.$swap32(a ~/ 0x20000000);
    T[1] ^= AESCore.$swap32(a << 3);
    T[2] ^= AESCore.$swap32(b ~/ 0x20000000);
    T[3] ^= AESCore.$swap32(b << 3);
    // coverage:ignore-end
  } else {
    T[0] ^= AESCore.$swap32(a >>> 29);
    T[1] ^= AESCore.$swap32(a << 3);
    T[2] ^= AESCore.$swap32(b >>> 29);
    T[3] ^= AESCore.$swap32(b << 3);
  }
}

/// Returns `(M * H) mod P` in **GF(`2^128`)**,
/// where `P` = 0xE1000000000000000000000000000
///
/// Shoup's 4-bit method: [H] holds `H * n` for every 4-bit `n` as big-endian
/// words; [M] holds bytes in order (little-endian words). The nibbles of [M]
/// are processed from the last, shifting the product right by 4 bits after
/// each one and folding the bits shifted out back in with [_rem4bit].
@pragma('vm:prefer-inline')
@pragma('vm:unsafe:no-bounds-checks')
void _multiply128(Uint32List M, Uint32List H) {
  // In range: [M] is always a Uint32List(4) this library made (a GHASH or
  // POLYVAL state, or a counter block), read at j from 3 to 0; [H] is
  // always a Uint32List(64) table this library made (AES._ghash, or the
  // per-message table of GCM-SIV), read at n + 3 <= 0x3C + 3 = 63; and
  // [_rem4bit] has 16 entries, read at r = z3 & 0xF.
  int j, x, n, r;
  int z0, z1, z2, z3;
  z0 = z1 = z2 = z3 = 0;
  for (j = 3; j >= 0; --j) {
    x = M[j];
    // byte 3 of the word, low nibble then high nibble, then byte 2, ...
    r = z3 & 0xF;
    z3 = (z3 >>> 4) | ((z2 & 0xF) << 28);
    z2 = (z2 >>> 4) | ((z1 & 0xF) << 28);
    z1 = (z1 >>> 4) | ((z0 & 0xF) << 28);
    z0 = (z0 >>> 4) ^ _rem4bit[r];
    n = (x >>> 22) & 0x3C;
    z0 ^= H[n];
    z1 ^= H[n + 1];
    z2 ^= H[n + 2];
    z3 ^= H[n + 3];

    r = z3 & 0xF;
    z3 = (z3 >>> 4) | ((z2 & 0xF) << 28);
    z2 = (z2 >>> 4) | ((z1 & 0xF) << 28);
    z1 = (z1 >>> 4) | ((z0 & 0xF) << 28);
    z0 = (z0 >>> 4) ^ _rem4bit[r];
    n = (x >>> 26) & 0x3C;
    z0 ^= H[n];
    z1 ^= H[n + 1];
    z2 ^= H[n + 2];
    z3 ^= H[n + 3];

    r = z3 & 0xF;
    z3 = (z3 >>> 4) | ((z2 & 0xF) << 28);
    z2 = (z2 >>> 4) | ((z1 & 0xF) << 28);
    z1 = (z1 >>> 4) | ((z0 & 0xF) << 28);
    z0 = (z0 >>> 4) ^ _rem4bit[r];
    n = (x >>> 14) & 0x3C;
    z0 ^= H[n];
    z1 ^= H[n + 1];
    z2 ^= H[n + 2];
    z3 ^= H[n + 3];

    r = z3 & 0xF;
    z3 = (z3 >>> 4) | ((z2 & 0xF) << 28);
    z2 = (z2 >>> 4) | ((z1 & 0xF) << 28);
    z1 = (z1 >>> 4) | ((z0 & 0xF) << 28);
    z0 = (z0 >>> 4) ^ _rem4bit[r];
    n = (x >>> 18) & 0x3C;
    z0 ^= H[n];
    z1 ^= H[n + 1];
    z2 ^= H[n + 2];
    z3 ^= H[n + 3];

    r = z3 & 0xF;
    z3 = (z3 >>> 4) | ((z2 & 0xF) << 28);
    z2 = (z2 >>> 4) | ((z1 & 0xF) << 28);
    z1 = (z1 >>> 4) | ((z0 & 0xF) << 28);
    z0 = (z0 >>> 4) ^ _rem4bit[r];
    n = (x >>> 6) & 0x3C;
    z0 ^= H[n];
    z1 ^= H[n + 1];
    z2 ^= H[n + 2];
    z3 ^= H[n + 3];

    r = z3 & 0xF;
    z3 = (z3 >>> 4) | ((z2 & 0xF) << 28);
    z2 = (z2 >>> 4) | ((z1 & 0xF) << 28);
    z1 = (z1 >>> 4) | ((z0 & 0xF) << 28);
    z0 = (z0 >>> 4) ^ _rem4bit[r];
    n = (x >>> 10) & 0x3C;
    z0 ^= H[n];
    z1 ^= H[n + 1];
    z2 ^= H[n + 2];
    z3 ^= H[n + 3];

    r = z3 & 0xF;
    z3 = (z3 >>> 4) | ((z2 & 0xF) << 28);
    z2 = (z2 >>> 4) | ((z1 & 0xF) << 28);
    z1 = (z1 >>> 4) | ((z0 & 0xF) << 28);
    z0 = (z0 >>> 4) ^ _rem4bit[r];
    n = (x << 2) & 0x3C;
    z0 ^= H[n];
    z1 ^= H[n + 1];
    z2 ^= H[n + 2];
    z3 ^= H[n + 3];

    r = z3 & 0xF;
    z3 = (z3 >>> 4) | ((z2 & 0xF) << 28);
    z2 = (z2 >>> 4) | ((z1 & 0xF) << 28);
    z1 = (z1 >>> 4) | ((z0 & 0xF) << 28);
    z0 = (z0 >>> 4) ^ _rem4bit[r];
    n = (x >>> 2) & 0x3C;
    z0 ^= H[n];
    z1 ^= H[n + 1];
    z2 ^= H[n + 2];
    z3 ^= H[n + 3];
  }
  M[0] = AESCore.$swap32(z0);
  M[1] = AESCore.$swap32(z1);
  M[2] = AESCore.$swap32(z2);
  M[3] = AESCore.$swap32(z3);
}
