// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES-CMAC, made by [AES.cmac]: a message authentication code (MAC) whose
/// tag shows that a message came from a holder of the key and is unchanged.
/// It encrypts nothing.
///
/// ```dart
/// final cmac = AES(key).cmac();
/// final tag = cmac.sign(message);
/// cmac.verify(tag.bytes, message); // true
/// ```
///
/// It works as any MAC of hashlib does: [sign] and [verify] take a whole
/// message, and [createSink] and [bind] take one in chunks. The key and its
/// subkeys belong to the [AES] object, which zeroes them in [AES.dispose].
///
/// A guess passes a tag of [tagSize] bytes once in 2^(8 * [tagSize])
/// tries, once in about 4 billion for the shortest, 4 bytes. Keep the
/// 16-byte default unless a protocol fixes a shorter tag.
///
/// This implementation follows the specification from [(NIST SP 800-38B) -
/// Recommendation for Block Cipher Modes of Operation: The CMAC Mode for
/// Authentication][spec], the same as [RFC 4493][rfc].
///
/// [spec]: https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final
/// [rfc]: https://www.rfc-editor.org/rfc/rfc4493
///
/// {@category Block ciphers}
final class AESCMAC extends HashBase<MACSinkBase>
    with MACHashBase<MACSinkBase> {
  const AESCMAC._(this._aes, this._k, this.tagSize);

  /// The [AES] object that holds the round keys.
  final AES _aes;

  /// The subkeys K1 in words 0 to 3 and K2 in words 4 to 7, as big-endian
  /// words, which the [AES] object keeps.
  final Uint32List _k;

  /// The length of a tag in bytes: 4 to 16, 16 by default.
  final int tagSize;

  @override
  String get name => 'AES/CMAC';

  /// Returns the tag of the [input], [tagSize] bytes long.
  ///
  /// Throws [StateError] after [AES.dispose].
  @override
  HashDigest convert(List<int> input) {
    final rk = _aes._encryption();
    final n = input.length;
    checkWebLength(n);
    final x = Uint32List(4);
    // Every whole block but the last 1 to 16 bytes
    final m = n == 0 ? 0 : (n - 1) - ((n - 1) & 15);
    _absorb(x, rk, input, 0, m);
    return HashDigest(_finish(x, rk, _k, input, m, n, tagSize));
  }

  /// Returns a sink that takes a message in chunks. Each chunk and the tag
  /// throw a [StateError] after [AES.dispose].
  ///
  /// Throws [StateError] after [AES.dispose].
  @override
  MACSinkBase createSink() {
    _aes._check();
    return _CMACSink(_aes, _k, tagSize);
  }

  /// Does nothing: the key and its subkeys belong to the [AES] object, and
  /// [AES.dispose] zeroes them.
  @override
  void dispose() {}

  /// Writes to [k], all zero, the subkeys of the round keys [rk]: K1 =
  /// dbl(L) in words 0 to 3 and K2 = dbl(K1) in words 4 to 7, where L =
  /// AES(0), as big-endian words.
  static void _makeSubkeys(Uint32List k, Uint32List rk) {
    AESCore.$encrypt(k, rk);
    _double(k, 0, 0);
    _double(k, 0, 4);
  }

  /// Writes to words [to] to `to + 3` of [k] the block in words [from] to
  /// `from + 3` times x in GF(2^128): shifted left by one bit, and XORed
  /// with 0x87 when its top bit was set.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  static void _double(Uint32List k, int from, int to) {
    final a0 = k[from];
    final a1 = k[from + 1];
    final a2 = k[from + 2];
    final a3 = k[from + 3];
    k[to] = (a0 << 1) | (a1 >>> 31);
    k[to + 1] = (a1 << 1) | (a2 >>> 31);
    k[to + 2] = (a2 << 1) | (a3 >>> 31);
    // Masked, not branched on, as the top bit is secret
    k[to + 3] = (a3 << 1) ^ (0x87 & -(a0 >>> 31));
  }

  /// Runs the CBC-MAC [x], as big-endian words, over the blocks of [data]
  /// from [start] to [end], a multiple of 16 bytes apart: each block is
  /// XORed into [x], which is then encrypted.
  static void _absorb(
    Uint32List x,
    Uint32List rk,
    List<int> data,
    int start,
    int end,
  ) {
    if (data is Uint8List && ((data.offsetInBytes + start) & 3) == 0) {
      // A word at a time
      final w = Uint32List.view(
        data.buffer,
        data.offsetInBytes + start,
        (end - start) >>> 2,
      );
      for (int j = 0; j < w.length; j += 4) {
        x[0] ^= AESCore.$swap32(w[j]);
        x[1] ^= AESCore.$swap32(w[j + 1]);
        x[2] ^= AESCore.$swap32(w[j + 2]);
        x[3] ^= AESCore.$swap32(w[j + 3]);
        AESCore.$encrypt(x, rk);
      }
      return;
    }
    // A byte at a time, each element as its low 8 bits
    for (int i = start; i < end; i += 16) {
      for (int j = 0; j < 16; ++j) {
        x[j >>> 2] ^= (data[i + j] & 0xFF) << ((3 - (j & 3)) << 3);
      }
      AESCore.$encrypt(x, rk);
    }
  }

  /// Runs [_last], then zeroes [x] and returns the first [tagSize] bytes of
  /// the CMAC.
  static Uint8List _finish(
    Uint32List x,
    Uint32List rk,
    Uint32List k,
    List<int> data,
    int start,
    int end,
    int tagSize,
  ) {
    _last(x, rk, k, data, start, end);
    final tag = Uint8List(tagSize);
    for (int i = 0; i < tagSize; ++i) {
      tag[i] = x[i >>> 2] >>> ((3 - (i & 3)) << 3);
    }
    wipe(x);
    return tag;
  }

  /// Runs the CBC-MAC [x] over the last block, the 0 to 16 bytes of [data]
  /// from [start] to [end]: XORed with K1 of the subkeys [k] if it is
  /// whole, or padded with 0x80 and zeros and XORed with K2. [x] then holds
  /// the CMAC, as big-endian words.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  static void _last(
    Uint32List x,
    Uint32List rk,
    Uint32List k,
    List<int> data,
    int start,
    int end,
  ) {
    final n = end - start;
    for (int i = 0; i < n; ++i) {
      x[i >>> 2] ^= (data[start + i] & 0xFF) << ((3 - (i & 3)) << 3);
    }
    int o = 0;
    if (n < 16) {
      x[n >>> 2] ^= 0x80 << ((3 - (n & 3)) << 3);
      o = 4;
    }
    x[0] ^= k[o];
    x[1] ^= k[o + 1];
    x[2] ^= k[o + 2];
    x[3] ^= k[o + 3];
    AESCore.$encrypt(x, rk);
  }
}

/// The sink of an [AESCMAC]: the CBC-MAC of the blocks so far, and the
/// last bytes, held back until more come, as the last block takes a
/// subkey.
final class _CMACSink extends MACSinkBase {
  _CMACSink(this._aes, this._k, this.hashLength);

  /// The [AES] object that holds the round keys.
  final AES _aes;

  /// The subkeys K1 and K2, as [AESCMAC] holds them.
  final Uint32List _k;

  @override
  final int hashLength;

  /// The CBC-MAC state, as big-endian words.
  final Uint32List _x = Uint32List(4);

  /// The last 0 to 16 bytes added.
  final Uint8List _block = Uint8List(16);

  /// The number of bytes in [_block].
  int _pos = 0;

  /// Returns the round keys, or after [AES.dispose] zeroes this sink and
  /// throws: a sink left open would keep the last bytes of its message.
  @pragma('vm:prefer-inline')
  Uint32List _rk() {
    if (_aes._state[AES._disposed] != 0) {
      wipe(_x);
      wipe(_block);
      _pos = 0;
      disposedError();
    }
    return _aes._enc;
  }

  @override
  void $process(List<int> chunk, int start, int end) {
    final rk = _rk();
    checkWebLength(end - start);
    if (start == end) {
      return;
    }
    final x = _x;
    final b = _block;
    int i = start;
    int p = _pos;
    if (p > 0) {
      for (; p < 16 && i < end; ++p, ++i) {
        b[p] = chunk[i];
      }
      if (i == end) {
        _pos = p;
        return;
      }
      // More bytes came, so the block held back was not the last
      AESCMAC._absorb(x, rk, b, 0, 16);
      p = 0;
    }
    // Every whole block but the last 1 to 16 bytes, which are held back
    final m = (end - i - 1) - ((end - i - 1) & 15);
    AESCMAC._absorb(x, rk, chunk, i, i + m);
    for (i += m; i < end; ++i, ++p) {
      b[p] = chunk[i];
    }
    _pos = p;
  }

  /// Returns the tag, and zeroes the state and the bytes held back.
  @override
  Uint8List $finalize() {
    final rk = _rk();
    final tag = AESCMAC._finish(_x, rk, _k, _block, 0, _pos, hashLength);
    wipe(_block);
    _pos = 0;
    return tag;
  }

  @override
  void reset() {
    super.reset();
    wipe(_x);
    wipe(_block);
    _pos = 0;
  }

  @override
  void dispose() {
    wipe(_x);
    wipe(_block);
    _pos = 0;
    super.dispose();
  }
}
