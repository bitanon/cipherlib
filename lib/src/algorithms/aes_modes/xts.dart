// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES in XTS mode, made by [AES.xts]: each 16-byte block of a data unit,
/// such as a disk sector, is XORed with a mask before and after it is
/// encrypted. The masks come from the unit's tweak, encrypted with the
/// second half of the key, and change from block to block. A last partial
/// block borrows bytes from the block before it (ciphertext stealing), so
/// the output is as long as the input.
///
/// Every call takes the unit's 16-byte tweak, or its sector number, which
/// is the tweak as a little-endian number. XTS is deterministic: the same
/// data under the same tweak always gives the same ciphertext, as a disk
/// rewriting a sector needs, and it has no tag, so a change to the
/// ciphertext goes unnoticed.
///
/// A unit must be 16 bytes to 2^20 blocks (16 MiB) long.
///
/// This implementation is derived from [1619-2018 - IEEE Standard for
/// Cryptographic Protection of Data on Block-Oriented Storage Devices][spec].
///
/// [spec]: https://ieeexplore.ieee.org/document/8637988
///
/// {@category Block ciphers}
final class AESXTS {
  const AESXTS._(this._data, this._tweak);

  /// The [AES] object of the first half of the key, for the data.
  final AES _data;

  /// The [AES] object of the second half of the key, for the tweak.
  final AES _tweak;

  /// The longest unit in bytes: 2^20 blocks, as NIST SP 800-38E and IEEE
  /// 1619-2018 require.
  static const int _limit = 16 << 20;

  /// The name of the algorithm.
  String get name => "AES/XTS/${Padding.none.name}";

  /// Returns the unit [message] encrypted under the [tweak] or the [sector].
  ///
  /// Pass exactly one of them: the 16-byte [tweak], or the [sector] number,
  /// which stands for the tweak holding its low 64 bits in little-endian
  /// order. On the web a [sector] is exact up to 2^53.
  ///
  /// Throws [ArgumentError] if both or neither are given, if the [tweak] is
  /// not 16 bytes, or if the [message] is longer than 2^20 blocks, and
  /// [StateError] if it is shorter than 16 bytes, and after [dispose].
  Uint8List encrypt(List<int> message, {List<int>? tweak, int? sector}) {
    _data._check();
    return _encryptFrom(message, _encryptTweak(_start(tweak, sector)));
  }

  /// Returns the unit [cipherText] decrypted under the [tweak] or the
  /// [sector], which [encrypt] describes.
  ///
  /// Throws [ArgumentError] if both or neither are given, if the [tweak] is
  /// not 16 bytes, or if the [cipherText] is longer than 2^20 blocks, and
  /// [StateError] if it is shorter than 16 bytes, and after [dispose].
  Uint8List decrypt(List<int> cipherText, {List<int>? tweak, int? sector}) {
    _data._check();
    return _decryptFrom(cipherText, _encryptTweak(_start(tweak, sector)));
  }

  /// Encodes the [text] with the [encoding], UTF-8 by default, then does
  /// what [encrypt] does.
  Uint8List encryptString(
    String text, {
    List<int>? tweak,
    int? sector,
    Charset encoding = Charset.utf8,
  }) =>
      encrypt(encoding.encode(text), tweak: tweak, sector: sector);

  /// Does what [decrypt] does, then decodes the message with the
  /// [encoding], UTF-8 by default.
  String decryptString(
    List<int> cipherText, {
    List<int>? tweak,
    int? sector,
    Charset encoding = Charset.utf8,
  }) =>
      encoding.decode(decrypt(cipherText, tweak: tweak, sector: sector));

  /// Returns a converter that does what [encrypt] does with the [tweak] or
  /// the [sector]. In a stream, each input chunk gives the whole blocks it
  /// completes, except the last whole block and the bytes after it, which
  /// come when the stream ends.
  ///
  /// The converter can be used again, for any number of units: XTS
  /// encrypts a unit the same way every time.
  ///
  /// Throws [ArgumentError] if both or neither are given, or if the
  /// [tweak] is not 16 bytes, and [StateError] after [dispose], and so does
  /// a stream that is still running when it is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({List<int>? tweak, int? sector}) {
    _data._check();
    final start = _start(tweak, sector);
    return CipherConverter(
      (message) => _encryptFrom(message, _mask(start)),
      (output) => _AESXTSSink(
        this,
        _data._encryption(),
        _mask(start),
        false,
        output,
      ),
    );
  }

  /// Returns a converter that does what [decrypt] does with the [tweak] or
  /// the [sector]. In a stream, each input chunk gives the whole blocks it
  /// completes, except the last whole block and the bytes after it, which
  /// come when the stream ends.
  ///
  /// The converter can be used again, for any number of units.
  ///
  /// Throws [ArgumentError] if both or neither are given, or if the
  /// [tweak] is not 16 bytes, and [StateError] after [dispose], and so does
  /// a stream that is still running when it is called, at its next chunk.
  Converter<List<int>, List<int>> decryptor({List<int>? tweak, int? sector}) {
    _data._decryption();
    final start = _start(tweak, sector);
    return CipherConverter(
      (cipherText) => _decryptFrom(cipherText, _mask(start)),
      (output) => _AESXTSSink(
        this,
        _data._decryption(),
        _mask(start),
        true,
        output,
      ),
    );
  }

  /// Zeroes the round keys and the key. Every later call on this object, or
  /// on a converter made from it, throws a [StateError], and so does a
  /// stream that is still running, at its next chunk.
  void dispose() {
    _data.dispose();
    _tweak.dispose();
  }

  /// Returns the tweak as four little-endian words: a copy of the 16-byte
  /// [tweak], or the low 64 bits of [sector].
  static Uint32List _start(List<int>? tweak, int? sector) {
    final start = Uint32List(4);
    if (tweak != null) {
      if (sector != null) {
        _tweakOrSector();
      }
      if (tweak.length != 16) {
        lengthError('tweak', tweak.length, const {16});
      }
      start[0] = readUint32(tweak, 0);
      start[1] = readUint32(tweak, 4);
      start[2] = readUint32(tweak, 8);
      start[3] = readUint32(tweak, 12);
    } else if (sector != null) {
      final bytes = fromNumber(sector, 8);
      start[0] = readUint32(bytes, 0);
      start[1] = readUint32(bytes, 4);
    } else {
      _tweakOrSector();
    }
    return start;
  }

  @pragma('vm:never-inline')
  static Never _tweakOrSector() =>
      throw ArgumentError('Pass either a tweak or a sector');

  @pragma('vm:never-inline')
  static Never _tooShort() =>
      throw StateError('The message must be at least 16 bytes');

  @pragma('vm:never-inline')
  static Never _tooLong(int length) =>
      throw ArgumentError.value(length, 'message', 'longer than 2^20 blocks');

  /// Throws if a unit of [n] bytes is too short or too long.
  @pragma('vm:prefer-inline')
  static void _checkLength(int n) {
    if (n < 16) {
      _tooShort();
    }
    if (n > _limit) {
      _tooLong(n);
    }
  }

  /// Returns the mask of the first block: the tweak [start] encrypted in
  /// place with the second half of the key.
  Uint32List _encryptTweak(Uint32List start) {
    AESCore.$encryptAt(start, 0, _tweak._encryption());
    return start;
  }

  /// Returns the mask of the first block, as [_encryptTweak] does, in a new
  /// list, leaving [start] as it is.
  Uint32List _mask(Uint32List start) =>
      _encryptTweak(Uint32List.fromList(start));

  /// Returns the unit [message] encrypted from the first mask [t], and
  /// zeroes the mask.
  Uint8List _encryptFrom(List<int> message, Uint32List t) {
    try {
      final rk = _data._encryption();
      final n = message.length;
      _checkLength(n);
      final output = toUint8List(message);
      final words = Uint32List.view(output.buffer);
      // the last whole block and the bytes after it end the unit
      final k = n - 16 - (n & 15);
      _encrypt(rk, words, 0, k >>> 2, t);
      _encryptLast(rk, output, words, k, n, t);
      return output;
    } finally {
      wipe(t);
    }
  }

  /// Returns the unit [cipherText] decrypted from the first mask [t], and
  /// zeroes the mask.
  Uint8List _decryptFrom(List<int> cipherText, Uint32List t) {
    try {
      final rk = _data._decryption();
      final n = cipherText.length;
      _checkLength(n);
      final output = toUint8List(cipherText);
      final words = Uint32List.view(output.buffer);
      final k = n - 16 - (n & 15);
      _decrypt(rk, words, 0, k >>> 2, t);
      _decryptLast(rk, output, words, k, n, t);
      return output;
    } finally {
      wipe(t);
    }
  }

  /// Encrypts the whole blocks of [words] from word [start] to [end] in
  /// place with the round keys [rk], the first masked with [t], which
  /// moves on to the mask of the block after them.
  static void _encrypt(
    Uint32List rk,
    Uint32List words,
    int start,
    int end,
    Uint32List t,
  ) {
    // each block is encrypted in a list of its own, so that [words] is read
    // and written once per word
    final b = Uint32List(4);
    int t0 = t[0];
    int t1 = t[1];
    int t2 = t[2];
    int t3 = t[3];
    int p;
    for (int i = start; i < end; i += 4) {
      b[0] = words[i] ^ t0;
      b[1] = words[i + 1] ^ t1;
      b[2] = words[i + 2] ^ t2;
      b[3] = words[i + 3] ^ t3;
      AESCore.$encryptAt(b, 0, rk);
      words[i] = b[0] ^ t0;
      words[i + 1] = b[1] ^ t1;
      words[i + 2] = b[2] ^ t2;
      words[i + 3] = b[3] ^ t3;
      // the next mask: t times x in GF(2^128), a little-endian number
      p = t3 >>> 31;
      t3 = ((t3 << 1) & 0xFFFFFFFF) ^ (t2 >>> 31);
      t2 = ((t2 << 1) & 0xFFFFFFFF) ^ (t1 >>> 31);
      t1 = ((t1 << 1) & 0xFFFFFFFF) ^ (t0 >>> 31);
      t0 = ((t0 << 1) & 0xFFFFFFFF) ^ (p * 0x87);
    }
    t[0] = t0;
    t[1] = t1;
    t[2] = t2;
    t[3] = t3;
    // the last block, masked, reveals its mask
    wipe(b);
  }

  /// Decrypts the whole blocks of [words] from word [start] to [end] in
  /// place with the round keys [rk], the first masked with [t], which
  /// moves on to the mask of the block after them.
  static void _decrypt(
    Uint32List rk,
    Uint32List words,
    int start,
    int end,
    Uint32List t,
  ) {
    final b = Uint32List(4);
    int t0 = t[0];
    int t1 = t[1];
    int t2 = t[2];
    int t3 = t[3];
    int p;
    for (int i = start; i < end; i += 4) {
      b[0] = words[i] ^ t0;
      b[1] = words[i + 1] ^ t1;
      b[2] = words[i + 2] ^ t2;
      b[3] = words[i + 3] ^ t3;
      AESCore.$decryptAt(b, 0, rk);
      words[i] = b[0] ^ t0;
      words[i + 1] = b[1] ^ t1;
      words[i + 2] = b[2] ^ t2;
      words[i + 3] = b[3] ^ t3;
      p = t3 >>> 31;
      t3 = ((t3 << 1) & 0xFFFFFFFF) ^ (t2 >>> 31);
      t2 = ((t2 << 1) & 0xFFFFFFFF) ^ (t1 >>> 31);
      t1 = ((t1 << 1) & 0xFFFFFFFF) ^ (t0 >>> 31);
      t0 = ((t0 << 1) & 0xFFFFFFFF) ^ (p * 0x87);
    }
    t[0] = t0;
    t[1] = t1;
    t[2] = t2;
    t[3] = t3;
    wipe(b);
  }

  /// Swaps the [r] bytes of [data] from [k] with those from `k + 16`.
  static void _steal(Uint8List data, int k, int r) {
    int b;
    for (int j = k; j < k + r; ++j) {
      b = data[j + 16];
      data[j + 16] = data[j];
      data[j] = b;
    }
  }

  /// Encrypts the end of a unit in [data], whose words are [words]: the
  /// whole block at byte [k], and the bytes after it up to [n], fewer than
  /// 16, by ciphertext stealing. The block's mask is [t].
  static void _encryptLast(
    Uint32List rk,
    Uint8List data,
    Uint32List words,
    int k,
    int n,
    Uint32List t,
  ) {
    final w = k >>> 2;
    _encrypt(rk, words, w, w + 4, t);
    final r = n - k - 16;
    if (r > 0) {
      // the partial block takes the start of this ciphertext block, which
      // takes the partial plaintext, and is encrypted again with the next
      // mask
      _steal(data, k, r);
      _encrypt(rk, words, w, w + 4, t);
    }
  }

  /// Decrypts the end of a unit in [data], whose words are [words]: the
  /// whole block at byte [k], and the bytes after it up to [n], fewer than
  /// 16, by ciphertext stealing. The block's mask is [t].
  static void _decryptLast(
    Uint32List rk,
    Uint8List data,
    Uint32List words,
    int k,
    int n,
    Uint32List t,
  ) {
    final w = k >>> 2;
    final r = n - k - 16;
    if (r == 0) {
      _decrypt(rk, words, w, w + 4, t);
      return;
    }
    // the block was encrypted last, with the mask after its own
    final own = Uint32List.fromList(t);
    _double(t);
    _decrypt(rk, words, w, w + 4, t);
    _steal(data, k, r);
    _decrypt(rk, words, w, w + 4, own);
    wipe(own);
  }

  /// Multiplies the mask [t] by x in GF(2^128), a little-endian number.
  static void _double(Uint32List t) {
    final t0 = t[0];
    final t1 = t[1];
    final t2 = t[2];
    final t3 = t[3];
    t[3] = ((t3 << 1) & 0xFFFFFFFF) ^ (t2 >>> 31);
    t[2] = ((t2 << 1) & 0xFFFFFFFF) ^ (t1 >>> 31);
    t[1] = ((t1 << 1) & 0xFFFFFFFF) ^ (t0 >>> 31);
    t[0] = ((t0 << 1) & 0xFFFFFFFF) ^ ((t3 >>> 31) * 0x87);
  }
}

/// One unit through [AESXTS.encryptor] or [AESXTS.decryptor] in chunks.
final class _AESXTSSink extends CipherSink {
  _AESXTSSink(this._xts, this._rk, this._t, this._decrypting, super.output);

  final AESXTS _xts;

  /// The round keys of the data key, for encryption or decryption.
  final Uint32List _rk;

  /// The mask of the next block.
  final Uint32List _t;

  final bool _decrypting;

  /// The last whole block and the bytes after it: the first [_pos] of
  /// them, as stealing may need them when the unit ends.
  final Uint8List _pending = Uint8List(32);
  int _pos = 0;

  /// The length of the unit so far.
  int _length = 0;

  @override
  Uint8List $process(List<int> chunk) {
    _xts._data._check();
    final n = chunk.length;
    final length = _length + n;
    if (length > AESXTS._limit) {
      AESXTS._tooLong(length);
    }
    _length = length;
    final bytes = asUint8List(chunk);
    final p = _pos;
    final total = p + n;
    // hold back the last whole block and the bytes after it
    final keep = (total & 15) + 16;
    if (total <= keep) {
      _pending.setRange(p, total, bytes);
      _pos = total;
      return Uint8List(0);
    }
    final m = total - keep;
    final output = Uint8List(m);
    if (m <= p) {
      output.setRange(0, m, _pending);
      _pending.setRange(0, p - m, _pending, m);
      _pending.setRange(p - m, keep, bytes);
    } else {
      output.setRange(0, p, _pending);
      output.setRange(p, m, bytes);
      _pending.setRange(0, keep, bytes, m - p);
    }
    _pos = keep;
    final words = Uint32List.view(output.buffer);
    if (_decrypting) {
      AESXTS._decrypt(_rk, words, 0, words.length, _t);
    } else {
      AESXTS._encrypt(_rk, words, 0, words.length, _t);
    }
    return output;
  }

  /// Ends the unit, and zeroes the mask.
  @override
  Uint8List? $finish() {
    try {
      _xts._data._check();
      final n = _pos;
      if (n < 16) {
        AESXTS._tooShort();
      }
      final words = Uint32List.view(_pending.buffer);
      if (_decrypting) {
        AESXTS._decryptLast(_rk, _pending, words, 0, n, _t);
      } else {
        AESXTS._encryptLast(_rk, _pending, words, 0, n, _t);
      }
      return Uint8List.sublistView(_pending, 0, n);
    } finally {
      wipe(_t);
    }
  }

  @override
  void $erase() => wipe(_t);
}
