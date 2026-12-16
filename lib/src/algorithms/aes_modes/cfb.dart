// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES in CFB mode, made by [AES.cfb]: each segment of [sbyte] bytes of the
/// message is XORed with the first [sbyte] bytes of the encrypted shift
/// register, and the ciphertext segment is shifted into the register. No
/// padding is needed.
///
/// Every call takes the 16-byte IV, the first content of the register. Use
/// a new random one for each message, such as `randomBytes(16)`, and send
/// it with the ciphertext.
///
/// {@category Block ciphers}
final class AESCFB {
  const AESCFB._(this._aes, this.sbyte);

  /// The [AES] object that holds the round keys.
  final AES _aes;

  /// The number of bytes in a segment, from 1 to 16.
  ///
  /// Segments are whole bytes. SP 800-38A also defines 1-bit CFB, which
  /// runs AES once for each bit of the message (8 times the work of
  /// [AES.cfb8]), so it is not offered.
  final int sbyte;

  /// The name of the algorithm.
  String get name => "AES/CFB/${Padding.none.name}";

  /// Returns the [message] encrypted, fed back from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, and [StateError]
  /// after [AES.dispose].
  Uint8List encrypt(List<int> message, {required List<int> iv}) {
    _aes._check();
    return _encryptFrom(message, _register(iv, sbyte));
  }

  /// Returns the [cipherText] decrypted, fed back from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, and [StateError]
  /// after [AES.dispose].
  Uint8List decrypt(List<int> cipherText, {required List<int> iv}) {
    _aes._check();
    return _decryptFrom(cipherText, _register(iv, sbyte));
  }

  /// Encodes the [text] with the [encoding], UTF-8 by default, then does
  /// what [encrypt] does.
  Uint8List encryptString(
    String text, {
    required List<int> iv,
    Charset encoding = Charset.utf8,
  }) =>
      encrypt(encoding.encode(text), iv: iv);

  /// Does what [decrypt] does, then decodes the message with the
  /// [encoding], UTF-8 by default.
  String decryptString(
    List<int> cipherText, {
    required List<int> iv,
    Charset encoding = Charset.utf8,
  }) =>
      encoding.decode(decrypt(cipherText, iv: iv));

  /// Returns a converter that does what [encrypt] does with the [iv]. In a
  /// stream, the register carries on from one chunk to the next, and each
  /// input chunk gives one output chunk.
  ///
  /// The converter encrypts one message: a second use throws [StateError],
  /// as encrypting two messages with one IV would show where they start
  /// the same.
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, and [StateError]
  /// after [AES.dispose], and so does a stream that is still running when
  /// it is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({required List<int> iv}) {
    _aes._check();
    final x = _register(iv, sbyte);
    return CipherConverter(
      (message) => _encryptFrom(message, x),
      (output) => _AESCFBSink(this, x, false, output),
      once: 'IV',
    );
  }

  /// Returns a converter that does what [decrypt] does with the [iv], in
  /// the same way as [encryptor].
  ///
  /// The converter can be used again: each message starts from the [iv].
  Converter<List<int>, List<int>> decryptor({required List<int> iv}) {
    _aes._check();
    final x = _register(iv, sbyte);
    return CipherConverter(
      (cipherText) => _decryptFrom(cipherText, Uint32List.fromList(x)),
      (output) => _AESCFBSink(this, Uint32List.fromList(x), true, output),
    );
  }

  /// Encrypts the [message] from the state [x], and zeroes the state, which
  /// may hold keystream.
  Uint8List _encryptFrom(List<int> message, Uint32List x) {
    final rk = _aes._encryption();
    checkWebLength(message.length);
    final output = toUint8List(message);
    _encrypt(rk, sbyte, x, output, sbyte);
    wipe(x);
    return output;
  }

  /// Decrypts the [cipherText] from the state [x], and zeroes the state.
  Uint8List _decryptFrom(List<int> cipherText, Uint32List x) {
    final rk = _aes._encryption();
    checkWebLength(cipherText.length);
    final output = toUint8List(cipherText);
    _decrypt(rk, sbyte, x, output, sbyte);
    wipe(x);
    return output;
  }

  /// Returns the state for the 16-byte [iv] and segments of [s] bytes,
  /// before the first segment: eight little-endian words, the shift
  /// register in the first four and the block in the last four, with the
  /// [iv] [s] bytes in, where [_next] takes the register from.
  ///
  /// [AESOFB] keeps its state in the same way.
  static Uint32List _register(List<int> iv, int s) {
    if (iv.length != 16) {
      lengthError('iv', iv.length, const {16});
    }
    final x = Uint32List(8);
    for (int i = 0; i < 16; ++i) {
      final p = s + i;
      x[p >>> 2] |= (iv[i] & 0xFF) << ((p & 3) << 3);
    }
    return x;
  }

  /// Starts a segment of [s] bytes in the state [x], made by [_register]:
  /// the register moves on [s] bytes and takes in the first [s] bytes of
  /// the block, then the block becomes the register encrypted with the
  /// round keys [rk].
  ///
  /// The block holds the last ciphertext segment by then in CFB, and the
  /// last keystream block in OFB.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  static void _next(Uint32List rk, int s, Uint32List x) {
    final q = s >>> 2;
    final r = (s & 3) << 3;
    if (r == 0) {
      x[0] = x[q];
      x[1] = x[q + 1];
      x[2] = x[q + 2];
      x[3] = x[q + 3];
    } else {
      final l = 32 - r;
      x[0] = (x[q] >>> r) | (x[q + 1] << l);
      x[1] = (x[q + 1] >>> r) | (x[q + 2] << l);
      x[2] = (x[q + 2] >>> r) | (x[q + 3] << l);
      x[3] = (x[q + 3] >>> r) | (x[q + 4] << l);
    }
    x[4] = x[0];
    x[5] = x[1];
    x[6] = x[2];
    x[7] = x[3];
    AESCore.$encryptAt(x, 4, rk);
  }

  /// Encrypts byte [i] of [output] in place with byte [k] of the block in
  /// [x], and leaves the ciphertext byte in its place in the block.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  static void _encryptByte(Uint32List x, Uint8List output, int i, int k) {
    final t = 4 + (k >>> 2);
    final r = (k & 3) << 3;
    final p = output[i];
    output[i] = p ^ (x[t] >>> r);
    x[t] ^= p << r;
  }

  /// Decrypts byte [i] of [output] in place with byte [k] of the block in
  /// [x], and leaves the ciphertext byte in its place in the block.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  static void _decryptByte(Uint32List x, Uint8List output, int i, int k) {
    final t = 4 + (k >>> 2);
    final r = (k & 3) << 3;
    final p = (output[i] ^ (x[t] >>> r)) & 0xFF;
    output[i] = p;
    x[t] ^= p << r;
  }

  /// Encrypts [output] in place with segments of [s] bytes and the round
  /// keys [rk], starting [k] bytes into the segment in use in the state
  /// [x], and returns how many bytes of it are used then.
  static int _encrypt(
    Uint32List rk,
    int s,
    Uint32List x,
    Uint8List output,
    int k,
  ) {
    int i, j, t, c;
    final n = output.length;

    // the rest of the segment in use
    for (i = 0; k < s && i < n; ++i, ++k) {
      _encryptByte(x, output, i, k);
    }

    // whole segments a word at a time, when they are whole words and
    // start at a word
    if ((s & 3) == 0 && (i & 3) == 0) {
      final m = s >>> 2;
      final output32 = Uint32List.view(output.buffer, 0, n >>> 2);
      for (j = i >>> 2; j + m <= output32.length; j += m) {
        _next(rk, s, x);
        for (t = 0; t < m; ++t) {
          c = output32[j + t] ^ x[4 + t];
          output32[j + t] = c;
          x[4 + t] = c;
        }
      }
      i = j << 2;
    }

    // the bytes left
    for (; i < n; ++i, ++k) {
      if (k == s) {
        _next(rk, s, x);
        k = 0;
      }
      _encryptByte(x, output, i, k);
    }
    return k;
  }

  /// Decrypts [output] in place, as [_encrypt] encrypts it.
  static int _decrypt(
    Uint32List rk,
    int s,
    Uint32List x,
    Uint8List output,
    int k,
  ) {
    int i, j, t, c;
    final n = output.length;

    // the rest of the segment in use
    for (i = 0; k < s && i < n; ++i, ++k) {
      _decryptByte(x, output, i, k);
    }

    // whole segments a word at a time, when they are whole words and
    // start at a word
    if ((s & 3) == 0 && (i & 3) == 0) {
      final m = s >>> 2;
      final output32 = Uint32List.view(output.buffer, 0, n >>> 2);
      for (j = i >>> 2; j + m <= output32.length; j += m) {
        _next(rk, s, x);
        for (t = 0; t < m; ++t) {
          c = output32[j + t];
          output32[j + t] = c ^ x[4 + t];
          x[4 + t] = c;
        }
      }
      i = j << 2;
    }

    // the bytes left
    for (; i < n; ++i, ++k) {
      if (k == s) {
        _next(rk, s, x);
        k = 0;
      }
      _decryptByte(x, output, i, k);
    }
    return k;
  }
}

/// One message through [AESCFB.encryptor] or [AESCFB.decryptor] in chunks.
final class _AESCFBSink extends CipherSink {
  _AESCFBSink(this._mode, this._x, this._decrypting, super.output)
      : _k = _mode.sbyte;

  final AESCFB _mode;

  /// The state, as [AESCFB._register] makes it.
  final Uint32List _x;

  /// Whether the sink decrypts.
  final bool _decrypting;

  /// The number of bytes used of the segment in use.
  int _k;

  @override
  Uint8List $process(List<int> chunk) {
    final mode = _mode;
    final rk = mode._aes._encryption();
    final output = toUint8List(chunk);
    _k = _decrypting
        ? AESCFB._decrypt(rk, mode.sbyte, _x, output, _k)
        : AESCFB._encrypt(rk, mode.sbyte, _x, output, _k);
    return output;
  }

  /// Zeroes the state, which may hold keystream.
  @override
  Uint8List? $finish() {
    wipe(_x);
    return null;
  }

  @override
  void $erase() => wipe(_x);
}
