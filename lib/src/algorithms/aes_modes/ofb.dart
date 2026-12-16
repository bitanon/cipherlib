// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES in OFB mode, made by [AES.ofb]: the shift register is encrypted over
/// and over, and the first [sbyte] bytes of each result are both the next
/// segment of the keystream and what is shifted into the register. The
/// keystream is XORed with the message, so [encrypt] and [decrypt] are the
/// same operation, and no padding is needed.
///
/// Every call takes the 16-byte IV, the first content of the register.
/// Never use one IV for two messages: the same keystream would encrypt
/// both.
///
/// {@category Block ciphers}
final class AESOFB {
  const AESOFB._(this._aes, this.sbyte);

  /// The [AES] object that holds the round keys.
  final AES _aes;

  /// The number of bytes in a segment, from 1 to 16.
  ///
  /// Segments are whole bytes. SP 800-38A defines OFB only with 16-byte
  /// segments, the default, and a 1-bit segment would run AES once for
  /// each bit of the message, so bit segments are not offered.
  final int sbyte;

  /// The name of the algorithm.
  String get name => "AES/OFB/${Padding.none.name}";

  /// Returns the [message] XORed with the keystream from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, and [StateError]
  /// after [AES.dispose].
  Uint8List encrypt(List<int> message, {required List<int> iv}) {
    _aes._check();
    return _convert(message, AESCFB._register(iv, sbyte));
  }

  /// Returns the [cipherText] XORed with the keystream from the [iv]: the
  /// message it came from. It does what [encrypt] does.
  Uint8List decrypt(List<int> cipherText, {required List<int> iv}) =>
      encrypt(cipherText, iv: iv);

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
  /// stream, the keystream carries on from one chunk to the next, and each
  /// input chunk gives one output chunk.
  ///
  /// The converter encrypts one message: a second use throws [StateError],
  /// as encrypting two messages with one IV would reuse the keystream.
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, and [StateError]
  /// after [AES.dispose], and so does a stream that is still running when
  /// it is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({required List<int> iv}) {
    _aes._check();
    final x = AESCFB._register(iv, sbyte);
    return CipherConverter(
      (message) => _convert(message, x),
      (output) => _AESOFBSink(this, x, output),
      once: 'IV',
    );
  }

  /// Returns a converter that does what [decrypt] does with the [iv], in
  /// the same way as [encryptor].
  ///
  /// The converter can be used again: each message starts from the [iv].
  Converter<List<int>, List<int>> decryptor({required List<int> iv}) {
    _aes._check();
    final x = AESCFB._register(iv, sbyte);
    return CipherConverter(
      (cipherText) => _convert(cipherText, Uint32List.fromList(x)),
      (output) => _AESOFBSink(this, Uint32List.fromList(x), output),
    );
  }

  /// XORs the keystream from the state [x] into a copy of the [message],
  /// and zeroes the state, which holds keystream.
  Uint8List _convert(List<int> message, Uint32List x) {
    final rk = _aes._encryption();
    checkWebLength(message.length);
    final output = toUint8List(message);
    _run(rk, sbyte, x, output, sbyte);
    wipe(x);
    return output;
  }

  /// XORs the keystream into [output] in place, with segments of [s] bytes
  /// and the round keys [rk], starting [k] bytes into the segment in use in
  /// the state [x], made by [AESCFB._register], and returns how many bytes
  /// of it are used then.
  static int _run(
    Uint32List rk,
    int s,
    Uint32List x,
    Uint8List output,
    int k,
  ) {
    int i, j, t;
    final n = output.length;

    // the rest of the segment in use
    for (i = 0; k < s && i < n; ++i, ++k) {
      output[i] ^= x[4 + (k >>> 2)] >>> ((k & 3) << 3);
    }

    // whole segments a word at a time, when they are whole words and
    // start at a word
    if ((s & 3) == 0 && (i & 3) == 0) {
      final m = s >>> 2;
      final output32 = Uint32List.view(output.buffer, 0, n >>> 2);
      for (j = i >>> 2; j + m <= output32.length; j += m) {
        AESCFB._next(rk, s, x);
        for (t = 0; t < m; ++t) {
          output32[j + t] ^= x[4 + t];
        }
      }
      i = j << 2;
    }

    // the bytes left
    for (; i < n; ++i, ++k) {
      if (k == s) {
        AESCFB._next(rk, s, x);
        k = 0;
      }
      output[i] ^= x[4 + (k >>> 2)] >>> ((k & 3) << 3);
    }
    return k;
  }
}

/// One message through [AESOFB.encryptor] or [AESOFB.decryptor] in chunks.
final class _AESOFBSink extends CipherSink {
  _AESOFBSink(this._mode, this._x, super.output) : _k = _mode.sbyte;

  final AESOFB _mode;

  /// The state, as [AESCFB._register] makes it.
  final Uint32List _x;

  /// The number of bytes used of the segment in use.
  int _k;

  @override
  Uint8List $process(List<int> chunk) {
    final mode = _mode;
    final rk = mode._aes._encryption();
    final output = toUint8List(chunk);
    _k = AESOFB._run(rk, mode.sbyte, _x, output, _k);
    return output;
  }

  /// Zeroes the state, which holds keystream.
  @override
  Uint8List? $finish() {
    wipe(_x);
    return null;
  }

  @override
  void $erase() => wipe(_x);
}
