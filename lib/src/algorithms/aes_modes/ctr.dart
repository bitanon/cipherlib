// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

const int _mask32 = 0xFFFFFFFF;

/// AES in CTR mode, made by [AES.ctr]: a keystream of encrypted counter
/// blocks is XORed with the message, so [encrypt] and [decrypt] are the same
/// operation, and no padding is needed.
///
/// Every call takes the 16-byte IV: the nonce, then the starting counter in
/// its last [counterBits] bits, big-endian. Never use one IV for two
/// messages: the same keystream would encrypt both.
///
/// {@category Block ciphers}
final class AESCTR {
  const AESCTR._(this._aes, this.counterBits, this._limit);

  /// The [AES] object that holds the round keys.
  final AES _aes;

  /// The number of bits at the end of the IV that count the blocks.
  final int counterBits;

  /// The longest message in bytes: 2^[counterBits] blocks.
  final double _limit;

  /// The name of the algorithm.
  String get name => "AES/CTR/${Padding.none.name}";

  /// Returns the [message] XORed with the keystream from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, or the [message]
  /// is longer than 2^[counterBits] blocks, and [StateError] after
  /// [AES.dispose].
  Uint8List encrypt(List<int> message, {required List<int> iv}) {
    _aes._check();
    return _convert(message, _counter(iv));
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
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, or the stream
  /// grows longer than 2^[counterBits] blocks, and [StateError] after
  /// [AES.dispose], and so does a stream that is still running when it is
  /// called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({required List<int> iv}) {
    _aes._check();
    final counter = _counter(iv);
    return CipherConverter(
      (message) => _convert(message, counter),
      (output) => _AESCTRSink(this, counter, output),
      once: 'IV',
    );
  }

  /// Returns a converter that does what [decrypt] does with the [iv], in
  /// the same way as [encryptor].
  ///
  /// The converter can be used again: each message starts from the [iv].
  Converter<List<int>, List<int>> decryptor({required List<int> iv}) {
    _aes._check();
    final counter = _counter(iv);
    return CipherConverter(
      (cipherText) => _convert(cipherText, Uint32List.fromList(counter)),
      (output) => _AESCTRSink(this, Uint32List.fromList(counter), output),
    );
  }

  /// Returns the first counter block of the 16-byte [iv], as four
  /// big-endian words, in a list of its own: each block reads and writes
  /// them, and a view of a byte list costs more on every access.
  static Uint32List _counter(List<int> iv) {
    if (iv.length != 16) {
      lengthError('iv', iv.length, const {16});
    }
    return Uint32List(4)
      ..[0] = readUint32(iv, 0, msbFirst: true)
      ..[1] = readUint32(iv, 4, msbFirst: true)
      ..[2] = readUint32(iv, 8, msbFirst: true)
      ..[3] = readUint32(iv, 12, msbFirst: true);
  }

  /// Throws the [ArgumentError] of a message of [length] bytes, over the
  /// limit.
  @pragma('vm:never-inline')
  Never _tooLong(int length) => throw ArgumentError.value(
        length,
        'message',
        'longer than 2^$counterBits blocks of the counter',
      );

  Uint8List _convert(List<int> message, Uint32List counter) {
    final rk = _aes._encryption();
    final n = message.length;
    checkWebLength(n);
    if (n > _limit) {
      _tooLong(n);
    }
    final output = toUint8List(message);
    final block = Uint32List(4);
    _run(rk, counterBits, counter, block, output, 16);
    wipe(block);
    return output;
  }

  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  static int _splitMerge32(int a, int b, int s) {
    return ((a >>> s) << s) | (b & ((1 << s) - 1));
  }

  /// Adds 1 to the last [bits] bits of the [counter], wrapping around
  /// within them.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  static void _increment(Uint32List counter, int bits) {
    int s0, s1, s2, s3;
    int t0, t1, t2, t3;

    t0 = s0 = counter[0];
    t1 = s1 = counter[1];
    t2 = s2 = counter[2];
    t3 = s3 = counter[3];

    s3 = (s3 + 1) & _mask32;
    if (s3 == 0 && bits > 32) {
      s2 = (s2 + 1) & _mask32;
      if (s2 == 0 && bits > 64) {
        s1 = (s1 + 1) & _mask32;
        if (s1 == 0 && bits > 96) {
          s0 = (s0 + 1) & _mask32;
        }
      }
    }

    if (bits > 96) {
      s0 = _splitMerge32(t0, s0, bits - 96);
    } else if (bits > 64) {
      s1 = _splitMerge32(t1, s1, bits - 64);
    } else if (bits > 32) {
      s2 = _splitMerge32(t2, s2, bits - 32);
    } else {
      s3 = _splitMerge32(t3, s3, bits);
    }

    counter[0] = s0;
    counter[1] = s1;
    counter[2] = s2;
    counter[3] = s3;
  }

  /// Puts the keystream block of the [counter] in [block], as four
  /// little-endian words, and moves the [counter] on.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  static void _next(
    Uint32List rk,
    int bits,
    Uint32List counter,
    Uint32List block,
  ) {
    block[0] = counter[0];
    block[1] = counter[1];
    block[2] = counter[2];
    block[3] = counter[3];
    AESCore.$encrypt(block, rk);
    block[0] = AESCore.$swap32(block[0]);
    block[1] = AESCore.$swap32(block[1]);
    block[2] = AESCore.$swap32(block[2]);
    block[3] = AESCore.$swap32(block[3]);
    _increment(counter, bits);
  }

  /// XORs the keystream into [output] in place, starting [k] bytes into the
  /// keystream [block], and returns how many bytes of it are used then.
  /// The [counter] holds the counter of the block after [block].
  static int _run(
    Uint32List rk,
    int bits,
    Uint32List counter,
    Uint32List block,
    Uint8List output,
    int k,
  ) {
    int i, j;
    final n = output.length;

    // the rest of the block in use
    for (i = 0; k < 16 && i < n; ++i, ++k) {
      output[i] ^= block[k >>> 2] >>> ((k & 3) << 3);
    }

    // whole blocks a word at a time, when they start at a word
    if ((i & 3) == 0) {
      final output32 = Uint32List.view(output.buffer, 0, n >>> 2);
      for (j = i >>> 2; j + 4 <= output32.length; j += 4) {
        _next(rk, bits, counter, block);
        output32[j] ^= block[0];
        output32[j + 1] ^= block[1];
        output32[j + 2] ^= block[2];
        output32[j + 3] ^= block[3];
      }
      i = j << 2;
    }

    // the bytes left
    for (; i < n; ++i, ++k) {
      if (k == 16) {
        _next(rk, bits, counter, block);
        k = 0;
      }
      output[i] ^= block[k >>> 2] >>> ((k & 3) << 3);
    }
    return k;
  }
}

/// One message through [AESCTR.encryptor] or [AESCTR.decryptor] in chunks.
final class _AESCTRSink extends CipherSink {
  _AESCTRSink(this._mode, this._counter, super.output);

  final AESCTR _mode;

  /// The counter of the block after [_block].
  final Uint32List _counter;

  /// The keystream block in use, of which [_k] bytes are used.
  final Uint32List _block = Uint32List(4);
  int _k = 16;

  /// The length of the message so far.
  int _length = 0;

  @override
  Uint8List $process(List<int> chunk) {
    final mode = _mode;
    final rk = mode._aes._encryption();
    final length = _length + chunk.length;
    if (length > mode._limit) {
      mode._tooLong(length);
    }
    _length = length;
    final output = toUint8List(chunk);
    _k = AESCTR._run(rk, mode.counterBits, _counter, _block, output, _k);
    return output;
  }

  /// Zeroes the keystream block in use.
  @override
  Uint8List? $finish() {
    wipe(_block);
    return null;
  }

  @override
  void $erase() => wipe(_block);
}
