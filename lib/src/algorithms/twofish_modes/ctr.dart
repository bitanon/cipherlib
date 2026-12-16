// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../twofish.dart';

/// Twofish in CTR mode, made by [Twofish.ctr]: a keystream of encrypted
/// counter blocks is XORed with the message, so [encrypt] and [decrypt] are
/// the same operation, and no padding is needed.
///
/// Every call takes the 16-byte IV: the nonce, then the starting counter in
/// its last [counterBits] bits, big-endian. Never use one IV for two
/// messages: the same keystream would encrypt both.
///
/// {@category Block ciphers}
final class TwofishCTR {
  const TwofishCTR._(this._w, this.counterBits, this._limit);

  /// The key schedule of the [Twofish] object.
  final Uint32List _w;

  /// The number of bits at the end of the IV that count the blocks.
  final int counterBits;

  /// The longest message in bytes: 2^[counterBits] blocks.
  final double _limit;

  /// The name of the algorithm.
  String get name => "Twofish/CTR/${Padding.none.name}";

  /// Returns the [message] XORed with the keystream from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, or the [message]
  /// is longer than 2^[counterBits] blocks, and [StateError] after
  /// [Twofish.dispose].
  Uint8List encrypt(List<int> message, {required List<int> iv}) {
    _TwofishCore.check(_w);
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
  /// [Twofish.dispose], and so does a stream that is still running when it
  /// is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({required List<int> iv}) {
    _TwofishCore.check(_w);
    final counter = _counter(iv);
    return CipherConverter(
      (message) => _convert(message, counter),
      (output) => _TwofishCTRSink(this, counter, output),
      once: 'IV',
    );
  }

  /// Returns a converter that does what [decrypt] does with the [iv], in
  /// the same way as [encryptor].
  ///
  /// The converter can be used again: each message starts from the [iv].
  Converter<List<int>, List<int>> decryptor({required List<int> iv}) {
    _TwofishCore.check(_w);
    final counter = _counter(iv);
    return CipherConverter(
      (cipherText) => _convert(cipherText, Uint32List.fromList(counter)),
      (output) => _TwofishCTRSink(this, Uint32List.fromList(counter), output),
    );
  }

  /// Returns the first counter block of the 16-byte [iv], as four
  /// big-endian words.
  ///
  /// The words go in a list of their own, not a view of the IV's buffer:
  /// each block reads and writes them, and a view costs about 10% at 1 MiB.
  static Uint32List _counter(List<int> iv) {
    final words = Uint32List.view(
      validateLength('iv', iv, const {16}).buffer,
    );
    return Uint32List(4)
      ..[0] = _TwofishCore.swap32(words[0])
      ..[1] = _TwofishCore.swap32(words[1])
      ..[2] = _TwofishCore.swap32(words[2])
      ..[3] = _TwofishCore.swap32(words[3]);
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
    _TwofishCore.check(_w);
    final n = message.length;
    checkWebLength(n);
    if (n > _limit) {
      _tooLong(n);
    }
    final output = toUint8List(message);
    final block = Uint32List(4);
    _run(_w, counterBits, counter, block, output, 16);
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
    Uint32List w,
    int bits,
    Uint32List counter,
    Uint32List block,
  ) {
    block[0] = _TwofishCore.swap32(counter[0]);
    block[1] = _TwofishCore.swap32(counter[1]);
    block[2] = _TwofishCore.swap32(counter[2]);
    block[3] = _TwofishCore.swap32(counter[3]);
    _TwofishCore.encrypt(block, 0, w);
    _increment(counter, bits);
  }

  /// XORs the keystream into [output] in place, starting [k] bytes into the
  /// keystream [block], and returns how many bytes of it are used then.
  /// The [counter] holds the counter of the block after [block].
  static int _run(
    Uint32List w,
    int bits,
    Uint32List counter,
    Uint32List block,
    Uint8List output,
    int k,
  ) {
    int i, j;
    final n = output.length;
    final block8 = Uint8List.view(block.buffer);

    // the rest of the block in use
    for (i = 0; k < 16 && i < n; ++i, ++k) {
      output[i] ^= block8[k];
    }

    // whole blocks a word at a time, when they start at a word
    if ((i & 3) == 0) {
      final output32 = Uint32List.view(output.buffer, 0, n >>> 2);
      for (j = i >>> 2; j + 4 <= output32.length; j += 4) {
        _next(w, bits, counter, block);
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
        _next(w, bits, counter, block);
        k = 0;
      }
      output[i] ^= block8[k];
    }
    return k;
  }
}

/// One message through [TwofishCTR.encryptor] or [TwofishCTR.decryptor]
/// in chunks.
final class _TwofishCTRSink extends CipherSink {
  _TwofishCTRSink(this._mode, this._counter, super.output);

  final TwofishCTR _mode;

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
    _TwofishCore.check(mode._w);
    final length = _length + chunk.length;
    if (length > mode._limit) {
      mode._tooLong(length);
    }
    _length = length;
    final output = toUint8List(chunk);
    _k = TwofishCTR._run(
      mode._w,
      mode.counterBits,
      _counter,
      _block,
      output,
      _k,
    );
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
