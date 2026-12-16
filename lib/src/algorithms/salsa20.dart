// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../salsa20.dart';

const int _mask32 = 0xFFFFFFFF;

/// Salsa20 is a stream cipher by Daniel J. Bernstein. It turns a key, a
/// nonce and a 64-bit block counter into a keystream, which is XORed with
/// the message, so [encrypt] and [decrypt] are the same operation.
///
/// ```dart
/// final salsa = Salsa20(key);
/// final cipherText = salsa.encrypt(message, nonce: nonce);
/// final plainText = salsa.decrypt(cipherText, nonce: nonce);
/// salsa.dispose();
/// ```
///
/// Every call takes an 8-byte nonce, and the block to start from as
/// `counter`, 0 by default; or a 16-byte nonce that holds both: the nonce,
/// then the counter as 64 bits, least significant byte first. Never use one
/// nonce for two messages under one key: the same keystream would encrypt
/// both. An 8-byte nonce is too short to pick at random; [XSalsa20] takes a
/// 24-byte one.
///
/// It has no tag, so a change to the ciphertext goes unnoticed. For
/// authenticated encryption, use [XSalsa20Poly1305].
///
/// This implementation is based on the [Snuffle 2005 specification][spec].
///
/// [spec]: https://cr.yp.to/snuffle/spec.pdf
///
/// {@category Stream ciphers}
final class Salsa20 {
  const Salsa20._(this._state);

  /// Creates a Salsa20 cipher with a copy of the [key] of 16 or 32 bytes
  /// (128 or 256 bits), each element taken as its low 8 bits.
  ///
  /// Throws [ArgumentError] if [key] is not 16 or 32 bytes long.
  factory Salsa20(List<int> key) => Salsa20._(_salsaState(key));

  /// The Salsa20 input block with the constants and the key, and the nonce
  /// and counter words zero; then word 16, which [dispose] sets to 1.
  final Uint32List _state;

  /// The name of the algorithm.
  String get name => 'Salsa20';

  /// Returns the [message] XORed with the keystream of the [nonce], from
  /// the block [counter].
  ///
  /// The [nonce] is 8 bytes, with the [counter] 0 when it is not given, or
  /// 16 bytes, which hold the counter, with no [counter]. On the web a
  /// [counter] is exact up to 2^53.
  ///
  /// Throws [ArgumentError] if the [nonce] is not 8 or 16 bytes, if a
  /// [counter] comes with a 16-byte nonce, or if the [message] needs more
  /// blocks than the counter has left before it wraps; [RangeError] if the
  /// [counter] is negative; and [StateError] after [dispose].
  Uint8List encrypt(
    List<int> message, {
    required List<int> nonce,
    int? counter,
  }) =>
      _salsaRun(_salsaInput(_state, nonce, counter), message);

  /// Returns the [cipherText] XORed with the keystream of the [nonce], from
  /// the block [counter]: the message it came from. It does what [encrypt]
  /// does.
  Uint8List decrypt(
    List<int> cipherText, {
    required List<int> nonce,
    int? counter,
  }) =>
      _salsaRun(_salsaInput(_state, nonce, counter), cipherText);

  /// Returns a converter that does what [encrypt] does. In a stream, the
  /// keystream carries on from one chunk to the next, and each input chunk
  /// gives one output chunk.
  ///
  /// The converter can be used once: one nonce must never encrypt two
  /// messages. A second use throws [StateError].
  ///
  /// Throws what [encrypt] throws for the [nonce] and the [counter], and
  /// [StateError] after [dispose]; so does a stream that is still running
  /// when [dispose] is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({
    required List<int> nonce,
    int? counter,
  }) =>
      _salsaConverter(_state, _salsaInput, nonce, counter, 'nonce');

  /// Returns a converter that does what [decrypt] does, as [encryptor]
  /// does, except that it can be used again: each message starts from the
  /// [nonce] and the [counter].
  Converter<List<int>, List<int>> decryptor({
    required List<int> nonce,
    int? counter,
  }) =>
      _salsaConverter(_state, _salsaInput, nonce, counter, null);

  /// Zeroes this cipher's copy of the key. Every later call throws a
  /// [StateError].
  void dispose() => _salsaDispose(_state);
}

/// Returns the state of a Salsa20 or XSalsa20 cipher for the [key] of 16 or
/// 32 bytes: the Salsa20 input block with the constants and the key, and
/// the nonce and counter words zero; then word 16, which [_salsaDispose]
/// sets to 1.
///
/// Throws [ArgumentError] if [key] is not 16 or 32 bytes long.
Uint32List _salsaState(List<int> key) {
  final n = key.length;
  if (n != 16 && n != 32) {
    lengthError('key', n, const {16, 32});
  }
  final s = Uint32List(17);
  s[0] = 0x61707865; // 'expa'
  s[1] = readUint32(key, 0);
  s[2] = readUint32(key, 4);
  s[3] = readUint32(key, 8);
  s[4] = readUint32(key, 12);
  if (n == 16) {
    s[5] = 0x3120646e; // 'nd 1'
    s[10] = 0x79622d36; // '6-by'
    s[11] = s[1];
    s[12] = s[2];
    s[13] = s[3];
    s[14] = s[4];
  } else {
    s[5] = 0x3320646e; // 'nd 3'
    s[10] = 0x79622d32; // '2-by'
    s[11] = readUint32(key, 16);
    s[12] = readUint32(key, 20);
    s[13] = readUint32(key, 24);
    s[14] = readUint32(key, 28);
  }
  s[15] = 0x6b206574; // 'te k'
  return s;
}

/// Zeroes the [state] of a cipher, and marks it as disposed.
void _salsaDispose(Uint32List state) {
  wipe(state);
  state[16] = 1;
}

/// Returns the Salsa20 input block of the [state] for an 8-byte [nonce] and
/// the [counter], or a 16-byte [nonce] that holds the counter.
Uint32List _salsaInput(Uint32List state, List<int> nonce, int? counter) {
  if (state[16] != 0) {
    disposedError();
  }
  final n = nonce.length;
  if (n != 8 && n != 16) {
    lengthError('nonce', n, const {8, 16});
  }
  _checkCounter(counter, n);
  final input = Uint32List(16)..setRange(0, 16, state);
  input[6] = readUint32(nonce, 0);
  input[7] = readUint32(nonce, 4);
  if (n == 16) {
    input[8] = readUint32(nonce, 8);
    input[9] = readUint32(nonce, 12);
  } else {
    _setCounter(input, counter);
  }
  return input;
}

/// Returns the Salsa20 input block of the XSalsa20 [state] for a 24-byte
/// [nonce] and the [counter], or a 32-byte [nonce] that holds the counter.
///
/// HSalsa20 of the key and the first 16 bytes of the [nonce] gives the key
/// of the block; the next 8 bytes of the [nonce] are its nonce.
Uint32List _xsalsaInput(Uint32List state, List<int> nonce, int? counter) {
  if (state[16] != 0) {
    disposedError();
  }
  final n = nonce.length;
  if (n != 24 && n != 32) {
    lengthError('nonce', n, const {24, 32});
  }
  _checkCounter(counter, n);
  final input = Uint32List(16)..setRange(0, 16, state);
  input[6] = readUint32(nonce, 0);
  input[7] = readUint32(nonce, 4);
  input[8] = readUint32(nonce, 8);
  input[9] = readUint32(nonce, 12);
  _rounds(input, input, true);
  input[0] = 0x61707865; // 'expa'
  input[5] = 0x3320646e; // 'nd 3'
  input[10] = 0x79622d32; // '2-by'
  input[15] = 0x6b206574; // 'te k'
  input[6] = readUint32(nonce, 16);
  input[7] = readUint32(nonce, 20);
  if (n == 32) {
    input[8] = readUint32(nonce, 24);
    input[9] = readUint32(nonce, 28);
  } else {
    input[8] = 0;
    input[9] = 0;
    _setCounter(input, counter);
  }
  return input;
}

/// Throws an [ArgumentError] if a [counter] comes with a nonce of [n]
/// bytes, which holds the counter.
@pragma('vm:prefer-inline')
void _noCounter(int? counter, int n) {
  if (counter != null) {
    throw ArgumentError('not expected with a $n-byte nonce', 'counter');
  }
}

/// Throws if the nonce of [n] bytes cannot take the [counter]: 16 and 32
/// bytes hold the counter, and take none; 8 and 24 take one from 0.
///
/// It runs before the key goes into a block, so that a call it refuses
/// leaves no copy of the key behind.
void _checkCounter(int? counter, int n) {
  if (n == 16 || n == 32) {
    _noCounter(counter, n);
  } else if (counter != null && counter < 0) {
    throw RangeError.range(counter, 0, null, 'counter');
  }
}

/// Puts the [counter] in words 8 and 9 of the [input] block, which are
/// zero: the low 32 bits first. The counter is checked ([_checkCounter]).
void _setCounter(Uint32List input, int? counter) {
  if (counter == null || counter == 0) {
    return;
  }
  final c = fromNumber(counter, 8);
  input[8] = readUint32(c, 0);
  input[9] = readUint32(c, 4);
}

/// Returns the bytes left before the 64-bit counter in words 8 and 9 of the
/// [input] block wraps, or -1 when more than 2^53 blocks are left.
int _room(Uint32List input) {
  final hi = _mask32 - input[9];
  if (hi >= 0x200000) {
    return -1;
  }
  return (hi * 0x100000000 + 0x100000000 - input[8]) * 64;
}

/// Throws the [ArgumentError] of a message of [length] bytes that needs
/// more blocks than the counter has left.
@pragma('vm:never-inline')
Never _tooLong(int length) => throw ArgumentError.value(
    length, 'message', 'needs more blocks than the 64-bit counter has left');

/// Returns the [message] XORed with the keystream of the [input] block,
/// and zeroes the block, also when the [message] is refused or cannot be
/// read.
Uint8List _salsaRun(Uint32List input, List<int> message) {
  final stream = _SalsaStream(input);
  try {
    final n = message.length;
    checkWebLength(n);
    final room = _room(input);
    if (room >= 0 && n > room) {
      _tooLong(n);
    }
    final output = toUint8List(message);
    stream.xor(output, 0, n);
    return output;
  } finally {
    stream.erase();
  }
}

/// Makes the input block of a cipher with the [state] for the [nonce] and
/// the [counter], as [_salsaInput] and [_xsalsaInput] do.
typedef _MakeInput = Uint32List Function(
  Uint32List state,
  List<int> nonce,
  int? counter,
);

/// Returns the converter of a cipher with the [state], for messages under
/// the [nonce] and the [counter], whose input block [input] makes. It makes
/// the block now, which checks them, and again for each message, so that
/// the converter keeps no copy of the key. With [once], the name of what
/// binds it, it can be used once.
Converter<List<int>, List<int>> _salsaConverter(
  Uint32List state,
  _MakeInput input,
  List<int> nonce,
  int? counter,
  String? once,
) {
  wipe(input(state, nonce, counter));
  final nonce8 = toUint8List(nonce);
  return CipherConverter(
    (message) => _salsaRun(input(state, nonce8, counter), message),
    (sink) => _SalsaSink(state, () => input(state, nonce8, counter), sink),
    once: once,
  );
}

/// One message run through a Salsa20 or XSalsa20 converter in chunks. Its
/// keystream starts at the first chunk, and is zeroed when the message
/// ends, or when the cipher is found disposed.
final class _SalsaSink extends CipherSink {
  _SalsaSink(this._state, this._input, super.output);

  /// The state of the cipher, to check that it is not disposed.
  final Uint32List _state;

  /// Makes the input block of the message.
  final Uint32List Function() _input;

  /// The keystream of the message, once it starts.
  _SalsaStream? _stream;

  /// The bytes the message may hold, or -1 when no limit is in reach.
  int _left = 0;

  /// The bytes of the message so far.
  int _length = 0;

  @override
  Uint8List $process(List<int> chunk) {
    if (_state[16] != 0) {
      _stream?.erase();
      disposedError();
    }
    var stream = _stream;
    if (stream == null) {
      final input = _input();
      _left = _room(input);
      stream = _stream = _SalsaStream(input);
    }
    final n = chunk.length;
    final length = _length + n;
    if (_left >= 0 && length > _left) {
      _tooLong(length);
    }
    _length = length;
    final output = toUint8List(chunk);
    stream.xor(output, 0, n);
    return output;
  }

  @override
  Uint8List? $finish() {
    _stream?.erase();
    return null;
  }

  @override
  void $erase() => _stream?.erase();
}

/// The keystream of one message: the Salsa20 input block, whose counter
/// moves on with each block, the current block of keystream, and how many
/// of its bytes are used.
final class _SalsaStream implements Keystream {
  _SalsaStream(this._input);

  /// The input block, with the counter of the next block in words 8 and 9.
  final Uint32List _input;

  /// The current block of keystream.
  final Uint32List _block = Uint32List(16);

  /// The bytes of [_block] used so far: 64 when the next byte needs a new
  /// block.
  int _pos = 64;

  /// Makes the next block of keystream, and moves the counter on.
  void _next() {
    final x = _input;
    _rounds(x, _block, false);
    x[8]++;
    if (x[8] == 0) {
      x[9]++;
    }
  }

  /// Zeroes the input block, which holds the key, and the current block of
  /// keystream.
  @override
  void erase() {
    wipe(_input);
    wipe(_block);
  }

  /// XORs the next `end - start` bytes of the keystream into [data] from
  /// [start]. [data] starts at a whole word of its buffer.
  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void xor(Uint8List data, int start, int end) {
    // In range: [data] from [start] to [end], once checked here; [_block]
    // at `p >>> 2` for `p` below 64; `data32` at `j` to `j + 15`, where
    // `j` is `i / 4` and `i + 64 <= end`, so below `data.length / 4`.
    RangeError.checkValidRange(start, end, data.length);
    final b = _block;
    int i = start;
    int p = _pos;

    // The rest of the current block, a byte at a time
    for (; p < 64 && i < end; ++p, ++i) {
      data[i] ^= b[p >>> 2] >>> ((p & 3) << 3);
    }

    // Whole blocks, a word at a time
    if (i + 64 <= end && (i & 3) == 0) {
      final data32 = Uint32List.view(
        data.buffer,
        data.offsetInBytes,
        data.length >>> 2,
      );
      for (int j = i >>> 2; i + 64 <= end; i += 64, j += 16) {
        _next();
        data32[j] ^= b[0];
        data32[j + 1] ^= b[1];
        data32[j + 2] ^= b[2];
        data32[j + 3] ^= b[3];
        data32[j + 4] ^= b[4];
        data32[j + 5] ^= b[5];
        data32[j + 6] ^= b[6];
        data32[j + 7] ^= b[7];
        data32[j + 8] ^= b[8];
        data32[j + 9] ^= b[9];
        data32[j + 10] ^= b[10];
        data32[j + 11] ^= b[11];
        data32[j + 12] ^= b[12];
        data32[j + 13] ^= b[13];
        data32[j + 14] ^= b[14];
        data32[j + 15] ^= b[15];
      }
    }

    // The bytes left, a byte at a time
    for (; i < end; ++i, ++p) {
      if (p == 64) {
        _next();
        p = 0;
      }
      data[i] ^= b[p >>> 2] >>> ((p & 3) << 3);
    }
    _pos = p;
  }
}

@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _rotl32(int x, int n) =>
    (((x << n) & _mask32) ^ ((x & _mask32) >>> (32 - n)));

/// Runs the 20 rounds of Salsa20 on the [input] block.
///
/// Writes the block of keystream to [output]: the result of the rounds plus
/// the [input]. With [hsalsa], writes HSalsa20 instead: words 0, 5, 10 and
/// 15 of the result to words 1 to 4 of [output], and words 6 to 9 to words
/// 11 to 14, where a 32-byte key goes in an input block. [output] may be
/// the [input].
///
/// In range: words 0 to 15 of both, and every caller passes lists this
/// library made, an input block of 16 words and [_SalsaStream._block] of 16.
@pragma('vm:unsafe:no-bounds-checks')
void _rounds(Uint32List input, Uint32List output, bool hsalsa) {
  int s0 = input[0];
  int s1 = input[1];
  int s2 = input[2];
  int s3 = input[3];
  int s4 = input[4];
  int s5 = input[5];
  int s6 = input[6];
  int s7 = input[7];
  int s8 = input[8];
  int s9 = input[9];
  int s10 = input[10];
  int s11 = input[11];
  int s12 = input[12];
  int s13 = input[13];
  int s14 = input[14];
  int s15 = input[15];

  // 10 column rounds interleaved with 10 row rounds (20 rounds)
  for (int i = 0; i < 10; i++) {
    // column rounds
    // qround(B, 0, 4, 8, 12);
    s4 ^= _rotl32(s0 + s12, 7);
    s8 ^= _rotl32(s4 + s0, 9);
    s12 ^= _rotl32(s8 + s4, 13);
    s0 ^= _rotl32(s12 + s8, 18);
    // qround(B, 5, 9, 13, 1);
    s9 ^= _rotl32(s5 + s1, 7);
    s13 ^= _rotl32(s9 + s5, 9);
    s1 ^= _rotl32(s13 + s9, 13);
    s5 ^= _rotl32(s1 + s13, 18);
    // qround(B, 10, 14, 2, 6)
    s14 ^= _rotl32(s10 + s6, 7);
    s2 ^= _rotl32(s14 + s10, 9);
    s6 ^= _rotl32(s2 + s14, 13);
    s10 ^= _rotl32(s6 + s2, 18);
    // qround(B, 15, 3, 7, 11)
    s3 ^= _rotl32(s15 + s11, 7);
    s7 ^= _rotl32(s3 + s15, 9);
    s11 ^= _rotl32(s7 + s3, 13);
    s15 ^= _rotl32(s11 + s7, 18);

    // row rounds
    // qround(B, 0, 1, 2, 3)
    s1 ^= _rotl32(s0 + s3, 7);
    s2 ^= _rotl32(s1 + s0, 9);
    s3 ^= _rotl32(s2 + s1, 13);
    s0 ^= _rotl32(s3 + s2, 18);
    // qround(B, 5, 6, 7, 4)
    s6 ^= _rotl32(s5 + s4, 7);
    s7 ^= _rotl32(s6 + s5, 9);
    s4 ^= _rotl32(s7 + s6, 13);
    s5 ^= _rotl32(s4 + s7, 18);
    // qround(B, 10, 11, 8, 9)
    s11 ^= _rotl32(s10 + s9, 7);
    s8 ^= _rotl32(s11 + s10, 9);
    s9 ^= _rotl32(s8 + s11, 13);
    s10 ^= _rotl32(s9 + s8, 18);
    // qround(B, 15, 12, 13, 14)
    s12 ^= _rotl32(s15 + s14, 7);
    s13 ^= _rotl32(s12 + s15, 9);
    s14 ^= _rotl32(s13 + s12, 13);
    s15 ^= _rotl32(s14 + s13, 18);
  }

  if (hsalsa) {
    output[1] = s0;
    output[2] = s5;
    output[3] = s10;
    output[4] = s15;
    output[11] = s6;
    output[12] = s7;
    output[13] = s8;
    output[14] = s9;
  } else {
    output[0] = s0 + input[0];
    output[1] = s1 + input[1];
    output[2] = s2 + input[2];
    output[3] = s3 + input[3];
    output[4] = s4 + input[4];
    output[5] = s5 + input[5];
    output[6] = s6 + input[6];
    output[7] = s7 + input[7];
    output[8] = s8 + input[8];
    output[9] = s9 + input[9];
    output[10] = s10 + input[10];
    output[11] = s11 + input[11];
    output[12] = s12 + input[12];
    output[13] = s13 + input[13];
    output[14] = s14 + input[14];
    output[15] = s15 + input[15];
  }
}
