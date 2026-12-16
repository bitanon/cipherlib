// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../chacha20.dart';

const int _mask32 = 0xFFFFFFFF;

/// ChaCha20 is a stream cipher by Daniel J. Bernstein. It turns a key, a
/// nonce and a block counter into a keystream, which is XORed with the
/// message, so [encrypt] and [decrypt] are the same operation.
///
/// ```dart
/// final chacha = ChaCha20(key);
/// final cipherText = chacha.encrypt(message, nonce: nonce);
/// final plainText = chacha.decrypt(cipherText, nonce: nonce);
/// chacha.dispose();
/// ```
///
/// Every call takes a nonce, and the block to start from as `counter`, 0 by
/// default:
/// - a 12-byte nonce, with a 32-bit counter: the IETF form of
///   [RFC 8439][rfc], libsodium's `crypto_stream_chacha20_ietf`;
/// - an 8-byte nonce, with a 64-bit counter: the original form,
///   libsodium's `crypto_stream_chacha20`;
/// - or a 16-byte nonce that holds both: the counter as 64 bits, least
///   significant byte first, then an 8-byte nonce.
///
/// Never use one nonce for two messages under one key: the same keystream
/// would encrypt both. These nonces are too short to pick at random for
/// many messages; [XChaCha20] takes a 24-byte one.
///
/// It has no tag, so a change to the ciphertext goes unnoticed. For
/// authenticated encryption, use [ChaCha20Poly1305] or [XChaCha20Poly1305].
/// Never give [ChaCha20Poly1305] a key used here: under one nonce, block 0
/// of this keystream is the AEAD's one-time Poly1305 key, and the blocks
/// after it encrypt the AEAD's message.
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc8439.html
///
/// {@category Stream ciphers}
final class ChaCha20 {
  const ChaCha20._(this._state);

  /// Creates a ChaCha20 cipher with a copy of the [key] of 16 or 32 bytes
  /// (128 or 256 bits), each element taken as its low 8 bits.
  ///
  /// Throws [ArgumentError] if [key] is not 16 or 32 bytes long.
  factory ChaCha20(List<int> key) => ChaCha20._(_chachaState(key));

  /// The ChaCha20 input block with the constants and the key, and the
  /// counter and nonce words zero; then word 16, which [dispose] sets to 1.
  final Uint32List _state;

  /// The name of the algorithm.
  String get name => 'ChaCha20';

  /// Returns the [message] XORed with the keystream of the [nonce], from
  /// the block [counter].
  ///
  /// The [nonce] is 12 bytes, with a 32-bit [counter], or 8 bytes, with a
  /// 64-bit [counter], 0 when it is not given; or 16 bytes, which hold the
  /// counter, with no [counter]. On the web a [counter] is exact up to
  /// 2^53.
  ///
  /// Throws [ArgumentError] if the [nonce] is not 8, 12 or 16 bytes, if a
  /// [counter] comes with a 16-byte nonce, or if the [message] needs more
  /// blocks than the counter has left before it wraps; [RangeError] if the
  /// [counter] is negative or, with a 12-byte nonce, past 32 bits; and
  /// [StateError] after [dispose].
  Uint8List encrypt(
    List<int> message, {
    required List<int> nonce,
    int? counter,
  }) =>
      _chachaRun(_chachaInput(_state, nonce, counter), message);

  /// Returns the [cipherText] XORed with the keystream of the [nonce], from
  /// the block [counter]: the message it came from. It does what [encrypt]
  /// does.
  Uint8List decrypt(
    List<int> cipherText, {
    required List<int> nonce,
    int? counter,
  }) =>
      _chachaRun(_chachaInput(_state, nonce, counter), cipherText);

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
      _chachaConverter(_state, _chachaInput, nonce, counter, 'nonce');

  /// Returns a converter that does what [decrypt] does, as [encryptor]
  /// does, except that it can be used again: each message starts from the
  /// [nonce] and the [counter].
  Converter<List<int>, List<int>> decryptor({
    required List<int> nonce,
    int? counter,
  }) =>
      _chachaConverter(_state, _chachaInput, nonce, counter, null);

  /// Zeroes this cipher's copy of the key. Every later call throws a
  /// [StateError].
  void dispose() => _chachaDispose(_state);
}

/// Returns the state of a ChaCha20 or XChaCha20 cipher for the [key] of 16
/// or 32 bytes: the ChaCha20 input block with the constants and the key,
/// and the counter and nonce words zero; then word 16, which
/// [_chachaDispose] sets to 1.
///
/// Throws [ArgumentError] if [key] is not 16 or 32 bytes long.
Uint32List _chachaState(List<int> key) {
  final n = key.length;
  if (n != 16 && n != 32) {
    lengthError('key', n, const {16, 32});
  }
  final s = Uint32List(17);
  s[0] = 0x61707865; // 'expa'
  s[3] = 0x6b206574; // 'te k'
  s[4] = readUint32(key, 0);
  s[5] = readUint32(key, 4);
  s[6] = readUint32(key, 8);
  s[7] = readUint32(key, 12);
  if (n == 16) {
    s[1] = 0x3120646e; // 'nd 1'
    s[2] = 0x79622d36; // '6-by'
    s[8] = s[4];
    s[9] = s[5];
    s[10] = s[6];
    s[11] = s[7];
  } else {
    s[1] = 0x3320646e; // 'nd 3'
    s[2] = 0x79622d32; // '2-by'
    s[8] = readUint32(key, 16);
    s[9] = readUint32(key, 20);
    s[10] = readUint32(key, 24);
    s[11] = readUint32(key, 28);
  }
  return s;
}

/// Zeroes the [state] of a cipher, and marks it as disposed.
void _chachaDispose(Uint32List state) {
  wipe(state);
  state[16] = 1;
}

/// Returns the input block of the ChaCha20 [state] for a nonce of 8 or 12
/// bytes and the [counter], or a 16-byte [nonce] that holds the counter.
///
/// After the 16 words of the block comes word 16, which is 1 when the
/// counter has 32 bits.
Uint32List _chachaInput(Uint32List state, List<int> nonce, int? counter) {
  if (state[16] != 0) {
    disposedError();
  }
  final n = nonce.length;
  if (n != 8 && n != 12 && n != 16) {
    lengthError('nonce', n, const {8, 12, 16});
  }
  _checkCounter(counter, n, 0);
  final input = Uint32List(17)..setRange(0, 12, state);
  _setNonce(input, nonce, 0, n, counter);
  return input;
}

/// Returns the input block of the XChaCha20 [state] for a nonce of 24 or
/// 28 bytes and the [counter], or a 32-byte [nonce] that holds the counter.
///
/// HChaCha20 of the key and the first 16 bytes of the [nonce] gives the key
/// of the block; the rest of the [nonce] goes in it as a ChaCha20 nonce of
/// 8, 12 or 16 bytes.
Uint32List _xchachaInput(Uint32List state, List<int> nonce, int? counter) {
  if (state[16] != 0) {
    disposedError();
  }
  final n = nonce.length;
  if (n != 24 && n != 28 && n != 32) {
    lengthError('nonce', n, const {24, 28, 32});
  }
  _checkCounter(counter, n - 16, 16);
  final input = Uint32List(17)..setRange(0, 12, state);
  input[12] = readUint32(nonce, 0);
  input[13] = readUint32(nonce, 4);
  input[14] = readUint32(nonce, 8);
  input[15] = readUint32(nonce, 12);
  _rounds(input, input, true);
  input[1] = 0x3320646e; // 'nd 3'
  input[2] = 0x79622d32; // '2-by'
  _setNonce(input, nonce, 16, n - 16, counter);
  return input;
}

/// Throws if the nonce of [n] bytes, from byte [at] of the nonce given,
/// cannot take the [counter]: 16 bytes hold the counter, and take none; 12
/// take one from 0 to 2^32 - 1, and 8 one from 0.
///
/// It runs before the key goes into a block, so that a call it refuses
/// leaves no copy of the key behind.
void _checkCounter(int? counter, int n, int at) {
  if (n == 16) {
    _noCounter(counter, at + 16);
  } else if (counter != null) {
    if (n == 12) {
      if (counter < 0 || counter > _mask32) {
        throw RangeError.range(counter, 0, _mask32, 'counter');
      }
    } else if (counter < 0) {
      throw RangeError.range(counter, 0, null, 'counter');
    }
  }
}

/// Puts the [n] bytes of the [nonce] from [at] in words 12 to 15 of the
/// [input] block: after the [counter] as 32 bits for 12 bytes, or as 64
/// bits for 8, and as they are for 16, which hold the counter. The counter
/// is checked ([_checkCounter]).
void _setNonce(
  Uint32List input,
  List<int> nonce,
  int at,
  int n,
  int? counter,
) {
  if (n == 16) {
    input[12] = readUint32(nonce, at);
    input[13] = readUint32(nonce, at + 4);
    input[14] = readUint32(nonce, at + 8);
    input[15] = readUint32(nonce, at + 12);
  } else if (n == 12) {
    input[12] = counter ?? 0;
    input[13] = readUint32(nonce, at);
    input[14] = readUint32(nonce, at + 4);
    input[15] = readUint32(nonce, at + 8);
    input[16] = 1;
  } else {
    input[12] = 0;
    input[13] = 0;
    if (counter != null && counter != 0) {
      final c = fromNumber(counter, 8);
      input[12] = readUint32(c, 0);
      input[13] = readUint32(c, 4);
    }
    input[14] = readUint32(nonce, at);
    input[15] = readUint32(nonce, at + 4);
  }
}

/// Throws an [ArgumentError] if a [counter] comes with a nonce of [n]
/// bytes, which holds the counter.
@pragma('vm:prefer-inline')
void _noCounter(int? counter, int n) {
  if (counter != null) {
    throw ArgumentError('not expected with a $n-byte nonce', 'counter');
  }
}

/// Returns the bytes left before the counter of the [input] block wraps:
/// the 32-bit counter in word 12, when word 16 is 1, or else the 64-bit
/// counter in words 12 and 13; or -1 when more than 2^53 blocks are left.
int _room(Uint32List input) {
  if (input[16] != 0) {
    return (0x100000000 - input[12]) * 64;
  }
  final hi = _mask32 - input[13];
  if (hi >= 0x200000) {
    return -1;
  }
  return (hi * 0x100000000 + 0x100000000 - input[12]) * 64;
}

/// Throws the [ArgumentError] of a message of [length] bytes that needs
/// more blocks than the counter of the [input] block has left.
@pragma('vm:never-inline')
Never _tooLong(int length, Uint32List input) {
  final bits = input[16] != 0 ? 32 : 64;
  throw ArgumentError.value(
    length,
    'message',
    'needs more blocks than the $bits-bit counter has left',
  );
}

/// Returns the [message] XORed with the keystream of the [input] block,
/// and zeroes the block, also when the [message] is refused or cannot be
/// read.
Uint8List _chachaRun(Uint32List input, List<int> message) {
  final stream = _ChaChaStream(input);
  try {
    final n = message.length;
    checkWebLength(n);
    final room = _room(input);
    if (room >= 0 && n > room) {
      _tooLong(n, input);
    }
    final output = toUint8List(message);
    stream.xor(output, 0, n);
    return output;
  } finally {
    stream.erase();
  }
}

/// Makes the input block of a cipher with the [state] for the [nonce] and
/// the [counter], as [_chachaInput] and [_xchachaInput] do.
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
Converter<List<int>, List<int>> _chachaConverter(
  Uint32List state,
  _MakeInput input,
  List<int> nonce,
  int? counter,
  String? once,
) {
  wipe(input(state, nonce, counter));
  final nonce8 = toUint8List(nonce);
  return CipherConverter(
    (message) => _chachaRun(input(state, nonce8, counter), message),
    (sink) => _ChaChaSink(state, () => input(state, nonce8, counter), sink),
    once: once,
  );
}

/// One message run through a ChaCha20 or XChaCha20 converter in chunks. Its
/// keystream starts at the first chunk, and is zeroed when the message
/// ends, or when the cipher is found disposed.
final class _ChaChaSink extends CipherSink {
  _ChaChaSink(this._state, this._input, super.output);

  /// The state of the cipher, to check that it is not disposed.
  final Uint32List _state;

  /// Makes the input block of the message.
  final Uint32List Function() _input;

  /// The keystream of the message, once it starts.
  _ChaChaStream? _stream;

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
      stream = _stream = _ChaChaStream(input);
    }
    final n = chunk.length;
    final length = _length + n;
    if (_left >= 0 && length > _left) {
      _tooLong(length, stream._input);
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

/// The keystream of one message: the ChaCha20 input block, whose counter
/// moves on with each block, the current block of keystream, and how many
/// of its bytes are used.
final class _ChaChaStream implements Keystream {
  _ChaChaStream(this._input);

  /// The input block, with the counter of the next block in word 12, or
  /// words 12 and 13.
  final Uint32List _input;

  /// The current block of keystream.
  final Uint32List _block = Uint32List(16);

  /// The bytes of [_block] used so far: 64 when the next byte needs a new
  /// block.
  int _pos = 64;

  /// Makes the next block of keystream, and moves the counter on.
  ///
  /// The counter carries into word 13 as a 64-bit counter does. A 32-bit
  /// counter carries only after its last block, which no message reaches
  /// past.
  void _next() {
    final x = _input;
    _rounds(x, _block, false);
    x[12]++;
    if (x[12] == 0) {
      x[13]++;
    }
  }

  /// Makes block 0, whose first 32 bytes are written to [otk] as the
  /// Poly1305 one-time key of an AEAD, and starts the message at block 1.
  void _oneTimeKey(Uint8List otk) {
    _next();
    final b = _block;
    for (int i = 0; i < 32; ++i) {
      otk[i] = b[i >>> 2] >>> ((i & 3) << 3);
    }
    _pos = 64;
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

/// Runs the 20 rounds of ChaCha20 on the [input] block.
///
/// Writes the block of keystream to [output]: the result of the rounds plus
/// the [input]. With [hchacha], writes HChaCha20 instead: words 0 to 3 and
/// 12 to 15 of the result to words 4 to 11 of [output], where the key goes
/// in an input block. [output] may be the [input].
///
/// In range: words 0 to 15 of both, and every caller passes lists this
/// library made, an input block of 17 words and [_ChaChaStream._block] of
/// 16.
@pragma('vm:unsafe:no-bounds-checks')
void _rounds(Uint32List input, Uint32List output, bool hchacha) {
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

  // 10 column rounds interleaved with 10 diagonal rounds (20 rounds)
  for (int i = 0; i < 10; ++i) {
    // column rounds
    // qround(B, 0, 4, 8, 12);
    s0 += s4;
    s12 = _rotl32(s12 ^ s0, 16);
    s8 += s12;
    s4 = _rotl32(s4 ^ s8, 12);
    s0 += s4;
    s12 = _rotl32(s12 ^ s0, 8);
    s8 += s12;
    s4 = _rotl32(s4 ^ s8, 7);
    // qround(B, 1, 5, 9, 13);
    s1 += s5;
    s13 = _rotl32(s13 ^ s1, 16);
    s9 += s13;
    s5 = _rotl32(s5 ^ s9, 12);
    s1 += s5;
    s13 = _rotl32(s13 ^ s1, 8);
    s9 += s13;
    s5 = _rotl32(s5 ^ s9, 7);
    // qround(B, 2, 6, 10, 14);
    s2 += s6;
    s14 = _rotl32(s14 ^ s2, 16);
    s10 += s14;
    s6 = _rotl32(s6 ^ s10, 12);
    s2 += s6;
    s14 = _rotl32(s14 ^ s2, 8);
    s10 += s14;
    s6 = _rotl32(s6 ^ s10, 7);
    // qround(B, 3, 7, 11, 15);
    s3 += s7;
    s15 = _rotl32(s15 ^ s3, 16);
    s11 += s15;
    s7 = _rotl32(s7 ^ s11, 12);
    s3 += s7;
    s15 = _rotl32(s15 ^ s3, 8);
    s11 += s15;
    s7 = _rotl32(s7 ^ s11, 7);

    // diagonal rounds
    // qround(B, 0, 5, 10, 15);
    s0 += s5;
    s15 = _rotl32(s15 ^ s0, 16);
    s10 += s15;
    s5 = _rotl32(s5 ^ s10, 12);
    s0 += s5;
    s15 = _rotl32(s15 ^ s0, 8);
    s10 += s15;
    s5 = _rotl32(s5 ^ s10, 7);
    // qround(B, 1, 6, 11, 12);
    s1 += s6;
    s12 = _rotl32(s12 ^ s1, 16);
    s11 += s12;
    s6 = _rotl32(s6 ^ s11, 12);
    s1 += s6;
    s12 = _rotl32(s12 ^ s1, 8);
    s11 += s12;
    s6 = _rotl32(s6 ^ s11, 7);
    // qround(B, 2, 7, 8, 13);
    s2 += s7;
    s13 = _rotl32(s13 ^ s2, 16);
    s8 += s13;
    s7 = _rotl32(s7 ^ s8, 12);
    s2 += s7;
    s13 = _rotl32(s13 ^ s2, 8);
    s8 += s13;
    s7 = _rotl32(s7 ^ s8, 7);
    // qround(B, 3, 4, 9, 14);
    s3 += s4;
    s14 = _rotl32(s14 ^ s3, 16);
    s9 += s14;
    s4 = _rotl32(s4 ^ s9, 12);
    s3 += s4;
    s14 = _rotl32(s14 ^ s3, 8);
    s9 += s14;
    s4 = _rotl32(s4 ^ s9, 7);
  }

  if (hchacha) {
    output[4] = s0;
    output[5] = s1;
    output[6] = s2;
    output[7] = s3;
    output[8] = s12;
    output[9] = s13;
    output[10] = s14;
    output[11] = s15;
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
