// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:hashlib/random.dart';

import '../core/cipher.dart';
import '../utils/nonce.dart';
import '../utils/typed_data.dart';

const int _mask32 = 0xFFFFFFFF;

/// Salsa20 is a stream cipher that uses a 256-bit key and a 64-bit nonce to
/// generate a unique cipher stream for each messages.
///
/// This implementation is based on the [Snuffle 2005 specification][spec]
///
/// [spec]: https://cr.yp.to/snuffle/spec.pdf
///
/// See also:
/// - [XSalsa20] for better security with 192-bit nonce
final class Salsa20 extends StreamCipher with SaltedCipher {
  @override
  String get name => "Salsa20";

  @override
  final Uint8List iv;

  /// Key for the cipher
  final Uint8List key;

  const Salsa20._(this.key, this.iv);

  /// Creates an instance with a [key], [nonce], and [counter] containing a
  /// list of bytes.
  ///
  /// Parameters:
  /// - [key] : Either 16 or 32 bytes key.
  /// - [nonce] : Either 8 or 16 bytes nonce.
  /// - [counter] : 64-bit counter. (Default: 0)
  factory Salsa20(
    List<int> key, [
    List<int>? nonce,
    Nonce64? counter,
  ]) {
    final key8 = validateLength('key', key, {16, 32});

    nonce ??= randomBytes(counter == null ? 16 : 8);
    var nonce8 = toUint8List(nonce);

    if (nonce8.length == 16) {
      if (counter != null) {
        throw ArgumentError.value(
            counter, 'counter', 'not expected with a 16-byte nonce');
      }
    } else if (nonce8.length == 8) {
      nonce8 = Uint8List(16);
      nonce8[0] = nonce[0];
      nonce8[1] = nonce[1];
      nonce8[2] = nonce[2];
      nonce8[3] = nonce[3];
      nonce8[4] = nonce[4];
      nonce8[5] = nonce[5];
      nonce8[6] = nonce[6];
      nonce8[7] = nonce[7];
      if (counter != null) {
        nonce8[8] = counter.bytes[0];
        nonce8[9] = counter.bytes[1];
        nonce8[10] = counter.bytes[2];
        nonce8[11] = counter.bytes[3];
        nonce8[12] = counter.bytes[4];
        nonce8[13] = counter.bytes[5];
        nonce8[14] = counter.bytes[6];
        nonce8[15] = counter.bytes[7];
      }
    } else {
      throw ArgumentError.value(
          nonce, 'nonce', 'length must be one of [8, 16] bytes');
    }

    return Salsa20._(key8, nonce8);
  }

  /// The first 32 bytes of the block-0 keystream: the Poly1305 one-time key.
  ///
  /// The AEAD message is encrypted starting at byte 32 of the same block (see
  /// [convert]/[bind] with `$otk = true`), matching `crypto_secretbox` of
  /// libsodium. The Poly1305 key is therefore never part of any ciphertext.
  Uint8List $otk() {
    final state32 = Uint32List(16);
    final key32 = Uint32List.view(key.buffer);
    final nonce32 = Uint32List.view(iv.buffer);
    _process(state32, key32, nonce32);
    return Uint8List.view(state32.buffer).sublist(0, 32);
  }

  /// Encrypts [message], or decrypts it (XOR keystream).
  ///
  /// When [otk] is true the keystream begins at byte 32 of block 0, i.e. the
  /// same block whose first 32 bytes are the Poly1305 one-time key of the
  /// AEAD construction, so the two never overlap.
  @override
  Uint8List convert(List<int> message, {bool otk = false}) {
    final n = message.length;

    if (otk) {
      // secretbox layout: the first 32 keystream bytes are the Poly1305 key and
      // the message starts at byte 32. Lay the message out 32 bytes in, run the
      // plain keystream pass over the whole buffer, and drop the key prefix.
      final out = Uint8List(32 + n);
      if (message is Uint8List) {
        out.setRange(32, 32 + n, message);
      } else {
        for (int i = 0; i < n; ++i) {
          out[32 + i] = message[i];
        }
      }
      _xorKeystream(out);
      // Copy, never a view: the dropped prefix holds the Poly1305 one-time key
      // and must not stay reachable through `result.buffer`.
      return out.sublist(32);
    }

    final result = Uint8List(n);
    if (message is Uint8List) {
      result.setRange(0, n, message);
    } else {
      for (int i = 0; i < n; ++i) {
        result[i] = message[i];
      }
    }
    _xorKeystream(result);
    return result;
  }

  /// XORs the keystream, starting at the current [iv] block, into [result].
  void _xorKeystream(Uint8List result) {
    int i, j, p;
    final n = result.length;

    final iv32 = Uint32List(4);
    final state32 = Uint32List(16);
    final key32 = Uint32List.view(key.buffer);
    final state = Uint8List.view(state32.buffer);
    final nonce32 = Uint32List.view(iv.buffer);

    iv32[0] = nonce32[0];
    iv32[1] = nonce32[1];
    iv32[2] = nonce32[2];
    iv32[3] = nonce32[3];

    // XOR the keystream into it a word at a time
    final result32 = Uint32List.view(result.buffer, 0, n >>> 2);
    final m = n & ~63;
    for (i = j = 0; i < m; i += 64, j += 16) {
      _process(state32, key32, iv32);
      _increment(iv32);
      result32[j] ^= state32[0];
      result32[j + 1] ^= state32[1];
      result32[j + 2] ^= state32[2];
      result32[j + 3] ^= state32[3];
      result32[j + 4] ^= state32[4];
      result32[j + 5] ^= state32[5];
      result32[j + 6] ^= state32[6];
      result32[j + 7] ^= state32[7];
      result32[j + 8] ^= state32[8];
      result32[j + 9] ^= state32[9];
      result32[j + 10] ^= state32[10];
      result32[j + 11] ^= state32[11];
      result32[j + 12] ^= state32[12];
      result32[j + 13] ^= state32[13];
      result32[j + 14] ^= state32[14];
      result32[j + 15] ^= state32[15];
    }
    if (i < n) {
      _process(state32, key32, iv32);
      for (p = 0; i < n; ++p, ++i) {
        result[i] ^= state[p];
      }
    }
  }

  /// Encrypts a byte [stream], or decrypts it (XOR keystream).
  ///
  /// [otk] has the same meaning as in [convert]: the keystream starts at byte
  /// 32 of block 0 for the AEAD construction.
  @override
  Stream<Uint8List> bind(Stream<List<int>> stream, {bool otk = false}) async* {
    int i, p, n;

    final iv32 = Uint32List(4);
    final result = Uint8List(64);
    final state32 = Uint32List(16);
    final key32 = Uint32List.view(key.buffer);
    final state = Uint8List.view(state32.buffer);
    final nonce32 = Uint32List.view(iv.buffer);

    iv32[0] = nonce32[0];
    iv32[1] = nonce32[1];
    iv32[2] = nonce32[2];
    iv32[3] = nonce32[3];

    p = 32;
    _process(state32, key32, iv32);
    _increment(iv32);
    if (!otk) {
      p = 0;
    }
    // [p] indexes the keystream block, [m] counts the bytes written to
    // [result]; they differ until the first (32-byte) AEAD block is flushed.
    int m = 0;
    await for (final chunk in stream) {
      n = chunk.length;
      for (i = 0; i < n; i++) {
        result[m++] = chunk[i] ^ state[p++];
        if (p == 64) {
          _process(state32, key32, iv32);
          _increment(iv32);
          yield result.sublist(0, m);
          m = 0;
          p = 0;
        }
      }
    }
    if (m > 0) {
      yield result.sublist(0, m);
    }
  }

  @pragma('vm:prefer-inline')
  @pragma('dart2js:tryInline')
  static int _rotl32(int x, int n) =>
      (((x << n) & _mask32) ^ ((x & _mask32) >>> (32 - n)));

  @pragma('vm:prefer-inline')
  @pragma('dart2js:tryInline')
  static void _increment(Uint32List iv32) {
    iv32[2]++;
    if (iv32[2] == 0) {
      iv32[3]++;
    }
  }

  static void _process(
    Uint32List input,
    Uint32List key,
    Uint32List nonce, [
    bool hsalsa20 = false,
  ]) {
    int i, s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15;

    if (key.lengthInBytes == 16) {
      s0 = input[0] = 0x61707865; // 'expa'
      s1 = input[1] = key[0];
      s2 = input[2] = key[1];
      s3 = input[3] = key[2];
      s4 = input[4] = key[3];
      s5 = input[5] = 0x3120646e; // 'nd 1'
      s6 = input[6] = nonce[0];
      s7 = input[7] = nonce[1];
      s8 = input[8] = nonce[2];
      s9 = input[9] = nonce[3];
      s10 = input[10] = 0x79622d36; // '6-by'
      s11 = input[11] = key[0];
      s12 = input[12] = key[1];
      s13 = input[13] = key[2];
      s14 = input[14] = key[3];
      s15 = input[15] = 0x6b206574; // 'te k'
    } else {
      s0 = input[0] = 0x61707865; // 'expa'
      s1 = input[1] = key[0];
      s2 = input[2] = key[1];
      s3 = input[3] = key[2];
      s4 = input[4] = key[3];
      s5 = input[5] = 0x3320646e; // 'nd 3'
      s6 = input[6] = nonce[0];
      s7 = input[7] = nonce[1];
      s8 = input[8] = nonce[2];
      s9 = input[9] = nonce[3];
      s10 = input[10] = 0x79622d32; // '2-by'
      s11 = input[11] = key[4];
      s12 = input[12] = key[5];
      s13 = input[13] = key[6];
      s14 = input[14] = key[7];
      s15 = input[15] = 0x6b206574; // 'te k'
    }

    // 10 column rounds interleaved with 10 row rounds (20 rounds)
    for (i = 0; i < 10; i++) {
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

    // set result
    if (hsalsa20) {
      input[0] = s0;
      input[1] = s1;
      input[2] = s2;
      input[3] = s3;
      input[4] = s4;
      input[5] = s5;
      input[6] = s6;
      input[7] = s7;
      input[8] = s8;
      input[9] = s9;
      input[10] = s10;
      input[11] = s11;
      input[12] = s12;
      input[13] = s13;
      input[14] = s14;
      input[15] = s15;
    } else {
      input[0] += s0;
      input[1] += s1;
      input[2] += s2;
      input[3] += s3;
      input[4] += s4;
      input[5] += s5;
      input[6] += s6;
      input[7] += s7;
      input[8] += s8;
      input[9] += s9;
      input[10] += s10;
      input[11] += s11;
      input[12] += s12;
      input[13] += s13;
      input[14] += s14;
      input[15] += s15;
    }
  }
}

/// XSalsa20 is a stream cipher that uses a 256-bit key and a 256-bit nonce
/// to generate a unique cipher stream for each messages.
///
/// This implementation is uses [libsodium: core_hsalsa20_ref2.c][git] algorithm
/// for sub-key generation.
///
/// [git]: https://github.com/jedisct1/libsodium/blob/a3d7bc0/src/libsodium/crypto_core/hsalsa20/ref2/core_hsalsa20_ref2.c
///
/// See also:
/// - [Salsa20]
final class XSalsa20 extends StreamCipher with SaltedCipher {
  @override
  String get name => "XSalsa20";

  /// The internal Salsa20 cipher instance
  final Salsa20 internal;

  /// The key used by the XSalsa20 algorithm
  final Uint8List key;

  @override
  final Uint8List iv;

  /// The counter used by the XSalsa20 algorithm
  final Nonce64? counter;

  const XSalsa20._(
    this.key,
    this.iv,
    this.counter,
    this.internal,
  );

  /// Creates a [XSalsa20] with [key], and [nonce].
  ///
  /// Parameters:
  /// - [key] : Either 16 or 32 bytes key.
  /// - [nonce] : Either 24 or 32 bytes nonce. (Default: random)
  /// - [counter] : 64-bit counter. (Default: 0)
  factory XSalsa20(
    List<int> key, [
    List<int>? nonce,
    Nonce64? counter,
  ]) {
    // validate key
    if (key.length != 16 && key.length != 32) {
      throw ArgumentError('The key should be either 16 or 32 bytes');
    }

    // validate nonce
    nonce ??= randomBytes(counter == null ? 32 : 24);
    if (nonce.length != 24 && nonce.length != 32) {
      throw ArgumentError('The nonce should be either 24 or 32 bytes');
    }
    if (nonce.length == 32 && counter != null) {
      throw ArgumentError('Counter is not expected with 32-byte nonce');
    }

    final key8 = toUint8List(key).sublist(0);
    final nonce8 = toUint8List(nonce).sublist(0);
    final internal = Salsa20._(Uint8List(32), Uint8List(16));

    return XSalsa20._(
      key8,
      nonce8,
      counter,
      internal,
    ).._hsalsa20();
  }

  /// Key used by the internal Salsa20 cipher instance
  Uint8List get subkey => internal.key;

  /// IV used by the internal Salsa20 cipher instance
  Uint8List get subnonce => internal.iv;

  /// The One-Time-Key used for AEAD cipher
  @pragma('vm:prefer-inline')
  @pragma('dart2js:tryInline')
  Uint8List $otk() => internal.$otk();

  @override
  @pragma('vm:prefer-inline')
  @pragma('dart2js:tryInline')
  Uint8List convert(List<int> message, {bool otk = false}) =>
      internal.convert(message, otk: otk);

  @override
  @pragma('vm:prefer-inline')
  @pragma('dart2js:tryInline')
  Stream<Uint8List> bind(Stream<List<int>> stream, {bool otk = false}) =>
      internal.bind(stream, otk: otk);

  @override
  @pragma('vm:prefer-inline')
  @pragma('dart2js:tryInline')
  void resetIV() {
    super.resetIV();
    _hsalsa20();
  }

  void _hsalsa20() {
    // HSalsa20 state from key and first 128-bit of nonce
    final state32 = Uint32List(16);
    final xkey32 = Uint32List.view(key.buffer);
    final xnonce32 = Uint32List.view(iv.buffer);
    final iv32 = Uint32List.view(internal.iv.buffer);
    final key32 = Uint32List.view(internal.key.buffer);
    Salsa20._process(state32, xkey32, xnonce32, true);

    // Take first 128-bit and last 128-bit from state as subkey
    key32[0] = state32[0];
    key32[1] = state32[5];
    key32[2] = state32[10];
    key32[3] = state32[15];
    key32[4] = state32[6];
    key32[5] = state32[7];
    key32[6] = state32[8];
    key32[7] = state32[9];

    // Use the subkey and last 128-bit of nonce or 96-bit nonce and counter.
    iv32[0] = xnonce32[4];
    iv32[1] = xnonce32[5];
    if (iv.length == 32) {
      iv32[2] = xnonce32[6];
      iv32[3] = xnonce32[7];
    } else if (counter != null) {
      final counter32 = Uint32List.view(counter!.bytes.buffer);
      iv32[2] = counter32[0];
      iv32[3] = counter32[1];
    }
  }
}
