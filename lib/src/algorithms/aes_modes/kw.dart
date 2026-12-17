// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES Key Wrap (KW), made by [AES.kw]: wraps key data of a multiple of 8
/// bytes, at least 16, into 8 bytes more, which [unwrap] checks.
///
/// It takes no nonce: the same key data under the same key always wraps
/// to the same bytes, which reveals nothing for random keys, but shows a
/// repeat of anything else.
///
/// {@category Block ciphers}
final class AESKW {
  const AESKW._(this._aes);

  /// The [AES] object that holds the round keys of the key-encryption key.
  final AES _aes;

  /// The name of the algorithm.
  String get name => 'AES/KW';

  /// Returns the [keyData] wrapped, 8 bytes longer. Each element of
  /// [keyData] is taken as its low 8 bits.
  ///
  /// Throws [ArgumentError] if [keyData] is not a multiple of 8 bytes, at
  /// least 16, and [StateError] after [AES.dispose].
  Uint8List wrap(List<int> keyData) {
    final rk = _aes._encryption();
    final m = keyData.length;
    checkWebLength(m);
    if (m < 16 || (m & 7) != 0) {
      throw ArgumentError.value(
          m, 'keyData', 'length must be a multiple of 8 bytes, at least 16');
    }
    final out = Uint8List(m + 8)..setRange(8, m + 8, keyData);
    final w = Uint32List.view(out.buffer);
    w[0] = 0xA6A6A6A6;
    w[1] = 0xA6A6A6A6;
    _wrap(rk, w);
    return out;
  }

  /// Returns the key data of [wrapped], 8 bytes shorter, as a view of the
  /// list it was decrypted in, past the 8 bytes it checked. Those are
  /// public; read the key data through the view, not its buffer.
  ///
  /// Throws [AuthenticationException] if [wrapped] fails its check, or is
  /// not a length [wrap] gives: a multiple of 8 bytes, at least 24. Throws
  /// [StateError] after [AES.dispose].
  Uint8List unwrap(List<int> wrapped) {
    final rk = _aes._decryption();
    final c = wrapped.length;
    checkWebLength(c);
    if (c < 24 || (c & 7) != 0) {
      authenticationError();
    }
    final buf = Uint8List(c)..setRange(0, c, wrapped);
    final w = Uint32List.view(buf.buffer);
    _unwrap(rk, w);
    if (((w[0] ^ 0xA6A6A6A6) | (w[1] ^ 0xA6A6A6A6)) != 0) {
      wipe(buf);
      authenticationError();
    }
    return Uint8List.sublistView(buf, 8);
  }

  /// The wrapping function W of SP 800-38F on [w] in place, with the round
  /// keys [rk]: A in words 0 and 1, then at least 2 semiblocks.
  static void _wrap(Uint32List rk, Uint32List w) {
    final b = Uint32List(4);
    final end = w.length;
    b[0] = w[0];
    b[1] = w[1];
    for (int t = 1, j = 0; j < 6; ++j) {
      for (int i = 2; i < end; i += 2, ++t) {
        b[2] = w[i];
        b[3] = w[i + 1];
        AESCore.$encryptAt(b, 0, rk);
        // A ^= t as 64 bits, big-endian; on the web t < 2^32, as
        // checkWebLength keeps the input that short.
        b[0] ^= AESCore.$swap32(t >>> 32);
        b[1] ^= AESCore.$swap32(t);
        w[i] = b[2];
        w[i + 1] = b[3];
      }
    }
    // b now holds A and the last semiblock, both output: nothing to wipe
    w[0] = b[0];
    w[1] = b[1];
  }

  /// The unwrapping function W^-1 of SP 800-38F on [w] in place, with the
  /// round keys for decryption [rk]: A in words 0 and 1, then at least 2
  /// semiblocks.
  static void _unwrap(Uint32List rk, Uint32List w) {
    final b = Uint32List(4);
    final end = w.length;
    b[0] = w[0];
    b[1] = w[1];
    for (int t = 3 * (end - 2), j = 0; j < 6; ++j) {
      for (int i = end - 2; i >= 2; i -= 2, --t) {
        b[0] ^= AESCore.$swap32(t >>> 32);
        b[1] ^= AESCore.$swap32(t);
        b[2] = w[i];
        b[3] = w[i + 1];
        AESCore.$decryptAt(b, 0, rk);
        w[i] = b[2];
        w[i + 1] = b[3];
      }
    }
    w[0] = b[0];
    w[1] = b[1];
    wipe(b);
  }
}
