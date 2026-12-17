// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES Key Wrap with Padding (KWP), made by [AES.kwp]: wraps key data of
/// any length from 1 byte, padded to a multiple of 8 bytes, into 8 bytes
/// more, which [unwrap] checks along with the length and the pad.
///
/// It takes no nonce: the same key data under the same key always wraps
/// to the same bytes, which reveals nothing for random keys, but shows a
/// repeat of anything else.
///
/// {@category Block ciphers}
final class AESKWP {
  const AESKWP._(this._aes);

  /// The [AES] object that holds the round keys of the key-encryption key.
  final AES _aes;

  /// The name of the algorithm.
  String get name => 'AES/KWP';

  /// Returns the [keyData] wrapped: padded with zeros to a multiple of 8
  /// bytes, then 8 bytes longer. Each element of [keyData] is taken as its
  /// low 8 bits.
  ///
  /// Throws [ArgumentError] if [keyData] is empty or longer than
  /// 4294967295 bytes, and [StateError] after [AES.dispose].
  Uint8List wrap(List<int> keyData) {
    final rk = _aes._encryption();
    final m = keyData.length;
    checkWebLength(m);
    if (m < 1 || m > 0xFFFFFFFF) {
      throw ArgumentError.value(
          m, 'keyData', 'length must be 1 to 4294967295 bytes');
    }
    final p = (m + 7) & ~7;
    final out = Uint8List(p + 8)..setRange(8, m + 8, keyData);
    final w = Uint32List.view(out.buffer);
    w[0] = 0xA65959A6; // the same bytes in either order
    w[1] = AESCore.$swap32(m);
    if (p == 8) {
      // one semiblock: A and it are one block, encrypted once
      AESECB._encrypt(rk, w);
    } else {
      AESKW._wrap(rk, w);
    }
    return out;
  }

  /// Returns the key data of [wrapped], without its pad, as a view of the
  /// list it was decrypted in: past the 8 bytes it checked, and before the
  /// pad. Both are public; read the key data through the view, not its
  /// buffer.
  ///
  /// Throws [AuthenticationException] if [wrapped] fails its check, holds
  /// a wrong length or pad, or is not a length [wrap] gives: a multiple of
  /// 8 bytes, 16 to 2^32 + 8. Throws [StateError] after [AES.dispose].
  Uint8List unwrap(List<int> wrapped) {
    final rk = _aes._decryption();
    final c = wrapped.length;
    checkWebLength(c);
    if (c < 16 || c > 0x100000008 || (c & 7) != 0) {
      authenticationError();
    }
    final buf = Uint8List(c)..setRange(0, c, wrapped);
    final w = Uint32List.view(buf.buffer);
    if (c == 16) {
      final b = Uint32List(4);
      b[0] = w[0];
      b[1] = w[1];
      b[2] = w[2];
      b[3] = w[3];
      AESCore.$decryptAt(b, 0, rk);
      w[0] = b[0];
      w[1] = b[1];
      w[2] = b[2];
      w[3] = b[3];
      wipe(b);
    } else {
      AESKW._unwrap(rk, w);
    }
    // The checks gather in one value, with no early exit and every index
    // in the last semiblock, so the time taken says nothing about which
    // failed. A valid length leaves a pad of 0 to 7 bytes; any other gives
    // a pad whose bits above the third are set, on every platform.
    final m = AESCore.$swap32(w[1]);
    final pad = c - 8 - m;
    int bad = (w[0] ^ 0xA65959A6) | (pad >>> 3);
    for (int k = 0; k < 8; ++k) {
      // the byte at k of the last semiblock is pad when k + pad >= 8
      bad |= buf[c - 8 + k] & -((k + pad) >>> 3);
    }
    if (bad != 0) {
      wipe(buf);
      authenticationError();
    }
    return Uint8List.sublistView(buf, 8, 8 + m);
  }
}
