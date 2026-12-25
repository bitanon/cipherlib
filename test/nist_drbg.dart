// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

/// The random generator of the NIST post-quantum known-answer files: the
/// AES-256 CTR_DRBG of SP 800-90A with no derivation function, as `rng.c` of
/// a submission package has it. A `.rsp` file gives a 48-byte seed for each
/// of its entries, and the entry's key pair and cipher text come from the
/// bytes this makes of it.
///
/// It is for reading those files only: it never reseeds, and takes its
/// whole state from the seed.
final class NistDrbg {
  /// Starts the generator as `randombytes_init(seed, NULL, 256)` does.
  NistDrbg(List<int> seed) {
    if (seed.length != 48) {
      throw ArgumentError.value(seed.length, 'seed', 'must be 48 bytes');
    }
    _update(seed);
  }

  final _key = Uint8List(32);
  final _v = Uint8List(16);

  /// Adds one to the counter, the high byte first, and encrypts it.
  Uint8List _block() {
    for (int j = 15; j >= 0; --j) {
      _v[j] = (_v[j] + 1) & 0xFF;
      if (_v[j] != 0) break;
    }
    final aes = AES(_key);
    final out = aes.ecb(padding: Padding.none).encrypt(_v);
    aes.dispose();
    return out;
  }

  /// `AES256_CTR_DRBG_Update`: the next key and counter are three blocks,
  /// XORed with [data] if there is any.
  void _update(List<int>? data) {
    final t = Uint8List(48);
    for (int i = 0; i < 48; i += 16) {
      t.setRange(i, i + 16, _block());
    }
    if (data != null) {
      for (int i = 0; i < 48; ++i) {
        t[i] ^= data[i];
      }
    }
    _key.setRange(0, 32, t);
    _v.setRange(0, 16, t, 32);
  }

  /// The next [n] bytes, as one call of `randombytes(x, n)` gives them.
  Uint8List bytes(int n) {
    final out = Uint8List(n);
    for (int i = 0; i < n; i += 16) {
      final block = _block();
      out.setRange(i, i + 16 < n ? i + 16 : n, block);
    }
    _update(null);
    return out;
  }
}
