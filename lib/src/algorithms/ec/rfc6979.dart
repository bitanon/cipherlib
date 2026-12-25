// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// The nonces of RFC 6979, section 3.2: an HMAC-DRBG seeded with a private
/// key and the hash of a message, which gives the same nonces for the same
/// two, and with random bytes besides, the k' of its section 3.6. ECDSA
/// signs with them, and the P-256 suites of ECVRF prove with them.
final class _Nonces {
  /// Steps b to g, for the private key [x] and the hash [h1] reduced modulo
  /// n, each as many bytes as n has, and the random bytes [e] of section
  /// 3.6 or none. K and V are as long as a digest of the hash of [_mac],
  /// [hl] bytes.
  _Nonces(this._mac, int hl, Uint8List x, Uint8List h1, Uint8List? e)
      : _k = Uint8List(hl),
        _v = Uint8List(hl) {
    for (int i = 0; i < hl; ++i) {
      _v[i] = 1;
    }
    _key([
      _v,
      const [0],
      x,
      h1,
      if (e != null) e
    ]);
    _key([
      _v,
      const [1],
      x,
      h1,
      if (e != null) e
    ]);
  }

  /// HMAC over the hash of the nonces
  final HMAC _mac;

  /// K and V of the generator
  Uint8List _k, _v;

  /// Whether a nonce was made: the next one then takes a new K and V first
  bool _made = false;

  /// Step h: sets [_sK1] of the work list [s] of the curve [c] to the next
  /// nonce, from 1 to n - 1, with [kb] as scratch, as many bytes as n has.
  ///
  /// It makes blocks of HMAC_K(V) until they are as long as n, then takes
  /// bits2int of them: as many of their top bits as n has. A value of 0, or
  /// of n or more, which P-256 meets once in 2^32 nonces and a Brainpool
  /// curve in every third, is passed over, as is the nonce of a call
  /// before: step h then goes on with a new K and V.
  void next(_Curve c, Uint32List s, Uint8List kb) {
    final size = c.size;
    final hl = _v.length;
    final k1 = c.at(_sK1), l = c.fn.m.length;
    // the bits past the top of n in a value of [size] bytes
    final cut = 8 * size - c.bits;
    for (;;) {
      if (_made) {
        _key([
          _v,
          const [0]
        ]);
      }
      _made = true;
      for (int i = 0; i < size; i += hl) {
        _step();
        kb.setRange(i, i + hl < size ? i + hl : size, _v);
      }
      if (cut != 0) {
        for (int i = size - 1; i > 0; --i) {
          kb[i] = (kb[i] >>> cut) | (kb[i - 1] << (8 - cut));
        }
        kb[0] >>>= cut;
      }
      $fromBytes(s, k1, l, kb, 0, size);
      if (c.inRange(s, k1)) return;
    }
  }

  /// Zeroes K and V.
  void dispose() {
    wipe(_k);
    wipe(_v);
  }

  /// K = HMAC_K(parts), then V = HMAC_K(V)
  void _key(List<List<int>> parts) {
    final u = _hmac(parts);
    wipe(_k);
    _k = u;
    _step();
  }

  /// V = HMAC_K(V)
  void _step() {
    final u = _hmac([_v]);
    wipe(_v);
    _v = u;
  }

  /// HMAC of the [parts] under K. It leaves no copy of the key: both the
  /// MAC and its sink are disposed.
  Uint8List _hmac(List<List<int>> parts) {
    final mac = _mac.by(_k);
    final sink = mac.createSink();
    for (int i = 0; i < parts.length; ++i) {
      sink.add(parts[i]);
    }
    final out = sink.digest().bytes;
    sink.dispose();
    mac.dispose();
    return out;
  }
}
