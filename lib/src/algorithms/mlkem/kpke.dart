// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../mlkem.dart';

/// The K-PKE component scheme of FIPS 203 (Section 5), on the parameters of
/// its [MLKEM].
///
/// K-PKE is not IND-CCA secure on its own and is only used through the
/// ML-KEM layer. Ported from `indcpa.c` of the reference implementation;
/// the names follow FIPS 203. The arithmetic and the samplers are the
/// platform twin's.
extension _KPKE on MLKEM {
  /// `K-PKE.KeyGen(d)`, FIPS 203 Algorithm 13, from `d` = [dz] bytes 0..31:
  /// writes the encapsulation key into [ek] and `dk_PKE` into the start of
  /// [dk]. Note the FIPS 203 domain separation `(rho, sigma) = G(d || k)`.
  ///
  /// Zeroes what it holds of `d`, `sigma` and the secret polynomials.
  void _pkeKeygen(Uint8List dz, Uint8List ek, Uint8List dk) {
    final seed = Uint8List(34)..setRange(0, 32, dz);
    seed[32] = k;
    final g = _g(seed, 33);
    seed.setRange(0, 32, g); // rho
    final a = Int16List((k * k) << 8);
    $sampleMatrix(a, seed, k, false);
    seed.setRange(0, 32, g, 32); // sigma
    final s = Int16List(k << 8);
    final e = Int16List(k << 8);
    $sampleNoise(s, seed, 0, eta1);
    $sampleNoise(e, seed, k, eta1);
    $ntt(s, true); // reduced, for dk
    $ntt(e, false);
    final c = Int16List(k << 7);
    $mulCache(c, s);
    // t = A s + e
    final t = Int16List(k << 8);
    for (int i = 0; i < k; ++i) {
      $basemulAccAdd(t, i << 8, a, (i * k) << 8, s, c, e);
    }
    $polyToBytes(dk, s);
    $polyToBytes(ek, t);
    ek.setRange(384 * k, 384 * k + 32, g);
    wipe(seed);
    wipe(g);
    wipe(s);
    wipe(e);
    wipe(c);
  }

  /// `K-PKE.Encrypt(ek, m, r)`, FIPS 203 Algorithm 14, with `ek` read from
  /// [ek] at [eo], `m` from [mh] bytes 0..31 and `r` from [kr] bytes
  /// 32..63: writes the cipher text into [ct].
  ///
  /// Zeroes what it holds of `r`, `m` and the noise, and the polynomials
  /// of the cipher text before they are compressed.
  void _pkeEncrypt(
      Uint8List ek, int eo, Uint8List mh, Uint8List kr, Uint8List ct) {
    int i;
    final t = Int16List(k << 8);
    $polyFromBytes(t, ek, eo);
    final seed = Uint8List(34)..setRange(0, 32, ek, eo + 384 * k); // rho
    final at = Int16List((k * k) << 8);
    $sampleMatrix(at, seed, k, true);

    // the nonces are KAT-critical: y gets 0..k-1 (eta1), e1 gets k..2k-1
    // (eta2 = 2), e2 gets 2k (eta2)
    seed.setRange(0, 32, kr, 32);
    final y = Int16List(k << 8);
    final e1 = Int16List(k << 8);
    final e2 = Int16List(256);
    $sampleNoise(y, seed, 0, eta1);
    $sampleNoise(e1, seed, k, 2);
    $sampleNoise(e2, seed, 2 * k, 2);
    $ntt(y, false);
    final c = Int16List(k << 7);
    $mulCache(c, y);

    // u = A^T y, v = t . y
    final u = Int16List(k << 8);
    for (i = 0; i < k; ++i) {
      $basemulAcc(u, i << 8, at, (i * k) << 8, y, c);
    }
    final v = Int16List(256);
    $basemulAcc(v, 0, t, 0, y, c);
    $invntt(u);
    $invntt(v);
    final mu = Int16List(256);
    $polyFromMsg(mu, mh);
    for (i = 0; i < u.length; ++i) {
      u[i] = $barrett(u[i] + e1[i]);
    }
    for (i = 0; i < 256; ++i) {
      v[i] = $barrett(v[i] + e2[i] + mu[i]);
    }
    if (du == 10) {
      $vecCompress10(ct, u);
      $polyCompress4(ct, 320 * k, v);
    } else {
      $vecCompress11(ct, u);
      $polyCompress5(ct, 352 * k, v);
    }
    wipe(seed);
    wipe(y);
    wipe(c);
    wipe(e1);
    wipe(e2);
    wipe(mu);
    wipe(u);
    wipe(v);
  }

  /// `K-PKE.Decrypt(dk, c)`, FIPS 203 Algorithm 15, with `dk_PKE` read from
  /// the start of [dk]: writes the 32-byte message into [m].
  ///
  /// Zeroes the secret polynomial and the message's.
  void _pkeDecrypt(Uint8List dk, Uint8List ct, Uint8List m) {
    final u = Int16List(k << 8);
    final v = Int16List(256);
    if (du == 10) {
      $vecDecompress10(u, ct);
      $polyDecompress4(v, ct, 320 * k);
    } else {
      $vecDecompress11(u, ct);
      $polyDecompress5(v, ct, 352 * k);
    }
    final s = Int16List(k << 8);
    $polyFromBytes(s, dk, 0);
    $ntt(u, false);
    final c = Int16List(k << 7);
    $mulCache(c, u);
    final w = Int16List(256);
    $basemulAcc(w, 0, s, 0, u, c);
    $invntt(w);
    for (int i = 0; i < 256; i++) {
      w[i] = $barrett(v[i] - w[i]);
    }
    $polyToMsg(m, w);
    wipe(s);
    wipe(w);
  }
}

/// `G` of FIPS 203: returns SHA3-512 of the first [n] bytes of [data], and
/// zeroes the state of the hash, which read them.
Uint8List _g(Uint8List data, int n) {
  final sink = sha3_512.createSink()..add(data, 0, n);
  final bytes = sink.digest().bytes;
  sink.dispose();
  return bytes;
}
