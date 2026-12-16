// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../mlkem.dart';

/// The K-PKE component scheme of FIPS 203 (Section 5), on the parameters of
/// its [MLKEM].
///
/// K-PKE is not IND-CCA secure on its own and is only used through the
/// ML-KEM layer. Ported from `indcpa.c` of the reference implementation;
/// the names follow FIPS 203.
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
    _sampleMatrix(a, seed, false);
    seed.setRange(0, 32, g, 32); // sigma
    final s = Int16List(k << 8);
    final e = Int16List(k << 8);
    _sampleNoise(s, seed, 0, eta1);
    _sampleNoise(e, seed, k, eta1);
    _ntt(s);
    _ntt(e);
    final t = Int16List(k << 8);
    _mulMatrix(t, a, s);
    _toMont(t);
    _add(t, e);
    _reduce(t);
    $polyToBytes(dk, s);
    $polyToBytes(ek, t);
    ek.setRange(384 * k, 384 * k + 32, g);
    wipe(seed);
    wipe(g);
    wipe(s);
    wipe(e);
  }

  /// `K-PKE.Encrypt(ek, m, r)`, FIPS 203 Algorithm 14, with `ek` read from
  /// [ek] at [eo], `m` from [mh] bytes 0..31 and `r` from [kr] bytes
  /// 32..63: writes the cipher text into [ct].
  ///
  /// Zeroes what it holds of `r`, `m` and the noise, and the polynomials
  /// of the cipher text before they are compressed.
  void _pkeEncrypt(
      Uint8List ek, int eo, Uint8List mh, Uint8List kr, Uint8List ct) {
    final t = Int16List(k << 8);
    $polyFromBytes(t, ek, eo);
    final seed = Uint8List(34)..setRange(0, 32, ek, eo + 384 * k); // rho
    final at = Int16List((k * k) << 8);
    _sampleMatrix(at, seed, true);

    // the nonces are KAT-critical: y gets 0..k-1 (eta1), e1 gets k..2k-1
    // (eta2 = 2), e2 gets 2k (eta2)
    seed.setRange(0, 32, kr, 32);
    final y = Int16List(k << 8);
    final e1 = Int16List(k << 8);
    final e2 = Int16List(256);
    _sampleNoise(y, seed, 0, eta1);
    _sampleNoise(e1, seed, k, 2);
    _sampleNoise(e2, seed, 2 * k, 2);
    _ntt(y);

    final u = Int16List(k << 8);
    _mulMatrix(u, at, y);
    final v = Int16List(256);
    _basemulAcc(v, 0, t, 0, y);
    _invntt(u);
    _invntt(v);
    _add(u, e1);
    _add(v, e2);
    final mu = Int16List(256);
    $polyFromMsg(mu, mh);
    _add(v, mu);
    _reduce(u);
    _reduce(v);
    if (du == 10) {
      $vecCompress10(ct, u);
      $polyCompress4(ct, 320 * k, v);
    } else {
      $vecCompress11(ct, u);
      $polyCompress5(ct, 352 * k, v);
    }
    wipe(seed);
    wipe(y);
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
    _ntt(u);
    final w = Int16List(256);
    _basemulAcc(w, 0, s, 0, u);
    _invntt(w);
    for (int i = 0; i < 256; i++) {
      w[i] = v[i] - w[i];
    }
    _reduce(w);
    $polyToMsg(m, w);
    wipe(s);
    wipe(w);
  }

  /// Expands `rho` in [seed] bytes 0..31 into the `k x k` matrix A (or its
  /// transpose) by rejection sampling on SHAKE128 output: `SampleNTT` of
  /// FIPS 203 Algorithm 7, ported from `gen_matrix` (indcpa.c).
  ///
  /// [seed] holds 34 bytes, the last two set per entry. One sink serves
  /// every entry through `reset()`; each `$update()` squeezes the next
  /// `blockLength` (168) bytes into the start of its `buffer`.
  void _sampleMatrix(Int16List a, Uint8List seed, bool transposed) {
    int i, j, n, off;
    final xof = const Shake128(0).createSink();
    for (i = 0; i < k; ++i) {
      for (j = 0; j < k; ++j) {
        seed[32] = transposed ? i : j;
        seed[33] = transposed ? j : i;
        xof.reset();
        xof.add(seed);
        xof.$finalize();
        off = (i * k + j) << 8;
        n = $rejUniform(a, off, 0, xof.buffer, xof.blockLength);
        while (n < 256) {
          xof.$update();
          n = $rejUniform(a, off, n, xof.buffer, xof.blockLength);
        }
      }
    }
  }
}

/// Samples every polynomial of [r] from the centered binomial distribution
/// with parameter [eta], the `i`-th from `PRF(sigma, nonce + i)`:
/// `SamplePolyCBD` of FIPS 203 Algorithm 8. [seed] holds `sigma` in bytes
/// 0..31; byte 32 is overwritten with each nonce.
///
/// The PRF is SHAKE256 with `64 * eta` output bytes. One sink serves every
/// polynomial through `reset()`, as in `_sampleMatrix`. The 128 bytes of
/// eta 2 fit in the first 136-byte block of its `buffer`; the 192 bytes of
/// eta 3 take a second block. Its state and output are zeroed at the end.
void _sampleNoise(Int16List r, Uint8List seed, int nonce, int eta) {
  final prf = const Shake256(0).createSink();
  final out = eta == 3 ? Uint8List(192) : prf.buffer;
  for (int off = 0; off < r.length; off += 256) {
    seed[32] = nonce++;
    prf.reset();
    prf.add(seed, 0, 33);
    prf.$finalize();
    if (eta == 3) {
      out.setRange(0, 136, prf.buffer);
      prf.$update();
      out.setRange(136, 192, prf.buffer);
    }
    _cbd(r, off, out, eta);
  }
  prf.dispose();
  wipe(out);
}

/// `G` of FIPS 203: returns SHA3-512 of the first [n] bytes of [data], and
/// zeroes the state of the hash, which read them.
Uint8List _g(Uint8List data, int n) {
  final sink = sha3_512.createSink()..add(data, 0, n);
  final bytes = sink.digest().bytes;
  sink.dispose();
  return bytes;
}
