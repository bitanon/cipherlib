// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../frodokem.dart';

// The matrices of FrodoKEM, as lists of 16-bit numbers. A sum is kept mod
// 2^16, which a `Uint16List` does on every store, and taken mod q = 2^D
// only where it leaves: packed, compared or decoded. On FrodoKEM-640, with
// D = 15, the top bit is dropped there, as the reference does.
//
// S and S' are 8 rows of n numbers, the transposed secret of the draft; E
// and B are n rows of 8; E' and B' are 8 rows of n.

// The two products with the n by n matrix A are in the twins
// `matrix_64bit.dart`, for the VM, and `matrix_32bit.dart`, for the web.

/// Sets [out], 8 rows of 8, to S' B + E'' mod 2^16, with the 8 rows of [s],
/// the n rows of 8 of [b] and E'' in [e]: encapsulation's V.
void _mulSB(Uint16List out, Int16List s, Uint16List b, Int16List e, int n) {
  int i, j, k, sum;
  for (k = 0; k < 8; ++k) {
    for (i = 0; i < 8; ++i) {
      sum = e[(k << 3) + i];
      for (j = 0; j < n; ++j) {
        sum += s[k * n + j] * b[(j << 3) + i];
      }
      out[(k << 3) + i] = sum;
    }
  }
}

/// Sets [out], 8 rows of 8, to C - B' S mod 2^16, with the 8 rows of n of
/// [b], the 8 rows of [s] and the 8 rows of 8 of [c]: decapsulation's M.
void _subBS(Uint16List out, Uint16List c, Uint16List b, Int16List s, int n) {
  int i, j, k, sum;
  for (i = 0; i < 8; ++i) {
    for (j = 0; j < 8; ++j) {
      sum = 0;
      for (k = 0; k < n; ++k) {
        sum += b[i * n + k] * s[j * n + k];
      }
      out[(i << 3) + j] = c[(i << 3) + j] - sum;
    }
  }
}

/// The table T_X of the error distribution for each n: the draft's Table 5
/// (640, 976 and 1344), without its last entry, which no number exceeds.
const _cdf640 = <int>[
  4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, //
  32762, 32766,
];
const _cdf976 = <int>[
  5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, //
];
const _cdf1344 = <int>[9142, 23462, 30338, 32361, 32725, 32765];

/// Sets the first [count] numbers of [out] to samples of the error
/// distribution, each from two bytes of [r] from byte [p], the low one
/// first: `SampleMatrix` of the draft, section 6.6. The first bit is the
/// sign, and the 15 bits above it count the entries of [cdf] below them.
///
/// Every entry is compared, with no branch on the bytes.
void _sample(Int16List out, int count, Uint8List r, int p, List<int> cdf) {
  int i, j, w, t, e, sign;
  final m = cdf.length;
  for (i = 0; i < count; ++i, p += 2) {
    w = r[p] | (r[p + 1] << 8);
    sign = w & 1;
    t = w >>> 1;
    e = 0;
    for (j = 0; j < m; ++j) {
      // 1 where cdf[j] < t: the difference is above -2^15
      e += ((cdf[j] - t) >>> 15) & 1;
    }
    // e, or -e with the sign bit: the store keeps the low 16 bits
    out[i] = (e ^ -sign) + sign;
  }
}

/// Writes the low [d] bits of each of the [count] numbers of [v] to [out]
/// from byte [o], the high bit first: `Pack` of the draft, section 6.4.
///
/// A store keeps the low 8 bits, so the bits already written stay in the
/// accumulator and shift out of its top: at most 7 bits wait there, and a
/// byte is read below bit 23, which a shift keeps on every platform.
void _pack(Uint8List out, int o, Uint16List v, int count, int d) {
  int i, acc = 0, bits = 0;
  final mask = (1 << d) - 1;
  for (i = 0; i < count; ++i) {
    acc = (acc << d) | (v[i] & mask);
    bits += d;
    while (bits >= 8) {
      bits -= 8;
      out[o++] = acc >>> bits;
    }
  }
}

/// Reads [count] numbers of [d] bits into [v] from the bytes of [data]
/// from [o], the high bit first: `Unpack` of the draft, section 6.4.
void _unpack(Uint16List v, int count, Uint8List data, int o, int d) {
  int i, acc = 0, bits = 0;
  for (i = 0; i < count; ++i) {
    while (bits < d) {
      acc = (acc << 8) | data[o++];
      bits += 8;
    }
    bits -= d;
    v[i] = acc >>> bits;
    acc &= (1 << bits) - 1;
  }
}

/// Adds to the 64 numbers of [out] the first 8 [b] bytes of [mu], [b] bits
/// a number from the lowest, each group times 2^([d] - [b]): `Encode` of
/// the draft, section 6.3, added to V.
void _addEncoded(Uint16List out, Uint8List mu, int b, int d) {
  int i, j, v, t = 0;
  for (i = 0; i < 64; ++i) {
    v = 0;
    for (j = 0; j < b; ++j, ++t) {
      v |= ((mu[t >>> 3] >>> (t & 7)) & 1) << j;
    }
    out[i] = (out[i] + (v << (d - b))) & ((1 << d) - 1);
  }
}

/// Writes to the first 8 [b] bytes of [mu], all zero, the [b] bits each of
/// the 64 numbers of [m] rounds to: `Decode` of the draft, section 6.3. A
/// number of [d] bits gives round(m 2^b / 2^d) mod 2^b: a bit of [m] above
/// the [d], or a carry of the rounding, lands above the [b] bits kept.
void _decode(Uint8List mu, Uint16List m, int b, int d) {
  int i, j, v, t = 0;
  final half = 1 << (d - b - 1);
  for (i = 0; i < 64; ++i) {
    v = (m[i] + half) >>> (d - b);
    for (j = 0; j < b; ++j, ++t) {
      mu[t >>> 3] |= ((v >>> j) & 1) << (t & 7);
    }
  }
}
