// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../mlkem.dart';

// The encodings and compressions of ML-KEM (FIPS 203, section 4.2.1),
// shared by both platforms, ported from the reference implementation
// (https://github.com/pq-crystals/kyber). The arithmetic and the samplers
// are in the platform twins, `arith_64bit.dart` and `arith_32bit.dart`.
//
// A polynomial is 256 coefficients in an [Int16List], and a vector of them
// is one flat [Int16List]; a function given a list works on every
// polynomial in it. Every polynomial these functions encode or compress is
// Barrett-reduced first, to the centered residue in [-1664, 1664].
//
// No bounds checks: the K-PKE layer passes vectors of `k` polynomials and
// byte lists of the KEM's sizes, copies `validateLength` checks exactly:
// 384k + 32 bytes of ek, 768k + 96 of dk, `32 * (du * k + dv)` of a cipher
// text, 64 of a message buffer. Each function reads or writes the bytes of
// its polynomials only, at offsets within those sizes, as its comment says.

/// Serializes every polynomial of [a] into 384 bytes each at the start of
/// [r]: `ByteEncode12`. Ported from `poly_tobytes` (poly.c); expects
/// Barrett-reduced input.
///
/// No bounds checks: [r] holds 384 bytes per polynomial of [a] (ek, dk).
@pragma('vm:unsafe:no-bounds-checks')
void $polyToBytes(Uint8List r, Int16List a) {
  int i, t0, t1, p = 0;
  for (i = 0; i < a.length; i += 2, p += 3) {
    // map to positive standard representatives; the Uint8List stores
    // truncate to the low 8 bits exactly like the C uint8_t casts
    t0 = a[i];
    t0 += (t0 >> 15) & 3329;
    t1 = a[i + 1];
    t1 += (t1 >> 15) & 3329;
    r[p] = t0;
    r[p + 1] = (t0 >> 8) | (t1 << 4);
    r[p + 2] = t1 >> 4;
  }
}

/// Deserializes 384 bytes per polynomial from [a] at [ao] into every
/// polynomial of [r]: `ByteDecode12`, the inverse of [$polyToBytes].
/// Ported from `poly_frombytes` (poly.c).
///
/// No bounds checks: [a] holds 384 bytes per polynomial of [r] from [ao]
/// (ek at 0, dk at 0 and at 384k).
@pragma('vm:unsafe:no-bounds-checks')
void $polyFromBytes(Int16List r, Uint8List a, int ao) {
  int i, p = ao;
  for (i = 0; i < r.length; i += 2, p += 3) {
    r[i] = (a[p] | (a[p + 1] << 8)) & 0xFFF;
    r[i + 1] = ((a[p + 1] >> 4) | (a[p + 2] << 4)) & 0xFFF;
  }
}

/// Converts the 32-byte message at the start of [msg] to the polynomial [r].
///
/// Ported from `poly_frommsg` (poly.c); the branch-free mask select
/// `(-bit) & 1665` replaces `cmov_int16`, message bits are secret during
/// decapsulation re-encryption. `1665 = (3329 + 1) / 2`.
///
/// No bounds checks: [msg] holds at least 32 bytes and [r] 256 values.
@pragma('vm:unsafe:no-bounds-checks')
void $polyFromMsg(Int16List r, Uint8List msg) {
  int i, m, p = 0;
  for (i = 0; i < 32; ++i, p += 8) {
    m = msg[i];
    r[p] = (-(m & 1)) & 1665;
    r[p + 1] = (-((m >> 1) & 1)) & 1665;
    r[p + 2] = (-((m >> 2) & 1)) & 1665;
    r[p + 3] = (-((m >> 3) & 1)) & 1665;
    r[p + 4] = (-((m >> 4) & 1)) & 1665;
    r[p + 5] = (-((m >> 5) & 1)) & 1665;
    r[p + 6] = (-((m >> 6) & 1)) & 1665;
    r[p + 7] = (-(m >> 7)) & 1665;
  }
}

/// Converts the polynomial [a] to a 32-byte message at the start of [msg].
///
/// Ported from `poly_tomsg` (poly.c). The signed product stays within
/// 32 bits, and `(x >> 28) & 1` extracts bit 28 of the two's-complement
/// pattern. The same bit the C extracts from its uint32-wrapped value,
/// so the expression is correct on both the VM and dart2js.
///
/// No bounds checks: [msg] holds at least 32 bytes and [a] 256 values.
@pragma('vm:unsafe:no-bounds-checks')
void $polyToMsg(Uint8List msg, Int16List a) {
  int i, p = 0;
  for (i = 0; i < 32; ++i, p += 8) {
    msg[i] = ((((a[p] << 1) + 1665) * 80635 >> 28) & 1) |
        ((((a[p + 1] << 1) + 1665) * 80635 >> 27) & 2) |
        ((((a[p + 2] << 1) + 1665) * 80635 >> 26) & 4) |
        ((((a[p + 3] << 1) + 1665) * 80635 >> 25) & 8) |
        ((((a[p + 4] << 1) + 1665) * 80635 >> 24) & 16) |
        ((((a[p + 5] << 1) + 1665) * 80635 >> 23) & 32) |
        ((((a[p + 6] << 1) + 1665) * 80635 >> 22) & 64) |
        ((((a[p + 7] << 1) + 1665) * 80635 >> 21) & 128);
  }
}

/// Compresses the polynomial [a] to 4 bits per coefficient, writing
/// 128 bytes at [ro] in [r].
///
/// Ported from `poly_compress` (poly.c), 128-byte variant. The product can
/// exceed 32 bits; the exact value (VM) and the ToInt32-wrapped value
/// (dart2js) agree on bits 28..31, which is all `>> 28 & 0xF` reads,
/// matching the deliberate uint32 wraparound of the C code.
///
/// No bounds checks: [r] holds 128 bytes from [ro] (a cipher text at 320k).
@pragma('vm:unsafe:no-bounds-checks')
void $polyCompress4(Uint8List r, int ro, Int16List a) {
  int i, u, t0, t1, p = ro;
  for (i = 0; i < 256; i += 2, p++) {
    u = a[i];
    u += (u >> 15) & 3329;
    t0 = (((u << 4) + 1665) * 80635 >> 28) & 0xF;
    u = a[i + 1];
    u += (u >> 15) & 3329;
    t1 = (((u << 4) + 1665) * 80635 >> 28) & 0xF;
    r[p] = t0 | (t1 << 4);
  }
}

/// Compresses the polynomial [a] to 5 bits per coefficient, writing
/// 160 bytes at [ro] in [r]. Ported from `poly_compress` (poly.c), 160-byte
/// variant; same wraparound argument as [$polyCompress4] for `>> 27 & 0x1F`.
///
/// No bounds checks: [r] holds 160 bytes from [ro] (a cipher text at 352k).
@pragma('vm:unsafe:no-bounds-checks')
void $polyCompress5(Uint8List r, int ro, Int16List a) {
  int i, u, t0, t1, t2, t3, t4, t5, t6, t7, p = ro;
  for (i = 0; i < 256; i += 8, p += 5) {
    u = a[i];
    u += (u >> 15) & 3329;
    t0 = (((u << 5) + 1664) * 40318 >> 27) & 0x1F;
    u = a[i + 1];
    u += (u >> 15) & 3329;
    t1 = (((u << 5) + 1664) * 40318 >> 27) & 0x1F;
    u = a[i + 2];
    u += (u >> 15) & 3329;
    t2 = (((u << 5) + 1664) * 40318 >> 27) & 0x1F;
    u = a[i + 3];
    u += (u >> 15) & 3329;
    t3 = (((u << 5) + 1664) * 40318 >> 27) & 0x1F;
    u = a[i + 4];
    u += (u >> 15) & 3329;
    t4 = (((u << 5) + 1664) * 40318 >> 27) & 0x1F;
    u = a[i + 5];
    u += (u >> 15) & 3329;
    t5 = (((u << 5) + 1664) * 40318 >> 27) & 0x1F;
    u = a[i + 6];
    u += (u >> 15) & 3329;
    t6 = (((u << 5) + 1664) * 40318 >> 27) & 0x1F;
    u = a[i + 7];
    u += (u >> 15) & 3329;
    t7 = (((u << 5) + 1664) * 40318 >> 27) & 0x1F;
    r[p] = t0 | (t1 << 5);
    r[p + 1] = (t1 >> 3) | (t2 << 2) | (t3 << 7);
    r[p + 2] = (t3 >> 1) | (t4 << 4);
    r[p + 3] = (t4 >> 4) | (t5 << 1) | (t6 << 6);
    r[p + 4] = (t6 >> 2) | (t7 << 3);
  }
}

/// Decompresses 128 bytes at [ao] in [a] into the polynomial [r]; the
/// approximate inverse of [$polyCompress4]. Ported from `poly_decompress`.
///
/// No bounds checks: [a] holds 128 bytes from [ao] (a cipher text at 320k).
@pragma('vm:unsafe:no-bounds-checks')
void $polyDecompress4(Int16List r, Uint8List a, int ao) {
  int i, b, p = ao;
  for (i = 0; i < 256; i += 2, p++) {
    b = a[p];
    r[i] = ((b & 15) * 3329 + 8) >> 4;
    r[i + 1] = ((b >> 4) * 3329 + 8) >> 4;
  }
}

/// Decompresses 160 bytes at [ao] in [a] into the polynomial [r]; the
/// approximate inverse of [$polyCompress5]. Ported from `poly_decompress`.
///
/// No bounds checks: [a] holds 160 bytes from [ao] (a cipher text at 352k).
@pragma('vm:unsafe:no-bounds-checks')
void $polyDecompress5(Int16List r, Uint8List a, int ao) {
  int i, a0, a1, a2, a3, a4, p = ao;
  for (i = 0; i < 256; i += 8, p += 5) {
    a0 = a[p];
    a1 = a[p + 1];
    a2 = a[p + 2];
    a3 = a[p + 3];
    a4 = a[p + 4];
    r[i] = ((a0 & 31) * 3329 + 16) >> 5;
    r[i + 1] = ((((a0 >> 5) | (a1 << 3)) & 31) * 3329 + 16) >> 5;
    r[i + 2] = (((a1 >> 2) & 31) * 3329 + 16) >> 5;
    r[i + 3] = ((((a1 >> 7) | (a2 << 1)) & 31) * 3329 + 16) >> 5;
    r[i + 4] = ((((a2 >> 4) | (a3 << 4)) & 31) * 3329 + 16) >> 5;
    r[i + 5] = (((a3 >> 1) & 31) * 3329 + 16) >> 5;
    r[i + 6] = ((((a3 >> 6) | (a4 << 2)) & 31) * 3329 + 16) >> 5;
    r[i + 7] = ((a4 >> 3) * 3329 + 16) >> 5;
  }
}

/// Compresses every polynomial of [a] to 10 bits per coefficient, writing
/// 320 bytes each at the start of [r]. Ported from `polyvec_compress`
/// (polyvec.c); the wide division step lives in the platform twin.
///
/// No bounds checks: [r] holds 320 bytes per polynomial of [a].
@pragma('vm:unsafe:no-bounds-checks')
void $vecCompress10(Uint8List r, Int16List a) {
  int i, u, t0, t1, t2, t3, p = 0;
  for (i = 0; i < a.length; i += 4, p += 5) {
    u = a[i];
    u += (u >> 15) & 3329;
    t0 = $compress10(u);
    u = a[i + 1];
    u += (u >> 15) & 3329;
    t1 = $compress10(u);
    u = a[i + 2];
    u += (u >> 15) & 3329;
    t2 = $compress10(u);
    u = a[i + 3];
    u += (u >> 15) & 3329;
    t3 = $compress10(u);
    r[p] = t0;
    r[p + 1] = (t0 >> 8) | (t1 << 2);
    r[p + 2] = (t1 >> 6) | (t2 << 4);
    r[p + 3] = (t2 >> 4) | (t3 << 6);
    r[p + 4] = t3 >> 2;
  }
}

/// Compresses every polynomial of [a] to 11 bits per coefficient, writing
/// 352 bytes each at the start of [r]. Ported from `polyvec_compress`
/// (polyvec.c); the wide division step lives in the platform twin.
///
/// No bounds checks: [r] holds 352 bytes per polynomial of [a].
@pragma('vm:unsafe:no-bounds-checks')
void $vecCompress11(Uint8List r, Int16List a) {
  int i, u, t0, t1, t2, t3, t4, t5, t6, t7, p = 0;
  for (i = 0; i < a.length; i += 8, p += 11) {
    u = a[i];
    u += (u >> 15) & 3329;
    t0 = $compress11(u);
    u = a[i + 1];
    u += (u >> 15) & 3329;
    t1 = $compress11(u);
    u = a[i + 2];
    u += (u >> 15) & 3329;
    t2 = $compress11(u);
    u = a[i + 3];
    u += (u >> 15) & 3329;
    t3 = $compress11(u);
    u = a[i + 4];
    u += (u >> 15) & 3329;
    t4 = $compress11(u);
    u = a[i + 5];
    u += (u >> 15) & 3329;
    t5 = $compress11(u);
    u = a[i + 6];
    u += (u >> 15) & 3329;
    t6 = $compress11(u);
    u = a[i + 7];
    u += (u >> 15) & 3329;
    t7 = $compress11(u);
    r[p] = t0;
    r[p + 1] = (t0 >> 8) | (t1 << 3);
    r[p + 2] = (t1 >> 5) | (t2 << 6);
    r[p + 3] = t2 >> 2;
    r[p + 4] = (t2 >> 10) | (t3 << 1);
    r[p + 5] = (t3 >> 7) | (t4 << 4);
    r[p + 6] = (t4 >> 4) | (t5 << 7);
    r[p + 7] = t5 >> 1;
    r[p + 8] = (t5 >> 9) | (t6 << 2);
    r[p + 9] = (t6 >> 6) | (t7 << 5);
    r[p + 10] = t7 >> 3;
  }
}

/// Decompresses 320 bytes per polynomial from the start of [a] into every
/// polynomial of [r]; the approximate inverse of [$vecCompress10]. Ported
/// from `polyvec_decompress` (polyvec.c).
///
/// No bounds checks: [a] holds 320 bytes per polynomial of [r].
@pragma('vm:unsafe:no-bounds-checks')
void $vecDecompress10(Int16List r, Uint8List a) {
  int i, t0, t1, t2, t3, p = 0;
  for (i = 0; i < r.length; i += 4, p += 5) {
    t0 = a[p] | (a[p + 1] << 8);
    t1 = (a[p + 1] >> 2) | (a[p + 2] << 6);
    t2 = (a[p + 2] >> 4) | (a[p + 3] << 4);
    t3 = (a[p + 3] >> 6) | (a[p + 4] << 2);
    r[i] = ((t0 & 0x3FF) * 3329 + 512) >> 10;
    r[i + 1] = ((t1 & 0x3FF) * 3329 + 512) >> 10;
    r[i + 2] = ((t2 & 0x3FF) * 3329 + 512) >> 10;
    r[i + 3] = ((t3 & 0x3FF) * 3329 + 512) >> 10;
  }
}

/// Decompresses 352 bytes per polynomial from the start of [a] into every
/// polynomial of [r]; the approximate inverse of [$vecCompress11]. Ported
/// from `polyvec_decompress` (polyvec.c).
///
/// No bounds checks: [a] holds 352 bytes per polynomial of [r].
@pragma('vm:unsafe:no-bounds-checks')
void $vecDecompress11(Int16List r, Uint8List a) {
  int i, a1, a2, a4, a5, a6, a8, a9, p = 0;
  for (i = 0; i < r.length; i += 8, p += 11) {
    a1 = a[p + 1];
    a2 = a[p + 2];
    a4 = a[p + 4];
    a5 = a[p + 5];
    a6 = a[p + 6];
    a8 = a[p + 8];
    a9 = a[p + 9];
    r[i] = (((a[p] | (a1 << 8)) & 0x7FF) * 3329 + 1024) >> 11;
    r[i + 1] = ((((a1 >> 3) | (a2 << 5)) & 0x7FF) * 3329 + 1024) >> 11;
    r[i + 2] =
        ((((a2 >> 6) | (a[p + 3] << 2) | (a4 << 10)) & 0x7FF) * 3329 + 1024) >>
            11;
    r[i + 3] = ((((a4 >> 1) | (a5 << 7)) & 0x7FF) * 3329 + 1024) >> 11;
    r[i + 4] = ((((a5 >> 4) | (a6 << 4)) & 0x7FF) * 3329 + 1024) >> 11;
    r[i + 5] =
        ((((a6 >> 7) | (a[p + 7] << 1) | (a8 << 9)) & 0x7FF) * 3329 + 1024) >>
            11;
    r[i + 6] = ((((a8 >> 2) | (a9 << 6)) & 0x7FF) * 3329 + 1024) >> 11;
    r[i + 7] = (((a9 >> 5) | (a[p + 10] << 3)) * 3329 + 1024) >> 11;
  }
}
