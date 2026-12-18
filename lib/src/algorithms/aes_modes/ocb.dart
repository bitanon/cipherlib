// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES in Offset Codebook mode (OCB3), made by [AES.ocb]: an authenticated
/// mode in one pass. Each block is encrypted once, between two XORs with an
/// offset that changes from block to block, and the tag is AES of the XOR
/// of the message blocks, so a changed message is refused before any byte
/// of it is returned.
///
/// ```dart
/// final ocb = AES(key).ocb();
/// final sealed = ocb.seal(message, aad: header);
/// // Throws AuthenticationException if sealed or header was changed
/// final opened = ocb.open(sealed, aad: header);
/// ```
///
/// [encrypt] returns the ciphertext, then the tag, as RFC 7253 lays them
/// out, and [seal] puts the nonce in front of that. A message has no length
/// limit; on the web, one call takes at most 4292870144 bytes, and so does
/// the additional data.
///
/// Encrypt at most 2^48 blocks (4 PiB) under one key, the additional data
/// included, as RFC 7253 advises. Random 15-byte nonces, the default, stay
/// safe that far, and random 12-byte nonces for about 2^32 messages. A
/// repeated nonce shows how the two messages relate and, as RFC 7253
/// warns, gives away the secrets behind every tag under the key, so that
/// forging one becomes trivial: OCB does not resist the reuse of a nonce.
///
/// A guess passes a tag of [tagSize] bytes once in 2^(8 * [tagSize])
/// tries, once in about 2^64 for the shortest, 8 bytes. Keep the 16-byte
/// default unless a protocol fixes a shorter tag, and keep one [tagSize]
/// for a key, as RFC 7253 asks.
///
/// The MAC reads the message, so a decryption makes the message before it
/// can check the tag, and zeroes it if the tag does not match. OCB has no
/// single-tag stream: decrypt in memory, or use [sealer] and [opener] for
/// data too large for memory.
///
/// This implementation follows the specification from [RFC 7253 - The OCB
/// Authenticated-Encryption Algorithm][spec].
///
/// [spec]: https://www.rfc-editor.org/rfc/rfc7253
///
/// {@category Authenticated encryption}
final class AESOCB implements AEAD {
  const AESOCB._(this._box);

  final _OCBBox _box;

  @override
  String get name => "AES/OCB/${Padding.none.name}";

  /// The length of a nonce in bytes: 1 to 15, 15 by default.
  @override
  int get nonceSize => _box.nonceSize;

  /// The length of a tag in bytes: 8 to 16, 16 by default.
  @override
  int get tagSize => _box.tagSize;

  /// Returns the [message] encrypted under the [nonce], then its tag.
  ///
  /// Throws [ArgumentError] if the [nonce] is not [nonceSize] bytes, and
  /// [StateError] after [AES.dispose].
  @override
  Uint8List encrypt(
    List<int> message, {
    required List<int> nonce,
    List<int>? aad,
  }) =>
      _box.encrypt(message, nonce, aad);

  /// Returns the [message] encrypted under the [nonce], and its tag apart.
  ///
  /// Throws what [encrypt] throws.
  @override
  ({Uint8List cipherText, Uint8List tag}) encryptDetached(
    List<int> message, {
    required List<int> nonce,
    List<int>? aad,
  }) =>
      _box.encryptDetached(message, nonce, aad);

  /// Checks the tag, then returns the message. The [cipherText] ends with
  /// the tag, as [encrypt] returns it, unless the [tag] is given apart.
  ///
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [cipherText] is shorter than a tag; [ArgumentError] if the [nonce] is
  /// not [nonceSize] bytes or a [tag] is not [tagSize] bytes; and
  /// [StateError] after [AES.dispose].
  @override
  Uint8List decrypt(
    List<int> cipherText, {
    required List<int> nonce,
    List<int>? aad,
    List<int>? tag,
  }) =>
      _box.decrypt(cipherText, nonce, aad, tag);

  /// Returns a new random nonce of [nonceSize] bytes, then what [encrypt]
  /// returns for it: the ciphertext and the tag.
  ///
  /// Throws [UnsupportedError] if [nonceSize] is under 12 bytes, too short
  /// to pick at random, and [StateError] after [AES.dispose].
  @override
  Uint8List seal(List<int> message, {List<int>? aad}) =>
      _box.seal(message, aad);

  /// Checks and decrypts the [box] that [seal] made, and returns the
  /// message.
  ///
  /// Throws [AuthenticationException] if the tag does not match or the
  /// [box] is shorter than a nonce and a tag, [UnsupportedError] if
  /// [nonceSize] is under 12 bytes, and [StateError] after [AES.dispose].
  @override
  Uint8List open(List<int> box, {List<int>? aad}) => _box.open(box, aad);

  @override
  Uint8List sealString(
    String text, {
    List<int>? aad,
    Charset encoding = Charset.utf8,
  }) =>
      _box.seal(encoding.encode(text), aad);

  @override
  String openString(
    List<int> box, {
    List<int>? aad,
    Charset encoding = Charset.utf8,
  }) =>
      encoding.decode(_box.open(box, aad));

  /// Returns a converter that encrypts data of any size in chunks of 64
  /// KiB, each checked on its own by [opener], in the format that
  /// [AEAD.sealer] describes. Its chunks take a 12-byte nonce and a 16-byte
  /// tag, whatever the [nonceSize] and [tagSize] of this object. It can be
  /// used again.
  ///
  /// Throws [ArgumentError] if the data grows longer than 2^48 bytes, and
  /// [StateError] after [AES.dispose]; so does a stream that is still
  /// running when it is called, at its next chunk.
  @override
  Converter<List<int>, List<int>> sealer({List<int>? aad}) => _box.sealer(aad);

  /// Returns a converter that decrypts what [sealer] made: each chunk goes
  /// out only once its tag matches. It can be used again.
  ///
  /// Throws [AuthenticationException] if a chunk was changed, moved, cut,
  /// added or taken away, or the stream ends early, and [StateError] after
  /// [AES.dispose]; so does a stream that is still running when it is
  /// called, at its next chunk.
  @override
  Converter<List<int>, List<int>> opener({List<int>? aad}) => _box.opener(aad);
}

/// The work of an [AESOCB].
final class _OCBBox extends AEADCore {
  const _OCBBox(this._aes, this.nonceSize, this.tagSize);

  /// The [AES] object that holds the round keys and the subkeys of CMAC,
  /// which are L_$ and L_0 of OCB.
  final AES _aes;

  @override
  final int nonceSize;

  @override
  final int tagSize;

  @override
  bool get macsMessage => true;

  @override
  void check() => _aes._check();

  /// HASH reads the additional data a word at a time, from offsets that a
  /// length sets, so on the web it is refused past the length of a message.
  @override
  void checkAAD(List<int>? aad) {
    if (aad != null) {
      checkWebLength(aad.length, 'aad');
    }
  }

  @override
  String get streamName => 'AES-OCB';

  @override
  Uint8List streamKey() => _aes._key();

  @override
  AEADCore streamCore(Uint8List key) =>
      AES._from(key, 0, key.length).ocb(nonceSize: 12)._box;

  @override
  void eraseKey() => _aes.dispose();

  /// Makes the offsets L_* and L_0, L_1, ... that the message and the
  /// additional data need, HASH of the additional data, and Offset_0 from
  /// the nonce.
  @override
  @pragma('vm:unsafe:no-bounds-checks')
  AEADMessage begin(Uint8List nonce, List<int>? aad, int length) {
    // In range: x has 24 words or more, words 24 to 27 only when longer,
    // and the doubling loop stops at its end, in steps of 4 from 28; k is
    // the Uint32List(32) of AES; and the nonce, of 1 to 15 bytes as checked
    // below, fills bytes 16 - m to 15 of words 0 to 3.
    final rk = _aes._encryption();
    final k = _aes._subkeys;
    // Copied before its length is read, which a List<int> may change from
    // one read to the next: [_hash] reads the length that sizes x
    final a = aad == null ? null : asUint8List(aad);
    final na = a == null ? 0 : a.length;
    // nonceSize bytes, unless a List<int> gave AEADCore one length to check
    // and another to copy
    final m = nonce.length;
    RangeError.checkValueInInterval(m, 1, 15, 'nonce');
    // Block i takes L_ntz(i), so L_0 to L_(z - 1) cover the longer of the
    // message and the additional data, of 2^(z - 1) to 2^z - 1 blocks
    final z = ((length > na ? length : na) >>> 4).bitLength;
    final x = Uint32List(24 + (z << 2));

    // L_$ = K1, and L_* = K1 halved: K1 = double(L_*), whose top bit gave
    // the low bit of K1 and the 0x87. Masked, not branched on, as both are
    // secret.
    int a0 = k[0];
    int a1 = k[1];
    int a2 = k[2];
    int a3 = k[3];
    x[20] = AESCore.$swap32(a0);
    x[21] = AESCore.$swap32(a1);
    x[22] = AESCore.$swap32(a2);
    x[23] = AESCore.$swap32(a3);
    final t = a3 & 1;
    a3 ^= 0x87 & -t;
    x[16] = AESCore.$swap32((a0 >>> 1) | (t << 31));
    x[17] = AESCore.$swap32((a1 >>> 1) | ((a0 & 1) << 31));
    x[18] = AESCore.$swap32((a2 >>> 1) | ((a1 & 1) << 31));
    x[19] = AESCore.$swap32((a3 >>> 1) | ((a2 & 1) << 31));

    // L_0 = K2, then L_i = double(L_(i - 1))
    final n = x.length;
    if (n > 24) {
      a0 = k[4];
      a1 = k[5];
      a2 = k[6];
      a3 = k[7];
      x[24] = AESCore.$swap32(a0);
      x[25] = AESCore.$swap32(a1);
      x[26] = AESCore.$swap32(a2);
      x[27] = AESCore.$swap32(a3);
      for (int i = 28; i < n; i += 4) {
        final c = a0 >>> 31;
        a0 = ((a0 << 1) | (a1 >>> 31)) & _mask32;
        a1 = ((a1 << 1) | (a2 >>> 31)) & _mask32;
        a2 = ((a2 << 1) | (a3 >>> 31)) & _mask32;
        a3 = ((a3 << 1) & _mask32) ^ (0x87 & -c);
        x[i] = AESCore.$swap32(a0);
        x[i + 1] = AESCore.$swap32(a1);
        x[i + 2] = AESCore.$swap32(a2);
        x[i + 3] = AESCore.$swap32(a3);
      }
    }

    // Nonce = num2str(TAGLEN mod 128, 7) || zeros || 1 || N, as big-endian
    // words, with its last 6 bits, bottom, taken out for Ktop
    x[0] = ((tagSize << 4) & 0xFE) << 24;
    x[(15 - m) >>> 2] |= 1 << ((3 - ((15 - m) & 3)) << 3);
    for (int j = 0, p = 16 - m; j < m; ++j, ++p) {
      x[p >>> 2] |= nonce[j] << ((3 - (p & 3)) << 3);
    }
    final bottom = x[3] & 63;
    x[3] ^= bottom;
    AESCore.$encrypt(x, rk);

    // Stretch = Ktop || (Ktop[1..64] xor Ktop[9..72]), and Offset_0 its 128
    // bits from bit bottom. The nonce, and so bottom, is public.
    final k0 = x[0];
    final k1 = x[1];
    final k2 = x[2];
    final k3 = x[3];
    final k4 = k0 ^ (((k0 << 8) | (k1 >>> 24)) & _mask32);
    int s0, s1, s2, s3, s4;
    if (bottom < 32) {
      s0 = k0;
      s1 = k1;
      s2 = k2;
      s3 = k3;
      s4 = k4;
    } else {
      s0 = k1;
      s1 = k2;
      s2 = k3;
      s3 = k4;
      s4 = k1 ^ (((k1 << 8) | (k2 >>> 24)) & _mask32);
    }
    // A shift by 32 - b is split in two, which a b of 0 needs on the web
    final b = bottom & 31;
    final r = 31 - b;
    x[4] = AESCore.$swap32(((s0 << b) & _mask32) | ((s1 >>> 1) >>> r));
    x[5] = AESCore.$swap32(((s1 << b) & _mask32) | ((s2 >>> 1) >>> r));
    x[6] = AESCore.$swap32(((s2 << b) & _mask32) | ((s3 >>> 1) >>> r));
    x[7] = AESCore.$swap32(((s3 << b) & _mask32) | ((s4 >>> 1) >>> r));

    if (na > 0) {
      _hash(x, rk, a!);
    }
    return _OCBMessage(_aes, rk, x);
  }

  /// Writes to words 12 to 15 of [x] HASH of the additional data [a], with
  /// the round keys [rk] and the offsets in [x], as little-endian words.
  /// Its own offsets start at zero.
  @pragma('vm:unsafe:no-bounds-checks')
  static void _hash(Uint32List x, Uint32List rk, Uint8List a) {
    // In range: [begin] sized [x] from the length of this [a], so block
    // j <= a.length >>> 4 < 2^z reads L_ntz(j) at l + 3 <= 23 + 4z, below
    // x.length = 24 + 4z; [a] and its view are read below their lengths,
    // and the last 1 to 15 bytes go to x[k >>> 2], k < 16.
    //
    // A word view needs a word-aligned start, so a view off a word is copied
    if ((a.offsetInBytes & 3) != 0) {
      a = a.sublist(0);
    }
    final n = a.length;
    final d = Uint32List.view(a.buffer, a.offsetInBytes, n >>> 2);
    int o0 = 0, o1 = 0, o2 = 0, o3 = 0;
    int s0 = 0, s1 = 0, s2 = 0, s3 = 0;
    int w = 0;
    for (int j = 1; w + 4 <= d.length; w += 4, ++j) {
      // Offset_j = Offset_(j - 1) ^ L_ntz(j), where j & -j is 2^ntz(j)
      final l = 20 + ((j & -j).bitLength << 2);
      o0 ^= x[l];
      o1 ^= x[l + 1];
      o2 ^= x[l + 2];
      o3 ^= x[l + 3];
      x[0] = d[w] ^ o0;
      x[1] = d[w + 1] ^ o1;
      x[2] = d[w + 2] ^ o2;
      x[3] = d[w + 3] ^ o3;
      AESCore.$encryptAt(x, 0, rk);
      s0 ^= x[0];
      s1 ^= x[1];
      s2 ^= x[2];
      s3 ^= x[3];
    }
    int i = w << 2;
    if (i < n) {
      // A_* || 1 || zeros, XORed with Offset_* = Offset_m ^ L_*
      x[0] = o0 ^ x[16];
      x[1] = o1 ^ x[17];
      x[2] = o2 ^ x[18];
      x[3] = o3 ^ x[19];
      int k = 0;
      for (; i < n; ++i, ++k) {
        x[k >>> 2] ^= a[i] << ((k & 3) << 3);
      }
      x[k >>> 2] ^= 0x80 << ((k & 3) << 3);
      AESCore.$encryptAt(x, 0, rk);
      s0 ^= x[0];
      s1 ^= x[1];
      s2 ^= x[2];
      s3 ^= x[3];
    }
    x[12] = s0;
    x[13] = s1;
    x[14] = s2;
    x[15] = s3;
  }
}

/// One message of an [AESOCB]: its offsets, the checksum of the message and
/// HASH of the additional data. It takes the whole message in one call of
/// [encrypt] or [xor], as [AEADCore] gives it.
final class _OCBMessage extends AEADMessage {
  _OCBMessage(this._aes, this._rk, this._x);

  /// The [AES] object, which holds the round keys for decryption.
  final AES _aes;

  /// The round keys for encryption.
  final Uint32List _rk;

  /// As little-endian words: the block that AES works on in words 0 to 3,
  /// the offset in 4 to 7, the checksum in 8 to 11, HASH of the additional
  /// data in 12 to 15, L_* in 16 to 19, L_$ in 20 to 23, and from 24 the
  /// L_0, L_1, ... that the message and the additional data need.
  final Uint32List _x;

  /// The bytes of message fed to the checksum.
  @override
  int length = 0;

  /// Encrypts each block between two XORs with its offset, and feeds the
  /// message to the checksum.
  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void encrypt(Uint8List data, int start, int end) {
    // In range: AEADCore and the chunked stream call this once a message,
    // on a list they made, with end <= data.length and end - start the
    // length that [_OCBBox.begin] sized [_x] for (AESOCB has no encryptor,
    // whose sink begins with -1), and the copy below keeps both. So block
    // j < 2^z reads L_ntz(j) at l + 3 <= 23 + 4z, below _x.length = 24 +
    // 4z; the view is read below its length, the last 1 to 15 bytes below
    // end, and the checksum at 8 + (k >>> 2) <= 11, k < 16.
    if (((data.offsetInBytes + start) & 3) != 0) {
      // A word view needs a word-aligned start, which seal does not give
      // after a nonce of odd length: encrypt a copy, which then holds only
      // ciphertext, and put it back
      final t = data.sublist(start, end);
      encrypt(t, 0, t.length);
      data.setRange(start, end, t);
      return;
    }
    length = end - start;
    final x = _x;
    final rk = _rk;
    final d = Uint32List.view(
      data.buffer,
      data.offsetInBytes + start,
      (end - start) >>> 2,
    );
    int o0 = x[4], o1 = x[5], o2 = x[6], o3 = x[7];
    int c0 = 0, c1 = 0, c2 = 0, c3 = 0;
    int p0, p1, p2, p3;
    int w = 0;
    for (int j = 1; w + 4 <= d.length; w += 4, ++j) {
      // Offset_j = Offset_(j - 1) ^ L_ntz(j), where j & -j is 2^ntz(j)
      final l = 20 + ((j & -j).bitLength << 2);
      o0 ^= x[l];
      o1 ^= x[l + 1];
      o2 ^= x[l + 2];
      o3 ^= x[l + 3];
      p0 = d[w];
      p1 = d[w + 1];
      p2 = d[w + 2];
      p3 = d[w + 3];
      c0 ^= p0;
      c1 ^= p1;
      c2 ^= p2;
      c3 ^= p3;
      x[0] = p0 ^ o0;
      x[1] = p1 ^ o1;
      x[2] = p2 ^ o2;
      x[3] = p3 ^ o3;
      AESCore.$encryptAt(x, 0, rk);
      d[w] = x[0] ^ o0;
      d[w + 1] = x[1] ^ o1;
      d[w + 2] = x[2] ^ o2;
      d[w + 3] = x[3] ^ o3;
    }
    int i = start + (w << 2);
    x[8] = c0;
    x[9] = c1;
    x[10] = c2;
    x[11] = c3;
    if (i == end) {
      x[4] = o0;
      x[5] = o1;
      x[6] = o2;
      x[7] = o3;
      return;
    }
    // P_*, the last 1 to 15 bytes: XORed with Pad = AES(Offset_*), where
    // Offset_* = Offset_m ^ L_*, and fed to the checksum with a 1 bit after
    x[0] = x[4] = o0 ^ x[16];
    x[1] = x[5] = o1 ^ x[17];
    x[2] = x[6] = o2 ^ x[18];
    x[3] = x[7] = o3 ^ x[19];
    AESCore.$encryptAt(x, 0, rk);
    int k = 0;
    for (; i < end; ++i, ++k) {
      final p = data[i];
      final s = (k & 3) << 3;
      x[8 + (k >>> 2)] ^= p << s;
      data[i] = p ^ (x[k >>> 2] >>> s);
    }
    x[8 + (k >>> 2)] ^= 0x80 << ((k & 3) << 3);
  }

  /// OCB has no keystream apart from its blocks: this does what
  /// [AEADMessage.decrypt] asks of it, and decrypts each block between two
  /// XORs with its offset, and feeds the message to the checksum.
  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void xor(Uint8List data, int start, int end) {
    // In range: as in [encrypt], which also covers the decryptions of
    // AEADCore and the chunked stream
    length = end - start;
    final x = _x;
    final rk = _aes._decryption();
    // They decrypt into a list they made, from byte 0 or a whole chunk, so
    // the view is word-aligned; an unaligned start would throw here, not
    // misread
    final d = Uint32List.view(
      data.buffer,
      data.offsetInBytes + start,
      (end - start) >>> 2,
    );
    int o0 = x[4], o1 = x[5], o2 = x[6], o3 = x[7];
    int c0 = 0, c1 = 0, c2 = 0, c3 = 0;
    int p0, p1, p2, p3;
    int w = 0;
    for (int j = 1; w + 4 <= d.length; w += 4, ++j) {
      // Offset_j = Offset_(j - 1) ^ L_ntz(j), where j & -j is 2^ntz(j)
      final l = 20 + ((j & -j).bitLength << 2);
      o0 ^= x[l];
      o1 ^= x[l + 1];
      o2 ^= x[l + 2];
      o3 ^= x[l + 3];
      x[0] = d[w] ^ o0;
      x[1] = d[w + 1] ^ o1;
      x[2] = d[w + 2] ^ o2;
      x[3] = d[w + 3] ^ o3;
      AESCore.$decryptAt(x, 0, rk);
      p0 = x[0] ^ o0;
      p1 = x[1] ^ o1;
      p2 = x[2] ^ o2;
      p3 = x[3] ^ o3;
      c0 ^= p0;
      c1 ^= p1;
      c2 ^= p2;
      c3 ^= p3;
      d[w] = p0;
      d[w + 1] = p1;
      d[w + 2] = p2;
      d[w + 3] = p3;
    }
    int i = start + (w << 2);
    x[8] = c0;
    x[9] = c1;
    x[10] = c2;
    x[11] = c3;
    if (i == end) {
      x[4] = o0;
      x[5] = o1;
      x[6] = o2;
      x[7] = o3;
      return;
    }
    // C_*, the last 1 to 15 bytes: XORed with Pad = AES(Offset_*), an
    // encryption, and the message fed to the checksum with a 1 bit after
    x[0] = x[4] = o0 ^ x[16];
    x[1] = x[5] = o1 ^ x[17];
    x[2] = x[6] = o2 ^ x[18];
    x[3] = x[7] = o3 ^ x[19];
    AESCore.$encryptAt(x, 0, _rk);
    int k = 0;
    for (; i < end; ++i, ++k) {
      final s = (k & 3) << 3;
      final p = (data[i] ^ (x[k >>> 2] >>> s)) & 0xFF;
      data[i] = p;
      x[8 + (k >>> 2)] ^= p << s;
    }
    x[8 + (k >>> 2)] ^= 0x80 << ((k & 3) << 3);
  }

  /// Does nothing: [encrypt] and [xor] feed each block of the message to
  /// the checksum as they make it or read it.
  @override
  void authenticate(Uint8List data, int start, int end) {}

  /// Returns the tag, AES(Checksum ^ Offset ^ L_$) ^ HASH, in 16 bytes.
  @override
  @pragma('vm:unsafe:no-bounds-checks')
  Uint8List finish() {
    // In range: [_x] has 24 words or more, and the tag 16 bytes
    final x = _x;
    x[0] = x[8] ^ x[4] ^ x[20];
    x[1] = x[9] ^ x[5] ^ x[21];
    x[2] = x[10] ^ x[6] ^ x[22];
    x[3] = x[11] ^ x[7] ^ x[23];
    AESCore.$encryptAt(x, 0, _rk);
    final tag = Uint8List(16);
    for (int i = 0; i < 16; ++i) {
      tag[i] = (x[i >>> 2] ^ x[12 + (i >>> 2)]) >>> ((i & 3) << 3);
    }
    return tag;
  }

  /// Zeroes the offsets, the checksum, HASH and the block. The round keys
  /// and the subkeys belong to the [AES] object.
  @override
  @pragma('vm:never-inline')
  void erase() => wipe(_x);
}
