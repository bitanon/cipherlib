// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES-EAX, made by [AES.eax]: an authenticated mode in two passes. AES in
/// counter mode encrypts the message, and CMAC under the same key, run over
/// the nonce, the additional data and the ciphertext, makes the tag.
///
/// ```dart
/// final eax = AES(key).eax();
/// final sealed = eax.seal(message, aad: header);
/// // Throws AuthenticationException if sealed or header was changed
/// final opened = eax.open(sealed, aad: header);
/// ```
///
/// [encrypt] returns the ciphertext, then the tag, and [seal] puts the
/// nonce in front of that. The counter runs over all 128 bits of its
/// block, so a message has no length limit; on the web, one call or chunk
/// takes at most 4292870144 bytes, and so does the additional data.
///
/// The nonce sets where the counter starts, at a point that looks random.
/// Random 16-byte nonces, the default, stay safe until about 2^48 blocks (4
/// PiB) are encrypted under one key; past that, two messages may share
/// keystream. Random 12-byte nonces also stay safe for about 2^32 messages.
/// A repeated nonce exposes both messages.
///
/// A guess passes a tag of [tagSize] bytes once in 2^(8 * [tagSize])
/// tries, once in about 4 billion for the shortest, 4 bytes. Keep the
/// 16-byte default unless a protocol fixes a shorter tag.
///
/// This implementation follows the specification from [Bellare, Rogaway
/// and Wagner - The EAX Mode of Operation][spec].
///
/// [spec]: https://web.cs.ucdavis.edu/~rogaway/papers/eax.pdf
///
/// {@category Authenticated encryption}
final class AESEAX implements AEAD {
  const AESEAX._(this._box);

  final _EAXBox _box;

  @override
  String get name => "AES/EAX/${Padding.none.name}";

  /// The length of a nonce in bytes: 1 or more, 16 by default.
  @override
  int get nonceSize => _box.nonceSize;

  /// The length of a tag in bytes: 4 to 16, 16 by default.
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

  /// Returns a converter that does what [encrypt] does. In a stream, each
  /// input chunk gives its ciphertext, and the tag comes when the stream
  /// ends, so the output is what [encrypt] returns.
  ///
  /// The converter can be used once: one nonce must never encrypt two
  /// messages. A second use throws [StateError].
  ///
  /// Throws what [encrypt] throws for the [nonce], and [StateError] after
  /// [AES.dispose]; so does a stream that is still running when it is
  /// called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({
    required List<int> nonce,
    List<int>? aad,
  }) =>
      _box.encryptor(nonce, aad);

  /// Returns a converter that decrypts what [encrypt] or [encryptor] made.
  ///
  /// Its `convert` checks the tag first, as [decrypt] does. A stream
  /// cannot: it gives out the message of each chunk before it has the tag,
  /// holding back the last [tagSize] bytes, and checks the tag when it
  /// ends. A stream that does not end cleanly, ending with an
  /// [AuthenticationException], gave out a message that may have been
  /// changed: use none of it until the stream is done. For data that you
  /// encrypt yourself, prefer [seal] and [open].
  ///
  /// The converter can be used again: each message starts from the
  /// [nonce].
  ///
  /// Throws what [decrypt] throws for the [nonce], and [StateError] after
  /// [AES.dispose]; so does a stream that is still running when it is
  /// called, at its next chunk.
  Converter<List<int>, List<int>> unverifiedDecryptor({
    required List<int> nonce,
    List<int>? aad,
  }) =>
      _box.unverifiedDecryptor(nonce, aad);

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

/// AES-EAX under the key of [aes], with a 16-byte tag and a nonce of
/// [nonceSize] bytes, 0 included: a hook for known-answer tests with an
/// empty nonce. Applications call [AES.eax], which refuses one.
AESEAX $eaxAnyNonce(AES aes, int nonceSize) {
  // Makes the subkeys and blocks of the key
  aes.eax();
  return AESEAX._(_EAXBox(aes, nonceSize, 16));
}

/// The work of an [AESEAX].
final class _EAXBox extends AEADCore {
  const _EAXBox(this._aes, this.nonceSize, this.tagSize);

  /// The [AES] object that holds the round keys, the subkeys of CMAC and
  /// the blocks of EAX.
  final AES _aes;

  @override
  final int nonceSize;

  @override
  final int tagSize;

  @override
  void check() => _aes._check();

  /// OMAC reads the additional data a word at a time, through a view whose
  /// length a shift gives, so on the web it is refused past the length of
  /// a message.
  @override
  void checkAAD(List<int>? aad) {
    if (aad != null) {
      checkWebLength(aad.length, 'aad');
    }
  }

  @override
  String get streamName => 'AES-EAX';

  @override
  Uint8List streamKey() => _aes._key();

  @override
  AEADCore streamCore(Uint8List key) =>
      AES._from(key, 0, key.length).eax(nonceSize: 12)._box;

  @override
  void eraseKey() => _aes.dispose();

  /// Writes to words 8 to 31 of [k] the blocks of EAX, from the round keys
  /// [rk] and the subkey K1 in words 0 to 3. Each OMAC^t, for t = 0, 1 and
  /// 2, is the CMAC of the block `[t]`, 15 zero bytes and then t, followed
  /// by its input: words 8 + 4t hold AES(`[t]`), its state after that
  /// block, and words 20 + 4t hold AES(`[t]` XOR K1), its value for an
  /// empty input.
  static void _makeBlocks(Uint32List k, Uint32List rk) {
    // t = 0: the new list is the block [0]
    final b = Uint32List(4);
    AESCore.$encrypt(b, rk);
    k.setRange(8, 12, b);
    b[0] = k[0];
    b[1] = k[1];
    b[2] = k[2];
    b[3] = k[3];
    AESCore.$encrypt(b, rk);
    k.setRange(20, 24, b);
    // t = 1
    b[0] = 0;
    b[1] = 0;
    b[2] = 0;
    b[3] = 1;
    AESCore.$encrypt(b, rk);
    k.setRange(12, 16, b);
    b[0] = k[0];
    b[1] = k[1];
    b[2] = k[2];
    b[3] = k[3] ^ 1;
    AESCore.$encrypt(b, rk);
    k.setRange(24, 28, b);
    // t = 2
    b[0] = 0;
    b[1] = 0;
    b[2] = 0;
    b[3] = 2;
    AESCore.$encrypt(b, rk);
    k.setRange(16, 20, b);
    b[0] = k[0];
    b[1] = k[1];
    b[2] = k[2];
    b[3] = k[3] ^ 2;
    AESCore.$encrypt(b, rk);
    k.setRange(28, 32, b);
    wipe(b);
  }

  /// Makes N' = OMAC^0(nonce), the first counter block, and H' =
  /// OMAC^1(aad); the tag starts as N' XOR H'.
  @override
  AEADMessage begin(Uint8List nonce, List<int>? aad, int length) {
    final rk = _aes._encryption();
    final k = _aes._subkeys;
    final counter = Uint32List(4);
    _omac(counter, rk, k, 0, nonce);
    final tag = Uint32List(4);
    _omac(tag, rk, k, 1, aad ?? const <int>[]);
    tag[0] ^= counter[0];
    tag[1] ^= counter[1];
    tag[2] ^= counter[2];
    tag[3] ^= counter[3];
    // OMAC^2 of the ciphertext goes on from its state after `[2]`
    final x = Uint32List(4)
      ..[0] = k[16]
      ..[1] = k[17]
      ..[2] = k[18]
      ..[3] = k[19];
    return _EAXMessage(rk, k, counter, tag, x);
  }

  /// Writes to [x] OMAC^[t] of [data], as big-endian words, from the round
  /// keys [rk] and the subkeys and blocks in [k].
  static void _omac(
    Uint32List x,
    Uint32List rk,
    Uint32List k,
    int t,
    List<int> data,
  ) {
    final n = data.length;
    final o = t << 2;
    if (n == 0) {
      x[0] = k[20 + o];
      x[1] = k[21 + o];
      x[2] = k[22 + o];
      x[3] = k[23 + o];
      return;
    }
    x[0] = k[8 + o];
    x[1] = k[9 + o];
    x[2] = k[10 + o];
    x[3] = k[11 + o];
    // Every whole block but the last 1 to 16 bytes, which take a subkey
    final m = (n - 1) - ((n - 1) & 15);
    AESCMAC._absorb(x, rk, data, 0, m);
    AESCMAC._last(x, rk, k, data, m, n);
  }
}

/// One message of an [AESEAX]: the counter blocks from N' that make its
/// keystream, and OMAC^2 of the ciphertext, which ends the tag.
final class _EAXMessage extends AEADMessage {
  _EAXMessage(this._rk, this._k, this._counter, this._tag, this._x);

  /// The round keys for encryption.
  final Uint32List _rk;

  /// The subkeys of CMAC and the blocks of EAX, which the [AES] object
  /// keeps.
  final Uint32List _k;

  /// The counter block of the next block of keystream, as big-endian
  /// words: N' plus the blocks so far, modulo 2^128.
  final Uint32List _counter;

  /// N' XOR H', as big-endian words.
  final Uint32List _tag;

  /// The state of OMAC^2 over the ciphertext so far, as big-endian words:
  /// every block but the bytes in [_held].
  final Uint32List _x;

  /// The last 1 to 16 bytes of ciphertext, held back until more come, as
  /// the last block takes a subkey.
  final Uint8List _held = Uint8List(16);

  /// The number of bytes in [_held].
  int _h = 0;

  /// The current block of keystream, as little-endian words.
  final Uint32List _block = Uint32List(4);

  /// The bytes of [_block] used so far: 16 when the next byte needs a new
  /// block.
  int _used = 16;

  /// The bytes of ciphertext fed to OMAC^2 so far.
  @override
  int length = 0;

  /// Makes the next block of keystream: encrypts the counter block, and
  /// adds 1 to it modulo 2^128. Each carry is masked, not branched on, as
  /// N' is secret.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  void _next() {
    final c = _counter;
    final b = _block;
    int c1, c2, c3, z;
    b[0] = c[0];
    b[1] = c1 = c[1];
    b[2] = c2 = c[2];
    b[3] = c3 = c[3];
    AESCore.$encrypt(b, _rk);
    b[0] = AESCore.$swap32(b[0]);
    b[1] = AESCore.$swap32(b[1]);
    b[2] = AESCore.$swap32(b[2]);
    b[3] = AESCore.$swap32(b[3]);
    // z is 1 when the word below it wrapped to 0: bit 31 of w | -w is set
    // for every 32-bit w but 0, on the VM and on the web
    c3 = (c3 + 1) & _mask32;
    z = (((c3 | -c3) >>> 31) & 1) ^ 1;
    c2 = (c2 + z) & _mask32;
    z &= (((c2 | -c2) >>> 31) & 1) ^ 1;
    c1 = (c1 + z) & _mask32;
    z &= (((c1 | -c1) >>> 31) & 1) ^ 1;
    c[0] = (c[0] + z) & _mask32;
    c[1] = c1;
    c[2] = c2;
    c[3] = c3;
  }

  @override
  void xor(Uint8List data, int start, int end) {
    final b = _block;
    int i = start;
    int k = _used;

    // The rest of the current block, a byte at a time
    for (; k < 16 && i < end; ++k, ++i) {
      data[i] ^= b[k >>> 2] >>> ((k & 3) << 3);
    }

    // Whole blocks, a word at a time
    if (i + 16 <= end && (i & 3) == 0) {
      final data32 = Uint32List.view(
        data.buffer,
        data.offsetInBytes,
        data.length >>> 2,
      );
      for (int j = i >>> 2; i + 16 <= end; i += 16, j += 4) {
        _next();
        data32[j] ^= b[0];
        data32[j + 1] ^= b[1];
        data32[j + 2] ^= b[2];
        data32[j + 3] ^= b[3];
      }
    }

    // The bytes left, a byte at a time
    for (; i < end; ++i, ++k) {
      if (k == 16) {
        _next();
        k = 0;
      }
      data[i] ^= b[k >>> 2] >>> ((k & 3) << 3);
    }
    _used = k;
  }

  /// Feeds the ciphertext in [data] from [start] to [end] to OMAC^2, all
  /// but the last 1 to 16 bytes so far, which wait in [_held].
  @override
  void authenticate(Uint8List data, int start, int end) {
    if (start == end) {
      return;
    }
    length += end - start;
    final x = _x;
    final b = _held;
    final rk = _rk;
    int i = start;
    int h = _h;
    if (h > 0) {
      for (; h < 16 && i < end; ++h, ++i) {
        b[h] = data[i];
      }
      if (i == end) {
        _h = h;
        return;
      }
      // More bytes came, so the block held back was not the last
      AESCMAC._absorb(x, rk, b, 0, 16);
      h = 0;
    }
    final m = (end - i - 1) - ((end - i - 1) & 15);
    AESCMAC._absorb(x, rk, data, i, i + m);
    for (i += m; i < end; ++i, ++h) {
      b[h] = data[i];
    }
    _h = h;
  }

  @override
  void encrypt(Uint8List data, int start, int end) {
    xor(data, start, end);
    authenticate(data, start, end);
  }

  /// Ends OMAC^2 of the ciphertext, C', and returns the 16-byte tag, N' XOR
  /// H' XOR C'.
  @override
  Uint8List finish() {
    final x = _x;
    final t = _tag;
    final k = _k;
    if (length == 0) {
      x[0] = k[28];
      x[1] = k[29];
      x[2] = k[30];
      x[3] = k[31];
    } else {
      AESCMAC._last(x, _rk, k, _held, 0, _h);
    }
    final tag = Uint8List(16);
    for (int i = 0; i < 16; ++i) {
      tag[i] = (t[i >>> 2] ^ x[i >>> 2]) >>> ((3 - (i & 3)) << 3);
    }
    return tag;
  }

  /// Zeroes the counter block, N' XOR H', the state of OMAC^2, the bytes
  /// held back and the current block of keystream. The round keys, the
  /// subkeys and the blocks belong to the [AES] object.
  @override
  @pragma('vm:never-inline')
  void erase() {
    wipe(_counter);
    wipe(_tag);
    wipe(_x);
    wipe(_held);
    wipe(_block);
    _h = 0;
  }
}
