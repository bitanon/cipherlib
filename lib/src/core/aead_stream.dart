// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of 'aead_core.dart';

// The chunked stream format of cipherlib, version 1, which
// [AEADCore.sealer] writes and [AEADCore.opener] reads:
//
// - a random 16-byte salt;
// - then the message in chunks of 64 KiB, the last one 64 KiB or shorter,
//   and empty only when the whole message is. Each chunk is sealed as the
//   cipher's `encrypt` lays it out, with a 16-byte tag, under:
//   - the stream key: HKDF-SHA256 of the cipher's key, with the salt and
//     the info `cipherlib/stream/v1/` and [AEADCore.streamName], as long as
//     the cipher's key;
//   - a nonce of 12 or 24 bytes: the chunk's number from 0, big-endian,
//     then a byte that is 1 for the last chunk and 0 for the others;
//   - the additional data, the same for every chunk.

/// The bytes of salt in front of a stream.
const int _saltSize = 16;

/// The bytes of message in each chunk but the last.
const int _chunkSize = 65536;

/// The number of the last chunk a stream may have: 2^32 chunks in all.
const int _lastChunk = 0xFFFFFFFF;

/// The info of the key derivation, before the name of the algorithm.
const String _streamInfo = 'cipherlib/stream/v1/';

/// Returns the cipher of the chunks of one stream of [aead]: the same
/// algorithm, under the key derived from its key and the [salt].
AEADCore _streamCipher(AEADCore aead, Uint8List salt) {
  final ikm = aead.streamKey();
  final key = hkdf(
    ikm,
    salt: salt,
    info: '$_streamInfo${aead.streamName}'.codeUnits,
    keyLength: ikm.length,
  ).bytes;
  wipe(ikm);
  final cipher = aead.streamCore(key);
  wipe(key);
  return cipher;
}

/// Returns the nonce of chunk [counter] of a stream of [cipher]: the number,
/// big-endian, then 1 if it is the [last] chunk and 0 if not.
Uint8List _chunkNonce(AEADCore cipher, int counter, bool last) {
  final n = cipher.nonceSize;
  return Uint8List(n)
    ..[n - 5] = counter >>> 24
    ..[n - 4] = counter >>> 16
    ..[n - 3] = counter >>> 8
    ..[n - 2] = counter
    ..[n - 1] = last ? 1 : 0;
}

/// Seals the chunk that starts at [at] of [output], whose [n] bytes of
/// message are already in place, under the [nonce]: its ciphertext and tag,
/// in the order [AEADCore.tagFirst] says.
void _sealChunk(
  AEADCore cipher,
  Uint8List output,
  int at,
  int n,
  Uint8List nonce,
  List<int>? aad,
) {
  final s = cipher.tagSize;
  final front = cipher.tagFirst;
  final c = front ? at + s : at;
  final mac = cipher.begin(nonce, aad, n);
  mac.encrypt(output, c, c + n);
  final t = front ? at : at + n;
  output.setRange(t, t + s, mac.finish());
  mac.erase();
}

/// Opens the chunk from [at] of [input], with [n] bytes of message, into
/// [output] from [o], under the [nonce]. Returns whether its tag matches.
///
/// When the MAC reads the ciphertext, no byte is decrypted unless the tag
/// matches. When it reads the message ([AEADCore.macsMessage]), the message
/// is made first: the caller zeroes [output] if the tag does not match.
bool _openChunk(
  AEADCore cipher,
  Uint8List output,
  int o,
  List<int> input,
  int at,
  int n,
  Uint8List nonce,
  List<int>? aad,
) {
  final s = cipher.tagSize;
  final front = cipher.tagFirst;
  final c = front ? at + s : at;
  final t = front ? at : at + n;
  copyInto(output, o, input, c, n);
  final mac = cipher.begin(nonce, aad, n);
  try {
    if (cipher.macsMessage) {
      mac.decrypt(output, o, o + n, input, t);
      return cipher._sameTag(mac.finish(), input, t);
    }
    mac.authenticate(output, o, o + n);
    if (!cipher._sameTag(mac.finish(), input, t)) {
      return false;
    }
    mac.xor(output, o, o + n);
    return true;
  } finally {
    mac.erase();
  }
}

/// Checks that [aead] is not disposed, and if it is, zeroes the key of the
/// stream's [cipher], and the message it [held], before the [StateError]
/// goes on.
void _checkStream(AEADCore aead, AEADCore? cipher, [Uint8List? held]) {
  try {
    aead.check();
  } on StateError {
    cipher?.eraseKey();
    if (held != null) {
      wipe(held);
    }
    rethrow;
  }
}

/// One stream sealed in chunks: the salt, then each chunk once a byte after
/// it shows that it is not the last. It holds back at most one chunk.
final class _Sealer {
  _Sealer._(
    this._aead,
    this._cipher,
    this._salt,
    this._aad,
    this._size,
    this._max,
  ) : _pending = Uint8List(_size);

  /// Starts a stream of [aead] under a new random salt, with chunks of
  /// [size] bytes, numbered up to [last].
  factory _Sealer(AEADCore aead, List<int>? aad, int size, int last) {
    final salt = randomBytes(_saltSize);
    final cipher = _streamCipher(aead, salt);
    return _Sealer._(aead, cipher, salt, aad, size, (last + 1) * size);
  }

  /// The cipher the stream comes from, which [AEADCore.check]s each call.
  final AEADCore _aead;

  /// The cipher of the chunks, under the stream key.
  final AEADCore _cipher;

  /// The salt, which goes in front of the first chunk.
  final Uint8List _salt;

  final List<int>? _aad;

  /// The bytes of message in each chunk but the last.
  final int _size;

  /// The most bytes of message a stream may hold.
  final int _max;

  /// The bytes of the next chunk so far.
  final Uint8List _pending;

  /// The bytes in [_pending].
  int _p = 0;

  /// The number of the next chunk.
  int _counter = 0;

  /// Whether the salt is still to go out.
  bool _head = true;

  /// Returns the output for the [chunk] of message: the salt, if it has
  /// not gone out yet, then every chunk that is whole and not the last.
  /// At the [end], the last chunk too.
  ///
  /// Throws [ArgumentError] if the stream grows longer than it may.
  Uint8List _seal(List<int> chunk, bool end) {
    _checkStream(_aead, _cipher, _pending);
    final n = chunk.length;
    final size = _size;
    final p = _p;
    final total = p + n;
    final length = _counter * size + total;
    if (length > _max || isWebTooLong(n)) {
      // A stream can still end after a chunk it refused, but not after its
      // end failed
      if (end) {
        _cipher.eraseKey();
      }
      checkWebLength(n);
      AEADCore._tooLong(length, _max);
    }
    // The whole chunks that more bytes follow, so not the last; at the end,
    // the last one after them, empty only when the whole stream is
    final k = total == 0 ? 0 : (total - 1) ~/ size;
    if (k == 0 && !end) {
      copyInto(_pending, p, chunk, 0, n);
      _p = total;
      return Uint8List(0);
    }
    final rest = total - k * size;
    final cipher = _cipher;
    final s = cipher.tagSize;
    final front = cipher.tagFirst;
    final head = _head ? _saltSize : 0;
    final output = Uint8List(head + k * (size + s) + (end ? rest + s : 0));
    output.setRange(0, head, _salt);
    _head = false;
    int o = head;
    int from = 0;
    // The pending bytes start the first chunk
    int q = p;
    for (int j = 0, count = end ? k + 1 : k; j < count; ++j) {
      final last = j == k;
      final m = last ? rest : size;
      final c = front ? o + s : o;
      output.setRange(c, c + q, _pending);
      copyInto(output, c + q, chunk, from, m - q);
      from += m - q;
      q = 0;
      final nonce = _chunkNonce(cipher, _counter++, last);
      _sealChunk(cipher, output, o, m, nonce, _aad);
      o += m + s;
    }
    if (end) {
      wipe(_pending);
      cipher.eraseKey();
    } else {
      copyInto(_pending, 0, chunk, from, n - from);
      _p = n - from;
    }
    return output;
  }

  /// Zeroes the message held back and the key of the stream, which ends
  /// unfinished.
  void _erase() {
    wipe(_pending);
    _cipher.eraseKey();
  }
}

/// One stream opened in chunks: each chunk goes out only once its tag
/// matches, and once a byte after it shows that it is not the last. It
/// holds back at most one chunk. After a failed check, every call throws.
final class _Opener {
  _Opener(this._aead, this._aad, this._size, this._lastChunk)
      : _held = Uint8List(_size + 16);

  /// The cipher the stream came from, which [AEADCore.check]s each call.
  final AEADCore _aead;

  final List<int>? _aad;

  /// The bytes of message in each chunk but the last.
  final int _size;

  /// The number of the last chunk a stream may have.
  final int _lastChunk;

  /// The salt so far.
  final Uint8List _salt = Uint8List(_saltSize);

  /// The bytes in [_salt].
  int _s = 0;

  /// The cipher of the chunks, once the salt is whole.
  AEADCore? _cipher;

  /// The bytes of the next chunk so far, up to a whole chunk and its tag.
  final Uint8List _held;

  /// The bytes in [_held].
  int _h = 0;

  /// The number of the next chunk.
  int _counter = 0;

  /// Whether a check failed.
  bool _failed = false;

  /// Returns the message of every chunk the [chunk] of input completes,
  /// but the last. At the [end], the last chunk's too.
  ///
  /// Throws [AuthenticationException] if a tag does not match, the salt or
  /// the last chunk is cut short, or there are more chunks than a stream
  /// may hold.
  Uint8List _open(List<int> chunk, bool end) {
    _checkStream(_aead, _cipher);
    if (_failed) {
      _fail();
    }
    final n = chunk.length;
    checkWebLength(n);
    int from = 0;
    var cipher = _cipher;
    if (cipher == null) {
      final need = _saltSize - _s;
      from = n < need ? n : need;
      copyInto(_salt, _s, chunk, 0, from);
      _s += from;
      if (_s < _saltSize) {
        if (end) {
          _fail();
        }
        return Uint8List(0);
      }
      cipher = _cipher = _streamCipher(_aead, _salt);
    }
    final size = _size;
    final s = cipher.tagSize;
    final sealed = size + s;
    final h = _h;
    final total = h + n - from;
    // The whole chunks that more bytes follow, so not the last; at the end,
    // the last one after them
    final k = total == 0 ? 0 : (total - 1) ~/ sealed;
    if (k == 0 && !end) {
      copyInto(_held, h, chunk, from, n - from);
      _h = total;
      return Uint8List(0);
    }
    final rest = total - k * sealed;
    // Every chunk has a number, the last one too; the last one holds a tag,
    // and is empty only when it is the only one
    if (_counter + k > _lastChunk ||
        (end && (rest < s || (rest == s && _counter + k > 0)))) {
      _fail();
    }
    final output = Uint8List(k * size + (end ? rest - s : 0));
    int o = 0;
    for (int j = 0, count = end ? k + 1 : k; j < count; ++j) {
      final last = j == k;
      final m = last ? rest - s : size;
      final nonce = _chunkNonce(cipher, _counter++, last);
      bool ok;
      if (_h > 0) {
        // The held bytes start the chunk: the input ends it
        final take = m + s - _h;
        copyInto(_held, _h, chunk, from, take);
        from += take;
        _h = 0;
        ok = _openChunk(cipher, output, o, _held, 0, m, nonce, _aad);
      } else {
        ok = _openChunk(cipher, output, o, chunk, from, m, nonce, _aad);
        from += m + s;
      }
      if (!ok) {
        wipe(output);
        _fail();
      }
      o += m;
    }
    if (end) {
      cipher.eraseKey();
    } else {
      copyInto(_held, 0, chunk, from, n - from);
      _h = n - from;
    }
    return output;
  }

  @pragma('vm:never-inline')
  Never _fail() {
    _failed = true;
    _cipher?.eraseKey();
    authenticationError();
  }

  /// Zeroes the key of the stream, which ends unfinished.
  void _erase() {
    _failed = true;
    _cipher?.eraseKey();
  }
}

/// The sink of a [_Sealer] in a chunked conversion.
final class _SealSink extends CipherSink {
  _SealSink(this._sealer, super.output);

  final _Sealer _sealer;

  @override
  Uint8List $process(List<int> chunk) => _sealer._seal(chunk, false);

  @override
  Uint8List? $finish() => _sealer._seal(const <int>[], true);

  @override
  void $erase() => _sealer._erase();
}

/// The sink of an [_Opener] in a chunked conversion.
final class _OpenSink extends CipherSink {
  _OpenSink(this._opener, super.output);

  final _Opener _opener;

  @override
  Uint8List $process(List<int> chunk) => _opener._open(chunk, false);

  @override
  Uint8List? $finish() => _opener._open(const <int>[], true);

  @override
  void $erase() => _opener._erase();
}
