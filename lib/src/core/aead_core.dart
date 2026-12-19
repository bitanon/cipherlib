// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The work every authenticated cipher of this library shares: the checks,
// the framing of the nonce and the tag, the check of the tag in constant
// time, and the chunked stream. A cipher gives the keystream and the MAC
// of one message.

import 'dart:convert' show Converter;
import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/hashlib.dart' show hkdf;
import 'package:hashlib/random.dart' show randomBytes;

import '../utils/wipe.dart';
import 'aead.dart' show AuthenticationException, authenticationError;
import 'checks.dart' show checkWebLength, isWebTooLong, lengthError;
import 'converter.dart' show CipherConverter, CipherSink;

part 'aead_stream.dart';

/// One message of an [AEADCore] in progress: its keystream, and the MAC
/// that makes its tag.
abstract class AEADMessage {
  /// The bytes the MAC has read so far.
  int get length;

  /// XORs the next `end - start` bytes of the keystream into [data], from
  /// [start]. [data] is a list made by this library, which starts at a
  /// whole word of its buffer.
  void xor(Uint8List data, int start, int end);

  /// Feeds [data] from [start] to [end] to the MAC.
  void authenticate(Uint8List data, int start, int end);

  /// Encrypts [data] from [start] to [end] in place, and feeds the MAC what
  /// it covers: the ciphertext, or the message for [AEADCore.macsMessage].
  void encrypt(Uint8List data, int start, int end);

  /// Decrypts [data] from [start] to [end] in place, and feeds the MAC the
  /// message, for [AEADCore.macsMessage]. The [AEADCore.tagSize] bytes from
  /// [t] of [tag] hold the tag the message will be checked against, from
  /// which a cipher such as AES-GCM-SIV starts its keystream.
  void decrypt(Uint8List data, int start, int end, List<int> tag, int t) {
    xor(data, start, end);
    authenticate(data, start, end);
  }

  /// Ends what the MAC covers, and returns the tag: at least
  /// [AEADCore.tagSize] bytes, of which the first [AEADCore.tagSize] count.
  Uint8List finish();

  /// Zeroes what the message holds of its keys, keystream and MAC, once it
  /// ends or fails. No other call follows. It runs once per message: mark
  /// it `@pragma('vm:never-inline')`, so that its wipes stay out of the
  /// functions that call it.
  void erase();
}

/// The work every authenticated cipher shares: the checks, the framing of
/// the nonce and the tag, and the full comparison of tag bytes. A
/// cipher gives its sizes, and the keystream and MAC of a message
/// ([begin]).
abstract class AEADCore {
  const AEADCore();

  /// The length of a nonce in bytes.
  int get nonceSize;

  /// The length of a tag in bytes.
  int get tagSize;

  /// The most bytes a message may hold, or -1 when no limit is in reach.
  int get maxLength => -1;

  /// Whether a nonce of [nonceSize] bytes is long enough to pick at random,
  /// so that [seal] and [open] may do it: 12 bytes or more.
  bool get canSeal => nonceSize >= 12;

  /// Whether the tag goes in front of the ciphertext rather than after it.
  bool get tagFirst => false;

  /// Whether the MAC reads the message rather than the ciphertext, as
  /// CCM's does: a decryption then makes the message before it can check
  /// the tag, and zeroes it if the tag does not match.
  bool get macsMessage => false;

  /// Throws a [StateError] if the key is disposed.
  void check();

  /// Throws an [ArgumentError] if the cipher cannot take [aad].
  void checkAAD(List<int>? aad) {}

  /// Starts one message under [nonce], a copy of [nonceSize] bytes, and
  /// feeds the additional data [aad] to its MAC. [length] is the length of
  /// the message, or -1 in a stream, where it is not known yet.
  AEADMessage begin(Uint8List nonce, List<int>? aad, int length);

  /// The name of the algorithm in the key derivation of the chunked stream,
  /// such as `AES-GCM`: the same whatever the nonce and tag sizes.
  String get streamName;

  /// Returns a copy of the key, from which the chunked stream derives the
  /// key of each stream.
  Uint8List streamKey();

  /// Returns a cipher of the same algorithm under [key], a key of the
  /// length [streamKey] gives, with the nonce of the chunked stream, 12 or
  /// 24 bytes, and a 16-byte tag.
  AEADCore streamCore(Uint8List key);

  /// Zeroes the key of a cipher from [streamCore], once its stream ends or
  /// fails.
  void eraseKey();

  /// Throws an [UnsupportedError] if the cipher has no chunked stream.
  void checkStream() {}

  /// Returns the [message] encrypted under the [nonce], with its tag.
  Uint8List encrypt(List<int> message, List<int> nonce, List<int>? aad) {
    check();
    checkAAD(aad);
    return _encrypt(message, _nonce(nonce), aad, 0);
  }

  /// Returns the [message] encrypted under a new random nonce, which comes
  /// first.
  Uint8List seal(List<int> message, List<int>? aad) {
    check();
    if (!canSeal) {
      _sealError(nonceSize);
    }
    checkAAD(aad);
    final p = nonceSize;
    return _encrypt(message, randomBytes(p), aad, p);
  }

  /// Returns the [message] encrypted under the [nonce], and its tag apart.
  ({Uint8List cipherText, Uint8List tag}) encryptDetached(
    List<int> message,
    List<int> nonce,
    List<int>? aad,
  ) {
    check();
    checkAAD(aad);
    final nonce8 = _nonce(nonce);
    final n = message.length;
    _checkLength(n);
    final output = Uint8List(n);
    copyInto(output, 0, message, 0, n);
    final mac = begin(nonce8, aad, n);
    mac.encrypt(output, 0, n);
    final tag = _tag(mac.finish());
    mac.erase();
    return (cipherText: output, tag: tag);
  }

  /// Checks the tag of [cipherText], at its end or in front of it as
  /// [tagFirst] says, or the [tag] given apart, then returns the message.
  Uint8List decrypt(
    List<int> cipherText,
    List<int> nonce,
    List<int>? aad,
    List<int>? tag,
  ) {
    check();
    checkAAD(aad);
    final nonce8 = _nonce(nonce);
    if (tag == null) {
      return _decryptJoined(cipherText, 0, nonce8, aad);
    }
    if (tag.length != tagSize) {
      lengthError('tag', tag.length, {tagSize});
    }
    return _decrypt(cipherText, 0, cipherText.length, nonce8, aad, tag, 0);
  }

  /// Checks and decrypts what [seal] made, and returns the message.
  Uint8List open(List<int> box, List<int>? aad) {
    check();
    if (!canSeal) {
      _sealError(nonceSize);
    }
    checkAAD(aad);
    checkWebLength(box.length);
    final p = nonceSize;
    if (box.length < p + tagSize) {
      authenticationError();
    }
    final nonce = Uint8List(p);
    copyInto(nonce, 0, box, 0, p);
    return _decryptJoined(box, p, nonce, aad);
  }

  /// Returns a converter that encrypts one message under the [nonce], as
  /// [encrypt] does, for a cipher whose tag follows the ciphertext and
  /// whose MAC reads the ciphertext. In a stream, each input chunk gives
  /// its ciphertext, and the tag comes when the message ends. It can be
  /// used once.
  Converter<List<int>, List<int>> encryptor(List<int> nonce, List<int>? aad) {
    check();
    checkAAD(aad);
    final nonce8 = _nonce(nonce);
    final aad8 = _copyAAD(aad);
    return CipherConverter(
      (message) {
        check();
        return _encrypt(message, nonce8, aad8, 0);
      },
      (sink) {
        check();
        return _EncryptSink(this, begin(nonce8, aad8, -1), sink);
      },
      once: 'nonce',
    );
  }

  /// Returns a converter that decrypts what [encryptor] made.
  ///
  /// [Converter.convert] checks the tag first, as [decrypt] does. A stream
  /// gives each chunk's message as it comes, holding back the last
  /// [tagSize] bytes, which may be the tag, and checks the tag when it
  /// ends: it ends with an [AuthenticationException] if the tag does not
  /// match. It can be used again.
  Converter<List<int>, List<int>> unverifiedDecryptor(
    List<int> nonce,
    List<int>? aad,
  ) {
    check();
    checkAAD(aad);
    final nonce8 = _nonce(nonce);
    final aad8 = _copyAAD(aad);
    return CipherConverter(
      (cipherText) {
        check();
        return _decryptJoined(cipherText, 0, nonce8, aad8);
      },
      (sink) {
        check();
        return _UnverifiedSink(this, begin(nonce8, aad8, -1), sink);
      },
    );
  }

  /// Returns a converter that seals a message of any size in the chunked
  /// stream format, under a new random salt for each conversion. It can be
  /// used again.
  ///
  /// The stream format has chunks of 64 KiB and at most 2^32 of them; a
  /// test may give a smaller [chunkSize], a multiple of 16, and a smaller
  /// [lastChunk], the number of the last chunk allowed.
  Converter<List<int>, List<int>> sealer(
    List<int>? aad, [
    int chunkSize = _chunkSize,
    int lastChunk = _lastChunk,
  ]) {
    check();
    checkStream();
    checkAAD(aad);
    final aad8 = _copyAAD(aad);
    _Sealer start() {
      check();
      return _Sealer(this, aad8, chunkSize, lastChunk);
    }

    return CipherConverter(
      (message) => start()._seal(message, true),
      (sink) => _SealSink(start(), sink),
    );
  }

  /// Returns a converter that opens what [sealer] made, a chunk at a time,
  /// each one only once its tag matches. It can be used again.
  ///
  /// [chunkSize] and [lastChunk] are those of [sealer].
  Converter<List<int>, List<int>> opener(
    List<int>? aad, [
    int chunkSize = _chunkSize,
    int lastChunk = _lastChunk,
  ]) {
    check();
    checkStream();
    checkAAD(aad);
    final aad8 = _copyAAD(aad);
    _Opener start() {
      check();
      return _Opener(this, aad8, chunkSize, lastChunk);
    }

    return CipherConverter(
      (box) => start()._open(box, true),
      (sink) => _OpenSink(start(), sink),
    );
  }

  @pragma('vm:never-inline')
  static Never _sealError(int n) => throw UnsupportedError(
        'A nonce of $n bytes is too short to pick at random: '
        'pass a nonce to encrypt and decrypt',
      );

  /// Returns a copy of [aad], or `null` if there is none.
  static Uint8List? _copyAAD(List<int>? aad) =>
      aad == null || aad.isEmpty ? null : toUint8List(aad);

  /// Returns [nonce] checked and copied.
  Uint8List _nonce(List<int> nonce) {
    final n = nonce.length;
    if (n != nonceSize) {
      lengthError('nonce', n, {nonceSize});
    }
    return toUint8List(nonce);
  }

  /// Returns the first [tagSize] bytes of [tag].
  Uint8List _tag(Uint8List tag) =>
      tag.length == tagSize ? tag : tag.sublist(0, tagSize);

  /// Throws if a message of [n] bytes is longer than [maxLength], or than
  /// one call takes on the web.
  @pragma('vm:prefer-inline')
  void _checkLength(int n) {
    checkWebLength(n);
    final max = maxLength;
    if (max >= 0 && n > max) {
      _tooLong(n, max);
    }
  }

  @pragma('vm:never-inline')
  static Never _tooLong(int n, int max) =>
      throw ArgumentError.value(n, 'message', 'longer than $max bytes');

  /// Returns a new list: the [nonce] in its first [p] bytes, then the
  /// [message] encrypted and its tag, in the order [tagFirst] says.
  Uint8List _encrypt(
    List<int> message,
    Uint8List nonce,
    List<int>? aad,
    int p,
  ) {
    final n = message.length;
    _checkLength(n);
    final s = tagSize;
    final front = tagFirst;
    final output = Uint8List(p + n + s);
    output.setRange(0, p, nonce);
    final at = front ? p + s : p;
    copyInto(output, at, message, 0, n);
    final mac = begin(nonce, aad, n);
    mac.encrypt(output, at, at + n);
    final t = front ? p : p + n;
    output.setRange(t, t + s, mac.finish());
    mac.erase();
    return output;
  }

  /// Checks and decrypts the ciphertext and tag from [p] of [input], in the
  /// order [tagFirst] says.
  Uint8List _decryptJoined(
    List<int> input,
    int p,
    Uint8List nonce,
    List<int>? aad,
  ) {
    final s = tagSize;
    final n = input.length - p - s;
    if (n < 0) {
      authenticationError();
    }
    if (tagFirst) {
      return _decrypt(input, p + s, n, nonce, aad, input, p);
    }
    return _decrypt(input, p, n, nonce, aad, input, p + n);
  }

  /// Checks the [n] bytes of ciphertext from [at] of [input] against the
  /// tag from [t] of [tag], then returns them decrypted.
  ///
  /// When the MAC reads the ciphertext, no byte is decrypted before the tag
  /// matches. When it reads the message ([macsMessage]), the message is
  /// made first, and zeroed if the tag does not match.
  Uint8List _decrypt(
    List<int> input,
    int at,
    int n,
    Uint8List nonce,
    List<int>? aad,
    List<int> tag,
    int t,
  ) {
    checkWebLength(input.length);
    final max = maxLength;
    if (max >= 0 && n > max) {
      authenticationError();
    }
    final output = Uint8List(n);
    copyInto(output, 0, input, at, n);
    final mac = begin(nonce, aad, n);
    try {
      if (macsMessage) {
        mac.decrypt(output, 0, n, tag, t);
        if (!_sameTag(mac.finish(), tag, t)) {
          wipe(output);
          authenticationError();
        }
        return output;
      }
      mac.authenticate(output, 0, n);
      if (!_sameTag(mac.finish(), tag, t)) {
        authenticationError();
      }
      mac.xor(output, 0, n);
      return output;
    } finally {
      mac.erase();
    }
  }

  /// Whether the first [tagSize] bytes of [tag] equal the [tagSize] bytes
  /// from [t] of [data], each read as its low 8 bits. Reads every byte
  /// even after a mismatch.
  ///
  /// Then zeroes [tag], the tag the cipher made for the data: it would pass
  /// for that data, which may be a forgery that was just refused.
  bool _sameTag(Uint8List tag, List<int> data, int t) {
    int d = 0;
    for (int i = 0, s = tagSize; i < s; ++i) {
      d |= tag[i] ^ (data[t + i] & 0xFF);
    }
    wipe(tag);
    return d == 0;
  }
}

/// Copies [n] elements of [source] from [from] into [target] at [at], each
/// as its low 8 bits.
@pragma('vm:prefer-inline')
void copyInto(
  Uint8List target,
  int at,
  List<int> source,
  int from,
  int n,
) {
  if (source is Uint8List) {
    target.setRange(at, at + n, source, from);
  } else {
    for (int i = 0; i < n; ++i) {
      target[at + i] = source[from + i];
    }
  }
}

/// One message encrypted in chunks by the encryptor of an [AEADCore]: the
/// ciphertext of each chunk, then the tag.
final class _EncryptSink extends CipherSink {
  _EncryptSink(this._aead, this._message, super.output);

  final AEADCore _aead;
  final AEADMessage _message;

  @override
  Uint8List $process(List<int> chunk) {
    _check(_aead, _message);
    final n = chunk.length;
    final max = _aead.maxLength;
    final length = _message.length + n;
    if (max >= 0 && length > max) {
      AEADCore._tooLong(length, max);
    }
    final output = Uint8List(n);
    copyInto(output, 0, chunk, 0, n);
    _message.encrypt(output, 0, n);
    return output;
  }

  @override
  Uint8List? $finish() {
    _check(_aead, _message);
    final tag = _aead._tag(_message.finish());
    _message.erase();
    return tag;
  }

  @override
  void $erase() => _message.erase();
}

/// Checks that [aead] is not disposed, and if it is, zeroes the [message]
/// before the [StateError] goes on.
void _check(AEADCore aead, AEADMessage message) {
  try {
    aead.check();
  } on StateError {
    message.erase();
    rethrow;
  }
}

/// One message decrypted in chunks by the unverified decryptor of an
/// [AEADCore]: the message of each chunk but the last bytes, which may be
/// the tag, and the check of the tag at the end.
final class _UnverifiedSink extends CipherSink {
  _UnverifiedSink(this._aead, this._message, super.output)
      : _held = Uint8List(_aead.tagSize);

  final AEADCore _aead;
  final AEADMessage _message;

  /// The last bytes so far, up to a tag: the tag, if the message ends here.
  final Uint8List _held;

  /// The bytes in [_held].
  int _h = 0;

  @override
  Uint8List $process(List<int> chunk) {
    _check(_aead, _message);
    final n = chunk.length;
    final h = _h;
    final s = _held.length;
    // The bytes that go out: all but the last tag's worth so far
    final m = h + n - s;
    if (m <= 0) {
      copyInto(_held, h, chunk, 0, n);
      _h = h + n;
      return Uint8List(0);
    }
    final max = _aead.maxLength;
    if (max >= 0 && _message.length + m > max) {
      authenticationError();
    }
    final output = Uint8List(m);
    // The held bytes first, then the start of the chunk
    final k = h < m ? h : m;
    output.setRange(0, k, _held);
    final c = m - k;
    copyInto(output, k, chunk, 0, c);
    // Keep the held bytes that did not go out, then the end of the chunk
    _held.setRange(0, h - k, _held, k);
    copyInto(_held, h - k, chunk, c, n - c);
    _h = h - k + n - c;
    _message.authenticate(output, 0, m);
    _message.xor(output, 0, m);
    return output;
  }

  @override
  Uint8List? $finish() {
    _check(_aead, _message);
    try {
      if (_h < _held.length || !_aead._sameTag(_message.finish(), _held, 0)) {
        authenticationError();
      }
      return null;
    } finally {
      _message.erase();
    }
  }

  @override
  void $erase() => _message.erase();
}
