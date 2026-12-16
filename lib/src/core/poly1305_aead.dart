// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The work every AEAD built on Poly1305 shares: the checks, the framing of
// the tag in each layout, and its check in constant time.

import 'dart:convert' show Converter;
import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List, writeUint64;
import 'package:hashlib/hashlib.dart' show Poly1305Sink;
import 'package:hashlib/random.dart' show randomBytes;

import '../utils/wipe.dart';
import 'aead.dart' show AuthenticationException, authenticationError;
import 'checks.dart' show lengthError;
import 'converter.dart' show CipherConverter, CipherSink;

/// What the tag of a Poly1305 AEAD covers, and where it goes.
enum Poly1305Layout {
  /// RFC 8439: the additional data and the ciphertext, each padded with
  /// zeros to a multiple of 16 bytes, then both lengths. The tag follows
  /// the ciphertext.
  padded,

  /// The original ChaCha20-Poly1305 of libsodium: the additional data, its
  /// length, the ciphertext and its length, with no padding. The tag
  /// follows the ciphertext.
  unpadded,

  /// NaCl's secretbox: the ciphertext alone. The tag goes in front of the
  /// ciphertext.
  secretbox,
}

/// A keystream that carries on from one call to the next: each call XORs
/// its next `end - start` bytes into [data], from [start]. [data] is a list
/// made by this library, which starts at a whole word of its buffer.
typedef Keystream = void Function(Uint8List data, int start, int end);

/// The work every AEAD built on Poly1305 shares: the checks, the framing of
/// the tag, and its check in constant time. A cipher gives its nonce size,
/// its [layout], and the keystream and one-time key of a nonce ([start]).
abstract class Poly1305AEAD {
  const Poly1305AEAD();

  /// The length of a nonce in bytes.
  int get nonceSize;

  /// What the tag covers, and where it goes.
  Poly1305Layout get layout;

  /// The most bytes a message may hold, or -1 when no limit is in reach.
  int get maxLength => -1;

  /// Whether a nonce of [nonceSize] bytes is long enough to pick at random,
  /// so that [seal] and [open] may do it.
  bool get canSeal => true;

  /// Throws a [StateError] if the key is disposed.
  void check();

  /// Throws an [ArgumentError] if the cipher takes no additional data and
  /// [aad] holds some.
  void checkAAD(List<int>? aad) {}

  /// Starts one message under [nonce], a copy of [nonceSize] bytes: writes
  /// its 32-byte Poly1305 one-time key into [otk], and returns the keystream
  /// that encrypts the message.
  Keystream start(Uint8List nonce, Uint8List otk);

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
    _copy(output, 0, message, 0, n);
    final mac = Poly1305Message(this, nonce8, aad);
    mac.encrypt(output, 0, n);
    return (cipherText: output, tag: mac.finish());
  }

  /// Checks the tag of [cipherText], at its end or in front of it as the
  /// [layout] puts it, or the [tag] given apart, then returns the message.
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
    if (tag.length != 16) {
      lengthError('tag', tag.length, const {16});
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
    final p = nonceSize;
    if (box.length < p + 16) {
      authenticationError();
    }
    final nonce = Uint8List(p);
    _copy(nonce, 0, box, 0, p);
    return _decryptJoined(box, p, nonce, aad);
  }

  /// Returns a converter that encrypts one message under the [nonce], as
  /// [encrypt] does, for a layout whose tag follows the ciphertext. In a
  /// stream, each input chunk gives its ciphertext, and the tag comes when
  /// the message ends. It can be used once.
  Converter<List<int>, Uint8List> encryptor(List<int> nonce, List<int>? aad) {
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
        return _EncryptSink(this, Poly1305Message(this, nonce8, aad8), sink);
      },
      once: 'nonce',
    );
  }

  /// Returns a converter that decrypts what [encryptor] made, for a layout
  /// whose tag follows the ciphertext.
  ///
  /// [Converter.convert] checks the tag first, as [decrypt] does. A stream
  /// gives each chunk's message as it comes, holding back the last 16
  /// bytes, which may be the tag, and checks the tag when it ends: it ends
  /// with an [AuthenticationException] if the tag does not match. It can be
  /// used again.
  Converter<List<int>, Uint8List> unverifiedDecryptor(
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
        return _UnverifiedSink(this, Poly1305Message(this, nonce8, aad8), sink);
      },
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

  /// Throws if a message of [n] bytes is longer than [maxLength].
  @pragma('vm:prefer-inline')
  void _checkLength(int n) {
    final max = maxLength;
    if (max >= 0 && n > max) {
      _tooLong(n, max);
    }
  }

  @pragma('vm:never-inline')
  static Never _tooLong(int n, int max) =>
      throw ArgumentError.value(n, 'message', 'longer than $max bytes');

  /// Returns a new list: the [nonce] in its first [p] bytes, then the
  /// [message] encrypted and its tag, in the order of the [layout].
  Uint8List _encrypt(
    List<int> message,
    Uint8List nonce,
    List<int>? aad,
    int p,
  ) {
    final n = message.length;
    _checkLength(n);
    final front = layout == Poly1305Layout.secretbox;
    final output = Uint8List(p + n + 16);
    output.setRange(0, p, nonce);
    final at = front ? p + 16 : p;
    _copy(output, at, message, 0, n);
    final mac = Poly1305Message(this, nonce, aad);
    mac.encrypt(output, at, at + n);
    final t = front ? p : p + n;
    output.setRange(t, t + 16, mac.finish());
    return output;
  }

  /// Checks and decrypts the ciphertext and tag from [p] of [input], in the
  /// order of the [layout].
  Uint8List _decryptJoined(
    List<int> input,
    int p,
    Uint8List nonce,
    List<int>? aad,
  ) {
    final n = input.length - p - 16;
    if (n < 0) {
      authenticationError();
    }
    if (layout == Poly1305Layout.secretbox) {
      return _decrypt(input, p + 16, n, nonce, aad, input, p);
    }
    return _decrypt(input, p, n, nonce, aad, input, p + n);
  }

  /// Checks the [n] bytes of ciphertext from [at] of [input] against the
  /// 16-byte tag from [t] of [tag], then returns them decrypted.
  Uint8List _decrypt(
    List<int> input,
    int at,
    int n,
    Uint8List nonce,
    List<int>? aad,
    List<int> tag,
    int t,
  ) {
    final max = maxLength;
    if (max >= 0 && n > max) {
      authenticationError();
    }
    final output = Uint8List(n);
    _copy(output, 0, input, at, n);
    final mac = Poly1305Message(this, nonce, aad);
    mac.authenticate(output, 0, n);
    if (!_sameTag(mac.finish(), tag, t)) {
      authenticationError();
    }
    mac.xor(output, 0, n);
    return output;
  }

  /// Whether the 16 bytes of [tag] equal the 16 bytes from [t] of [data],
  /// each read as its low 8 bits. Takes the same time either way.
  static bool _sameTag(Uint8List tag, List<int> data, int t) {
    int d = 0;
    for (int i = 0; i < 16; ++i) {
      d |= tag[i] ^ (data[t + i] & 0xFF);
    }
    return d == 0;
  }

  /// Copies [n] elements of [source] from [from] into [target] at [at],
  /// each as its low 8 bits.
  @pragma('vm:prefer-inline')
  static void _copy(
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
}

/// One message of a [Poly1305AEAD] in progress: its keystream, and the
/// Poly1305 tag of what the layout covers.
final class Poly1305Message {
  Poly1305Message._(this.xor, this._mac, this._layout, this._aadLength);

  /// Starts a message under [nonce], and feeds the additional data [aad] to
  /// its tag. The one-time key is zeroed once Poly1305 has read it.
  factory Poly1305Message(
    Poly1305AEAD aead,
    Uint8List nonce,
    List<int>? aad,
  ) {
    final otk = Uint8List(32);
    final xor = aead.start(nonce, otk);
    final mac = Poly1305Sink(otk);
    wipe(otk);
    final n = aad?.length ?? 0;
    final message = Poly1305Message._(xor, mac, aead.layout, n);
    if (n > 0) {
      mac.add(aad!);
    }
    switch (message._layout) {
      case Poly1305Layout.padded:
        message._pad(n);
      case Poly1305Layout.unpadded:
        message._addLength(n);
      case Poly1305Layout.secretbox:
        break;
    }
    return message;
  }

  /// XORs the keystream of this message into the given bytes.
  final Keystream xor;

  final Poly1305Sink _mac;
  final Poly1305Layout _layout;
  final int _aadLength;

  /// Zeros for the padding of the [Poly1305Layout.padded] layout, until
  /// [finish] writes the lengths in it; the lengths of the
  /// [Poly1305Layout.unpadded] layout, which pads nothing.
  final Uint8List _block = Uint8List(16);

  /// The bytes of ciphertext fed to the tag so far.
  int length = 0;

  /// Feeds the ciphertext in [data] from [start] to [end] to the tag.
  @pragma('vm:prefer-inline')
  void authenticate(Uint8List data, int start, int end) {
    length += end - start;
    _mac.add(data, start, end);
  }

  /// Encrypts [data] from [start] to [end] in place, and feeds the
  /// ciphertext to the tag.
  @pragma('vm:prefer-inline')
  void encrypt(Uint8List data, int start, int end) {
    xor(data, start, end);
    authenticate(data, start, end);
  }

  /// Ends what the tag covers, and returns the 16-byte tag.
  Uint8List finish() {
    switch (_layout) {
      case Poly1305Layout.padded:
        _pad(length);
        writeUint64(_block, 0, _aadLength);
        writeUint64(_block, 8, length);
        _mac.add(_block);
      case Poly1305Layout.unpadded:
        _addLength(length);
      case Poly1305Layout.secretbox:
        break;
    }
    _mac.close();
    return _mac.digest().bytes;
  }

  /// Feeds zeros up to the next multiple of 16 after [n] bytes.
  void _pad(int n) {
    if ((n & 15) != 0) {
      _mac.add(_block, 0, 16 - (n & 15));
    }
  }

  /// Feeds [n] as 64 bits, least significant byte first.
  void _addLength(int n) {
    writeUint64(_block, 0, n);
    _mac.add(_block, 0, 8);
  }
}

/// One message encrypted in chunks by the encryptor of a [Poly1305AEAD]:
/// the ciphertext of each chunk, then the tag.
final class _EncryptSink extends CipherSink {
  _EncryptSink(this._aead, this._message, super.output);

  final Poly1305AEAD _aead;
  final Poly1305Message _message;

  @override
  Uint8List $process(List<int> chunk) {
    _aead.check();
    final n = chunk.length;
    _aead._checkLength(_message.length + n);
    final output = Uint8List(n);
    Poly1305AEAD._copy(output, 0, chunk, 0, n);
    _message.encrypt(output, 0, n);
    return output;
  }

  @override
  Uint8List? $finish() {
    _aead.check();
    return _message.finish();
  }
}

/// One message decrypted in chunks by the unverified decryptor of a
/// [Poly1305AEAD]: the message of each chunk but the last 16 bytes, which
/// may be the tag, and the check of the tag at the end.
final class _UnverifiedSink extends CipherSink {
  _UnverifiedSink(this._aead, this._message, super.output);

  final Poly1305AEAD _aead;
  final Poly1305Message _message;

  /// The last bytes so far, up to 16: the tag, if the message ends here.
  final Uint8List _held = Uint8List(16);

  /// The bytes in [_held].
  int _h = 0;

  @override
  Uint8List $process(List<int> chunk) {
    _aead.check();
    final n = chunk.length;
    final h = _h;
    // The bytes that go out: all but the last 16 so far
    final m = h + n - 16;
    if (m <= 0) {
      Poly1305AEAD._copy(_held, h, chunk, 0, n);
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
    Poly1305AEAD._copy(output, k, chunk, 0, c);
    // Keep the held bytes that did not go out, then the end of the chunk
    _held.setRange(0, h - k, _held, k);
    Poly1305AEAD._copy(_held, h - k, chunk, c, n - c);
    _h = h - k + n - c;
    _message.authenticate(output, 0, m);
    _message.xor(output, 0, m);
    return output;
  }

  @override
  Uint8List? $finish() {
    _aead.check();
    if (_h < 16 || !Poly1305AEAD._sameTag(_message.finish(), _held, 0)) {
      authenticationError();
    }
    return null;
  }
}
