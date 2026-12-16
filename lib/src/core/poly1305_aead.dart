// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The work every AEAD built on Poly1305 shares: the checks, the framing of
// the tag in each layout, and its check in constant time.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List, writeUint64;
import 'package:hashlib/hashlib.dart' show Poly1305Sink;
import 'package:hashlib/random.dart' show randomBytes;

import '../utils/wipe.dart';
import 'aead.dart' show authenticationError;
import 'checks.dart' show lengthError;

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
    checkAAD(aad);
    final p = nonceSize;
    if (box.length < p + 16) {
      authenticationError();
    }
    final nonce = Uint8List(p);
    _copy(nonce, 0, box, 0, p);
    return _decryptJoined(box, p, nonce, aad);
  }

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
