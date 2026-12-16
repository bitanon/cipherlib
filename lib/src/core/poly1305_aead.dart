// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The AEADs built on Poly1305: what its tag covers in each layout, and one
// message's keystream and tag.

import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show writeUint64;
import 'package:hashlib/hashlib.dart' show Poly1305Sink;

import '../utils/wipe.dart';
import 'aead_core.dart' show AEADCore, AEADMessage;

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

/// The keystream of one message, which carries on from one call to the
/// next.
abstract class Keystream {
  /// XORs the next `end - start` bytes of the keystream into [data], from
  /// [start]. [data] is a list made by this library, which starts at a
  /// whole word of its buffer.
  void xor(Uint8List data, int start, int end);

  /// Zeroes the key and the keystream it holds, once the message ends.
  void erase();
}

/// An AEAD built on Poly1305, with a 16-byte tag. A cipher gives its nonce
/// size, its [layout], and the keystream and one-time key of a nonce
/// ([start]).
abstract class Poly1305AEAD extends AEADCore {
  const Poly1305AEAD();

  /// What the tag covers, and where it goes.
  Poly1305Layout get layout;

  @override
  int get tagSize => 16;

  @override
  bool get tagFirst => layout == Poly1305Layout.secretbox;

  /// Starts one message under [nonce], a copy of [nonceSize] bytes: writes
  /// its 32-byte Poly1305 one-time key into [otk], and returns the keystream
  /// that encrypts the message.
  Keystream start(Uint8List nonce, Uint8List otk);

  @override
  AEADMessage begin(Uint8List nonce, List<int>? aad, int length) =>
      Poly1305Message(this, nonce, aad);
}

/// One message of a [Poly1305AEAD] in progress: its keystream, and the
/// Poly1305 tag of what the layout covers.
final class Poly1305Message extends AEADMessage {
  Poly1305Message._(this._xor, this._mac, this._layout, this._aadLength);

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

  final Keystream _xor;
  final Poly1305Sink _mac;
  final Poly1305Layout _layout;
  final int _aadLength;

  /// Zeros for the padding of the [Poly1305Layout.padded] layout, until
  /// [finish] writes the lengths in it; the lengths of the
  /// [Poly1305Layout.unpadded] layout, which pads nothing.
  final Uint8List _block = Uint8List(16);

  /// The bytes of ciphertext fed to the tag so far.
  @override
  int length = 0;

  @override
  @pragma('vm:prefer-inline')
  void xor(Uint8List data, int start, int end) => _xor.xor(data, start, end);

  /// Feeds the ciphertext in [data] from [start] to [end] to the tag.
  @override
  @pragma('vm:prefer-inline')
  void authenticate(Uint8List data, int start, int end) {
    length += end - start;
    _mac.add(data, start, end);
  }

  /// Encrypts [data] from [start] to [end] in place, and feeds the
  /// ciphertext to the tag.
  @override
  @pragma('vm:prefer-inline')
  void encrypt(Uint8List data, int start, int end) {
    _xor.xor(data, start, end);
    authenticate(data, start, end);
  }

  /// Ends what the tag covers, and returns the 16-byte tag.
  @override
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

  /// Zeroes the keystream and the key and state of Poly1305.
  @override
  @pragma('vm:never-inline')
  void erase() {
    _xor.erase();
    _mac.dispose();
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
