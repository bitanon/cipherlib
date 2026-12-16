// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// What the block modes with a padding share: the padded message, and the
// sinks that encrypt and decrypt one in chunks.

import 'dart:typed_data' show Uint32List, Uint8List;

import 'package:hashlib/codecs.dart' show asUint8List;

import '../algorithms/padding.dart';
import 'checks.dart' show checkWebLength;
import 'converter.dart';

/// Throws the [StateError] of a message that is not a whole number of
/// blocks, where the mode and its padding need one.
@pragma('vm:never-inline')
Never inputSizeError() => throw StateError('Invalid input size');

/// Returns a new list holding [message], each element as its low 8 bits,
/// then the pad [padding] adds to make whole blocks of [blockSize] bytes.
///
/// A [padding] that adds none, such as [Padding.none], needs a [message] of
/// whole blocks, and throws a [StateError] for any other. On the web, a
/// [message] longer than one call takes throws an [ArgumentError].
Uint8List padMessage(List<int> message, Padding padding, int blockSize) {
  checkWebLength(message.length);
  final bytes = asUint8List(message);
  final n = bytes.length;
  final rest = n % blockSize;
  final whole = n - rest;
  final last = Uint8List(blockSize);
  last.setRange(0, rest, bytes, whole);
  final padded = padding.pad(last, rest);
  if (!padded && rest != 0) {
    inputSizeError();
  }
  final output = Uint8List(padded ? whole + blockSize : whole);
  output.setRange(0, whole, bytes);
  if (padded) {
    output.setRange(whole, whole + blockSize, last);
  }
  return output;
}

/// One message encrypted in chunks by a block mode with a [padding].
///
/// Each chunk gives the whole blocks it completes, encrypted by [$run]. The
/// bytes of a partial block wait for the next chunk, and the last of them
/// are padded when the message ends.
abstract class BlockEncryptSink extends CipherSink {
  BlockEncryptSink(this.padding, int blockSize, super.output)
      : _pending = Uint8List(blockSize);

  /// The padding of the last block.
  final Padding padding;

  /// The bytes of the partial block: the first [_pos] of them.
  final Uint8List _pending;
  int _pos = 0;

  /// Throws if the key is disposed.
  void $check();

  /// Encrypts the whole blocks of [words] in place.
  void $run(Uint32List words);

  @override
  Uint8List $process(List<int> chunk) {
    $check();
    final bytes = asUint8List(chunk);
    final b = _pending.length;
    final p = _pos;
    final total = p + bytes.length;
    final rest = total % b;
    final m = total - rest;
    if (m == 0) {
      _pending.setRange(p, total, bytes);
      _pos = total;
      return Uint8List(0);
    }
    final output = Uint8List(m);
    output.setRange(0, p, _pending);
    output.setRange(p, m, bytes);
    _pending.setRange(0, rest, bytes, m - p);
    _pos = rest;
    $run(Uint32List.view(output.buffer));
    return output;
  }

  @override
  Uint8List? $finish() {
    $check();
    if (padding.pad(_pending, _pos)) {
      $run(Uint32List.view(_pending.buffer));
      return _pending;
    }
    if (_pos != 0) {
      inputSizeError();
    }
    return null;
  }
}

/// One message decrypted in chunks by a block mode with a [padding].
///
/// Each chunk gives the whole blocks it completes, decrypted by [$run],
/// except the last block, which waits until the message ends: its pad is
/// removed then.
abstract class BlockDecryptSink extends CipherSink {
  BlockDecryptSink(this.padding, int blockSize, super.output)
      : _pending = Uint8List(blockSize);

  /// The padding of the last block.
  final Padding padding;

  /// The bytes held back, up to one whole block: the first [_pos] of them.
  final Uint8List _pending;
  int _pos = 0;

  /// Throws if the key is disposed.
  void $check();

  /// Decrypts the whole blocks of [words] in place.
  void $run(Uint32List words);

  @override
  Uint8List $process(List<int> chunk) {
    $check();
    final bytes = asUint8List(chunk);
    final b = _pending.length;
    final p = _pos;
    final total = p + bytes.length;
    if (total <= b) {
      _pending.setRange(p, total, bytes);
      _pos = total;
      return Uint8List(0);
    }
    // hold back the last block, whole or not
    var keep = total % b;
    if (keep == 0) {
      keep = b;
    }
    final m = total - keep;
    final output = Uint8List(m);
    output.setRange(0, p, _pending);
    output.setRange(p, m, bytes);
    _pending.setRange(0, keep, bytes, m - p);
    _pos = keep;
    $run(Uint32List.view(output.buffer));
    return output;
  }

  @override
  Uint8List? $finish() {
    $check();
    final b = _pending.length;
    if (_pos == b) {
      $run(Uint32List.view(_pending.buffer));
      return padding.unpad(_pending, b, b);
    }
    if (_pos != 0) {
      inputSizeError();
    }
    // what a whole message of no bytes gives: no block has no pad to read
    return padding.unpad(Uint8List(0), 0, b);
  }
}
