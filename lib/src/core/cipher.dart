// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:async' show StreamTransformer;
import 'dart:convert' show Converter, Encoding;
import 'dart:typed_data' show Uint32List, Uint8List;

import 'package:hashlib/codecs.dart' show asUint8List, toUint8List;
import 'package:hashlib/random.dart' show fillRandom;

import '../algorithms/padding.dart';

// ------------------------------------------------------------
// CipherBase
// ------------------------------------------------------------
/// Template for all Cipher algorithms in this package
abstract class CipherBase {
  const CipherBase();

  /// The name of the algorithm
  String get name;
}

// ------------------------------------------------------------
// SaltedCipher
// ------------------------------------------------------------

/// Mixin to use a random initialization vector or salt with the Cipher
mixin SaltedCipher on CipherBase {
  /// The salt or initialization vector
  Uint8List get iv;

  /// Replaces current IV with a new random one
  @pragma('vm:prefer-inline')
  void resetIV() => fillRandom(
        iv.buffer,
        start: iv.offsetInBytes,
        length: iv.lengthInBytes,
      );
}

// ------------------------------------------------------------
// Cipher
// ------------------------------------------------------------
/// Template for symmetric cipher algorithms that uses the same logic for
/// both encryption and decryption.
abstract class Cipher implements CipherBase {
  const Cipher();

  /// Transforms the [message] of bytes using the algorithm.
  Uint8List convert(List<int> message);
}

// ------------------------------------------------------------
// StreamCipher
// ------------------------------------------------------------

/// Template for Cipher algorithm that uses the same logic for
/// both encryption and decryption.
abstract class StreamCipher
    implements Cipher, StreamTransformer<List<int>, Uint8List> {
  const StreamCipher();

  /// Transform the [stream] of chunks of message bytes using the algorithm.
  @override
  Stream<Uint8List> bind(Stream<List<int>> stream);

  @override
  StreamTransformer<RS, RT> cast<RS, RT>() {
    throw UnsupportedError('StreamCipher does not allow casting');
  }
}

// ------------------------------------------------------------
// CipherPair
// ------------------------------------------------------------

/// Template for symmetric cipher algorithms which does not use the same logic
/// for both encryption and decryption.
abstract class CipherPair<E extends Cipher, D extends Cipher>
    implements CipherBase {
  const CipherPair();

  /// The cipher algorithm for encryption.
  E get encryptor;

  /// The cipher algorithm for decryption.
  D get decryptor;

  /// Encrypts the [message] using the algorithm
  @pragma('vm:prefer-inline')
  Uint8List encrypt(List<int> message) => encryptor.convert(message);

  /// Decrypts the [message] using the algorithm
  @pragma('vm:prefer-inline')
  Uint8List decrypt(List<int> message) => decryptor.convert(message);

  /// Encrypts the [message] using the algorithm
  @pragma('vm:prefer-inline')
  Uint8List encryptString(String message, [Encoding? encoding]) =>
      encrypt(encoding == null ? message.codeUnits : encoding.encode(message));

  /// Decrypts the [message] using the algorithm
  @pragma('vm:prefer-inline')
  Uint8List decryptString(String message, [Encoding? encoding]) =>
      decrypt(encoding == null ? message.codeUnits : encoding.encode(message));
}

/// Template for symmetric cipher algorithms which does not use the same logic
/// for both encryption and decryption.
abstract class StreamCipherPair<E extends StreamCipher, D extends StreamCipher>
    extends CipherPair<E, D> {
  const StreamCipherPair();
}

// ------------------------------------------------------------
// CipherSink
// ------------------------------------------------------------

/// One message run through a cipher's `Converter` in chunks: what its
/// `startChunkedConversion` returns, and so what `bind` and
/// `Stream.transform` feed.
///
/// [add] passes the output of each input chunk to the sink it writes to, as
/// one list, and skips an empty one. [close] passes the output that ends
/// the message, if there is any, then closes that sink. A cipher's sink
/// keeps only what the message needs between chunks, such as a key
/// position, a partial block or a running tag.
abstract class CipherSink implements Sink<List<int>> {
  CipherSink(this._output);

  final Sink<Uint8List> _output;

  /// Returns the output for [chunk], which may be empty.
  Uint8List $process(List<int> chunk);

  /// Returns the output that ends the message, such as a padded last block
  /// or a tag, or `null` if there is none.
  Uint8List? $finish() => null;

  @override
  void add(List<int> chunk) {
    final out = $process(chunk);
    if (out.isNotEmpty) _output.add(out);
  }

  @override
  void close() {
    final out = $finish();
    if (out != null && out.isNotEmpty) _output.add(out);
    _output.close();
  }
}

/// Throws the [StateError] of a keyed object used after its `dispose()`.
@pragma('vm:never-inline')
Never disposedError() => throw StateError('The cipher is disposed');

// ------------------------------------------------------------
// Length checks
// ------------------------------------------------------------

/// Returns a copy of [data], each element as its low 8 bits, after checking
/// that its length is one of the [allowedSizes].
///
/// Throws the [ArgumentError] of [lengthError], naming [name], if it is not.
@pragma('vm:prefer-inline')
@pragma('dart2js:tryInline')
Uint8List validateLength(String name, List<int> data, Set<int> allowedSizes) {
  if (!allowedSizes.contains(data.length)) {
    lengthError(name, data.length, allowedSizes);
  }
  return toUint8List(data);
}

/// Throws an [ArgumentError] for a list [name] of [length] elements, which
/// is not one of the [allowedSizes], such as
/// `Invalid argument (key): length must be one of [16, 24, 32] bytes: 20`.
@pragma('vm:never-inline')
Never lengthError(String name, int length, Set<int> allowedSizes) {
  final sizes = allowedSizes.toList();
  sizes.sort((a, b) => a - b);
  final text = sizes.length == 1
      ? '${sizes[0]} bytes'
      : 'one of [${sizes.join(', ')}] bytes';
  throw ArgumentError.value(length, name, 'length must be $text');
}

// ------------------------------------------------------------
// CipherConverter
// ------------------------------------------------------------

/// A cipher's `Converter`: [convert] runs a whole message through one
/// function, and each chunked conversion gets a new sink from another.
///
/// A converter bound to an IV or a nonce is made with its name as `once`,
/// and can be used once: a second [convert] or chunked conversion throws a
/// [StateError], so one IV never encrypts two messages.
final class CipherConverter extends Converter<List<int>, Uint8List> {
  CipherConverter(this._convert, this._start, {String? once}) : _once = once;

  final Uint8List Function(List<int> message) _convert;
  final Sink<List<int>> Function(Sink<Uint8List> output) _start;
  final String? _once;
  bool _used = false;

  void _use() {
    final once = _once;
    if (once != null) {
      if (_used) {
        throw StateError('The $once of this encryptor was already used');
      }
      _used = true;
    }
  }

  @override
  Uint8List convert(List<int> input) {
    _use();
    return _convert(input);
  }

  @override
  Sink<List<int>> startChunkedConversion(Sink<Uint8List> sink) {
    _use();
    return _start(sink);
  }
}

// ------------------------------------------------------------
// Block modes with a padding
// ------------------------------------------------------------

/// Throws the [StateError] of a message that is not a whole number of
/// blocks, where the mode and its padding need one.
@pragma('vm:never-inline')
Never inputSizeError() => throw StateError('Invalid input size');

/// Returns a new list holding [message], each element as its low 8 bits,
/// then the pad [padding] adds to make whole blocks of [blockSize] bytes.
///
/// A [padding] that adds none, such as [Padding.none], needs a [message] of
/// whole blocks, and throws a [StateError] for any other.
Uint8List padMessage(List<int> message, Padding padding, int blockSize) {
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
