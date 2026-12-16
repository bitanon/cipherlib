// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The converter of a cipher, and the sink that runs one message through it
// in chunks.

import 'dart:convert' show Converter;
import 'dart:typed_data' show Uint8List;

/// One message run through a cipher's `Converter` in chunks: what its
/// `startChunkedConversion` returns, and so what `bind` and
/// `Stream.transform` feed.
///
/// [add] passes the output of each input chunk to the sink it writes to, as
/// one list, and skips an empty one. [close] passes the output that ends
/// the message, if there is any, then closes that sink. A cipher's sink
/// keeps only what the message needs between chunks, such as a key
/// position, a partial block or a running tag, and zeroes it when the
/// message ends; after [close], [add] throws a [StateError] and [close]
/// does nothing.
abstract class CipherSink implements Sink<List<int>> {
  CipherSink(this._output);

  final Sink<List<int>> _output;

  /// Whether [close] was called.
  bool _closed = false;

  /// Returns the output for [chunk], which may be empty.
  Uint8List $process(List<int> chunk);

  /// Returns the output that ends the message, such as a padded last block
  /// or a tag, or `null` if there is none.
  Uint8List? $finish() => null;

  @override
  void add(List<int> chunk) {
    if (_closed) {
      _closedError();
    }
    final out = $process(chunk);
    if (out.isNotEmpty) _output.add(out);
  }

  @override
  void close() {
    if (_closed) {
      return;
    }
    _closed = true;
    final out = $finish();
    if (out != null && out.isNotEmpty) _output.add(out);
    _output.close();
  }
}

/// Throws the [StateError] of a chunk added to a [CipherSink] after it was
/// closed.
@pragma('vm:never-inline')
Never _closedError() => throw StateError('The message was already closed');

/// A cipher's `Converter`: [convert] runs a whole message through one
/// function, and each chunked conversion gets a new sink from another.
///
/// Its lists are `Uint8List`s, typed as `List<int>` so that its stream
/// pipes into an `IOSink`, which takes `List<int>`.
///
/// A converter bound to an IV or a nonce is made with its name as `once`,
/// and can be used once: a second [convert] or chunked conversion throws a
/// [StateError], so one IV never encrypts two messages.
final class CipherConverter extends Converter<List<int>, List<int>> {
  CipherConverter(this._convert, this._start, {String? once}) : _once = once;

  final Uint8List Function(List<int> message) _convert;
  final Sink<List<int>> Function(Sink<List<int>> output) _start;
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
  Sink<List<int>> startChunkedConversion(Sink<List<int>> sink) {
    _use();
    return _start(sink);
  }
}
