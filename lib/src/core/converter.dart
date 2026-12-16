// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The converter of a cipher, and the sink that runs one message through it
// in chunks.

import 'dart:async' show Stream, StreamController, StreamSubscription;
import 'dart:convert' show Converter;
import 'dart:typed_data' show Uint8List;

import 'checks.dart' show checkWebLength;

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

  /// Whether the message ended, by [close] or [$abort].
  bool _closed = false;

  /// Returns the output for [chunk], which may be empty.
  Uint8List $process(List<int> chunk);

  /// Returns the output that ends the message, such as a padded last block
  /// or a tag, or `null` if there is none.
  Uint8List? $finish() => null;

  /// Zeroes what the message holds between chunks, as [$finish] does, but
  /// gives no output: a sink whose message holds a keystream, a key or
  /// bytes of the message overrides it.
  void $erase() {}

  @override
  void add(List<int> chunk) {
    if (_closed) {
      _closedError();
    }
    checkWebLength(chunk.length);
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

  /// Ends the message unfinished, when its source failed or its stream was
  /// cancelled: zeroes what it holds ([$erase]), and gives none of what
  /// [close] gives, such as a last chunk or a tag, which would make a
  /// message cut short look whole. Then [add] throws a [StateError], and
  /// [close] does nothing, as after [close].
  void $abort() {
    if (_closed) {
      return;
    }
    _closed = true;
    $erase();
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
///
/// [bind], and so `Stream.transform`, ends a message unfinished when its
/// source fails or its listener cancels ([CipherSink.$abort]).
final class CipherConverter extends Converter<List<int>, List<int>> {
  CipherConverter(this._convert, this._start, {String? once}) : _once = once;

  final Uint8List Function(List<int> message) _convert;
  final CipherSink Function(Sink<List<int>> output) _start;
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
  Sink<List<int>> startChunkedConversion(Sink<List<int>> sink) => _begin(sink);

  /// Starts a chunked conversion into [output].
  CipherSink _begin(Sink<List<int>> output) {
    _use();
    return _start(output);
  }

  /// Returns a stream that runs each listener's chunks of [stream] through
  /// a new chunked conversion, as [Converter.bind] does.
  ///
  /// When [stream] fails, the message ends unfinished
  /// ([CipherSink.$abort]): the error goes on, a later chunk gives a
  /// [StateError], and the end of [stream] ends the output with nothing
  /// more. So a source that fails, then ends, under a listener that keeps
  /// its subscription after an error, which is Dart's default, never gets
  /// the last chunk or the tag that would make what came so far look
  /// whole. A cancel ends the message unfinished too, and an error from
  /// the end of the message goes on before the output ends.
  @override
  Stream<List<int>> bind(Stream<List<int>> stream) =>
      _CipherStream(this, stream);
}

/// The stream of [CipherConverter.bind] over the [_source].
final class _CipherStream extends Stream<List<int>> {
  _CipherStream(this._converter, this._source);

  final CipherConverter _converter;
  final Stream<List<int>> _source;

  @override
  bool get isBroadcast => _source.isBroadcast;

  @override
  StreamSubscription<List<int>> listen(
    void Function(List<int> event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) {
    final output = StreamController<List<int>>(sync: true);
    // Throws here, at the listen, as the stream of Converter.bind does
    final sink = _converter._begin(output);
    late final StreamSubscription<List<int>> input;
    output
      ..onListen = () {
        input = _source.listen(
          (chunk) {
            try {
              sink.add(chunk);
            } catch (e, s) {
              output.addError(e, s);
            }
          },
          onError: (Object e, StackTrace s) {
            sink.$abort();
            output.addError(e, s);
          },
          onDone: () {
            try {
              sink.close();
            } catch (e, s) {
              output.addError(e, s);
            }
            output.close();
          },
        );
      }
      ..onPause = () {
        input.pause();
      }
      ..onResume = () {
        input.resume();
      }
      ..onCancel = () {
        sink.$abort();
        return input.cancel();
      };
    return output.stream.listen(
      onData,
      onError: onError,
      onDone: onDone,
      cancelOnError: cancelOnError,
    );
  }
}
