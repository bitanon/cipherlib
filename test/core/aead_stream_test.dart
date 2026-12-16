// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The chunked stream of AEADCore, with small chunks: every way to split a
// stream, and the limit on the number of chunks.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart' show AuthenticationException;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/core/aead_core.dart';
import 'package:hashlib/hashlib.dart' show hkdf, sha256;
import 'package:test/test.dart';

import '../utils.dart';

/// A toy cipher, not for use: its keystream and tag come from SHA-256.
final class _Toy extends AEADCore {
  _Toy(this._key);

  final Uint8List _key;

  @override
  int get nonceSize => 12;

  @override
  int get tagSize => 16;

  @override
  void check() {}

  @override
  AEADMessage begin(Uint8List nonce, List<int>? aad, int length) =>
      _ToyMessage(_key, nonce, aad);

  @override
  String get streamName => 'Toy';

  @override
  Uint8List streamKey() => Uint8List.fromList(_key);

  @override
  AEADCore streamCore(Uint8List key) => _Toy(Uint8List.fromList(key));
}

/// One message of a [_Toy]: the keystream is SHA-256 of the key, the
/// nonce and the block number, and the tag is SHA-256 of the key, the
/// nonce, the additional data and the ciphertext.
final class _ToyMessage extends AEADMessage {
  _ToyMessage(this._key, this._nonce, List<int>? aad)
      : _mac = BytesBuilder()
          ..add(_key)
          ..add(_nonce)
          ..add([aad?.length ?? 0])
          ..add(aad ?? const []);

  final Uint8List _key;
  final Uint8List _nonce;
  final BytesBuilder _mac;
  int _x = 0;

  @override
  int get length => _mac.length;

  @override
  void xor(Uint8List data, int start, int end) {
    for (int i = start; i < end; ++i, ++_x) {
      final block = sha256.convert([..._key, ..._nonce, _x >>> 5]).bytes;
      data[i] ^= block[_x & 31];
    }
  }

  @override
  void authenticate(Uint8List data, int start, int end) =>
      _mac.add(data.sublist(start, end));

  @override
  void encrypt(Uint8List data, int start, int end) {
    xor(data, start, end);
    authenticate(data, start, end);
  }

  @override
  Uint8List finish() => sha256.convert(_mac.toBytes()).bytes;
}

/// The stream of [message] under [key] and [salt] in chunks of [size]
/// bytes, built by hand as the format says.
Uint8List _expected(
  List<int> key,
  List<int> salt,
  List<int> message,
  int size, {
  List<int>? aad,
}) {
  final streamKey = hkdf(
    key,
    salt: salt,
    info: 'cipherlib/stream/v1/Toy'.codeUnits,
    keyLength: key.length,
  ).bytes;
  final toy = _Toy(streamKey);
  final n = message.length;
  final count = n == 0 ? 1 : (n + size - 1) ~/ size;
  final out = BytesBuilder()..add(salt);
  for (int i = 0; i < count; ++i) {
    final last = i == count - 1;
    final nonce = Uint8List(12)
      ..[7] = i >>> 24
      ..[8] = i >>> 16
      ..[9] = i >>> 8
      ..[10] = i
      ..[11] = last ? 1 : 0;
    final chunk = message.sublist(i * size, last ? n : (i + 1) * size);
    out.add(toy.encrypt(chunk, nonce, aad));
  }
  return out.toBytes();
}

void main() {
  final key = randomBytes(32);
  final toy = _Toy(key);
  final failed = throwsWith<AuthenticationException>(
      'AuthenticationException: Message authentication check failed');

  group('AEADCore chunked stream', () {
    test('every length and split agrees with the format', () async {
      final aad = randomBytes(5);
      final sealer = toy.sealer(aad, 16);
      final opener = toy.opener(aad, 16);
      for (int n = 0; n <= 80; ++n) {
        final message = randomBytes(n);
        final sealed = sealer.convert(message);
        expect(
            sealed,
            equals(
                _expected(key, sealed.sublist(0, 16), message, 16, aad: aad)),
            reason: 'length $n');
        expect(opener.convert(sealed), equals(message), reason: 'length $n');
        for (int k = 1; k <= 40; ++k) {
          final split = await joined(sealer, chunked(message, [k]));
          expect(
              split.sublist(16),
              equals(_expected(key, split.sublist(0, 16), message, 16, aad: aad)
                  .sublist(16)),
              reason: 'length $n in chunks of $k');
          expect(await joined(opener, chunked(sealed, [k])), equals(message),
              reason: 'length $n, opened in chunks of $k');
        }
      }
    });

    test('the chunk number is big-endian', () {
      final message = randomBytes(16 * 300 + 5);
      final sealed = toy.sealer(null, 16).convert(message);
      expect(
          sealed, equals(_expected(key, sealed.sublist(0, 16), message, 16)));
      expect(toy.opener(null, 16).convert(sealed), equals(message));
    });

    test('a stream holds at most lastChunk + 1 chunks', () {
      final tooLong = throwsWith<ArgumentError>(
          'Invalid argument (message): longer than 48 bytes: 49');
      final sealer = toy.sealer(null, 16, 2);
      final opener = toy.opener(null, 16, 2);
      final message = randomBytes(64);
      final sealed = sealer.convert(message.sublist(0, 48));
      expect(opener.convert(sealed), equals(message.sublist(0, 48)));
      expect(() => sealer.convert(message.sublist(0, 49)), tooLong);
      final sink = sealer.startChunkedConversion(_Sink());
      sink.add(message.sublist(0, 40));
      sink.add(message.sublist(40, 48));
      expect(() => sink.add(message.sublist(48, 49)), tooLong);
      // An opener with a lower limit refuses the chunks past it
      final more = toy.sealer(null, 16, 3);
      for (final n in [49, 64]) {
        final sealed = more.convert(message.sublist(0, n));
        expect(() => opener.convert(sealed), failed, reason: 'length $n');
        final open = opener.startChunkedConversion(_Sink());
        expect(() {
          open.add(sealed);
          open.close();
        }, failed, reason: 'length $n, streamed');
      }
    });
  });
}

/// Drops what a chunked conversion writes.
final class _Sink implements Sink<Uint8List> {
  @override
  void add(Uint8List data) {}

  @override
  void close() {}
}
