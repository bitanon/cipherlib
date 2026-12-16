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
///
/// It keeps the messages it begins, to check that each one is erased, and
/// the ciphers of the streams it makes, to check that each one's key is.
final class _Toy extends AEADCore {
  _Toy(this._key);

  final Uint8List _key;

  /// The messages begun.
  final messages = <_ToyMessage>[];

  /// The times [eraseKey] was called.
  int keyErased = 0;

  /// Whether [check] throws, as a disposed cipher does.
  bool disposed = false;

  /// The ciphers of the streams made so far.
  final made = <_Toy>[];

  @override
  int get nonceSize => 12;

  @override
  int get tagSize => 16;

  @override
  void check() {
    if (disposed) {
      throw StateError('disposed');
    }
  }

  @override
  AEADMessage begin(Uint8List nonce, List<int>? aad, int length) {
    final message = _ToyMessage(_key, nonce, aad);
    messages.add(message);
    return message;
  }

  @override
  String get streamName => 'Toy';

  @override
  Uint8List streamKey() => Uint8List.fromList(_key);

  @override
  AEADCore streamCore(Uint8List key) {
    final toy = _Toy(Uint8List.fromList(key));
    made.add(toy);
    return toy;
  }

  @override
  void eraseKey() {
    keyErased++;
    _key.fillRange(0, _key.length, 0);
  }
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

  /// The times [erase] was called.
  int erased = 0;

  @override
  void erase() => erased++;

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

  group('AEADCore erases', () {
    final nonce = randomBytes(12);
    final aad = randomBytes(5);
    final disposed = throwsWith<StateError>('Bad state: disposed');

    /// Expects every message of [toy] to be erased, and returns how many
    /// it began.
    int expectErased(_Toy toy) {
      for (final m in toy.messages) {
        expect(m.erased, greaterThan(0));
      }
      return toy.messages.length;
    }

    /// Expects each of the [streams] ciphers of [toy] to have its key
    /// erased, and its messages.
    void expectKeysErased(_Toy toy, int streams) {
      expect(toy.made, hasLength(streams));
      for (final cipher in toy.made) {
        expect(cipher.keyErased, greaterThan(0));
        expect(cipher._key, everyElement(0));
        expectErased(cipher);
      }
    }

    test('each message, after it ends or fails', () async {
      final toy = _Toy(randomBytes(32));
      final message = randomBytes(40);
      final sealed = toy.encrypt(message, nonce, aad);
      final detached = toy.encryptDetached(message, nonce, aad);
      expect(toy.decrypt(sealed, nonce, aad, null), equals(message));
      expect(toy.decrypt(detached.cipherText, nonce, aad, detached.tag),
          equals(message));
      final box = toy.seal(message, aad);
      expect(toy.open(box, aad), equals(message));
      final changed = Uint8List.fromList(sealed)..[3] ^= 1;
      expect(() => toy.decrypt(changed, nonce, aad, null), failed);
      expect(() => toy.open(Uint8List.fromList(box)..[20] ^= 1, aad), failed);
      expect(expectErased(toy), equals(8));

      // The converters, whole and in chunks
      expect(toy.encryptor(nonce, aad).convert(message), equals(sealed));
      expect(await joined(toy.encryptor(nonce, aad), chunked(message, [7])),
          equals(sealed));
      final decryptor = toy.unverifiedDecryptor(nonce, aad);
      expect(decryptor.convert(sealed), equals(message));
      expect(() => decryptor.convert(changed), failed);
      expect(await joined(decryptor, chunked(sealed, [9])), equals(message));
      final open = decryptor.startChunkedConversion(_Sink());
      open.add(changed);
      expect(open.close, failed);
      expect(expectErased(toy), equals(14));
    });

    test('a message that finds its cipher disposed', () {
      final toy = _Toy(randomBytes(32));
      final seal = toy.encryptor(nonce, aad).startChunkedConversion(_Sink());
      seal.add(randomBytes(20));
      final open = toy.unverifiedDecryptor(nonce, aad);
      final opening = open.startChunkedConversion(_Sink());
      opening.add(randomBytes(40));
      final closing = open.startChunkedConversion(_Sink());
      closing.add(randomBytes(40));
      toy.disposed = true;
      expect(() => seal.add(randomBytes(5)), disposed);
      expect(() => opening.add(randomBytes(5)), disposed);
      expect(closing.close, disposed);
      expect(expectErased(toy), equals(3));
    });

    test('each stream key, after it ends or fails', () async {
      final toy = _Toy(randomBytes(32));
      final sealer = toy.sealer(aad, 16, 3);
      final opener = toy.opener(aad, 16, 3);
      final message = randomBytes(50);
      final sealed = sealer.convert(message);
      expect(opener.convert(sealed), equals(message));
      expect(await joined(sealer, chunked(message, [7])), hasLength(130));
      expect(await joined(opener, chunked(sealed, [7])), equals(message));
      // Changed, cut short, and too long at the end
      final changed = Uint8List.fromList(sealed)..[40] ^= 1;
      expect(() => opener.convert(changed), failed);
      expect(() => opener.convert(sealed.sublist(0, 60)), failed);
      expect(() => sealer.convert(randomBytes(65)),
          throwsWith<ArgumentError>(contains('longer than 64 bytes')));
      // A chunk refused for its length leaves the stream open, to end
      final sink = sealer.startChunkedConversion(_Sink());
      sink.add(randomBytes(60));
      expect(() => sink.add(randomBytes(5)), throwsA(isA<ArgumentError>()));
      sink.close();
      expectKeysErased(toy, 8);
    });

    test('each stream key, when its cipher is found disposed', () {
      final toy = _Toy(randomBytes(32));
      final seal = toy.sealer(aad, 16).startChunkedConversion(_Sink());
      seal.add(randomBytes(20));
      final open = toy.opener(aad, 16).startChunkedConversion(_Sink());
      open.add(toy.sealer(aad, 16).convert(randomBytes(40)).sublist(0, 30));
      toy.disposed = true;
      expect(() => seal.add(randomBytes(5)), disposed);
      expect(() => open.add(randomBytes(5)), disposed);
      expect(seal.close, disposed);
      expect(open.close, disposed);
      expectKeysErased(toy, 3);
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
