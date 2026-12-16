// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../twofish.dart';

/// Twofish in CBC mode, made by [Twofish.cbc]: each 16-byte block is
/// XORed with the previous ciphertext block, the first one with an IV,
/// before it is encrypted, with the [padding] on the last one.
///
/// Every call takes the 16-byte IV. Use a new random one for each message,
/// such as `randomBytes(16)`, and send it with the ciphertext.
///
/// It has no tag, so a change to the ciphertext goes unnoticed. If an
/// attacker can send ciphertexts and learn whether the padding was wrong,
/// from an error, a status code or the time a reply takes, they can decrypt
/// the data: a padding oracle.
///
/// {@category Block ciphers}
final class TwofishCBC {
  const TwofishCBC._(this._w, this.padding);

  /// The key schedule of the [Twofish] object.
  final Uint32List _w;

  /// The padding scheme for the messages.
  final Padding padding;

  /// The name of the algorithm.
  String get name => "Twofish/CBC/${padding.name}";

  /// Returns the [message] padded and encrypted, chained from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, [StateError] if
  /// the [padding] adds no pad and the [message] is not a whole number of
  /// 16-byte blocks, and [StateError] after [Twofish.dispose].
  Uint8List encrypt(List<int> message, {required List<int> iv}) {
    _TwofishCore.check(_w);
    return _encryptFrom(message, _chain(iv));
  }

  /// Returns the [cipherText] decrypted, chained from the [iv], without its
  /// pad.
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, [StateError] if
  /// the [cipherText] is not a whole number of 16-byte blocks, or its pad
  /// is wrong, and [StateError] after [Twofish.dispose].
  Uint8List decrypt(List<int> cipherText, {required List<int> iv}) {
    _TwofishCore.check(_w);
    return _decryptFrom(cipherText, _chain(iv));
  }

  /// Encodes the [text] with the [encoding], UTF-8 by default, then does
  /// what [encrypt] does.
  Uint8List encryptString(
    String text, {
    required List<int> iv,
    Charset encoding = Charset.utf8,
  }) =>
      encrypt(encoding.encode(text), iv: iv);

  /// Does what [decrypt] does, then decodes the message with the
  /// [encoding], UTF-8 by default.
  String decryptString(
    List<int> cipherText, {
    required List<int> iv,
    Charset encoding = Charset.utf8,
  }) =>
      encoding.decode(decrypt(cipherText, iv: iv));

  /// Returns a converter that does what [encrypt] does with the [iv]. In a
  /// stream, each input chunk gives the whole blocks it completes, and the
  /// padded last block comes when the stream ends.
  ///
  /// The converter encrypts one message: a second use throws [StateError],
  /// as encrypting two messages with one IV would show where they start
  /// the same.
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, and [StateError]
  /// after [Twofish.dispose], and so does a stream that is still running
  /// when it is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({required List<int> iv}) {
    _TwofishCore.check(_w);
    final chain = _chain(iv);
    return CipherConverter(
      (message) => _encryptFrom(message, chain),
      (output) => _TwofishCBCEncryptSink(_w, padding, chain, output),
      once: 'IV',
    );
  }

  /// Returns a converter that does what [decrypt] does with the [iv]. In a
  /// stream, each input chunk gives the whole blocks it completes, except
  /// the last block, which comes without its pad when the stream ends.
  ///
  /// The converter can be used again: each message starts from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, and [StateError]
  /// after [Twofish.dispose], and so does a stream that is still running
  /// when it is called, at its next chunk.
  Converter<List<int>, List<int>> decryptor({required List<int> iv}) {
    _TwofishCore.check(_w);
    final chain = _chain(iv);
    return CipherConverter(
      (cipherText) => _decryptFrom(cipherText, Uint32List.fromList(chain)),
      (output) => _TwofishCBCDecryptSink(
        _w,
        padding,
        Uint32List.fromList(chain),
        output,
      ),
    );
  }

  /// Returns a copy of the 16-byte [iv] as four little-endian words.
  static Uint32List _chain(List<int> iv) =>
      Uint32List.view(validateLength('iv', iv, const {16}).buffer);

  Uint8List _encryptFrom(List<int> message, Uint32List chain) {
    _TwofishCore.check(_w);
    final output = padMessage(message, padding, 16);
    _encrypt(_w, Uint32List.view(output.buffer), chain);
    return output;
  }

  Uint8List _decryptFrom(List<int> cipherText, Uint32List chain) {
    _TwofishCore.check(_w);
    final n = cipherText.length;
    checkWebLength(n);
    if ((n & 15) != 0) {
      inputSizeError();
    }
    final output = toUint8List(cipherText);
    _decrypt(_w, Uint32List.view(output.buffer), chain);
    return padding.unpad(output, n, 16);
  }

  /// Encrypts the blocks of [words] in place with the state [w], chained
  /// from the four little-endian words of [chain], which end as the last
  /// ciphertext block.
  static void _encrypt(Uint32List w, Uint32List words, Uint32List chain) {
    int c0 = chain[0];
    int c1 = chain[1];
    int c2 = chain[2];
    int c3 = chain[3];
    for (int i = 0; i < words.length; i += 4) {
      words[i] ^= c0;
      words[i + 1] ^= c1;
      words[i + 2] ^= c2;
      words[i + 3] ^= c3;
      _TwofishCore.encrypt(words, i, w);
      c0 = words[i];
      c1 = words[i + 1];
      c2 = words[i + 2];
      c3 = words[i + 3];
    }
    chain[0] = c0;
    chain[1] = c1;
    chain[2] = c2;
    chain[3] = c3;
  }

  /// Decrypts the blocks of [words] in place with the state [w], chained
  /// from the four little-endian words of [chain], which end as the last
  /// ciphertext block.
  static void _decrypt(Uint32List w, Uint32List words, Uint32List chain) {
    int c0 = chain[0];
    int c1 = chain[1];
    int c2 = chain[2];
    int c3 = chain[3];
    int t0, t1, t2, t3;
    for (int i = 0; i < words.length; i += 4) {
      t0 = words[i];
      t1 = words[i + 1];
      t2 = words[i + 2];
      t3 = words[i + 3];
      _TwofishCore.decrypt(words, i, w);
      words[i] ^= c0;
      words[i + 1] ^= c1;
      words[i + 2] ^= c2;
      words[i + 3] ^= c3;
      c0 = t0;
      c1 = t1;
      c2 = t2;
      c3 = t3;
    }
    chain[0] = c0;
    chain[1] = c1;
    chain[2] = c2;
    chain[3] = c3;
  }
}

/// One message through [TwofishCBC.encryptor] in chunks.
final class _TwofishCBCEncryptSink extends BlockEncryptSink {
  _TwofishCBCEncryptSink(
    this._w,
    Padding padding,
    this._chain,
    Sink<List<int>> output,
  ) : super(padding, 16, output);

  final Uint32List _w;
  final Uint32List _chain;

  @override
  void $check() => _TwofishCore.check(_w);

  @override
  void $run(Uint32List words) => TwofishCBC._encrypt(_w, words, _chain);
}

/// One message through [TwofishCBC.decryptor] in chunks.
final class _TwofishCBCDecryptSink extends BlockDecryptSink {
  _TwofishCBCDecryptSink(
    this._w,
    Padding padding,
    this._chain,
    Sink<List<int>> output,
  ) : super(padding, 16, output);

  final Uint32List _w;
  final Uint32List _chain;

  @override
  void $check() => _TwofishCore.check(_w);

  @override
  void $run(Uint32List words) => TwofishCBC._decrypt(_w, words, _chain);
}
