// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../blowfish.dart';

/// Blowfish in CBC mode, made by [Blowfish.cbc]: each 8-byte block is
/// XORed with the previous ciphertext block, the first one with an IV,
/// before it is encrypted, with the [padding] on the last one.
///
/// Every call takes the 8-byte IV. Use a new random one for each message,
/// such as `randomBytes(8)`, and send it with the ciphertext.
///
/// It has no tag, so a change to the ciphertext goes unnoticed. If an
/// attacker can send ciphertexts and learn whether the padding was wrong,
/// from an error, a status code or the time a reply takes, they can decrypt
/// the data: a padding oracle.
///
/// {@category Block ciphers}
final class BlowfishCBC {
  const BlowfishCBC._(this._s, this.padding);

  /// The key schedule of the [Blowfish] object.
  final Uint32List _s;

  /// The padding scheme for the messages.
  final Padding padding;

  /// The name of the algorithm.
  String get name => "Blowfish/CBC/${padding.name}";

  /// Returns the [message] padded and encrypted, chained from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 8 bytes, [StateError] if the
  /// [padding] adds no pad and the [message] is not a whole number of
  /// 8-byte blocks, and [StateError] after [Blowfish.dispose].
  Uint8List encrypt(List<int> message, {required List<int> iv}) {
    _BlowfishCore.check(_s);
    return _encryptFrom(message, _chain(iv));
  }

  /// Returns the [cipherText] decrypted, chained from the [iv], without its
  /// pad.
  ///
  /// Throws [ArgumentError] if the [iv] is not 8 bytes, [StateError] if the
  /// [cipherText] is not a whole number of 8-byte blocks, or its pad is
  /// wrong, and [StateError] after [Blowfish.dispose].
  Uint8List decrypt(List<int> cipherText, {required List<int> iv}) {
    _BlowfishCore.check(_s);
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
  /// Throws [ArgumentError] if the [iv] is not 8 bytes, and [StateError]
  /// after [Blowfish.dispose], and so does a stream that is still running
  /// when it is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({required List<int> iv}) {
    _BlowfishCore.check(_s);
    final chain = _chain(iv);
    return CipherConverter(
      (message) => _encryptFrom(message, chain),
      (output) => _BlowfishCBCEncryptSink(_s, padding, chain, output),
      once: 'IV',
    );
  }

  /// Returns a converter that does what [decrypt] does with the [iv]. In a
  /// stream, each input chunk gives the whole blocks it completes, except
  /// the last block, which comes without its pad when the stream ends.
  ///
  /// The converter can be used again: each message starts from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 8 bytes, and [StateError]
  /// after [Blowfish.dispose], and so does a stream that is still running
  /// when it is called, at its next chunk.
  Converter<List<int>, List<int>> decryptor({required List<int> iv}) {
    _BlowfishCore.check(_s);
    final chain = _chain(iv);
    return CipherConverter(
      (cipherText) => _decryptFrom(cipherText, Uint32List.fromList(chain)),
      (output) => _BlowfishCBCDecryptSink(
        _s,
        padding,
        Uint32List.fromList(chain),
        output,
      ),
    );
  }

  /// Returns a copy of the 8-byte [iv] as two little-endian words.
  static Uint32List _chain(List<int> iv) =>
      Uint32List.view(validateLength('iv', iv, const {8}).buffer);

  Uint8List _encryptFrom(List<int> message, Uint32List chain) {
    _BlowfishCore.check(_s);
    final output = padMessage(message, padding, 8);
    _encrypt(_s, Uint32List.view(output.buffer), chain);
    return output;
  }

  Uint8List _decryptFrom(List<int> cipherText, Uint32List chain) {
    _BlowfishCore.check(_s);
    final n = cipherText.length;
    checkWebLength(n);
    if ((n & 7) != 0) {
      inputSizeError();
    }
    final output = toUint8List(cipherText);
    _decrypt(_s, Uint32List.view(output.buffer), chain);
    return padding.unpad(output, n, 8);
  }

  /// Encrypts the blocks of [words] in place with the state [s], chained
  /// from the two little-endian words of [chain], which end as the last
  /// ciphertext block.
  static void _encrypt(Uint32List s, Uint32List words, Uint32List chain) {
    int c0 = chain[0];
    int c1 = chain[1];
    for (int i = 0; i < words.length; i += 2) {
      words[i] ^= c0;
      words[i + 1] ^= c1;
      _BlowfishCore.encryptLE(words, i, s);
      c0 = words[i];
      c1 = words[i + 1];
    }
    chain[0] = c0;
    chain[1] = c1;
  }

  /// Decrypts the blocks of [words] in place with the state [s], chained
  /// from the two little-endian words of [chain], which end as the last
  /// ciphertext block.
  static void _decrypt(Uint32List s, Uint32List words, Uint32List chain) {
    int c0 = chain[0];
    int c1 = chain[1];
    int t0, t1;
    for (int i = 0; i < words.length; i += 2) {
      t0 = words[i];
      t1 = words[i + 1];
      _BlowfishCore.decryptLE(words, i, s);
      words[i] ^= c0;
      words[i + 1] ^= c1;
      c0 = t0;
      c1 = t1;
    }
    chain[0] = c0;
    chain[1] = c1;
  }
}

/// One message through [BlowfishCBC.encryptor] in chunks.
final class _BlowfishCBCEncryptSink extends BlockEncryptSink {
  _BlowfishCBCEncryptSink(
    this._s,
    Padding padding,
    this._chain,
    Sink<List<int>> output,
  ) : super(padding, 8, output);

  final Uint32List _s;
  final Uint32List _chain;

  @override
  void $check() => _BlowfishCore.check(_s);

  @override
  void $run(Uint32List words) => BlowfishCBC._encrypt(_s, words, _chain);
}

/// One message through [BlowfishCBC.decryptor] in chunks.
final class _BlowfishCBCDecryptSink extends BlockDecryptSink {
  _BlowfishCBCDecryptSink(
    this._s,
    Padding padding,
    this._chain,
    Sink<List<int>> output,
  ) : super(padding, 8, output);

  final Uint32List _s;
  final Uint32List _chain;

  @override
  void $check() => _BlowfishCore.check(_s);

  @override
  void $run(Uint32List words) => BlowfishCBC._decrypt(_s, words, _chain);
}
