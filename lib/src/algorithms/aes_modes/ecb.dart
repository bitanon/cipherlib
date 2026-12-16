// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES in ECB mode, made by [AES.ecb]: each 16-byte block is encrypted
/// alone, with the [padding] on the last one.
///
/// **Not Recommended: It is vulnerable to pattern analysis.**
///
/// {@category Block ciphers}
final class AESECB {
  const AESECB._(this._aes, this.padding);

  /// The [AES] object that holds the round keys.
  final AES _aes;

  /// The padding scheme for the messages.
  final Padding padding;

  /// The name of the algorithm.
  String get name => "AES/ECB/${padding.name}";

  /// Returns the [message] padded and encrypted.
  ///
  /// Throws [StateError] if the [padding] adds no pad and the [message] is
  /// not a whole number of 16-byte blocks, and after [AES.dispose].
  Uint8List encrypt(List<int> message) {
    final rk = _aes._encryption();
    final output = padMessage(message, padding, 16);
    _encrypt(rk, Uint32List.view(output.buffer));
    return output;
  }

  /// Returns the [cipherText] decrypted, without its pad.
  ///
  /// Throws [StateError] if the [cipherText] is not a whole number of
  /// 16-byte blocks, or its pad is wrong, and after [AES.dispose].
  Uint8List decrypt(List<int> cipherText) {
    final rk = _aes._decryption();
    final n = cipherText.length;
    checkWebLength(n);
    if ((n & 15) != 0) {
      inputSizeError();
    }
    final output = toUint8List(cipherText);
    _decrypt(rk, Uint32List.view(output.buffer));
    return padding.unpad(output, n, 16);
  }

  /// Encodes the [text] with the [encoding], UTF-8 by default, then does
  /// what [encrypt] does.
  Uint8List encryptString(
    String text, {
    Charset encoding = Charset.utf8,
  }) =>
      encrypt(encoding.encode(text));

  /// Does what [decrypt] does, then decodes the message with the
  /// [encoding], UTF-8 by default.
  String decryptString(
    List<int> cipherText, {
    Charset encoding = Charset.utf8,
  }) =>
      encoding.decode(decrypt(cipherText));

  /// Returns a converter that does what [encrypt] does. In a stream, each
  /// input chunk gives the whole blocks it completes, and the padded last
  /// block comes when the stream ends.
  ///
  /// The converter can be used again, for any number of messages.
  ///
  /// Throws [StateError] after [AES.dispose], and so does a stream that is
  /// still running when it is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor() {
    _aes._check();
    return CipherConverter(
      encrypt,
      (output) => _AESECBEncryptSink(_aes, padding, output),
    );
  }

  /// Returns a converter that does what [decrypt] does. In a stream, each
  /// input chunk gives the whole blocks it completes, except the last
  /// block, which comes without its pad when the stream ends.
  ///
  /// The converter can be used again, for any number of messages.
  ///
  /// Throws [StateError] after [AES.dispose], and so does a stream that is
  /// still running when it is called, at its next chunk.
  Converter<List<int>, List<int>> decryptor() {
    _aes._decryption();
    return CipherConverter(
      decrypt,
      (output) => _AESECBDecryptSink(_aes, padding, output),
    );
  }

  /// Encrypts the blocks of [words] in place with the round keys [rk].
  static void _encrypt(Uint32List rk, Uint32List words) {
    // each block is encrypted in a plain list of its own, as in the other
    // modes: the core given a view here would be slower in every mode
    final b = Uint32List(4);
    for (int i = 0; i < words.length; i += 4) {
      b[0] = words[i];
      b[1] = words[i + 1];
      b[2] = words[i + 2];
      b[3] = words[i + 3];
      AESCore.$encryptAt(b, 0, rk);
      words[i] = b[0];
      words[i + 1] = b[1];
      words[i + 2] = b[2];
      words[i + 3] = b[3];
    }
  }

  /// Decrypts the blocks of [words] in place with the round keys [rk].
  static void _decrypt(Uint32List rk, Uint32List words) {
    final b = Uint32List(4);
    for (int i = 0; i < words.length; i += 4) {
      b[0] = words[i];
      b[1] = words[i + 1];
      b[2] = words[i + 2];
      b[3] = words[i + 3];
      AESCore.$decryptAt(b, 0, rk);
      words[i] = b[0];
      words[i + 1] = b[1];
      words[i + 2] = b[2];
      words[i + 3] = b[3];
    }
  }
}

/// One message through [AESECB.encryptor] in chunks.
final class _AESECBEncryptSink extends BlockEncryptSink {
  _AESECBEncryptSink(this._aes, Padding padding, Sink<List<int>> output)
      : _rk = _aes._encryption(),
        super(padding, 16, output);

  final AES _aes;
  final Uint32List _rk;

  @override
  void $check() => _aes._check();

  @override
  void $run(Uint32List words) => AESECB._encrypt(_rk, words);
}

/// One message through [AESECB.decryptor] in chunks.
final class _AESECBDecryptSink extends BlockDecryptSink {
  _AESECBDecryptSink(this._aes, Padding padding, Sink<List<int>> output)
      : _rk = _aes._decryption(),
        super(padding, 16, output);

  final AES _aes;
  final Uint32List _rk;

  @override
  void $check() => _aes._check();

  @override
  void $run(Uint32List words) => AESECB._decrypt(_rk, words);
}
