// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../blowfish.dart';

/// Blowfish in ECB mode, made by [Blowfish.ecb]: each 8-byte block is
/// encrypted alone, with the [padding] on the last one.
///
/// **Not Recommended: It is vulnerable to pattern analysis.**
///
/// {@category Block ciphers}
final class BlowfishECB {
  const BlowfishECB._(this._s, this.padding);

  /// The key schedule of the [Blowfish] object.
  final Uint32List _s;

  /// The padding scheme for the messages.
  final Padding padding;

  /// The name of the algorithm.
  String get name => "Blowfish/ECB/${padding.name}";

  /// Returns the [message] padded and encrypted.
  ///
  /// Throws [StateError] if the [padding] adds no pad and the [message] is
  /// not a whole number of 8-byte blocks, and after [Blowfish.dispose].
  Uint8List encrypt(List<int> message) {
    _BlowfishCore.check(_s);
    final output = padMessage(message, padding, 8);
    _encrypt(_s, Uint32List.view(output.buffer));
    return output;
  }

  /// Returns the [cipherText] decrypted, without its pad.
  ///
  /// Throws [StateError] if the [cipherText] is not a whole number of
  /// 8-byte blocks, or its pad is wrong, and after [Blowfish.dispose].
  Uint8List decrypt(List<int> cipherText) {
    _BlowfishCore.check(_s);
    final n = cipherText.length;
    checkWebLength(n);
    if ((n & 7) != 0) {
      inputSizeError();
    }
    final output = toUint8List(cipherText);
    _decrypt(_s, Uint32List.view(output.buffer));
    return padding.unpad(output, n, 8);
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
  /// Throws [StateError] after [Blowfish.dispose], and so does a stream that
  /// is still running when it is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor() {
    _BlowfishCore.check(_s);
    return CipherConverter(
      encrypt,
      (output) => _BlowfishECBEncryptSink(_s, padding, output),
    );
  }

  /// Returns a converter that does what [decrypt] does. In a stream, each
  /// input chunk gives the whole blocks it completes, except the last
  /// block, which comes without its pad when the stream ends.
  ///
  /// The converter can be used again, for any number of messages.
  ///
  /// Throws [StateError] after [Blowfish.dispose], and so does a stream that
  /// is still running when it is called, at its next chunk.
  Converter<List<int>, List<int>> decryptor() {
    _BlowfishCore.check(_s);
    return CipherConverter(
      decrypt,
      (output) => _BlowfishECBDecryptSink(_s, padding, output),
    );
  }

  /// Encrypts the blocks of [words] in place with the state [s].
  static void _encrypt(Uint32List s, Uint32List words) {
    for (int i = 0; i < words.length; i += 2) {
      _BlowfishCore.encryptLE(words, i, s);
    }
  }

  /// Decrypts the blocks of [words] in place with the state [s].
  static void _decrypt(Uint32List s, Uint32List words) {
    for (int i = 0; i < words.length; i += 2) {
      _BlowfishCore.decryptLE(words, i, s);
    }
  }
}

/// One message through [BlowfishECB.encryptor] in chunks.
final class _BlowfishECBEncryptSink extends BlockEncryptSink {
  _BlowfishECBEncryptSink(this._s, Padding padding, Sink<List<int>> output)
      : super(padding, 8, output);

  final Uint32List _s;

  @override
  void $check() => _BlowfishCore.check(_s);

  @override
  void $run(Uint32List words) => BlowfishECB._encrypt(_s, words);
}

/// One message through [BlowfishECB.decryptor] in chunks.
final class _BlowfishECBDecryptSink extends BlockDecryptSink {
  _BlowfishECBDecryptSink(this._s, Padding padding, Sink<List<int>> output)
      : super(padding, 8, output);

  final Uint32List _s;

  @override
  void $check() => _BlowfishCore.check(_s);

  @override
  void $run(Uint32List words) => BlowfishECB._decrypt(_s, words);
}
