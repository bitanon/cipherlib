// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../twofish.dart';

/// Twofish in ECB mode, made by [Twofish.ecb]: each 16-byte block is
/// encrypted alone, with the [padding] on the last one.
///
/// **Not Recommended: It is vulnerable to pattern analysis.**
///
/// {@category Block ciphers}
final class TwofishECB {
  const TwofishECB._(this._w, this.padding);

  /// The key schedule of the [Twofish] object.
  final Uint32List _w;

  /// The padding scheme for the messages.
  final Padding padding;

  /// The name of the algorithm.
  String get name => "Twofish/ECB/${padding.name}";

  /// Returns the [message] padded and encrypted.
  ///
  /// Throws [StateError] if the [padding] adds no pad and the [message] is
  /// not a whole number of 16-byte blocks, and after [Twofish.dispose].
  Uint8List encrypt(List<int> message) {
    _TwofishCore.check(_w);
    final output = padMessage(message, padding, 16);
    _encrypt(_w, Uint32List.view(output.buffer));
    return output;
  }

  /// Returns the [cipherText] decrypted, without its pad.
  ///
  /// Throws [StateError] if the [cipherText] is not a whole number of
  /// 16-byte blocks, or its pad is wrong, and after [Twofish.dispose].
  Uint8List decrypt(List<int> cipherText) {
    _TwofishCore.check(_w);
    final n = cipherText.length;
    checkWebLength(n);
    if ((n & 15) != 0) {
      inputSizeError();
    }
    final output = toUint8List(cipherText);
    _decrypt(_w, Uint32List.view(output.buffer));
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
  /// Throws [StateError] after [Twofish.dispose], and so does a stream that
  /// is still running when it is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor() {
    _TwofishCore.check(_w);
    return CipherConverter(
      encrypt,
      (output) => _TwofishECBEncryptSink(_w, padding, output),
    );
  }

  /// Returns a converter that does what [decrypt] does. In a stream, each
  /// input chunk gives the whole blocks it completes, except the last
  /// block, which comes without its pad when the stream ends.
  ///
  /// The converter can be used again, for any number of messages.
  ///
  /// Throws [StateError] after [Twofish.dispose], and so does a stream that
  /// is still running when it is called, at its next chunk.
  Converter<List<int>, List<int>> decryptor() {
    _TwofishCore.check(_w);
    return CipherConverter(
      decrypt,
      (output) => _TwofishECBDecryptSink(_w, padding, output),
    );
  }

  /// Encrypts the blocks of [words] in place with the state [w].
  static void _encrypt(Uint32List w, Uint32List words) {
    for (int i = 0; i < words.length; i += 4) {
      _TwofishCore.encrypt(words, i, w);
    }
  }

  /// Decrypts the blocks of [words] in place with the state [w].
  static void _decrypt(Uint32List w, Uint32List words) {
    for (int i = 0; i < words.length; i += 4) {
      _TwofishCore.decrypt(words, i, w);
    }
  }
}

/// One message through [TwofishECB.encryptor] in chunks.
final class _TwofishECBEncryptSink extends BlockEncryptSink {
  _TwofishECBEncryptSink(this._w, Padding padding, Sink<List<int>> output)
      : super(padding, 16, output);

  final Uint32List _w;

  @override
  void $check() => _TwofishCore.check(_w);

  @override
  void $run(Uint32List words) => TwofishECB._encrypt(_w, words);
}

/// One message through [TwofishECB.decryptor] in chunks.
final class _TwofishECBDecryptSink extends BlockDecryptSink {
  _TwofishECBDecryptSink(this._w, Padding padding, Sink<List<int>> output)
      : super(padding, 16, output);

  final Uint32List _w;

  @override
  void $check() => _TwofishCore.check(_w);

  @override
  void $run(Uint32List words) => TwofishECB._decrypt(_w, words);
}
