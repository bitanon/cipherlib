// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES in IGE mode, made by [AES.ige]: each 16-byte block is XORed with the
/// previous ciphertext block before it is encrypted, and with the previous
/// plaintext block after, with the [padding] on the last one.
///
/// Every call takes the IV of 32 bytes: the ciphertext block and the
/// plaintext block before the first. An IV of 16 bytes is the ciphertext
/// block alone, with a plaintext block of zeros. Use a new random IV for
/// each message, such as `randomBytes(32)`, and send it with the ciphertext.
///
/// {@category Block ciphers}
final class AESIGE {
  const AESIGE._(this._aes, this.padding);

  /// The [AES] object that holds the round keys.
  final AES _aes;

  /// The padding scheme for the messages.
  final Padding padding;

  /// The name of the algorithm.
  String get name => "AES/IGE/${padding.name}";

  /// Returns the [message] padded and encrypted, chained from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 or 32 bytes, [StateError]
  /// if the [padding] adds no pad and the [message] is not a whole number of
  /// 16-byte blocks, and [StateError] after [AES.dispose].
  Uint8List encrypt(List<int> message, {required List<int> iv}) {
    _aes._check();
    return _encryptFrom(message, _chain(iv));
  }

  /// Returns the [cipherText] decrypted, chained from the [iv], without its
  /// pad.
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 or 32 bytes, [StateError]
  /// if the [cipherText] is not a whole number of 16-byte blocks, or its pad
  /// is wrong, and [StateError] after [AES.dispose].
  Uint8List decrypt(List<int> cipherText, {required List<int> iv}) {
    _aes._check();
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
  /// Throws [ArgumentError] if the [iv] is not 16 or 32 bytes, and
  /// [StateError] after [AES.dispose], and so does a stream that is still
  /// running when it is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({required List<int> iv}) {
    _aes._check();
    final chain = _chain(iv);
    return CipherConverter(
      (message) => _encryptFrom(message, chain),
      (output) => _AESIGEEncryptSink(_aes, padding, chain, output),
      once: 'IV',
    );
  }

  /// Returns a converter that does what [decrypt] does with the [iv]. In a
  /// stream, each input chunk gives the whole blocks it completes, except
  /// the last block, which comes without its pad when the stream ends.
  ///
  /// The converter can be used again: each message starts from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 or 32 bytes, and
  /// [StateError] after [AES.dispose], and so does a stream that is still
  /// running when it is called, at its next chunk.
  Converter<List<int>, List<int>> decryptor({required List<int> iv}) {
    _aes._decryption();
    final chain = _chain(iv);
    return CipherConverter(
      (cipherText) => _decryptFrom(cipherText, Uint32List.fromList(chain)),
      (output) => _AESIGEDecryptSink(
        _aes,
        padding,
        Uint32List.fromList(chain),
        output,
      ),
    );
  }

  /// Returns the [iv] of 16 or 32 bytes as eight little-endian words: the
  /// ciphertext block before the first, then the plaintext block, zero for
  /// an IV of 16 bytes.
  static Uint32List _chain(List<int> iv) {
    final n = iv.length;
    if (n != 16 && n != 32) {
      lengthError('iv', n, const {16, 32});
    }
    final chain = Uint32List(8);
    for (int i = 0; i < n; i += 4) {
      chain[i >>> 2] = readUint32(iv, i);
    }
    return chain;
  }

  Uint8List _encryptFrom(List<int> message, Uint32List chain) {
    final rk = _aes._encryption();
    final output = padMessage(message, padding, 16);
    _encrypt(rk, Uint32List.view(output.buffer), chain);
    return output;
  }

  Uint8List _decryptFrom(List<int> cipherText, Uint32List chain) {
    final rk = _aes._decryption();
    final n = cipherText.length;
    checkWebLength(n);
    if ((n & 15) != 0) {
      inputSizeError();
    }
    final output = toUint8List(cipherText);
    _decrypt(rk, Uint32List.view(output.buffer), chain);
    return padding.unpad(output, n, 16);
  }

  /// Encrypts the blocks of [words] in place with the round keys [rk],
  /// chained from the eight little-endian words of [chain]: the previous
  /// ciphertext block, then the previous plaintext block, as they end.
  static void _encrypt(Uint32List rk, Uint32List words, Uint32List chain) {
    // each block is encrypted in a list of its own, so that [words] is read
    // and written once per word
    final b = Uint32List(4);
    int c0 = chain[0];
    int c1 = chain[1];
    int c2 = chain[2];
    int c3 = chain[3];
    int p0 = chain[4];
    int p1 = chain[5];
    int p2 = chain[6];
    int p3 = chain[7];
    int x0, x1, x2, x3;
    for (int i = 0; i < words.length; i += 4) {
      x0 = words[i];
      x1 = words[i + 1];
      x2 = words[i + 2];
      x3 = words[i + 3];
      b[0] = x0 ^ c0;
      b[1] = x1 ^ c1;
      b[2] = x2 ^ c2;
      b[3] = x3 ^ c3;
      AESCore.$encryptAt(b, 0, rk);
      words[i] = c0 = b[0] ^ p0;
      words[i + 1] = c1 = b[1] ^ p1;
      words[i + 2] = c2 = b[2] ^ p2;
      words[i + 3] = c3 = b[3] ^ p3;
      p0 = x0;
      p1 = x1;
      p2 = x2;
      p3 = x3;
    }
    chain[0] = c0;
    chain[1] = c1;
    chain[2] = c2;
    chain[3] = c3;
    chain[4] = p0;
    chain[5] = p1;
    chain[6] = p2;
    chain[7] = p3;
  }

  /// Decrypts the blocks of [words] in place with the round keys [rk],
  /// chained from the eight little-endian words of [chain]: the previous
  /// ciphertext block, then the previous plaintext block, as they end.
  static void _decrypt(Uint32List rk, Uint32List words, Uint32List chain) {
    final b = Uint32List(4);
    int c0 = chain[0];
    int c1 = chain[1];
    int c2 = chain[2];
    int c3 = chain[3];
    int p0 = chain[4];
    int p1 = chain[5];
    int p2 = chain[6];
    int p3 = chain[7];
    int y0, y1, y2, y3;
    for (int i = 0; i < words.length; i += 4) {
      y0 = words[i];
      y1 = words[i + 1];
      y2 = words[i + 2];
      y3 = words[i + 3];
      b[0] = y0 ^ p0;
      b[1] = y1 ^ p1;
      b[2] = y2 ^ p2;
      b[3] = y3 ^ p3;
      AESCore.$decryptAt(b, 0, rk);
      words[i] = p0 = b[0] ^ c0;
      words[i + 1] = p1 = b[1] ^ c1;
      words[i + 2] = p2 = b[2] ^ c2;
      words[i + 3] = p3 = b[3] ^ c3;
      c0 = y0;
      c1 = y1;
      c2 = y2;
      c3 = y3;
    }
    chain[0] = c0;
    chain[1] = c1;
    chain[2] = c2;
    chain[3] = c3;
    chain[4] = p0;
    chain[5] = p1;
    chain[6] = p2;
    chain[7] = p3;
  }
}

/// One message through [AESIGE.encryptor] in chunks.
final class _AESIGEEncryptSink extends BlockEncryptSink {
  _AESIGEEncryptSink(
    this._aes,
    Padding padding,
    this._chain,
    Sink<List<int>> output,
  )   : _rk = _aes._encryption(),
        super(padding, 16, output);

  final AES _aes;
  final Uint32List _rk;
  final Uint32List _chain;

  @override
  void $check() => _aes._check();

  @override
  void $run(Uint32List words) => AESIGE._encrypt(_rk, words, _chain);
}

/// One message through [AESIGE.decryptor] in chunks.
final class _AESIGEDecryptSink extends BlockDecryptSink {
  _AESIGEDecryptSink(
    this._aes,
    Padding padding,
    this._chain,
    Sink<List<int>> output,
  )   : _rk = _aes._decryption(),
        super(padding, 16, output);

  final AES _aes;
  final Uint32List _rk;
  final Uint32List _chain;

  @override
  void $check() => _aes._check();

  @override
  void $run(Uint32List words) => AESIGE._decrypt(_rk, words, _chain);
}
