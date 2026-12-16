import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'cipher_api.dart';
import 'harness.dart';

/// The Poly1305 AEADs through the `AEAD` interface: ChaCha20Poly1305 in
/// both forms and XChaCha20Poly1305 with their single-tag streams, and
/// XSalsa20Poly1305.
Future<void> aeadsApi() async {
  section('AEAD');
  final key = bytes(32);

  // The message starts at block 1 of the raw cipher, after the block that
  // makes the Poly1305 one-time key.
  final chachas = <String, (AEAD, Uint8List Function(List<int>, List<int>))>{
    'ChaCha20Poly1305': (
      ChaCha20Poly1305(key),
      (m, n) => ChaCha20(key).encrypt(m, nonce: n, counter: 1),
    ),
    'ChaCha20Poly1305.original': (
      ChaCha20Poly1305.original(key),
      (m, n) => ChaCha20(key).encrypt(m, nonce: n, counter: 1),
    ),
    'XChaCha20Poly1305': (
      XChaCha20Poly1305(key),
      (m, n) => XChaCha20(key).encrypt(m, nonce: n, counter: 1),
    ),
  };
  for (final e in chachas.entries) {
    final label = e.key;
    final (aead, raw) = e.value;
    final nonce = bytes(aead.nonceSize, 9);
    final sealed = aeadInterfaceApi(label, aead, data,
        aad: aad, seals: aead.nonceSize != 8);
    check('$label ciphertext == the raw cipher from block 1',
        sealed?.sublist(0, data.length), raw(data, nonce));
    final encryptor = aead is XChaCha20Poly1305
        ? aead.encryptor
        : (aead as ChaCha20Poly1305).encryptor;
    final unverifiedDecryptor = aead is XChaCha20Poly1305
        ? aead.unverifiedDecryptor
        : (aead as ChaCha20Poly1305).unverifiedDecryptor;
    await singleTagApi(
      label,
      aead,
      data,
      nonce: nonce,
      aad: aad,
      encryptor: () => encryptor(nonce: nonce, aad: aad),
      unverifiedDecryptor: () => unverifiedDecryptor(nonce: nonce, aad: aad),
    );
    await chunkedApi(label, aead, large,
        aad: aad, streams: aead.nonceSize != 8);
  }
  checkThrows<ArgumentError>(
      'ChaCha20Poly1305: 16-byte key', () => ChaCha20Poly1305(bytes(16)));
  final disposed = ChaCha20Poly1305(key)..dispose();
  checkThrows<StateError>('ChaCha20Poly1305.dispose',
      () => disposed.encrypt(data, nonce: bytes(12)));
  final xdisposed = XChaCha20Poly1305(key)..dispose();
  checkThrows<StateError>(
      'XChaCha20Poly1305.dispose', () => xdisposed.seal(data));

  // XSalsa20-Poly1305 is NaCl's secretbox: the tag comes first, and the
  // message keystream starts at byte 32 of block 0, after the one-time key.
  final box = XSalsa20Poly1305(key);
  final sealed24 = aeadInterfaceApi('XSalsa20Poly1305', box, data);
  final keystream =
      XSalsa20(key).encrypt(Uint8List(32 + data.length), nonce: bytes(24, 9));
  check(
    'XSalsa20Poly1305 ciphertext == keystream[32..] XOR message',
    sealed24?.sublist(16),
    Uint8List.fromList(
        List<int>.generate(data.length, (i) => data[i] ^ keystream[32 + i])),
  );
  await chunkedApi('XSalsa20Poly1305', box, large);
  checkThrows<ArgumentError>(
      'XSalsa20Poly1305 refuses aad', () => box.seal(data, aad: aad));
  checkThrows<ArgumentError>(
      'XSalsa20Poly1305.sealer refuses aad', () => box.sealer(aad: aad));
  run('AuthenticationException.message',
      () => const AuthenticationException().message);
  box.dispose();
  checkThrows<StateError>('XSalsa20Poly1305.dispose', () => box.seal(data));
}
