import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  // Raw ChaCha20 has no tag. Its nonce must never repeat under one key.
  final key = randomBytes(32);
  final nonce = randomBytes(12);
  final plain = toUtf8('ChaCha20 stream cipher payload');

  final chacha = ChaCha20(key);
  final cipher = chacha.encrypt(plain, nonce: nonce);
  final opened = chacha.decrypt(cipher, nonce: nonce);

  print('ChaCha20');
  print('key   : ${toHex(key)}');
  print('nonce : ${toHex(nonce)}');
  print('cipher: ${toHex(cipher)}');
  print('plain : ${fromUtf8(opened)}');
  chacha.dispose();
}
