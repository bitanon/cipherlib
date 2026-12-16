import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(16); // AES-128
  final nonce = randomBytes(12); // fresh per message; never reuse (key, nonce)
  final aad = toUtf8('env=prod');
  final plain = toUtf8('AES-128-GCM payload');

  final aes = AES(key);
  final gcm = aes.gcm();
  // a nonce the protocol sends apart: the ciphertext, then the tag
  final sealed = gcm.encrypt(plain, nonce: nonce, aad: aad);
  final opened = gcm.decrypt(sealed, nonce: nonce, aad: aad);

  print('AES-128-GCM');
  print('key   : ${toHex(key)}');
  print('nonce : ${toHex(nonce)}');
  print('aad   : ${fromUtf8(aad)}');
  print('cipher: ${toHex(sealed)}');
  print('plain : ${fromUtf8(opened)}');
  aes.dispose();
}
