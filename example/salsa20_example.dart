import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  // XSalsa20-Poly1305 (NaCl's secretbox): seal picks a random 24-byte nonce
  // and puts it in front of the tag and the ciphertext; open checks the tag
  // before it returns any byte.
  final box = XSalsa20Poly1305(randomBytes(32));
  final sealed = box.sealString('Salsa20 message');
  print('XSalsa20/Poly1305');
  print('sealed: ${toHex(sealed)}');
  print('opened: ${box.openString(sealed)}');
  box.dispose();

  // Raw Salsa20 has no tag. Its 8-byte nonce must never repeat under one key.
  final salsa = Salsa20(randomBytes(32));
  final nonce = randomBytes(8);
  final plain = toUtf8('Salsa20 message');
  final cipher = salsa.encrypt(plain, nonce: nonce);
  final opened = salsa.decrypt(cipher, nonce: nonce);
  print('Salsa20');
  print('nonce : ${toHex(nonce)}');
  print('cipher: ${toHex(cipher)}');
  print('plain : ${fromUtf8(opened)}');
  salsa.dispose();
}
