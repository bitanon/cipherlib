import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32);
  final iv = randomBytes(16); // a new IV for every message
  final plain = 'Confidential invoice payload';

  // PKCS7 is the default padding for block modes like CBC.
  final cbc = AES(key).cbc();
  final cipher = cbc.encryptString(plain, iv: iv);
  final opened = cbc.decryptString(cipher, iv: iv);

  print('AES-256-CBC + PKCS7');
  print('key   : ${toHex(key)}');
  print('iv    : ${toHex(iv)}');
  print('cipher: ${toHex(cipher)}');
  print('plain : $opened');
}
