import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32); // AES-256
  final aad = toUtf8('order-id=INV-1001');
  final plain = toUtf8('Ship 3 units to dock-7');

  final aes = AES(key);
  final gcm = aes.gcm();
  // a new random 12-byte nonce, then the ciphertext and the 16-byte tag
  final sealed = gcm.seal(plain, aad: aad);
  // checks the tag before it returns any byte
  final opened = gcm.open(sealed, aad: aad);

  print('AES-256-GCM');
  print('key   : ${toHex(key)}');
  print('nonce : ${toHex(sealed.sublist(0, gcm.nonceSize))}');
  print('aad   : ${fromUtf8(aad)}');
  print('sealed: ${toHex(sealed)}');
  print('plain : ${fromUtf8(opened)}');
  aes.dispose();
}
