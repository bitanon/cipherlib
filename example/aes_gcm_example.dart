import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final aad = toUtf8('order-id=INV-1001');
  final plain = toUtf8('Ship 3 units to dock-7');
  print('aad  : ${fromUtf8(aad)}');
  print('plain: ${fromUtf8(plain)}');

  // 1. AES-256-GCM, a 32-byte key. seal draws a random 12-byte nonce and
  //    puts it in front: the nonce, the cipher text, then the 16-byte tag
  final aes = AES(randomBytes(32));
  final gcm = aes.gcm();
  final sealed = gcm.seal(plain, aad: aad);
  // open checks the tag before it returns any byte
  final opened = gcm.open(sealed, aad: aad);
  print('AES-256-GCM, the nonce in front');
  print('  nonce : ${toHex(sealed.sublist(0, gcm.nonceSize))}');
  print('  sealed: ${toHex(sealed)}');
  print('  opened: ${fromUtf8(opened)}');

  // 2. AES-128-GCM, a 16-byte key, where the protocol sends the nonce
  //    apart: a fresh one per message, never repeated under a key. encrypt
  //    gives the cipher text, then the tag
  final aes128 = AES(randomBytes(16));
  final gcm128 = aes128.gcm();
  final nonce = randomBytes(12);
  final cipher = gcm128.encrypt(plain, nonce: nonce, aad: aad);
  final decrypted = gcm128.decrypt(cipher, nonce: nonce, aad: aad);
  print('AES-128-GCM, the nonce apart');
  print('  nonce : ${toHex(nonce)}');
  print('  cipher: ${toHex(cipher)}');
  print('  opened: ${fromUtf8(decrypted)}');

  aes.dispose();
  aes128.dispose();
}
