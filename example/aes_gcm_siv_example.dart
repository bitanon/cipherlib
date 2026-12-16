import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32); // AES-256; GCM-SIV takes 16 or 32 bytes
  final aad = toUtf8('order-id=INV-1001');
  final plain = toUtf8('Ship 3 units to dock-7');

  final aes = AES(key);
  final siv = aes.gcmSiv();
  // a new random 12-byte nonce, then the ciphertext and the 16-byte tag
  final sealed = siv.seal(plain, aad: aad);
  // checks the tag before it returns any byte
  final opened = siv.open(sealed, aad: aad);

  print('AES-256-GCM-SIV');
  print('key   : ${toHex(key)}');
  print('nonce : ${toHex(sealed.sublist(0, siv.nonceSize))}');
  print('aad   : ${fromUtf8(aad)}');
  print('sealed: ${toHex(sealed)}');
  print('plain : ${fromUtf8(opened)}');

  // A repeated nonce reveals only whether two messages are the same.
  final nonce = randomBytes(12);
  final a = siv.encrypt(toUtf8('Ship 3 units'), nonce: nonce);
  final b = siv.encrypt(toUtf8('Ship 4 units'), nonce: nonce);
  final c = siv.encrypt(toUtf8('Ship 3 units'), nonce: nonce);
  print('same nonce, different message: ${toHex(a) == toHex(b)}');
  print('same nonce, same message     : ${toHex(a) == toHex(c)}');
  aes.dispose();
}
