import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(32);
  final aad = toUtf8('order-id=INV-1001');
  final plain = toUtf8('Ship 3 units to dock-7');

  final aead = XChaCha20Poly1305(key);
  // a new random 24-byte nonce, then the ciphertext and the 16-byte tag
  final sealed = aead.seal(plain, aad: aad);
  // checks the tag before it returns any byte
  final opened = aead.open(sealed, aad: aad);

  print('XChaCha20-Poly1305');
  print('key   : ${toHex(key)}');
  print('nonce : ${toHex(sealed.sublist(0, aead.nonceSize))}');
  print('aad   : ${fromUtf8(aad)}');
  print('sealed: ${toHex(sealed)}');
  print('plain : ${fromUtf8(opened)}');
  aead.dispose();
}
