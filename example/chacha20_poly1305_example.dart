import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final aead = ChaCha20Poly1305(randomBytes(32));
  final aad = toUtf8('content-type=application/json');
  final message = toUtf8('{"event":"payment.settled","id":42}');

  // seal picks a random 12-byte nonce and returns nonce, ciphertext and tag;
  // open checks the tag before it returns any byte.
  final box = aead.seal(message, aad: aad);
  final opened = aead.open(box, aad: aad);

  // When a protocol fixes the nonce, pass it to encrypt and decrypt.
  final nonce = randomBytes(12);
  final cipher = aead.encrypt(message, nonce: nonce, aad: aad);
  final plain = aead.decrypt(cipher, nonce: nonce, aad: aad);

  print('ChaCha20-Poly1305');
  print('sealed: ${toHex(box)}');
  print('opened: ${fromUtf8(opened)}');
  print('nonce : ${toHex(nonce)}');
  print('cipher: ${toHex(cipher)}');
  print('plain : ${fromUtf8(plain)}');
  aead.dispose();
}
