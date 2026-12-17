import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  // 1. Make a 32-byte key once, and keep it secret: whoever has it can
  //    read every message
  final key = randomBytes(32);
  final cipher = XChaCha20Poly1305(key);

  // 2. Encrypt: a new random nonce is picked and stored in the box, with
  //    the encrypted text and a tag that detects any change
  final box = cipher.sealString('Meet me at 6');

  // 3. Decrypt: the tag is checked first, and a changed box throws an
  //    AuthenticationException
  print(cipher.openString(box)); // Meet me at 6

  // 4. When done, zero the cipher's copy of the key
  cipher.dispose();
}
