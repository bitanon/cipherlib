import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show Argon2Security, argon2id;
import 'package:cipherlib/random.dart';

void main() {
  const password = 'correct horse battery staple';

  // 1. Make a new random salt for each password. It is not secret: store
  //    it beside the box
  final salt = randomBytes(16);

  // 2. Argon2id turns the password into a 32-byte key. It is slow and
  //    needs memory on purpose, so that guessing passwords is slow too
  final key = argon2id(toUtf8(password), salt,
      hashLength: 32, security: Argon2Security.owasp);

  // 3. Encrypt with the key
  final box = XChaCha20Poly1305(key.bytes).sealString('my diary');

  // 4. Later, the same password and salt give the same key again
  final again = argon2id(toUtf8(password), salt,
      hashLength: 32, security: Argon2Security.owasp);
  print(XChaCha20Poly1305(again.bytes).openString(box)); // my diary
}
