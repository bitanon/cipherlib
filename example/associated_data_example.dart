import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final cipher = XChaCha20Poly1305(randomBytes(32));

  // 1. Encrypt any bytes, bound to the record they belong to: the record
  //    id is not encrypted, but the box opens only with the same id
  final photo = randomBytes(1000);
  final box = cipher.seal(photo, aad: toUtf8('user:1001'));

  // 2. Store the box as text, such as in a database column or JSON
  final stored = toBase64(box);

  // 3. The same id opens it
  final opened = cipher.open(fromBase64(stored), aad: toUtf8('user:1001'));
  print('opened ${opened.length} bytes');

  // 4. A box copied into another user's record does not open
  try {
    cipher.open(fromBase64(stored), aad: toUtf8('user:1002'));
  } on AuthenticationException {
    print('another record: refused');
  }
  cipher.dispose();
}
