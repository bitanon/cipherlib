import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  // 64 bytes: an AES-256 key for the tag (S2V), then one for the counter
  // mode; AES-SIV also takes 32 or 48 bytes
  final key = randomBytes(64);
  final aad = toUtf8('order-id=INV-1001');
  final plain = toUtf8('Ship 3 units to dock-7');

  final siv = AES.siv(key);
  // a new random 16-byte nonce, then the 16-byte tag and the ciphertext
  final sealed = siv.seal(plain, aad: aad);
  // checks the tag before it returns any byte
  final opened = siv.open(sealed, aad: aad);
  print('${siv.name}, ${siv.nonceSize}-byte nonce');
  print('sealed: ${toHex(sealed)}');
  print('opened: ${fromUtf8(opened)}');

  // With no nonce, the same message and additional data always give the
  // same output: a value can be looked up by its ciphertext, and only
  // equal values show as equal
  final lookup = AES.siv(key, nonceSize: 0);
  final column = toUtf8('users.email');
  final a = lookup.encrypt(toUtf8('ada@example.com'), nonce: [], aad: column);
  final b = lookup.encrypt(toUtf8('alan@example.com'), nonce: [], aad: column);
  final c = lookup.encrypt(toUtf8('ada@example.com'), nonce: [], aad: column);
  print('no nonce, different value: ${toHex(a) == toHex(b)}');
  print('no nonce, same value     : ${toHex(a) == toHex(c)}');
  print('opened: ${fromUtf8(lookup.decrypt(a, nonce: [], aad: column))}');

  siv.dispose();
  lookup.dispose();
}
