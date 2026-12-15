import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final key = randomBytes(16);
  final plain = toUtf8('quick reversible masking');

  final cipher = XOR(key);
  final masked = cipher.encrypt(plain);
  final unmasked = cipher.decrypt(masked);
  cipher.dispose();

  print('XOR');
  print('key    : ${toHex(key)}');
  print('masked : ${toHex(masked)}');
  print('unmasked: ${fromUtf8(unmasked)}');
}
