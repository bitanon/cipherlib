import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  final aes = AES(randomBytes(32));

  // A card number keeps its first 6 and last 4 digits in the clear; the 6
  // in between encrypt into 6 other digits, under the clear ones as the
  // tweak, so the result still fits a card number field
  final ff1 = aes.ff1();
  const card = '4111111111111111';
  final tweak = toUtf8(card.substring(0, 6) + card.substring(12));
  final middle = ff1.encryptString(card.substring(6, 12), tweak: tweak);
  final token = card.substring(0, 6) + middle + card.substring(12);
  print('${ff1.name}: $token');

  // The same key and tweak give the digits back
  final back = ff1.decryptString(middle, tweak: tweak);
  print('decrypted: ${card.substring(0, 6)}$back${card.substring(12)}');

  // Any alphabet: a code of 8 characters of base 36
  final codes = aes.ff1(alphabet: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ');
  print('code: ${codes.encryptString('ORDER042')}');

  // Too few possible values are refused: 5 digits are 100000 values, below
  // the million that SP 800-38G Rev. 1 requires
  try {
    ff1.encryptString('12345');
  } on ArgumentError catch (e) {
    print('refused: ${e.message}');
  }

  aes.dispose();
}
