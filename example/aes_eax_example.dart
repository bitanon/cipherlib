import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

Future<void> main() async {
  final aes = AES(randomBytes(32));
  final aad = toUtf8('order-id=INV-1001');
  final plain = toUtf8('Ship 3 units to dock-7');

  final eax = aes.eax();
  // a new random 16-byte nonce, then the ciphertext and the 16-byte tag
  final sealed = eax.seal(plain, aad: aad);
  // checks the tag before it returns any byte
  final opened = eax.open(sealed, aad: aad);
  print('${eax.name}, ${eax.nonceSize}-byte nonce, ${eax.tagSize}-byte tag');
  print('sealed: ${toHex(sealed)}');
  print('opened: ${fromUtf8(opened)}');

  // A protocol that fixes the sizes: an 8-byte message number as the
  // nonce, never used twice under the key, and an 8-byte tag
  final short = aes.eax(nonceSize: 8, tagSize: 8);
  final number = Nonce64.int64(41).bytes;
  final box = short.encrypt(plain, nonce: number, aad: aad);
  print('8-byte tag: ${box.length - plain.length} bytes added');
  print('opened: ${fromUtf8(short.decrypt(box, nonce: number, aad: aad))}');

  // The tag covers the ciphertext, so a stream gives out each chunk as it
  // comes, and the tag at the end
  final nonce = randomBytes(16);
  final chunks = await Stream<List<int>>.fromIterable(
          [plain.sublist(0, 9), plain.sublist(9)])
      .transform(eax.encryptor(nonce: nonce, aad: aad))
      .toList();
  final streamed = [for (final chunk in chunks) ...chunk];
  final back = eax.decrypt(streamed, nonce: nonce, aad: aad);
  print('streamed, then opened: ${fromUtf8(back)}');

  // zero the round keys, the subkeys and the blocks of EAX
  aes.dispose();
}
