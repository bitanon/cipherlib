import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

Future<void> main() async {
  final aes = AES(randomBytes(32));
  final aad = toUtf8('order-id=INV-1001');
  final plain = toUtf8('Ship 3 units to dock-7');

  final ocb = aes.ocb();
  // a new random 15-byte nonce, then the ciphertext and the 16-byte tag
  final sealed = ocb.seal(plain, aad: aad);
  // returns the message only if the tag matches
  final opened = ocb.open(sealed, aad: aad);
  print('${ocb.name}, ${ocb.nonceSize}-byte nonce, ${ocb.tagSize}-byte tag');
  print('sealed: ${toHex(sealed)}');
  print('opened: ${fromUtf8(opened)}');

  // A protocol that fixes the sizes: an 8-byte message number as the
  // nonce, never used twice under the key, and an 8-byte tag
  final short = aes.ocb(nonceSize: 8, tagSize: 8);
  final number = Nonce64.int64(41).bytes;
  final box = short.encrypt(plain, nonce: number, aad: aad);
  print('8-byte tag: ${box.length - plain.length} bytes added');
  print('opened: ${fromUtf8(short.decrypt(box, nonce: number, aad: aad))}');

  // Data too large for memory: sealer and opener check each 64 KiB chunk
  // on its own, and give it out only once its tag matches
  final parts = await Stream<List<int>>.fromIterable([plain, plain])
      .transform(ocb.sealer(aad: aad))
      .toList();
  final back = await Stream<List<int>>.fromIterable(parts)
      .transform(ocb.opener(aad: aad))
      .toList();
  print('streamed, then opened: ${fromUtf8([for (final b in back) ...b])}');

  // zero the round keys and the subkeys that OCB shares with CMAC
  aes.dispose();
}
