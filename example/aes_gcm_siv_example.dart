import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  // 1. Make an AES-256 key of 32 random bytes (16 bytes is AES-128)
  final aes = AES(randomBytes(32));

  // 2. AES-GCM-SIV: should a nonce ever repeat by mistake, it shows only
  //    whether two messages are the same, and nothing else
  final gcmSiv = aes.gcmSiv();
  final box = gcmSiv.sealString('Ship 3 units to dock 7');
  print(gcmSiv.openString(box)); // Ship 3 units to dock 7

  // 3. AES-GCM takes the same calls: use it where the other side requires
  //    it, and never let its nonce repeat
  final gcm = aes.gcm();
  print(gcm.openString(gcm.sealString('Ship 3 units to dock 7')));

  // 4. When done, zero the key and everything made from it
  aes.dispose();
}
