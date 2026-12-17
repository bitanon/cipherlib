import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  const xwing = XWing();

  // 1. Alice keeps a 32-byte seed, her whole secret key, and publishes the
  //    encapsulation key made from it
  final seed = randomBytes(xwing.seedSize);
  final alice = xwing.keygen(seed: seed);

  // 2. Bob makes a shared secret and a cipher text from Alice's
  //    encapsulation key, and sends her the cipher text
  final bob = xwing.encaps(alice.encapsulationKey);

  // 3. Alice gets the same secret from the cipher text, with her seed
  final atAlice = xwing.decaps(seed, bob.cipherText);

  // 4. The secret is a 32-byte key, ready for a cipher
  final box = XChaCha20Poly1305(bob.sharedSecret.bytes).sealString('hi Alice');
  print(XChaCha20Poly1305(atAlice.bytes).openString(box)); // hi Alice
}
