import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  const xwing = XWing();

  // Alice keeps a 32-byte seed, her whole decapsulation key, and publishes
  // the encapsulation key made from it
  final seed = randomBytes(xwing.seedSize);
  final alice = xwing.keygen(seed: seed);

  // Bob encapsulates a shared secret with Alice's encapsulation key, and
  // sends her the cipher text
  final bob = xwing.encaps(alice.encapsulationKey);

  // Alice recovers the same secret from the cipher text with her seed
  final shared = xwing.decaps(seed, bob.cipherText);

  // Compare with isEqual; never print or log a secret
  print(xwing.name);
  print('match : ${shared.isEqual(bob.sharedSecret)}');

  // The secret is a 32-byte key: here, for AES-256-GCM
  final box = AES(bob.sharedSecret.bytes).gcm().sealString('hello Alice');
  print('opened: ${AES(shared.bytes).gcm().openString(box)}');
}
