import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  const kem = MLKEM1024P384();

  // 1. Alice keeps a 32-byte seed, her whole secret key, and publishes the
  //    encapsulation key made from it
  final seed = randomBytes(kem.seedSize);
  final alice = kem.keygen(seed: seed);

  // 2. Bob makes a shared secret and a cipher text from Alice's
  //    encapsulation key, and sends her the cipher text
  final bob = kem.encaps(alice.encapsulationKey);

  // 3. Alice gets the same secret from the cipher text, with her seed
  final atAlice = kem.decaps(seed, bob.cipherText);

  // 4. The secret is a 32-byte key, ready for a cipher
  final box = AES(bob.sharedSecret.bytes).gcm().sealString('hi Alice');
  print(AES(atAlice.bytes).gcm().openString(box)); // hi Alice
}
