import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  // The "f" sets sign fast; the "s" sets make signatures about half the
  // size and take ten to twenty times longer to sign
  const slhdsa = SLHDSA.sha2_128f();

  // 1. The signer keeps a 48-byte seed, from which the same key pair always
  //    follows, and publishes the 32-byte public key
  final seed = randomBytes(slhdsa.seedSize);
  final keys = slhdsa.keygen(seed: seed);
  final pk = keys.publicKey;

  // 2. The signer signs a message within a context, which binds the
  //    signature to one use
  final message = toUtf8('Firmware 2.4.1');
  final context = toUtf8('releases');
  final signature = slhdsa.sign(keys.privateKey, message, context: context);
  print('${slhdsa.name}, a ${signature.length}-byte signature');

  // 3. Anyone with the public key checks that the message comes from the
  //    signer, unchanged, within the same context
  final ok = slhdsa.verify(pk, message, signature, context: context);
  print('  the message verifies: $ok'); // true

  // 4. A changed message fails, as does another context
  final changed = toUtf8('Firmware 2.4.2');
  final forged = slhdsa.verify(pk, changed, signature, context: context);
  print('  a changed message verifies: $forged'); // false
  final elsewhere = slhdsa.verify(pk, message, signature);
  print('  without the context, it verifies: $elsewhere'); // false

  // 5. The same key pair in the small set would not verify it: both sides
  //    use one set
  const small = SLHDSA.sha2_128s();
  print('${small.name} has ${small.signatureSize}-byte signatures');
  final other = small.verify(pk, message, signature, context: context);
  print('  the signature verifies there: $other'); // false
}
