import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  const mldsa = MLDSA.dsa65();

  // 1. The signer keeps a 32-byte seed, from which the same key pair always
  //    follows, and publishes the public key
  final seed = randomBytes(mldsa.seedSize);
  final keys = mldsa.keygen(seed: seed);
  final pk = keys.publicKey;

  // 2. The signer signs a message within a context, which binds the
  //    signature to one use: 3309 bytes
  final message = toUtf8('Pay 100 to Bob');
  final context = toUtf8('payments');
  final signature = mldsa.sign(keys.privateKey, message, context: context);

  // 3. Anyone with the public key checks that the message comes from the
  //    signer, unchanged, within the same context
  print(mldsa.verify(pk, message, signature, context: context)); // true

  // 4. A changed message fails, as does another context
  final changed = toUtf8('Pay 900 to Bob');
  print(mldsa.verify(pk, changed, signature, context: context)); // false
  print(mldsa.verify(pk, message, signature)); // false
}
