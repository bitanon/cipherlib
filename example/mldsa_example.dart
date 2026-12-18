import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha512;
import 'package:cipherlib/random.dart';

void main() {
  const mldsa = MLDSA.dsa65();

  // 1. The signer keeps a 32-byte seed, from which the same key pair always
  //    follows, and publishes the public key
  final seed = randomBytes(mldsa.seedSize);
  final keys = mldsa.keygen(seed: seed);
  final pk = keys.publicKey;

  // 2. The signer signs a message within a context, which binds the
  //    signature to one use
  final message = toUtf8('Pay 100 to Bob');
  final context = toUtf8('payments');
  final signature = mldsa.sign(keys.privateKey, message, context: context);
  print('${mldsa.name}, a ${signature.length}-byte signature');

  // 3. Anyone with the public key checks that the message comes from the
  //    signer, unchanged, within the same context
  final ok = mldsa.verify(pk, message, signature, context: context);
  print('  the message verifies: $ok'); // true

  // 4. A changed message fails, as does another context
  final changed = toUtf8('Pay 900 to Bob');
  final forged = mldsa.verify(pk, changed, signature, context: context);
  print('  a changed message verifies: $forged'); // false
  final elsewhere = mldsa.verify(pk, message, signature);
  print('  without the context, it verifies: $elsewhere'); // false

  // 5. HashML-DSA signs the SHA-512 digest of a message instead, such as of
  //    a file hashed as it streams. FIPS 204 recommends a key pair for one
  //    form only, so this signer has its own
  const hashed = HashMLDSA.dsa65(sha512);
  final hashedKeys = hashed.keygen();
  final sink = sha512.createSink()
    ..add(toUtf8('Pay 100 '))
    ..add(toUtf8('to Bob'));
  final digest = sink.digest().bytes;
  final hashedSignature =
      hashed.signDigest(hashedKeys.privateKey, digest, context: context);
  print('${hashed.name}, signed in two chunks');
  final whole = hashed.verify(hashedKeys.publicKey, message, hashedSignature,
      context: context);
  print('  the whole message verifies: $whole'); // true
  final asPure = mldsa.verify(hashedKeys.publicKey, message, hashedSignature,
      context: context);
  print('  as ${mldsa.name}, it verifies: $asPure'); // false
}
