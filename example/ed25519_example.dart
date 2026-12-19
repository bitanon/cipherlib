import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha512;

void main() {
  const ed25519 = Ed25519();

  // 1. The signer makes a key pair once, keeps the 32-byte private key
  //    secret, and publishes the 32-byte public key
  final keys = ed25519.keygen();
  final pk = keys.publicKey;

  // 2. The signer signs a message: 64 bytes, the same each time for the
  //    same key and message
  final message = toUtf8('Pay 100 to Bob');
  final signature = ed25519.sign(keys.privateKey, message);
  print('${ed25519.name}, a ${signature.length}-byte signature');

  // 3. Anyone with the public key checks that the message comes from the
  //    signer, unchanged
  final ok = ed25519.verify(pk, message, signature);
  print('  the message verifies: $ok'); // true

  // 4. A changed message fails, as does a changed signature
  final changed = toUtf8('Pay 900 to Bob');
  final forged = ed25519.verify(pk, changed, signature);
  print('  a changed message verifies: $forged'); // false
  final flipped = Uint8List.fromList(signature)..[0] ^= 1;
  final broken = ed25519.verify(pk, message, flipped);
  print('  a changed signature verifies: $broken'); // false

  // 5. A context binds a signature to one use: this is Ed25519ctx
  final context = toUtf8('payments');
  final bound = ed25519.sign(keys.privateKey, message, context: context);
  final within = ed25519.verify(pk, message, bound, context: context);
  print('  with its context, it verifies: $within'); // true
  final without = ed25519.verify(pk, message, bound);
  print('  without the context, it verifies: $without'); // false

  // 6. Ed25519ph signs the SHA-512 digest of a message instead, such as of
  //    a file hashed as it streams
  const ph = Ed25519ph();
  final sink = sha512.createSink()
    ..add(toUtf8('Pay 100 '))
    ..add(toUtf8('to Bob'));
  final hashed = ph.signDigest(keys.privateKey, sink.digest().bytes);
  print('${ph.name}, signed in two chunks');
  final whole = ph.verify(pk, message, hashed);
  print('  the whole message verifies: $whole'); // true
  final asPure = ed25519.verify(pk, message, hashed);
  print('  as ${ed25519.name}, it verifies: $asPure'); // false
}
