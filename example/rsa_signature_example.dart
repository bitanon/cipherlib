import 'dart:convert';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show sha256;

void main() {
  // 1. The signer makes a key pair once, and publishes the public key
  final keys = RSA.keygen(bits: 2048);
  final publicPem = keys.publicKey.toPem();

  // 2. Sign with RSASSA-PSS, the scheme for anything new: PS256 in JOSE.
  //    Each signature takes a new random salt
  const pss = RSAPSS(sha256);
  final message = utf8.encode('transfer 100 to account 42');
  final signature = pss.sign(keys.privateKey, message);
  print('${pss.name}: a signature of ${signature.length} bytes');

  // 3. Anyone with the public key checks it
  final publicKey = RSAPublicKey.fromPem(publicPem);
  print('  verifies: ${pss.verify(publicKey, message, signature)}'); // true

  // 4. A changed message does not verify
  final forged = utf8.encode('transfer 900 to account 42');
  print('  a changed message: ${pss.verify(publicKey, forged, signature)}');

  // 5. RSASSA-PKCS1-v1_5, for what still asks for it: RS256 in JOSE, and
  //    most certificates. One message always gives the same signature
  const pkcs1 = RSAPKCS1(sha256);
  final older = pkcs1.sign(keys.privateKey, message);
  print('${pkcs1.name}:');
  print('  verifies: ${pkcs1.verify(publicKey, message, older)}'); // true
  // a signature of one scheme is not one of the other
  print('  as RSASSA-PSS: ${pss.verify(publicKey, message, older)}'); // false

  // 6. A large file is hashed as it streams, and its digest signed
  final sink = sha256.createSink();
  sink.add(utf8.encode('transfer 100 '));
  sink.add(utf8.encode('to account 42'));
  final digest = sink.digest().bytes;
  final streamed = pss.signDigest(keys.privateKey, digest);
  print('  from a digest: ${pss.verify(publicKey, message, streamed)}'); // true

  // 7. Zero the secrets of the private key when it is no longer needed
  keys.privateKey.dispose();
}
