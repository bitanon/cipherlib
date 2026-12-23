import 'package:cipherlib/cipherlib.dart';

void main() {
  // 1. Make a key pair once: 3072 bits unless told otherwise. It takes a
  //    moment, and longer on the web
  final keys = RSA.keygen(bits: 2048);
  final publicKey = keys.publicKey;
  print('RSA, a modulus of ${publicKey.bits} bits');

  // 2. Publish the public key as PEM: a SubjectPublicKeyInfo, which
  //    OpenSSL and every other library read
  final publicPem = publicKey.toPem();
  print(publicPem.split('\n').first); // -----BEGIN PUBLIC KEY-----

  // 3. Keep the private key as PKCS #8, in a place only its owner reads
  final privatePem = keys.privateKey.toPem();
  print(privatePem.split('\n').first); // -----BEGIN PRIVATE KEY-----

  // 4. Read them back later. A key is checked once, when it is read: one
  //    whose numbers do not fit together is refused
  final restored = RSAPrivateKey.fromPem(privatePem);
  final same = restored.publicKey.toPem() == publicPem;
  print('  the stored key holds the same public key: $same'); // true

  // 5. The older PKCS #1 forms, for the tools that still write them
  final pkcs1 = RSAPublicKey.fromPem(publicKey.toPem(pkcs1: true));
  print('  read from an RSA PUBLIC KEY block: ${pkcs1.size} bytes');

  // 6. Zero the secrets of a private key that is no longer needed
  keys.privateKey.dispose();
  restored.dispose();
}
