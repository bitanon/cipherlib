import 'dart:convert';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';

void main() {
  // A suite is a curve and a way to hash the input to it. This one takes
  // the same steps for every input, so the input may be a secret.
  const vrf = ECVRF.edwards25519Ell2();
  print(vrf.name);

  // 1. Alice makes a key pair and publishes the public key. It is an
  //    Ed25519 key pair.
  final alice = vrf.keygen();
  print('Alice publishes a public key of ${alice.publicKey.length} bytes');

  // 2. A round of a lottery has a public input. Alice proves her output
  //    for it: only her private key can make the proof.
  final input = utf8.encode('lottery round 42');
  final proof = vrf.prove(alice.privateKey, input);
  final output = vrf.proofToHash(proof);
  print('Alice proves the round with ${proof.length} bytes');
  print('  her output: ${toHex(output).substring(0, 32)}...');
  print('  her ticket: ${output[0] % 100}');

  // 3. Anyone checks the proof with her public key, and gets the same
  //    output from it
  final checked = vrf.verify(alice.publicKey, input, proof);
  print('Bob verifies it: ${checked != null}'); // true
  print('  the same output: ${toHex(checked!) == toHex(output)}'); // true

  // 4. Alice has one output for an input: proving again gives the same
  //    proof, so she cannot draw until she likes her ticket
  final again = vrf.prove(alice.privateKey, input);
  print('Proving again, the same proof: ${toHex(again) == toHex(proof)}');

  // 5. The proof is none of another input, and none of another key
  final other = utf8.encode('lottery round 43');
  print('For another round: ${vrf.verify(alice.publicKey, other, proof)}');
  final carol = vrf.keygen();
  print('For Carol\'s key: ${vrf.verify(carol.publicKey, input, proof)}');

  // 6. A changed proof proves nothing
  final changed = [...proof]..[40] ^= 1;
  print('A changed proof: ${vrf.verify(alice.publicKey, input, changed)}');

  // 7. Until Alice shows a proof, nobody else can tell her output from
  //    random bytes, or compute it: Carol's output for the round is another
  final hers = vrf.proofToHash(vrf.prove(carol.privateKey, input));
  print('Carol\'s output: ${toHex(hers).substring(0, 32)}...');

  // 8. The other suites: P-256 with the keys of ECDSA, and the two that
  //    hash the input by try-and-increment, for a public input
  for (final suite in const [
    ECVRF.p256Sswu(),
    ECVRF.p256Tai(),
    ECVRF.edwards25519Tai(),
  ]) {
    final keys = suite.keygen();
    final pi = suite.prove(keys.privateKey, input);
    final beta = suite.verify(keys.publicKey, input, pi)!;
    print('${suite.name}: a proof of ${pi.length} bytes, '
        'an output of ${beta.length}');
  }
}
