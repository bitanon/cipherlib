import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'harness.dart';

/// ML-KEM at every level, through the `KEMBase` interface: sizes, key
/// generation (random and from a seed), encapsulation and decapsulation,
/// and implicit rejection of a tampered cipher text.
void kemApi() {
  section('ML-KEM');
  final kems = <KEMBase>[MLKEM.kem512(), MLKEM.kem768(), MLKEM.kem1024()];
  for (final kem in kems) {
    final name = kem.name;
    final keys = run('$name.keygen', () => kem.keygen());
    if (keys == null) continue;
    check('$name.encapsulationKeySize', keys.encapsulationKey.length,
        kem.encapsulationKeySize);
    check('$name.decapsulationKeySize', keys.decapsulationKey.length,
        kem.decapsulationKeySize);

    final secret = run('$name.encaps', () => kem.encaps(keys.encapsulationKey));
    if (secret == null) continue;
    check('$name.cipherTextSize', secret.cipherText.length, kem.cipherTextSize);
    check('$name.sharedSecretSize', secret.sharedSecret.length,
        kem.sharedSecretSize);
    check(
      '$name.decaps',
      kem.decaps(keys.decapsulationKey, secret.cipherText).bytes,
      secret.sharedSecret.bytes,
    );
    final bad = Uint8List.fromList(secret.cipherText)..[0] ^= 1;
    check(
      '$name.decaps (tampered) rejects',
      kem.decaps(keys.decapsulationKey, bad).isEqual(secret.sharedSecret),
      false,
    );

    // A seed of seedSize bytes fully determines the key pair.
    final seed = bytes(kem.seedSize);
    check(
      '$name.keygen(seed:) is deterministic',
      kem.keygen(seed: seed).encapsulationKey,
      kem.keygen(seed: seed).encapsulationKey,
    );
    checkThrows<ArgumentError>(
        '$name.keygen(short seed)', () => kem.keygen(seed: bytes(10)));
  }

  // The parameters and the deterministic internals of MLKEM.
  final kem = MLKEM.kem768();
  check('MLKEM.kem768 k', kem.k, 3);
  run('MLKEM.kem768 eta1/du/dv', () => [kem.eta1, kem.du, kem.dv]);
  final d = bytes(32, 1);
  final z = bytes(32, 2);
  final keys = kem.$keygen(d, z);
  check(r'MLKEM.$keygen == keygen(seed: d || z)', keys.decapsulationKey,
      kem.keygen(seed: [...d, ...z]).decapsulationKey);
  final m = bytes(32, 3);
  final a = kem.$encaps(keys.encapsulationKey, m);
  final b = kem.$encaps(keys.encapsulationKey, m);
  check(r'MLKEM.$encaps is deterministic', a.cipherText, b.cipherText);
  check(
      r'MLKEM.$encaps decaps',
      kem.decaps(keys.decapsulationKey, a.cipherText).bytes,
      a.sharedSecret.bytes);
}
