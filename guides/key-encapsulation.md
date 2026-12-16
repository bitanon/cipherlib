# Key encapsulation

A key encapsulation mechanism (KEM) lets two parties agree on a shared
secret over an open channel. One side publishes an encapsulation key. The
other makes a random secret, encapsulates it under that key and sends back
the ciphertext, which only the holder of the decapsulation key can open.
This guide covers ML-KEM, the KEM of NIST's FIPS 203, built to stay safe
against an attacker with a quantum computer: its three parameter sets, the
exchange, the checks it makes, and turning the secret into an AEAD key.

## The parameter sets

| Made by           | `name`        | FIPS 203 category | Encapsulation key | Decapsulation key | Ciphertext |
| ----------------- | ------------- | ----------------- | ----------------- | ----------------- | ---------- |
| `MLKEM.kem512()`  | `ML-KEM-512`  | 1                 | 800 bytes         | 1632 bytes        | 768 bytes  |
| `MLKEM.kem768()`  | `ML-KEM-768`  | 3                 | 1184 bytes        | 2400 bytes        | 1088 bytes |
| `MLKEM.kem1024()` | `ML-KEM-1024` | 5                 | 1568 bytes        | 3168 bytes        | 1568 bytes |

Every set gives a 32-byte shared secret, and its `keygen` takes a 64-byte
seed. The getters `encapsulationKeySize`, `decapsulationKeySize`,
`cipherTextSize`, `sharedSecretSize` and `seedSize` give these numbers. A
higher category costs larger keys and ciphertexts.

## The exchange

```dart
final kem = MLKEM.kem768();

// Alice makes a key pair and sends the encapsulation key to Bob
final alice = kem.keygen();

// Bob makes a shared secret and sends its ciphertext to Alice
final bob = kem.encaps(alice.encapsulationKey);

// Alice recovers the same secret from the ciphertext
final secret = kem.decaps(alice.decapsulationKey, bob.cipherText);
secret.isEqual(bob.sharedSecret); // true
```

- `keygen()` returns a `KEMKeyPair`. Alice sends its `encapsulationKey`
  and keeps its `decapsulationKey` to herself.
- `encaps` returns a `KEMSecret`. Bob sends its `cipherText` and keeps its
  `sharedSecret`. Each call draws new randomness, so two calls give two
  different secrets.
- `decaps` returns the secret as a `HashDigest`.

The secret never crosses the channel. Compare two secrets with `isEqual`,
which takes the same time wherever they differ, not with `==`.

`MLKEM` extends `KEMBase`, which declares `keygen`, `encaps`, `decaps`
and the size getters, so code that takes a `KEMBase` works with every
parameter set.

## Keys from a seed

`keygen(seed: seed)` takes the 64 bytes `d || z` of FIPS 203, section 3.3,
and gives the same key pair every time. The seed is the standard way to
store or send an ML-KEM key, and it holds the whole key pair, so keep it as
secret as the decapsulation key:

```dart
final pair = kem.keygen(seed: seed64);
kem.keygen(seed: List.filled(32, 0));
// ArgumentError: Invalid argument (seed): length must be 64 bytes: 32
```

Without a seed, `keygen` draws one from a secure random generator.

## Checks

Every key and ciphertext of the wrong length throws an `ArgumentError`
that names it, such as
`Invalid argument (cipherText): length must be 1088 bytes: 1087`.

`encaps` checks the encapsulation key as FIPS 203, section 7.2 requires:
each 12-bit coefficient in it must be under 3329. A key that fails throws
`Invalid argument(s) (encapsulationKey): modulus check failed`.

A decapsulation key holds the decryption key, then the encapsulation key,
its SHA3-256 hash, and a secret value `z`. `decaps` checks that hash, as
section 7.3 requires, and a key whose stored encapsulation key or hash was
changed throws
`Invalid argument(s) (decapsulationKey): hash check failed`.

## A changed ciphertext

A ciphertext of the right length that was not made for the key does not
throw. FIPS 203 calls this implicit rejection: `decaps` returns a secret
that looks random and does not match the sender's, the same one each time
for the same ciphertext:

```dart
final changed = List<int>.of(bob.cipherText);
changed[0] ^= 1;
kem.decaps(alice.decapsulationKey, changed).isEqual(bob.sharedSecret);
// false
```

The two sides then hold different keys, and the first message one of them
seals fails to open on the other side with an `AuthenticationException`.

## A key for an AEAD

Derive the keys you need from the shared secret with a key derivation
function, such as HKDF from `package:cipherlib/hashlib.dart`. Its `info`
names what the key is for:

```dart
final key = hkdf(
  secret.bytes,
  info: toUtf8('example.com 2026 session key'),
  keyLength: 32,
);
final aead = XChaCha20Poly1305(key.bytes);
final box = aead.sealString('hello Bob');
```

Bob derives the same key from `bob.sharedSecret` with the same `info`, and
`openString(box)` gives him `hello Bob`.
[Authenticated encryption](authenticated-encryption.md) covers the AEADs.

## Timing and memory

ML-KEM follows the constant-time structure of its reference code, but the
Dart runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
Consider where your code runs before you rely on it where side channels
matter.

`MLKEM` holds no key, so it has no `dispose()`. `decaps` works on a copy
of the decapsulation key and zeroes the copy. The key pair and the secret
it returns are yours to keep or clear, as
[Secrets in memory](secrets-and-memory.md) describes.

## Next

- [Authenticated encryption](authenticated-encryption.md): seal and open
  with the key you derived.
- [Secrets in memory](secrets-and-memory.md): what cipherlib zeroes and
  what it cannot.
- The runnable [ML-KEM example](../example/mlkem_example.dart).

[All guides](README.md) · Next: [Migrating to 0.10](migrating-to-0.10.md)
