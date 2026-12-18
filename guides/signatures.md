# Signatures

A digital signature shows that a message comes from the holder of a
private key and has not changed since it was signed. The signer keeps the
private key and publishes the public key, and anyone with the public key
can check a signature, but cannot make one. A MAC, such as CMAC, also
detects a change, but whoever checks its tag holds the key and could have
made it. This guide covers ECDSA on the NIST curve P-384 with SHA-384, of
FIPS 186-5: its forms, the exchange, keys, nonces and the checks it makes.

## The forms

| Made by                           | Signature              | Nonce               |
| --------------------------------- | ---------------------- | ------------------- |
| `ECDSA.p384()`                    | 96 bytes, r then s     | hedged              |
| `ECDSA.p384(der: true)`           | DER, at most 104 bytes | hedged              |
| `ECDSA.p384(deterministic: true)` | 96 bytes, r then s     | RFC 6979, no random |

Both options can be set together. Every form has the `name`
`ECDSA/P-384/SHA-384`, 48-byte private keys, 97-byte public keys and a
56-byte seed. The getters `privateKeySize`, `publicKeySize`,
`signatureSize` (the longest signature) and `seedSize` give these numbers.

## The exchange

```dart
const ecdsa = ECDSA.p384();

// The signer makes a key pair once and publishes the public key
final keys = ecdsa.keygen();

// The signer signs a message
final message = toUtf8('Pay 100 to Bob');
final signature = ecdsa.sign(keys.privateKey, message);

// Anyone with the public key checks it
ecdsa.verify(keys.publicKey, message, signature); // true
```

- `keygen()` returns a `KeyPair`. The signer keeps its `privateKey` and
  publishes its `publicKey`. `publicKey(privateKey)` gives the public key
  again from the private key alone.
- `sign` hashes the message with SHA-384 itself: pass the message, not its
  hash.
- `verify` returns `false` for a changed message, a changed signature, or
  a signature made with another key.

The public key must reach the checker intact and from the right party,
such as pinned in an app or in a certificate it already trusts. A
signature proves only that the holder of the matching private key signed.

`ECDSA` extends `SignatureBase`, which declares `keygen`, `publicKey`,
`sign`, `verify` and the size getters, so code that takes a
`SignatureBase` works with every form.

## Raw or DER

By default a signature is r then s, each as 48 big-endian bytes: the form
of IEEE P1363, which JOSE (`ES384`), WebAuthn and Web Crypto use. With
`der: true` it is the DER encoding `SEQUENCE { INTEGER r, INTEGER s }`,
which X.509 certificates, TLS and OpenSSL use. A DER signature is 102 to
104 bytes, and shorter when r or s starts with zero bytes. Both sides must
use the same form.

`verify` takes only the form it is set to, and only its strict encoding.
A raw signature of another length, or a DER one with a long length form,
an unneeded leading zero, a negative number or bytes after its end,
returns `false`, so no signature has two encodings that both verify.

## Nonces

Each signature takes a secret number k, the nonce. Two signatures with the
same k give away the private key, and so does a k of which an attacker
learns a few bits over many signatures.

By default k comes from the HMAC-DRBG of RFC 6979, over the private key and
the hash of the message, which also takes 48 fresh random bytes, as RFC
6979, section 3.6, allows. So k is unique even if the random generator
fails, and stays unpredictable even if a fault or side channel shows an
attacker how it was made. Two signatures of the same message differ, and
both verify.

`deterministic: true` leaves the random bytes out: it is plain RFC 6979,
and the same key and message always give the same signature. Use it where
a protocol requires it, or to check against RFC 6979's test vectors. A
fault while signing, such as a flipped bit, can then give away the key,
which the default resists.

## Keys

- A private key is a big-endian number from 1 to n - 1, where n is the
  order of the curve: 48 bytes. Any other value throws.
- A public key from `keygen` is an uncompressed SEC 1 point, 97 bytes:
  `04`, then x and y. `verify` also takes the compressed point of 49 bytes:
  `02` or `03`, then x.
- `keygen(seed: seed)` takes 56 bytes and gives the same pair every time.
  The private key is (c mod (n - 1)) + 1 of the seed as a number c, the
  method of FIPS 186-5, appendix A.2.1. Store the seed or the private key,
  and keep the seed as secret as the private key. Without a seed, `keygen`
  draws one from a secure random generator.
- `ECDSA.p384()` and `ECDH.p384()` make the same pair from the same seed.
  Use one key pair for one purpose: to sign, or to agree on keys.
- cipherlib reads and writes these raw bytes only, not key files such as
  PEM, SPKI or PKCS#8.

## Checks

A private key or seed of the wrong length, and a private key out of range,
throw an `ArgumentError` that names it:

```dart
ecdsa.sign(Uint8List(48), message);
// ArgumentError: Invalid argument(s) (privateKey): must be in [1, n - 1]
ecdsa.keygen(seed: Uint8List(48));
// ArgumentError: Invalid argument (seed): length must be 56 bytes: 48
```

`verify` throws an `ArgumentError` for a public key that is not 49 or 97
bytes, not a SEC 1 point, or not on the curve, and returns `false` for any
signature that does not verify. A broken public key is a mistake in how
it was stored or sent, to fix where it came from; a bad signature is the
answer for a forged or changed message.

```dart
ecdsa.verify(Uint8List(97)..[0] = 4, message, signature);
// ArgumentError: Invalid argument(s) (publicKey): not a point on the curve
```

## Timing and memory

ECDSA makes no branch and no memory access that depends on the private
key or the nonce, but the Dart runtimes (JIT, AOT, dart2js) cannot
guarantee constant-time execution. Consider where your code runs before
you rely on it where side channels matter.

`ECDSA` holds no key, so it has no `dispose()`. `sign` works on a copy of
the private key, and zeroes it when done, with the nonce, the keys and
state of its HMAC-DRBG and the random bytes. The key pairs it returns are
yours to keep or clear, as [Secrets in memory](secrets-and-memory.md)
describes.

## Next

- [Key encapsulation](key-encapsulation.md): agree on a key with ECDH on
  the same curve, or with ML-KEM.
- [Secrets in memory](secrets-and-memory.md): what cipherlib zeroes and
  what it cannot.
- The runnable [ECDSA example](../example/ecdsa_example.dart).

[All guides](README.md) · Next: [Migrating to 0.10](migrating-to-0.10.md)
