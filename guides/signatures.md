# Signatures

A digital signature shows that a message comes from the holder of a
private key and has not changed since it was signed. The signer keeps the
private key and publishes the public key, and anyone with the public key
can check a signature, but cannot make one. A MAC, such as CMAC, also
detects a change, but whoever checks its tag holds the key and could have
made it. This guide covers ECDSA on the NIST curves P-256, P-384 and
P-521, of FIPS 186-5, on secp256k1 and on the Brainpool curves: its
curves and forms, the exchange, keys, nonces and the checks it makes, then
[digests](#digests), [recovery](#recovery) and [low-S](#low-s).
Then [Schnorr](#schnorr), of BIP 340, on secp256k1 too,
[Ed25519](#ed25519), of RFC 8032 and FIPS 186-5, and the two a
quantum computer cannot forge, [ML-DSA](#ml-dsa), of FIPS 204, and
[SLH-DSA](#slh-dsa), of FIPS 205, in the same calls. [LMS and
HSS](#lms-and-hss), of RFC 8554, and [XMSS and
XMSS^MT](#xmss-and-xmssmt), of RFC 8391, are verified only. Then come
the two [RSA](#rsa) schemes of RFC 8017, whose keys are objects, and
last [ECVRF](#ecvrf), of RFC 9381, which proves a random output with the
keys of ECDSA or Ed25519.

## The curves

| Made by             | `name`                    | In JOSE  | Private key | Public key | Signature | Seed     |
| ------------------- | ------------------------- | -------- | ----------- | ---------- | --------- | -------- |
| `ECDSA.p256()`      | `ECDSA/P-256/SHA-256`     | `ES256`  | 32 bytes    | 65 bytes   | 64 bytes  | 40 bytes |
| `ECDSA.p384()`      | `ECDSA/P-384/SHA-384`     | `ES384`  | 48 bytes    | 97 bytes   | 96 bytes  | 56 bytes |
| `ECDSA.p521()`      | `ECDSA/P-521/SHA-512`     | `ES512`  | 66 bytes    | 133 bytes  | 132 bytes | 74 bytes |
| `ECDSA.secp256k1()` | `ECDSA/secp256k1/SHA-256` | `ES256K` | 32 bytes    | 65 bytes   | 64 bytes  | 40 bytes |

Each curve signs with one hash, the pair that JOSE, WebAuthn, TLS 1.3 and
X.509 use. P-256 is the most used: TLS certificates, passkeys and JWTs.
P-384 and P-521 give higher security levels, with larger keys and slower
calls. secp256k1 is the curve of Bitcoin and Ethereum, about as strong as
P-256. The four take the same calls and options, and a key or a
signature of one curve is not one of another. The examples below use
P-384.

The Brainpool curves of RFC 5639 take the same calls and options, each
with the hash of its size:

| Made by                   | `name`                          | Private key | Public key | Signature | Seed     |
| ------------------------- | ------------------------------- | ----------- | ---------- | --------- | -------- |
| `ECDSA.brainpoolP256r1()` | `ECDSA/brainpoolP256r1/SHA-256` | 32 bytes    | 65 bytes   | 64 bytes  | 40 bytes |
| `ECDSA.brainpoolP384r1()` | `ECDSA/brainpoolP384r1/SHA-384` | 48 bytes    | 97 bytes   | 96 bytes  | 56 bytes |
| `ECDSA.brainpoolP512r1()` | `ECDSA/brainpoolP512r1/SHA-512` | 64 bytes    | 129 bytes  | 128 bytes | 72 bytes |

They are the curves that the German BSI recommends and that European
passports and identity cards use, for where a standard names one. Their
primes have no special form, so each is slower than the NIST curve of its
size.

## The forms

| Made by                           | Signature              | Nonce               |
| --------------------------------- | ---------------------- | ------------------- |
| `ECDSA.p384()`                    | 96 bytes, r then s     | hedged              |
| `ECDSA.p384(der: true)`           | DER, at most 104 bytes | hedged              |
| `ECDSA.p384(deterministic: true)` | 96 bytes, r then s     | RFC 6979, no random |

Both options can be set together, on every curve. The getters
`privateKeySize`, `publicKeySize`, `signatureSize` (the longest
signature) and `seedSize` give the numbers of a form.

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
- `sign` hashes the message itself, with the hash of its curve: pass the
  message, not its hash.
- `verify` returns `false` for a changed message, a changed signature, or
  a signature made with another key.

The public key must reach the checker intact and from the right party,
such as pinned in an app or in a certificate it already trusts. A
signature proves only that the holder of the matching private key signed.

`ECDSA` extends `SignatureBase`, which declares `keygen`, `publicKey`,
`sign`, `verify` and the size getters, so code that takes a
`SignatureBase` works with every form.

## Raw or DER

By default a signature is r then s, each as big-endian bytes as long as a
private key: the form of IEEE P1363, which JOSE, WebAuthn and Web Crypto
use. With `der: true` it is the DER encoding
`SEQUENCE { INTEGER r, INTEGER s }`, which X.509 certificates, TLS and
OpenSSL use. A DER signature is at most 72 bytes on P-256 and
secp256k1, 104 on P-384 and 139 on P-521, or 72, 104 and 137 on the
Brainpool curves, and shorter when r or s starts with zero bytes. Both
sides must use the same form.

`verify` takes only the form it is set to, and only its strict encoding.
A raw signature of another length, or a DER one with a length in a longer
form than it needs, an unneeded leading zero, a negative number or bytes
after its end,
returns `false`, so no signature has two encodings that both verify.

## Nonces

Each signature takes a secret number k, the nonce. Two signatures with the
same k give away the private key, and so does a k of which an attacker
learns a few bits over many signatures.

By default k comes from the HMAC-DRBG of RFC 6979, over the private key and
the hash of the message, which also takes fresh random bytes, as many as
a private key has, as RFC 6979, section 3.6, allows. So k is unique even
if the random generator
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
  order of the curve: 32, 48 or 66 bytes. Any other value throws.
- A public key from `keygen` is an uncompressed SEC 1 point: `04`, then x
  and y, 65, 97 or 133 bytes. `verify` also takes the compressed point,
  `02` or `03`, then x: 33, 49 or 67 bytes.
- `keygen(seed: seed)` takes 8 bytes more than a private key, 56 on P-384,
  and gives the same pair every time.
  The private key is (c mod (n - 1)) + 1 of the seed as a number c, the
  method of FIPS 186-5, appendix A.2.1. Store the seed or the private key,
  and keep the seed as secret as the private key. Without a seed, `keygen`
  draws one from a secure random generator.
- `ECDSA` and `ECDH` on the same curve make the same pair from the same
  seed. Use one key pair for one purpose: to sign, or to agree on keys.
- [Keys in DER and PEM](#keys-in-der-and-pem) reads and writes these raw
  bytes as the key files of OpenSSL.

## Checks

A private key or seed of the wrong length, and a private key out of range,
throw an `ArgumentError` that names it:

```dart
ecdsa.sign(Uint8List(48), message);
// ArgumentError: Invalid argument(s) (privateKey): must be in [1, n - 1]
ecdsa.keygen(seed: Uint8List(48));
// ArgumentError: Invalid argument (seed): length must be 56 bytes: 48
```

`verify` throws an `ArgumentError` for a public key of another length
than its curve has (49 or 97 bytes on P-384), not a SEC 1 point, or not on
the curve, and returns `false` for any
signature that does not verify. A broken public key is a mistake in how
it was stored or sent, to fix where it came from; a bad signature is the
answer for a forged or changed message.

```dart
ecdsa.verify(Uint8List(97)..[0] = 4, message, signature);
// ArgumentError: Invalid argument(s) (publicKey): not a point on the curve
```

## Digests

`sign` and `verify` hash the message with the hash of the curve.
`signDigest` and `verifyDigest` take the digest in its place, for one
made elsewhere: by a hardware token's host, over a file hashed as it was
read, or with another hash of the same length, such as Bitcoin's double
SHA-256 and Ethereum's Keccak-256 on secp256k1.

```dart
const ecdsa = ECDSA.p384();
final digest = sha384.convert(message).bytes;

final signature = ecdsa.signDigest(keys.privateKey, digest);
ecdsa.verifyDigest(keys.publicKey, digest, signature); // true
ecdsa.verify(keys.publicKey, message, signature); // true: the same hash
```

- A digest is as long as one of the curve's hash: 32, 48 or 64 bytes. Any
  other length throws an `ArgumentError`.
- Pass only the output of a hash. Whoever can choose the value that is
  signed, without hashing, can make it one that a signature already
  exists for.

## Recovery

From a message and its signature, anyone can work out the public keys
that the signature verifies under: up to four. With `recoverable: true`,
`sign` adds one byte that says which, the recovery id of SEC 1, section
4.1.6, and `recoverPublicKey` returns that key. Ethereum sends this byte
in place of the public key.

```dart
const ecdsa = ECDSA.secp256k1(recoverable: true);

final signature = ecdsa.sign(keys.privateKey, message); // 65 bytes
final id = signature.last; // 0 to 3
final publicKey = ecdsa.recoverPublicKey(message, signature);
// keys.publicKey
```

- A recoverable signature is r, s, then the id. Its low bit is the low
  bit of the y of the nonce point, and the next bit says that the x of
  that point was n or more, which on these curves almost never happens.
  Ethereum's `v` is the id plus 27, or plus 35 and twice the chain id
  (EIP-155): add and take off the offset in your code.
- `verify` then takes that form only, and returns `false` for a signature
  whose id is not its own. `signatureSize` is one more.
- `recoverPublicKey` and `recoverPublicKeyFromDigest` return the
  uncompressed public key, or `null` where the signature gives none: one
  that is not r, s and an id from 0 to 3, or whose id leads to no point.
  Every form of `ECDSA` has them, and they take r, s and the id whatever
  its options.
- A key comes out for nearly any 65 bytes. A recovered key proves
  something only once it is compared with the key expected, or its hash
  with the address expected.
- A DER signature holds no id: `der: true` with `recoverable: true`
  throws a `StateError` from `sign` and `verify`.

## Low-S

Every signature (r, s) has a twin, (r, n - s), that verifies for the same
message and key. Anyone can make the twin from the first without the
private key, which changes the bytes of a signed transaction and so its
hash. Bitcoin (BIP 146) and Ethereum (EIP-2) take only the one whose s is
at most n / 2.

- `ECDSA.secp256k1()` always signs with the low s. Its recovery id is
  that of the signature it returns.
- `verify` takes both by default, as other libraries do. With
  `lowS: true` it returns `false` for a high s, and `recoverPublicKey`
  returns `null`.
- The NIST curves sign either half and verify both, as FIPS 186-5
  defines. They have no `lowS`.

```dart
const ecdsa = ECDSA.secp256k1(lowS: true, recoverable: true);
final digest = keccak256.convert(message).bytes;

final signature = ecdsa.signDigest(keys.privateKey, digest);
final publicKey = ecdsa.recoverPublicKeyFromDigest(digest, signature)!;
// The address is the last 20 bytes of the Keccak-256 of x and y
final address = keccak256.convert(publicKey.sublist(1)).bytes.sublist(12);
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

## Schnorr

`Schnorr()` is the Schnorr signature of [BIP 340][bip340] on secp256k1,
which Bitcoin's Taproot uses. It takes the calls of ECDSA, with other
keys and signatures:

| Made by                        | Private key | Public key | Signature | Nonce           |
| ------------------------------ | ----------- | ---------- | --------- | --------------- |
| `Schnorr()`                    | 32 bytes    | 32 bytes   | 64 bytes  | hedged          |
| `Schnorr(deterministic: true)` | 32 bytes    | 32 bytes   | 64 bytes  | no random bytes |

The `name` of both is `Schnorr/secp256k1/SHA-256`.

```dart
const schnorr = Schnorr();
final keys = schnorr.keygen();

final signature = schnorr.sign(keys.privateKey, message);
schnorr.verify(keys.publicKey, message, signature); // true
```

- A public key is the x of a point alone, 32 bytes. It stands for the
  point with that x whose y is even, so the private keys d and n - d have
  the same public key, and either signs for it.
- A private key is that of `ECDSA.secp256k1()`, and `keygen(seed: seed)`
  makes the same one from a seed of 40 bytes. The public key is bytes 1
  to 32 of the ECDSA one. Use one key pair for one scheme.
- A signature is the x of the nonce point, then a scalar, with no second
  form: there is no twin and no DER. A signature of another length, or
  with a first half of p or more or a second of n or more, returns
  `false`.
- The nonce is a tagged SHA-256 of the private key, the public key and
  the message, with 32 random bytes mixed into the key first, as BIP 340
  recommends. `deterministic: true` uses zeros for them: the same key and
  message always give the same signature, and a fault while signing can
  then give away the key.
- The message is of any length. Taproot signs a 32-byte hash of the
  transaction: pass that hash as the message.
- `verify` throws an `ArgumentError` for a public key that is not 32
  bytes or not the x of a point on the curve.
- These keys have no DER or PEM form: no standard defines one.

Signing makes no branch and no memory access that depends on the private
key or the nonce, with the limits described in
[Timing and memory](#timing-and-memory), and zeroes its copies of both.

## Ed25519

Ed25519 is EdDSA, of RFC 8032 and FIPS 186-5, on edwards25519, the curve of
X25519 in another form. It takes the calls above, with 32-byte keys and
64-byte signatures.

| Made by                       | Signs              | Context                    |
| ----------------------------- | ------------------ | -------------------------- |
| `Ed25519()`                   | the message        | none: Ed25519              |
| `Ed25519()`, with a `context` | the message        | 1 to 255 bytes: Ed25519ctx |
| `Ed25519ph()`                 | its SHA-512 digest | 0 to 255 bytes             |

The `name` is `Ed25519` or `Ed25519ph`. `privateKeySize`, `publicKeySize`
and `seedSize` are 32, and `signatureSize` is 64.

```dart
const ed25519 = Ed25519();
final keys = ed25519.keygen();
final signature = ed25519.sign(keys.privateKey, message);
ed25519.verify(keys.publicKey, message, signature); // true
```

### Nonces

Ed25519 needs no random generator to sign: its nonce is a hash of a secret
half of the key's hash and the message, so the same key and message always
give the same signature, as RFC 8032 and FIPS 186-5 define it. That is the
default here, unlike ECDSA and ML-DSA, which hedge by default: each follows
its own standard.

`deterministic: false` adds 32 fresh random bytes to that hash, the hedged
EdDSA of [draft-irtf-cfrg-det-sigs-with-noise][noise]. It defends against
faults and side channels while signing, and its signatures verify as any
other. As the secret half of the key's hash still goes into the nonce,
random bytes that repeat or are weak give nothing away.

### Keys

- A private key is the 32-byte seed of RFC 8032. `keygen(seed: seed)`
  gives the pair of a seed, whose private key is the seed itself. Without a
  seed, `keygen` draws one from a secure random generator.
- `sign` and `publicKey` also take 64 bytes: the seed, then its public key,
  as libsodium, Go and OpenSSH keep a private key. They check that the last
  32 bytes are the public key of the seed, and throw an `ArgumentError`
  otherwise: two signatures of one message under two public keys would give
  the private key away.
- `Ed25519()` and `Ed25519ph()` take the same keys. An X25519 key pair is
  not an Ed25519 one, though the curves are the same.
- [Keys in DER and PEM](#keys-in-der-and-pem) reads and writes these raw
  bytes as the key files of OpenSSL.

### Verification

Implementations of Ed25519 differ on which edge cases they accept. A
signature from a signer that follows RFC 8032 verifies under every rule in
use; they differ only on keys and signatures made to tell them apart, as
the [ed25519-speccheck][speccheck] table lists. `verify` takes the rules of
libsodium:

- The public key and the R of a signature must be the canonical encodings
  of points on the curve: y below p, and no sign bit on an x of 0. S must
  be below L, the order of the group, so no signature has a second form
  that verifies.
- A public key or R of small order, one of the 8 points whose order
  divides the cofactor, is refused: a signature under such a key would
  verify for many messages.
- It checks that s * B - k * A - R is of small order: the cofactored
  equation of RFC 8032, section 5.1.7, which every honest signature passes.

`verify` throws an `ArgumentError` for a public key that is not 32 bytes,
not canonical, of small order or not on the curve, and returns `false` for
any signature that does not verify:

```dart
ed25519.verify(Uint8List(32), message, signature);
// ArgumentError: Invalid argument(s) (publicKey): a point of small order
```

### Ed25519ctx and Ed25519ph

- A `context` of 1 to 255 bytes makes a signature Ed25519ctx, which
  verifies only with the same context, as with ML-DSA. FIPS 186-5 approves
  Ed25519 and Ed25519ph, but not Ed25519ctx.
- `Ed25519ph()` signs the SHA-512 digest of a message, and takes a context
  of 0 to 255 bytes. `signDigest` and `verifyDigest` take a 64-byte digest
  made elsewhere, such as of a file hashed as it streams. Its signatures
  verify only as Ed25519ph, and those of `Ed25519()` never do.
- RFC 8032 prefers pure Ed25519, whose security does not rest on the
  collision resistance of the hash.

### Timing and memory

Signing keeps the constant-time structure of the ref10 code of SUPERCOP:
on the VM a comb over a table whose entries are picked with masks, and on
the web a ladder with conditional swaps. Verification reads only public
values and takes the time they need. The Dart runtimes (JIT, AOT, dart2js)
cannot guarantee constant-time execution.

`Ed25519` holds no key, so it has no `dispose()`. `sign` works on a copy of
the private key, and zeroes it when done, with the hash of the key, the
nonce and the random bytes. `keygen` and `publicKey` zero the hash of the
key.

## Keys in DER and PEM

`ECDSA`, `ECDH`, `Ed25519` and `X25519` take keys as raw bytes. Each also
reads and writes them in the encodings that OpenSSL, certificates and
other libraries use, with eight calls that turn one into the other:

```dart
const ecdsa = ECDSA.p256();
final keys = ecdsa.keygen();

final publicPem = ecdsa.publicKeyToPem(keys.publicKey);
// -----BEGIN PUBLIC KEY-----
final privatePem = ecdsa.privateKeyToPem(keys.privateKey);
// -----BEGIN PRIVATE KEY-----

final publicKey = ecdsa.publicKeyFromPem(publicPem); // the raw point
final privateKey = ecdsa.privateKeyFromPem(privatePem); // the raw scalar
```

| Call                                   | Reads or writes                                                 |
| -------------------------------------- | --------------------------------------------------------------- |
| `publicKeyToDer`, `publicKeyFromDer`   | SubjectPublicKeyInfo ([RFC-5480][rfc5480], [RFC-8410][rfc8410]) |
| `publicKeyToPem`, `publicKeyFromPem`   | A `PUBLIC KEY` block of it ([RFC-7468][rfc7468])                |
| `privateKeyToDer`, `privateKeyFromDer` | PKCS #8, not encrypted ([RFC-5958][rfc5958])                    |
| `privateKeyToPem`, `privateKeyFromPem` | A `PRIVATE KEY` block of it                                     |
| `privateKeyToDer(sk, sec1: true)`      | ECDSA and ECDH: the ECPrivateKey of SEC 1 ([RFC-5915][rfc5915]) |
| `privateKeyToPem(sk, sec1: true)`      | ECDSA and ECDH: an `EC PRIVATE KEY` block of it                 |

- The `From` calls return the raw key that `sign`, `verify` and
  `sharedSecret` take, and the `To` calls take it. What they write is byte
  for byte what `openssl pkey` and pyca/cryptography write.
- A key is checked as it is read. Each of these throws an `ArgumentError`
  that names the argument and its length, never its bytes:
  - DER that is not in its one strict form, or has bytes left over;
  - a key of another algorithm or another curve;
  - a curve given by its parameters, not by its name, which RFC 5480
    forbids;
  - a point that is not on the curve, a scalar that is not from 1 to
    n - 1, or an Ed25519 public key that `verify` refuses;
  - a private key that holds a public key which is not its own. PKCS #8 of
    version 2 and the ECPrivateKey may hold one, and `privateKeyFromDer`
    derives the public key again and compares.
- An EC public key is read with its point compressed or not, and written
  uncompressed. `privateKeyFromDer` and `privateKeyFromPem` read PKCS #8
  and the SEC 1 form alike.
- An `ENCRYPTED PRIVATE KEY` block is not read: decrypt it first, or keep
  the key under an AEAD with a key from a password.
- The DER and the PEM text of a private key are the key itself. The calls
  zero their own copies; the list they return is the caller's to zero, and
  a `String` cannot be zeroed at all.
- ML-DSA and SLH-DSA keys are raw bytes only. RSA keys are objects that
  read and write the same forms: see [RSA](#rsa).
## ML-DSA

ML-DSA is CRYSTALS-Dilithium as NIST standardized it in FIPS 204: a
signature over lattices, which a quantum computer cannot forge, unlike
ECDSA. It takes the calls above, with larger keys and signatures.

| Made by         | Security category | Public key | Private key | Signature  |
| --------------- | :---------------: | ---------- | ----------- | ---------- |
| `MLDSA.dsa44()` |         2         | 1312 bytes | 2560 bytes  | 2420 bytes |
| `MLDSA.dsa65()` |         3         | 1952 bytes | 4032 bytes  | 3309 bytes |
| `MLDSA.dsa87()` |         5         | 2592 bytes | 4896 bytes  | 4627 bytes |

Category 3 is about the strength of AES-192, so `MLDSA.dsa65()` matches
P-384. The `name` is `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, and every set
takes a 32-byte seed.

```dart
const mldsa = MLDSA.dsa65();
final keys = mldsa.keygen();
final context = toUtf8('payments');
final signature = mldsa.sign(keys.privateKey, message, context: context);
mldsa.verify(keys.publicKey, message, signature, context: context); // true
```

### The context

`sign` and `verify` take a `context` of up to 255 bytes, empty by default.
A signature verifies only with the context it was made with, so one key
can sign for several uses, such as payments and log entries, and a
signature made for one use is refused in another. FIPS 204 signs the
message with a 0, the length of the context and the context in front, so
no context and message run together into another pair. A longer context
throws, in `sign` and in `verify`.

### The random bytes

Each signature mixes 32 fresh random bytes into its secret mask, the hedged
form that FIPS 204 makes the default, and two signatures of the same
message differ. Unlike an ECDSA nonce, these bytes give the key away
neither when they repeat nor when they are weak: at worst a signature is
the one the same bytes made before. `deterministic: true` takes 32 zero
bytes, so the same key, message and context always give the same
signature. The random bytes add a defense against faults and side
channels while signing.

Signing repeats its main step until the result shows nothing of the key:
4.25 tries on average for ML-DSA-44, 5.1 for ML-DSA-65 and 3.85 for
ML-DSA-87 (FIPS 204, Table 1). So the time a signature takes varies with
the key, the message and the random bytes, as in every implementation.

### Keys

- A private key is the expanded form of FIPS 204: the seeds and the secret
  vectors that signing reads as they are. `publicKey(privateKey)` gives the
  public key again from them.
- `keygen(seed: seed)` takes 32 bytes and gives the same pair every time:
  the seed is the compact form to store, and as secret as the private key.
  Without a seed, `keygen` draws one from a secure random generator.
  OpenSSL 3.5 makes the same pair from the same seed.
- A private key whose secret vectors hold a value FIPS 204 never makes
  throws an `ArgumentError`, in `sign` and in `publicKey`.
- ML-DSA keys are these raw bytes only: cipherlib does not read or write
  them as PEM, SPKI or PKCS#8.

### Checks

A seed, private key or public key of the wrong length throws an
`ArgumentError` that names it, as with ECDSA, and so does a context over
255 bytes:

```dart
mldsa.sign(keys.privateKey, message, context: Uint8List(256));
// ArgumentError: Invalid argument (context): length must be at most 255 bytes: 256
```

`verify` returns `false` for any signature that does not verify: one of
another length, with a malformed hint or a value out of range among them.

### HashML-DSA

HashML-DSA is the pre-hash form of FIPS 204 (section 5.4): it signs the
digest of a message instead of the message, with the hash's OID in front,
so its signatures verify only as HashML-DSA with the same hash, never as
ML-DSA. `HashMLDSA` extends `MLDSA` with the same sets, keys and sizes; its
`name` adds the hash's, such as `HashML-DSA-65-with-SHA-512`.

```dart
const hashed = HashMLDSA.dsa65(sha512);
final keys = hashed.keygen();
final signature = hashed.sign(keys.privateKey, message); // hashes it

// a digest made elsewhere, such as of a file hashed as it streams
final sink = sha512.createSink()..add(part1)..add(part2);
final digest = sink.digest().bytes;
hashed.verifyDigest(keys.publicKey, digest, signature); // true
```

- FIPS 204 prefers pure ML-DSA, which reads the message itself. HashML-DSA
  is for a protocol that asks for it, or a digest made away from the key.
- It recommends that a key pair sign in only one of the two forms.
- It takes the twelve hashes NIST tests it with: `sha224`, `sha256`,
  `sha384`, `sha512`, `sha512t224`, `sha512t256`, `sha3_224`, `sha3_256`,
  `sha3_384`, `sha3_512`, `shake128_256` and `shake256_512`, all from
  `package:cipherlib/hashlib.dart`. Any other hash throws an
  `ArgumentError` when it signs, verifies or gives its name.
- A hash keeps the strength of the set only with a digest of twice its
  security bits (FIPS 204, section 5.4): 32 bytes or more for ML-DSA-44,
  48 for ML-DSA-65 and 64 for ML-DSA-87. The 28-byte hashes fall short of
  every set.
- `signDigest` and `verifyDigest` throw an `ArgumentError` for a digest
  that is not as long as the hash gives.

### Timing and memory

ML-DSA keeps the timing structure of its reference implementation: what
may show, the number of tries and where a rejected try failed its check,
shows in the reference too. No other branch or memory access depends on a
secret, but the Dart runtimes (JIT, AOT, dart2js) cannot guarantee
constant-time execution.

`MLDSA` holds no key, so it has no `dispose()`. `sign` works on a copy of
the private key, and zeroes it when done, with the secret vectors, the
mask, the seed it derived and the random bytes. `keygen` zeroes the seed's
copy and every secret it derived.

## SLH-DSA

SLH-DSA is SPHINCS+ as NIST standardized it in FIPS 205: a signature built
from a hash function and nothing else. A quantum computer cannot forge it,
and its security needs no assumption about lattices, so it is the
conservative choice beside ML-DSA. In return its signatures are larger and
signing is far slower. It takes the calls above.

| Made by               | Security category | Public key | Private key | Signature   |
| --------------------- | :---------------: | ---------- | ----------- | ----------- |
| `SLHDSA.sha2_128s()`  |         1         | 32 bytes   | 64 bytes    | 7856 bytes  |
| `SLHDSA.sha2_128f()`  |         1         | 32 bytes   | 64 bytes    | 17088 bytes |
| `SLHDSA.sha2_192s()`  |         3         | 48 bytes   | 96 bytes    | 16224 bytes |
| `SLHDSA.sha2_192f()`  |         3         | 48 bytes   | 96 bytes    | 35664 bytes |
| `SLHDSA.sha2_256s()`  |         5         | 64 bytes   | 128 bytes   | 29792 bytes |
| `SLHDSA.sha2_256f()`  |         5         | 64 bytes   | 128 bytes   | 49856 bytes |

`SLHDSA.shake_128s()` to `SLHDSA.shake_256f()` are the same six sets on
SHAKE256, with the same sizes. The `name` is the one FIPS 205 gives, such
as `SLH-DSA-SHA2-128s` or `SLH-DSA-SHAKE-256f`. Both sides must use the
same set: a signature of one never verifies in another.

```dart
const slhdsa = SLHDSA.sha2_128f();
final keys = slhdsa.keygen();
final context = toUtf8('releases');
final signature = slhdsa.sign(keys.privateKey, message, context: context);
slhdsa.verify(keys.publicKey, message, signature, context: context); // true
```

### Choosing a set

- **`s` or `f`.** An `s` set makes the small signatures and signs slowly;
  an `f` set signs ten to twenty times faster and its signatures are
  about twice the size. Verifying goes the other way: an `s` signature
  verifies two to three times faster. Take `s` for what is signed
  rarely and checked often, such as a firmware release, and `f` where
  signing must keep up.
- **SHA-2 or SHAKE.** The security is the same. Compiled natively, a SHA-2
  set takes about 30% less time than the SHAKE set of the same shape.
  Compiled to JavaScript or WebAssembly the SHAKE sets are many times
  slower than the SHA-2 ones, and in `dart run` (the JIT) the SHA-2 sets of
  categories 3 and 5, which also use SHA-512, sign very slowly; a compiled
  program does not have that cost.
- **The category.** Category 1 is about the strength of AES-128, 3 of
  AES-192 and 5 of AES-256.

Signing an `s` set takes about one to two seconds in a compiled program,
and it does not yield: run it in an isolate where a user interface must
stay live.

### The context and the random bytes

`sign` and `verify` take a `context` of up to 255 bytes, empty by default,
as with ML-DSA: a signature verifies only with the context it was made
with, and a longer context throws.

Each signature mixes fresh random bytes, as many as a hash value has (16,
24 or 32), into its randomizer: the hedged form that FIPS 205 makes the
default, so two signatures of the same message differ. Weak or repeated
random bytes give nothing away: at worst a signature is the one the same
bytes made before. `deterministic: true` takes the public seed in their
place, so the same key, message and context always give the same
signature.

### Keys

- A private key is four values of a hash value's length: the secret seed,
  the secret PRF key, the public seed and the public root. The last two
  are the public key, and `publicKey(privateKey)` returns them.
- `keygen(seed: seed)` takes `seedSize` bytes, the first three of those
  values in that order, and computes the root: 48, 72 or 96 bytes. A
  private key therefore starts with its seed. Without a seed, `keygen`
  draws one from a secure random generator. OpenSSL 3.5 makes the same
  pair from the same three values.
- SLH-DSA is stateless: unlike LMS and XMSS, a signer keeps no counter,
  and a key may sign 2^64 messages.
- SLH-DSA keys are these raw bytes only: cipherlib does not read or write
  them as PEM, SPKI or PKCS#8.

### Checks

A seed, private key or public key of the wrong length throws an
`ArgumentError` that names it, and so does a context over 255 bytes.
`verify` returns `false` for any signature that does not verify, one of
another length among them. A private key has no value out of range to
refuse: any bytes of the right length are a key.

There is no pre-hash form here: HashSLH-DSA of FIPS 205, section 10.2, is
left out, and pure SLH-DSA reads the whole message twice.

### Timing and memory

Signing reads the private key in the same steps whatever its value: which
hashes run depends only on the message digest, which is public. The Dart
runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.

`SLHDSA` holds no key, so it has no `dispose()`. `sign` works on a copy of
the private key, and zeroes it when done, with the secret seed, every
secret value made from it, the hash states and the random bytes. `keygen`
zeroes the seed's copy and the same working values.

## LMS and HSS

LMS, the Leighton-Micali Signature of [RFC 8554][rfc8554], rests on its
hash function alone, as SLH-DSA does, with much smaller signatures and one
catch: it is stateful. A private key is a tree of one-time keys, each of
which may sign once, and a signer that uses one twice lets anyone forge.
NIST SP 800-208 therefore keeps signing and key generation inside hardware
modules, and cipherlib verifies only. That is the side most programs need:
LMS signs firmware and software updates (CNSA 2.0), and the device that
takes an update only verifies it.

```dart
const hss = HSS();
final ok = hss.verify(publicKey, firmware, signature);
```

`HSS` is the Hierarchical Signature System over LMS: a tree whose one-time
keys sign the public keys of further trees, down to the one that signs the
message. Most protocols carry this form, also for a single tree. `LMS`
verifies one tree: its key and signature are those of an HSS key of one
level, without the 4 bytes in front of each.

### Parameter sets

There is nothing to construct or to choose: a public key starts with the
type codes of its parameter set, and `verify` reads them.

| Part             | Values                                           |
| ---------------- | ------------------------------------------------ |
| Hash function    | SHA-256, SHA-256/192, SHAKE256/256, SHAKE256/192 |
| Tree height      | 5, 10, 15, 20 or 25                              |
| Winternitz width | 1, 2, 4 or 8 bits                                |
| Levels of HSS    | 1 to 8, each with its own tree                   |

SHA-256 is the hash function of RFC 8554. The other three are those of
[RFC 9858][rfc9858], which SP 800-208 lists too; the two of 192 bits make
24-byte hashes and smaller signatures. A tree of height 10 holds 1024
one-time keys. A wider Winternitz width makes a shorter signature that
takes more hashes to check: with SHA-256 and a tree of height 10, a
signature is 8844 bytes at a width of 1 and 1452 at a width of 8. An LMS
public key is 56 bytes, or 48 with a 24-byte hash, and an HSS public key
has 4 more.

### Checks

`verify` throws an `ArgumentError` for a public key that is not one: a
wrong length, an unknown type code, a one-time signature type on another
hash function than the tree's, or a number of levels outside 1 to 8. It
returns `false` for any signature that does not verify: one of another
parameter set or length than its key, one of another number of levels, or
one whose signed public key is not an LMS public key. The levels of an HSS
key may differ in height, width and hash function.

The message is one list: there is no form that takes it in parts.
Verification handles no secret, so there is nothing to zero and no timing
to hide.

## XMSS and XMSS^MT

XMSS, the eXtended Merkle Signature Scheme of [RFC 8391][rfc8391], is the
other stateful hash-based signature of NIST SP 800-208: a tree of one-time
keys as LMS is, with the same catch and the same use. cipherlib verifies
only, as it does for LMS.

```dart
const xmss = XMSS();
final ok = xmss.verify(publicKey, firmware, signature);
```

`XMSS` verifies the signatures of a single tree. `XMSSMT` verifies those
of XMSS^MT, the multi-tree form: layers of trees, where the one-time keys
of a tree sign the roots of the trees below, down to the one that signs
the message. The two schemes number their parameter sets apart, and a
public key holds the number alone, so a key goes to the class of the
scheme it was made for.

### Parameter sets

A public key starts with the number of its parameter set, and `verify`
reads it. cipherlib takes the sets that SP 800-208 approves, 12 of XMSS
and 32 of XMSS^MT:

| Part                        | Values                                           |
| --------------------------- | ------------------------------------------------ |
| Hash function               | SHA-256, SHA-256/192, SHAKE256/256, SHAKE256/192 |
| Tree height of XMSS         | 10, 16 or 20                                     |
| Height / layers of XMSS^MT  | 20/2, 20/4, 40/2, 40/4, 40/8, 60/3, 60/6, 60/12  |
| Winternitz parameter        | 16: chains of 4 bits                             |

The SHA-256 sets are those of RFC 8391. The other three hash functions
come from SP 800-208; the two of 192 bits make 24-byte hashes and smaller
signatures. The sets of RFC 8391 on SHA-512, on SHAKE128 and on SHAKE256
with 64-byte hashes are not in SP 800-208, and are refused. A public key
is 68 bytes, or 52 with a 24-byte hash: the number of the set, the root
and a public seed. With SHA-256, a signature of XMSS with a tree of height
10 is 2500 bytes, and one of XMSS^MT with 60/12 is 27688; a 24-byte hash
takes the first to 1492.

### Checks

`verify` throws an `ArgumentError` for a public key that is not one of its
scheme: a wrong length, or a number that is not one of the sets above. It
returns `false` for any signature that does not verify, one of another
length than the set's among them.

A signature starts with the number of the one-time key that made it, and a
number past the last leaf of the tree is refused, as RFC 8554 has LMS do.
The reference code of RFC 8391 takes the bits above the height for part of
the tree number, so it accepts such a signature when the key holder made
it. No signer makes one.

The message is one list: there is no form that takes it in parts.
Verification handles no secret, so there is nothing to zero and no timing
to hide.

## RSA

RSA signatures are the ones most certificates, TLS servers and JWTs still
carry. cipherlib has the two schemes of [RFC 8017][rfc8017], on the keys
that `RSA.keygen()` makes and `RSAPrivateKey` and `RSAPublicKey` read.

| Made by            | `name`                           | In JOSE | Signature       |
| ------------------ | -------------------------------- | ------- | --------------- |
| `RSAPSS(sha256)`   | `RSASSA-PSS-with-SHA-256`        | `PS256` | random salt     |
| `RSAPSS(sha384)`   | `RSASSA-PSS-with-SHA-384`        | `PS384` | random salt     |
| `RSAPSS(sha512)`   | `RSASSA-PSS-with-SHA-512`        | `PS512` | random salt     |
| `RSAPKCS1(sha256)` | `RSASSA-PKCS1-v1_5-with-SHA-256` | `RS256` | one per message |
| `RSAPKCS1(sha384)` | `RSASSA-PKCS1-v1_5-with-SHA-384` | `RS384` | one per message |
| `RSAPKCS1(sha512)` | `RSASSA-PKCS1-v1_5-with-SHA-512` | `RS512` | one per message |

```dart
const pss = RSAPSS(sha256);
final keys = RSA.keygen();
final signature = pss.sign(keys.privateKey, message);
final good = pss.verify(keys.publicKey, message, signature);
```

These two classes are not a `SignatureBase`: a key is an object, read and
checked once, of any size from 1024 to 8192 bits, and a signature is as
long as its modulus, 256 bytes at 2048 bits and 384 at 3072. The hashes come
from `package:cipherlib/hashlib.dart`.

### Which scheme

Use RSASSA-PSS for anything new: it has a proof of security, and TLS 1.3
takes no other RSA signature. RSASSA-PKCS1-v1_5 has none, though no attack
on it is known; use it where the other side asks for it, as `RS256` and
most X.509 certificates do. A signature of one scheme never verifies as
the other.

Where RSA is not required, `Ed25519()` or `ECDSA.p256()` sign tens of
times faster, with keys and signatures of 32 to 65 bytes.

### The salt of RSASSA-PSS

Each signature takes a new random salt as long as a digest of the hash, so
two signatures of one message differ. `saltLength` sets another length,
from 0 to the digest's, the range of FIPS 186-5; with 0 the signature is
the same every time. `verify` takes only signatures whose salt has the
length it was made for, so both sides must agree on it, as they agree on
the hash: JOSE, TLS 1.3 and X.509 by default all use the digest's length.

The mask generation function is MGF1 over the hash of the message. A
signature made with MGF1 over another hash, or with a salt longer than the
digest, does not verify here.

A modulus must hold the digest, the salt and two bytes more: 1024 bits are
too few for SHA-512 with its 64-byte salt, and signing throws.

### Digests

`sign` and `verify` hash the whole message. `signDigest` and `verifyDigest`
take a digest made elsewhere with the same hash, such as of a file hashed
as it streams:

```dart
final sink = sha256.createSink();
await for (final chunk in file.openRead()) {
  sink.add(chunk);
}
final signature = pss.signDigest(privateKey, sink.digest().bytes);
```

The signature is the one of the message, and `verify` takes it.

### SHA-1

`RSAPSS(sha1)` and `RSAPKCS1(sha1)` verify, for old certificates and
archives, and throw when asked to sign: collisions of SHA-1 are known, and
[SP 800-131A][sp800-131a] no longer allows it for signing. Any other hash
throws an `ArgumentError`.

### Checks

`verify` returns `false` for any signature that does not verify: one of
another length than the modulus, a number not below it, or a wrong
encoding. For RSASSA-PKCS1-v1_5 it builds the one encoding the message has
and compares the whole of it. It never reads the encoding inside a
signature, which is where the forgeries against keys with the public
exponent 3 came from; a signature whose encoding leaves out the NULL
parameters of the hash, which some old signers wrote, does not verify.

A digest of the wrong length throws, and so does a salt length out of
range. A key is checked when it is read, not at each call.

### Timing and memory

Signing runs the private-key operation of the key, which takes a time that
depends on the size of the key and not on its value, blinds its input, and
checks its result with the public key before it returns, so that a fault
cannot give away a prime. What is signed, the encoding of a digest, is not
secret, and neither is the salt, which a signature shows. The Dart runtimes
(JIT, AOT, dart2js) cannot guarantee constant-time execution.

A private key holds its secrets until `dispose()` zeroes them; signing with
it after that throws a `StateError`.

## ECVRF

A verifiable random function is a signature turned into a random number.
The holder of a private key turns an input into an output that nobody
else can compute, or tell from random bytes, and makes a proof with which
anyone who has the public key checks that output. A key has exactly one
output for an input, so its holder cannot choose it. That is what a
lottery, the choice of a leader among servers, or a public log that keeps
its names private needs: a draw that is fair and can be checked. `ECVRF`
is the one of [RFC 9381][rfc9381], in its four suites:

| Made by                    | `name`                           | Keys of        | Public key | Proof    | Output   |
| -------------------------- | -------------------------------- | -------------- | ---------- | -------- | -------- |
| `ECVRF.p256Tai()`          | `ECVRF-P256-SHA256-TAI`          | `ECDSA.p256()` | 65 bytes   | 81 bytes | 32 bytes |
| `ECVRF.p256Sswu()`         | `ECVRF-P256-SHA256-SSWU`         | `ECDSA.p256()` | 65 bytes   | 81 bytes | 32 bytes |
| `ECVRF.edwards25519Tai()`  | `ECVRF-EDWARDS25519-SHA512-TAI`  | `Ed25519()`    | 32 bytes   | 80 bytes | 64 bytes |
| `ECVRF.edwards25519Ell2()` | `ECVRF-EDWARDS25519-SHA512-ELL2` | `Ed25519()`    | 32 bytes   | 80 bytes | 64 bytes |

```dart
const vrf = ECVRF.edwards25519Ell2();
final keys = vrf.keygen();

// the holder of the private key
final proof = vrf.prove(keys.privateKey, input);
final output = vrf.proofToHash(proof);

// anyone, with the public key, the input and the proof
final checked = vrf.verify(keys.publicKey, input, proof);
if (checked == null) throw StateError('not a proof of the input');
```

- `prove` gives the same proof for the same key and input: its nonce
  comes from the key and the input alone, by RFC 6979 on P-256 and as in
  Ed25519 on edwards25519. There is no hedged form, since a second proof
  of an input would not change its output.
- `verify` returns the output, or `null` for a proof that does not hold:
  one of another length, one whose parts are not a point of the curve and
  two numbers in range, or one of another input, key or suite. Use the
  output only from `verify`, unless the proof is your own: `proofToHash`
  checks no proof.
- `verify` validates the public key, which the RFC asks for where a key
  may come from an attacker, and throws an `ArgumentError` for one that
  is not a point of the curve, or on edwards25519 one of small order. On
  P-256 it takes a point in either form, 65 bytes or the 33 of the
  compressed one.
- A key pair is that of the signature scheme on the curve, and `keygen`
  takes the same seed. Use one key pair for one scheme.
- The output is a hash: use as many of its bytes as the draw needs, or
  give it to a KDF.

### Which suite

A suite is a curve and a way to hash the input to a point of it, and both
sides must use the same one. The two TAI suites try hashes of the input
with a counter until one is a point: half of them are, so the time
depends on the input, though never on the key. The SSWU and ELL2 suites
take the maps of [RFC 9380][rfc9380], which run the same steps for every
input. Where the input is a secret, such as a name that a log must not
reveal, use `ECVRF.p256Sswu()` or `ECVRF.edwards25519Ell2()`. Where it is
public, such as a block hash, any suite does.

A proof is the one of RFC 9381. The drafts that came before it hashed to
the curve in other ways, so a proof from a system that follows one of
them does not verify here.

### Timing and memory

Proving makes no branch and no memory access that depends on the private
key or the nonce, with the limits described in
[Timing and memory](#timing-and-memory), and zeroes its copies of both.
With SSWU or ELL2 it makes none that depends on the input either.
Verifying reads only public values.

## Next

- [Key encapsulation](key-encapsulation.md): agree on a key with ECDH on
  the same curve, or with ML-KEM.
- [Secrets in memory](secrets-and-memory.md): what cipherlib zeroes and
  what it cannot.
- The runnable [ECDSA example](../example/ecdsa_example.dart),
  [secp256k1 example](../example/secp256k1_example.dart),
  [Ed25519 example](../example/ed25519_example.dart),
  [ML-DSA example](../example/mldsa_example.dart),
  [SLH-DSA example](../example/slhdsa_example.dart),
  [LMS and HSS example](../example/lms_example.dart),
  [XMSS example](../example/xmss_example.dart),
  [RSA signature example](../example/rsa_signature_example.dart),
  [ECVRF example](../example/ecvrf_example.dart) and
  [key encoding example](../example/key_encoding_example.dart).

[All guides](README.md) · Next: [Migrating to 0.10](migrating-to-0.10.md)

[bip340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[rfc9381]: https://www.rfc-editor.org/rfc/rfc9381
[rfc9380]: https://www.rfc-editor.org/rfc/rfc9380
[noise]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-det-sigs-with-noise-05
[speccheck]: https://github.com/novifinancial/ed25519-speccheck
[rfc8017]: https://www.rfc-editor.org/rfc/rfc8017
[rfc5480]: https://www.rfc-editor.org/rfc/rfc5480
[rfc5915]: https://www.rfc-editor.org/rfc/rfc5915
[rfc5958]: https://www.rfc-editor.org/rfc/rfc5958
[rfc7468]: https://www.rfc-editor.org/rfc/rfc7468
[rfc8410]: https://www.rfc-editor.org/rfc/rfc8410
[rfc8554]: https://www.rfc-editor.org/rfc/rfc8554
[rfc9858]: https://www.rfc-editor.org/rfc/rfc9858
[rfc8391]: https://www.rfc-editor.org/rfc/rfc8391
[sp800-131a]: https://csrc.nist.gov/pubs/sp/800/131/a/r2/final
