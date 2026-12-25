# Key encapsulation

A key encapsulation mechanism (KEM) lets two parties agree on a shared
secret over an open channel. One side publishes an encapsulation key. The
other makes a random secret, encapsulates it under that key and sends back
the ciphertext, which only the holder of the decapsulation key can open.
This guide covers ML-KEM, the KEM of NIST's FIPS 203, built to stay safe
against an attacker with a quantum computer: its three parameter sets, the
exchange, the checks it makes, and turning the secret into an AEAD key. It
also covers the hybrids X-Wing, which pairs ML-KEM-768 with X25519, and
MLKEM1024-P384, which pairs ML-KEM-1024 with P-384, then
[FrodoKEM](#frodokem-plain-learning-with-errors), the more cautious
lattice KEM, and the older way to
agree on a secret, by key agreement: X25519, ECDH on the NIST curves
P-256, P-384 and P-521, and Diffie-Hellman in the finite-field groups of
TLS and SSH. [HPKE](#hpke-encrypting-to-a-public-key) builds the whole
encryption to a public key on them. Last comes
[RSA encryption](#rsa-encryption): RSAES-OAEP and RSA-KEM, for the
protocols that carry a key under an RSA key.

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

The secret never crosses the channel. Compare shared secrets with
`isEqual`. Distinct digests of equal length are compared in full. Dart
does not guarantee [constant execution time](secrets-and-memory.md#timing).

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

## X-Wing: ML-KEM-768 with X25519

`XWing` is the hybrid KEM of the X-Wing draft, revision 11. It runs
ML-KEM-768 and X25519 side by side and hashes their two secrets into one
with SHA3-256, together with the X25519 ciphertext and public key. The
secret stays safe while either part holds: ML-KEM-768 against an attacker
with a quantum computer, and X25519 should a flaw be found in ML-KEM. It is
a `KEMBase`, so the exchange above works unchanged:

```dart
const xwing = XWing();
final alice = xwing.keygen();
final bob = xwing.encaps(alice.encapsulationKey);
xwing.decaps(alice.decapsulationKey, bob.cipherText)
    .isEqual(bob.sharedSecret); // true
```

| `name`   | Encapsulation key | Decapsulation key | Ciphertext | Seed     |
| -------- | ----------------- | ----------------- | ---------- | -------- |
| `X-Wing` | 1216 bytes        | 32 bytes          | 1120 bytes | 32 bytes |

- The decapsulation key is the 32-byte seed itself: `keygen(seed: seed)`
  keeps a copy of it as `decapsulationKey`. Each `decaps` derives the
  ML-KEM-768 and X25519 keys from it again with SHAKE256, so it also does
  the work of a key generation, and zeroes those keys when done.
- `encaps` makes the modulus check above on the ML-KEM-768 half of the
  encapsulation key. Neither `encaps` nor `decaps` checks the X25519 half,
  as the draft says: a point of small order there gives an all-zero X25519
  secret, which is hashed with the ML-KEM-768 one.
- A changed ciphertext gives another secret, as with ML-KEM, and nothing
  throws.
- The shared secret is a `HashDigest`, whose `toString()` is the hex of
  the secret. Compare secrets with `isEqual`, and keep them out of logs.
- The draft may still change, so the output is tied to revision 11. The
  CFRG's hybrid KEM draft defines the same KEM as MLKEM768-X25519, and
  cipherlib passes both drafts' test vectors. TLS's X25519MLKEM768 is a
  different KEM, which does not interoperate with it.

## MLKEM1024-P384: ML-KEM-1024 with P-384

`MLKEM1024P384` is the hybrid KEM of section 4.3 of the CFRG's concrete
hybrid KEM draft, revision 4. It is built as X-Wing is, with both parts at
a higher security level: ML-KEM-1024 in place of ML-KEM-768, and ECDH on
P-384 in place of X25519. The calls are the same:

```dart
const kem = MLKEM1024P384();
final alice = kem.keygen();
final bob = kem.encaps(alice.encapsulationKey);
kem.decaps(alice.decapsulationKey, bob.cipherText)
    .isEqual(bob.sharedSecret); // true
```

| `name`           | Encapsulation key | Decapsulation key | Ciphertext | Seed     |
| ---------------- | ----------------- | ----------------- | ---------- | -------- |
| `MLKEM1024-P384` | 1665 bytes        | 32 bytes          | 1665 bytes | 32 bytes |

- The decapsulation key is the 32-byte seed, as with X-Wing, and each
  `decaps` derives the ML-KEM-1024 key and the P-384 private key from it
  again, and zeroes them when done.
- The P-384 halves of the encapsulation key and the ciphertext are
  uncompressed points, 97 bytes. Unlike X25519, P-384 has byte strings that
  are not points, and the draft requires them refused: `encaps` and
  `decaps` throw an `ArgumentError` for a half that is not a point on the
  curve. The check reads only public data.

  ```dart
  kem.decaps(alice.decapsulationKey, changedPoint);
  // ArgumentError: Invalid argument(s) (cipherText): not a point on the curve
  ```

- A change in the ML-KEM-1024 half of the ciphertext gives another secret,
  as with ML-KEM, and nothing throws.
- The P-384 private key is the 48 bytes the seed expands to, read as a
  number. The draft refuses one of 0, or of n or more, so `keygen`,
  `encaps` and `decaps` throw then, with a chance below 2^-192.
- The draft may still change, so the output is tied to revision 4, which
  uses revision 12 of the CFRG's hybrid KEM framework. cipherlib passes the
  draft's test vectors and gives the output of its reference
  implementation. TLS's SecP384r1MLKEM1024 is a different KEM, which does
  not interoperate with it.

## FrodoKEM: plain Learning With Errors

ML-KEM is fast and small because its lattices have structure: its
matrices are made of polynomials. FrodoKEM uses a plain matrix of numbers,
the Learning With Errors problem as it was first stated, so an attack that
needs that structure does not reach it. The price is size and time: keys
and ciphertexts of tens of kilobytes, and milliseconds where ML-KEM takes
microseconds. Use it where that caution is worth more than the bytes, or
where a standard names it: ISO/IEC 18033-2:2006/Amd 2 standardizes it.
`FrodoKEM` is a `KEMBase`, so the exchange above works unchanged:

```dart
final kem = FrodoKEM.aes976();
final alice = kem.keygen();
final bob = kem.encaps(alice.encapsulationKey);
kem.decaps(alice.decapsulationKey, bob.cipherText)
    .isEqual(bob.sharedSecret); // true
```

| Made by                                | `name`                        | Category | Encapsulation key | Decapsulation key | Ciphertext  | Secret   | Seed      |
| -------------------------------------- | ----------------------------- | -------- | ----------------- | ----------------- | ----------- | -------- | --------- |
| `FrodoKEM.aes640()` or `.shake640()`   | `FrodoKEM-640-AES`, `-SHAKE`  | 1        | 9616 bytes        | 19888 bytes       | 9752 bytes  | 16 bytes | 64 bytes  |
| `FrodoKEM.aes976()` or `.shake976()`   | `FrodoKEM-976-AES`, `-SHAKE`  | 3        | 15632 bytes       | 31296 bytes       | 15792 bytes | 24 bytes | 88 bytes  |
| `FrodoKEM.aes1344()` or `.shake1344()` | `FrodoKEM-1344-AES`, `-SHAKE` | 5        | 21520 bytes       | 43088 bytes       | 21696 bytes | 32 bytes | 112 bytes |

- The shared secret is as long as the category is strong: 16, 24 or 32
  bytes. Derive the key of a cipher from it with HKDF, as
  [below](#a-key-for-an-aead), which also gives a 32-byte key from a
  shorter secret.
- Each set makes its public matrix from a 16-byte seed in the key, with
  AES-128 or with SHAKE128. The two are as strong, and they are different
  KEMs: a key or ciphertext of one gives another secret under the other.
  Both sides must name the same one. The AES sets are faster where AES
  runs in hardware, which pure Dart cannot use; here the SHAKE128 sets are
  a fifth faster on the VM, and the AES sets five times faster on the web.
- `keygen(seed: seed)` takes the `seedSize` bytes `s || seedSE || z` of
  the draft's key generation and gives the same pair every time.
- Keys and ciphertexts are checked for their length only, as the draft
  does. A changed ciphertext gives another secret and nothing throws, as
  with ML-KEM, and so does a decapsulation key whose stored encapsulation
  key was changed.
- It follows revision 4 of its Internet-Draft, and gives the output of the
  reference implementation's known-answer files for every set.

### eFrodoKEM, for a key pair used once

`EFrodoKEM` has the same six sets and calls, named `eFrodoKEM-640-AES`
and so on. It leaves out the salt and takes a shorter seed, so its
ciphertexts are 32, 48 and 64 bytes smaller (9720, 15744 and 21632
bytes) and its seeds 48, 64 and 80 bytes; the keys are as large.

Use a key pair of `EFrodoKEM` for one exchange only, then drop it. With
many ciphertexts made for one key, an attacker gains an edge that the salt
and the longer seed of `FrodoKEM` take away, and the draft forbids
eFrodoKEM where one key may get 2^8 ciphertexts or more. When a key pair
is kept, stored or published, use `FrodoKEM`. The two do not work
together.

## Key agreement with X25519

X25519, of RFC 7748, reaches a shared secret another way. Each side makes
a key pair and sends its public key to the other, then combines its own
private key with the other's public key. There is no ciphertext: both sides
compute the same secret. X25519 is not safe against an attacker with a
quantum computer.

```dart
const x25519 = X25519();

// Alice and Bob each make a key pair and swap public keys
final alice = x25519.keygen();
final bob = x25519.keygen();

final atAlice = x25519.sharedSecret(alice.privateKey, bob.publicKey);
final atBob = x25519.sharedSecret(bob.privateKey, alice.publicKey);
atAlice.isEqual(atBob); // true
```

- Both keys of its `KeyPair` and the secret are 32 bytes each, as
  `privateKeySize`, `publicKeySize` and `sharedSecretSize` say.
- The private key is what to store. `keygen(seed: privateKey)` takes it
  as it is and gives the same pair again, and `publicKey(privateKey)`
  gives its public key.
- `publicKeyToPem`, `privateKeyToPem` and their `Der` and `From` forms
  write and read a key as SubjectPublicKeyInfo and PKCS #8: see
  [Keys in DER and PEM](signatures.md#keys-in-der-and-pem).
- Any 32 bytes are a public key. As RFC 7748 says, bit 255 is ignored, and
  a value of p = 2^255 - 19 or more is reduced modulo p. So two different
  byte strings can be the same public key: don't tell parties apart by
  these bytes alone.
- `sharedSecret` returns a `HashDigest`, whose `toString()` is the hex of
  the secret. Compare secrets with `isEqual`, and keep them out of logs.

Each side must get the other's public key intact and from the right party,
such as signed by a key it already trusts, or pinned. An attacker who
swaps the public keys in transit agrees on one secret with each side, and
reads and changes every message.

A public key of small order makes the shared secret all zero, a value any
attacker knows. `sharedSecret` refuses it, and a public key that is not 32
bytes, with an `ArgumentError`. Catch it where the public key comes from
the other side:

```dart
x25519.sharedSecret(alice.privateKey, Uint8List(32));
// ArgumentError: Invalid argument(s) (publicKey): low-order point: the shared secret is all zero
```

The secret is not a uniformly random key. Derive keys from it with both
public keys in `info`, as RFC 7748 advises:

```dart
final key = hkdf(
  atAlice.bytes,
  info: [...alice.publicKey, ...bob.publicKey],
  keyLength: 32,
);
```

Bob derives the same key from `atBob`, with the public keys in the same
order.

## Key agreement with ECDH on the NIST curves

`ECDH.p256()`, `ECDH.p384()` and `ECDH.p521()` agree on a secret the same
way, on the NIST curves P-256, P-384 and P-521, for where a standard or
the other side names one of them. P-256 is the most used, in TLS and
WebAuthn, and P-384 and P-521 give higher security levels. The calls are
those of X25519, and the same on each curve:

```dart
const ecdh = ECDH.p384();
final alice = ecdh.keygen();
final bob = ecdh.keygen();

final atAlice = ecdh.sharedSecret(alice.privateKey, bob.publicKey);
final atBob = ecdh.sharedSecret(bob.privateKey, alice.publicKey);
atAlice.isEqual(atBob); // true
```

| Made by       | `name`       | Private key | Public key | Shared secret | Seed     |
| ------------- | ------------ | ----------- | ---------- | ------------- | -------- |
| `ECDH.p256()` | `ECDH/P-256` | 32 bytes    | 65 bytes   | 32 bytes      | 40 bytes |
| `ECDH.p384()` | `ECDH/P-384` | 48 bytes    | 97 bytes   | 48 bytes      | 56 bytes |
| `ECDH.p521()` | `ECDH/P-521` | 66 bytes    | 133 bytes  | 66 bytes      | 74 bytes |

`ECDH.secp256k1()`, named `ECDH/secp256k1`, takes the same calls on the
curve of Bitcoin and Ethereum, with the sizes of P-256. A key of one curve
is not a key of another, though both are 32 bytes.

`ECDH.brainpoolP256r1()`, `ECDH.brainpoolP384r1()` and
`ECDH.brainpoolP512r1()`, named `ECDH/brainpoolP256r1` and so on, take
the same calls on the Brainpool curves of RFC 5639, which the German BSI
recommends and European passports and identity cards use. Their private
keys and secrets are 32, 48 and 64 bytes, their public keys 65, 97 and
129, and their seeds 40, 56 and 72.

- A private key is a big-endian number from 1 to n - 1, where n is the
  order of the curve, and any other value throws. `keygen(seed: seed)` maps
  a seed of 8 bytes more than a private key to one, as FIPS 186-5, appendix
  A.2.1, does, and gives the same pair every time. `publicKey(privateKey)`
  gives the public key of a private key.
- A public key from `keygen` and `publicKey` is an uncompressed SEC 1
  point: `04`, then x and y. `sharedSecret` also takes the compressed
  point, `02` or `03`, then x: 33, 49 or 67 bytes, or 65 on
  brainpoolP512r1.
- `publicKeyToPem`, `privateKeyToPem` and their `Der` and `From` forms
  write and read a key as SubjectPublicKeyInfo, PKCS #8 and the
  `EC PRIVATE KEY` of SEC 1: see
  [Keys in DER and PEM](signatures.md#keys-in-der-and-pem).
- `sharedSecret` checks that the public key is a point on the curve, as
  SP 800-56A requires of a key from another party. Without that check, a
  crafted point could give away the private key. A key that fails throws an
  `ArgumentError`:

  ```dart
  ecdh.sharedSecret(alice.privateKey, Uint8List(97)..[0] = 4);
  // ArgumentError: Invalid argument(s) (publicKey): not a point on the curve
  ```

- The secret is the x-coordinate of the shared point, as SP 800-56A
  computes it. Like X25519's, it is not a uniformly random key: derive keys
  from it with HKDF, over both public keys.
- The same seed gives the same key pair for `ECDSA` on the same curve. Use
  one key pair for one purpose: to agree on keys, or to sign.
- A key of one curve is not a key of another: a public key of another
  length throws.

The public keys must reach each side intact and from the right party, as
with X25519, and ECDH on these curves is not safe against an attacker with
a quantum computer either.

## Key agreement in the finite-field groups

`DH` is the Diffie-Hellman key agreement that came before the curves, over
the numbers modulo a large prime. Use it where a protocol still names one
of its groups: the `ffdhe` groups of RFC 7919 in TLS, or the MODP groups 14
to 18 of RFC 3526 in SSH and IKE. X25519 and ECDH give the same strength
with far smaller keys and in a fraction of the time. The calls are the
same:

```dart
const dh = DH.ffdhe3072();
final alice = dh.keygen();
final bob = dh.keygen();

final atAlice = dh.sharedSecret(alice.privateKey, bob.publicKey);
final atBob = dh.sharedSecret(bob.privateKey, alice.publicKey);
atAlice.isEqual(atBob); // true
```

| Made by                             | `name`                         | Private key | Public key | Shared secret | Seed     |
| ----------------------------------- | ------------------------------ | ----------- | ---------- | ------------- | -------- |
| `DH.ffdhe2048()` or `DH.modp2048()` | `DH/ffdhe2048`, `DH/modp2048`  | 29 bytes    | 256 bytes  | 256 bytes     | 37 bytes |
| `DH.ffdhe3072()` or `DH.modp3072()` | `DH/ffdhe3072`, `DH/modp3072`  | 35 bytes    | 384 bytes  | 384 bytes     | 43 bytes |
| `DH.ffdhe4096()` or `DH.modp4096()` | `DH/ffdhe4096`, `DH/modp4096`  | 41 bytes    | 512 bytes  | 512 bytes     | 49 bytes |
| `DH.ffdhe6144()` or `DH.modp6144()` | `DH/ffdhe6144`, `DH/modp6144`  | 47 bytes    | 768 bytes  | 768 bytes     | 55 bytes |
| `DH.ffdhe8192()` or `DH.modp8192()` | `DH/ffdhe8192`, `DH/modp8192`  | 50 bytes    | 1024 bytes | 1024 bytes    | 58 bytes |

- Each group is a prime p with the generator 2, whose powers are the
  q = (p - 1) / 2 members of the group. A public key is 2 to the power of
  the private key modulo p, a big-endian number as long as p.
- A private key from `keygen` is a short exponent: 225 to 400 bits, the
  sizes RFC 7919 gives for each group, rounded up to bytes. That is twice
  the strength of the group and makes a call several times faster than a
  full-length exponent would. `keygen(seed: seed)` maps a seed of 8 bytes
  more to one, as SP 800-56A, section 5.6.1.1.3, does. A private key made
  elsewhere is also taken as long as p, if it is from 1 to q - 1.
- `sharedSecret` checks that the public key is from 2 to p - 2 and one of
  the q members of the group, the full validation of SP 800-56A. Without
  it, a crafted key could give away a bit of the private key or force a
  known secret. A key that fails throws an `ArgumentError`:

  ```dart
  dh.sharedSecret(alice.privateKey, Uint8List(384)..[383] = 1);
  // ArgumentError: Invalid argument(s) (publicKey): not an element of order q
  ```

- The secret keeps its leading zeros and is always as long as p, as TLS
  1.3 takes it. A protocol that drops them, as TLS 1.2 and SSH do, strips
  them itself. It is not a uniformly random key: derive keys from it with
  HKDF, over both public keys.
- A group of RFC 3526 and the group of RFC 7919 of the same size are
  different groups: both sides must name the same one.

A 2048-bit group is about as strong as a 112-bit key, and 3072 bits about
as strong as P-256. None of them is safe against an attacker with a quantum
computer.

## HPKE: encrypting to a public key

A key agreement gives a secret, and leaves the key derivation and the
cipher to you. Hybrid Public Key Encryption (HPKE, RFC 9180) fixes all of
it. The sender makes a key pair for one use, agrees on a secret with the
recipient's public key, derives a cipher key from it with HKDF and
encrypts with an AEAD. It is the encryption of MLS, of TLS Encrypted
Client Hello and of Oblivious HTTP. A suite is three choices that both
sides share:

```dart
const hpke = HPKE(
  kem: HPKEKEM.x25519,
  kdf: HPKEKDF.sha256,
  aead: HPKEAEAD.chacha20poly1305,
);

// Bob makes a key pair and publishes the public key
final bob = hpke.keygen();

// Alice seals a message to it, and sends Bob both parts
final sealed = hpke.seal(bob.publicKey, message, info: info);

// Bob opens it with his private key
final opened =
    hpke.open(sealed.enc, bob.privateKey, sealed.cipherText, info: info);
```

| `HPKEKEM` | Name in RFC 9180             | Private key | Public key and `enc` |
| --------- | ---------------------------- | ----------- | -------------------- |
| `x25519`  | `DHKEM(X25519, HKDF-SHA256)` | 32 bytes    | 32 bytes             |
| `p256`    | `DHKEM(P-256, HKDF-SHA256)`  | 32 bytes    | 65 bytes             |
| `p384`    | `DHKEM(P-384, HKDF-SHA384)`  | 48 bytes    | 97 bytes             |
| `p521`    | `DHKEM(P-521, HKDF-SHA512)`  | 66 bytes    | 133 bytes            |

The KDF is `HPKEKDF.sha256`, `sha384` or `sha512`, and the cipher is
`HPKEAEAD.aes128gcm`, `aes256gcm` or `chacha20poly1305`. Any KEM goes with
any KDF and cipher. Each value has the `id` that the IANA registry gives
it, which protocols send in two bytes, and `hpke.name` is the suite as the
RFC writes it.

- `seal` returns an `HPKESealed`: `enc`, the sender's public key for this
  message, and `cipherText`, the message and its 16-byte tag. HPKE has no
  framing of its own: your protocol sends the two parts.
- The `info` binds a message to its use, such as the name of a protocol
  and the two parties. It is not secret and not sent, and both sides must
  give the same bytes. The `aad` of a message is checked with it the same
  way.
- `open` throws an `AuthenticationException` for a message that was
  changed, or made for another key, `info`, `aad` or pre-shared key.
- Keys are as `X25519` and `ECDH` write them: a public key on a NIST
  curve is the uncompressed point, and a private key the scalar. A key
  pair of `X25519().keygen()` or `ECDH.p256().keygen()` works as well.
- `keygen(seed: seed)` is DeriveKeyPair of RFC 9180: a seed of any length
  gives the same key pair every time, and should hold at least
  `privateKeySize` random bytes. It is not the seed of `ECDH.keygen`.
- A public key or an `enc` that is not a point on the curve, or on X25519
  a point of small order, throws an `ArgumentError`, as section 7.1.4
  requires.

### Several messages

`seal` makes a new `enc` for every message. For many messages to one
recipient, each side keeps a context, and `enc` is sent once:

```dart
final alice = hpke.sender(bob.publicKey, info: info);
final first = alice.seal(one);
final second = alice.seal(two, aad: header);

final atBob = hpke.recipient(alice.enc, bob.privateKey, info: info);
atBob.open(first);
atBob.open(second, aad: header);
```

- A context counts its messages, and the nonce of each comes from the
  count. The recipient must open them in the order they were sealed, and
  none twice: a message out of order throws an `AuthenticationException`
  and leaves the context where it was. A protocol that may lose or
  reorder messages uses one `seal` per message, or exported secrets.
- A context goes one way: for the answers, Bob makes a context to a
  public key of Alice, or both use an exported secret.
- `dispose()` zeroes the keys of a context, which then throws a
  `StateError`. A context seals 2^96 - 1 messages at most.

### Exported secrets

Both contexts derive the same secrets beside the messages, for a use that
a `context` names:

```dart
final a = alice.export(toUtf8('session id'), 16);
final b = atBob.export(toUtf8('session id'), 16);
a.isEqual(b); // true
```

A secret is 1 to 255 hashes long, 8160 bytes with SHA-256. With
`HPKEAEAD.exportOnly` a context has no cipher and only exports: its
`seal` and `open` throw an `UnsupportedError`.

### A pre-shared key

Anyone can seal to a public key, so a message says nothing about who sent
it. With a key that both sides already share, a message also proves that
its sender holds that key:

```dart
final sealed = hpke.seal(bob.publicKey, message, psk: psk, pskId: pskId);
hpke.open(sealed.enc, bob.privateKey, sealed.cipherText,
    psk: psk, pskId: pskId);
```

- The `psk` must hold at least 32 random bytes, as RFC 9180 requires: it
  is not a password, and a shorter one throws. The `pskId` names it to the
  other side and is not secret.
- One without the other throws an `ArgumentError`.
- The secret of a message then rests on both the key agreement and the
  pre-shared key. A pre-shared key from a post-quantum KEM keeps recorded
  messages safe from a later quantum computer.

### What it leaves out

- The two modes of RFC 9180 that authenticate the sender by a key pair,
  Auth and AuthPSK, are not included: the revision of the RFC
  (draft-ietf-hpke-hpke) removes them. Where the recipient must know the
  sender, sign the message, or use a pre-shared key.
- HPKE does not detect a message that is sent again, and a stolen private
  key opens every message recorded for it. A protocol that minds handles
  both itself.
- The KEMs here are X25519 and the NIST curves, which are not safe against
  an attacker with a quantum computer. The post-quantum KEMs of HPKE are
  still a draft.

## RSA encryption

JWE, CMS, PGP and many older protocols carry a key under an RSA public
key. cipherlib has the two schemes that do it safely, on the key objects
that `RSA.keygen()` makes and `RSAPublicKey` and `RSAPrivateKey` read:

| Made by               | `name`                      | What it carries                     |
| --------------------- | --------------------------- | ----------------------------------- |
| `RSAOAEP(sha256)`     | `RSAES-OAEP-with-SHA-256`   | a message you choose, such as a key |
| `RSAKEM(sha256)`      | `RSA-KEM-KDF3-with-SHA-256` | a secret it makes                   |
| `RSAKEM.kdf2(sha256)` | `RSA-KEM-KDF2-with-SHA-256` | a secret it makes                   |

Both give a ciphertext as long as the modulus: 256 bytes with a key of 2048
bits. RSAES-PKCS1-v1_5, the older padding, is left out: an error that tells
a bad padding from a good one, or the time it takes, lets an attacker
decrypt a ciphertext with a few thousand tries (the Bleichenbacher and
Marvin attacks), and no library has kept that from happening for long.

### RSAES-OAEP

```dart
const oaep = RSAOAEP(sha256);
final keys = RSA.keygen();

// the sender encrypts a new key for an AEAD
final dataKey = randomBytes(32);
final wrapped = oaep.encrypt(keys.publicKey, dataKey);

// the receiver opens it
final again = oaep.decrypt(keys.privateKey, wrapped);
```

- A message is at most `maxMessageSize(key)` bytes: the bytes of the
  modulus less two digests and two more, 190 with 2048 bits and SHA-256.
  That is room for a key, not for data: encrypt the data with an AEAD, and
  its key with RSA.
- The hash is `sha256`, `sha384` or `sha512`: `RSA-OAEP-256`, `-384` and
  `-512` in JWE. `sha1` is taken too, as the `RSA-OAEP` of JWE and the
  default of OpenSSL use it; its known collisions do not break OAEP, but
  new designs use SHA-256.
- MGF1 uses the same hash. Where the other side uses another, as Java's
  `OAEPWithSHA-256AndMGF1Padding` does with SHA-1, name it:
  `RSAOAEP(sha256, mgf1Hash: sha1)`.
- A `label` is data both sides know, such as the name of a protocol and
  what the key is for. It is not secret and not sent, and a ciphertext
  opens only with the label it was made with:

  ```dart
  final wrapped = oaep.encrypt(key, dataKey, label: toUtf8('mail/v1'));
  ```

- `decrypt` throws one `AuthenticationException` for a ciphertext that was
  changed, cut, made for another key, hash or label, or is not a number
  below the modulus. It does not say which, and reads every byte of the
  padding whatever it holds: an answer that told one failure from another
  would open the same attack as the older padding (Manger's attack).
  Treat the exception the same way in your own code, and do not report
  the reason to the sender.
- Each ciphertext takes new random bytes, so two of one message differ.

### RSA-KEM

RSA-KEM (RFC 9690) sends a random number below the modulus, raised to the
public exponent, and both sides derive the secret from the number. There
is no padding, so there is nothing for a padding oracle to answer.

```dart
const kem = RSAKEM(sha256);
final sent = kem.encaps(keys.publicKey);
// send sent.cipherText; sent.sharedSecret is the sender's secret
final secret = kem.decaps(keys.privateKey, sent.cipherText);
```

- The secret is `secretSize` bytes, 32 by default, from KDF3 of ANS X9.44
  over the hash, which RFC 9690 requires; `RSAKEM.kdf2` uses KDF2, which
  older CMS messages may name. Both sides need the same function, hash
  and size. The hash is `sha256`, `sha384` or `sha512`.
- `decaps` gives a secret for any ciphertext below the modulus. One that
  was changed gives another secret and no error, as ML-KEM does, so the
  AEAD that uses the secret is what fails. A ciphertext of another length,
  or not below the modulus, throws an `ArgumentError`.
- `RSAKEM` takes key objects, not bytes, so it is not a `KEMBase`: read a
  key once with `RSAPublicKey.fromDer` or `fromPem`, and use it for many
  calls.
- RFC 9690 asks that a key used with RSA-KEM is used for nothing else:
  no signatures, and no other encryption scheme.

A key of 2048 bits is about as strong as a 112-bit key, and 3072 bits
about as strong as P-256. Neither scheme is safe against an attacker with a
quantum computer: where you choose the algorithm, use X-Wing or ML-KEM.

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

ML-KEM, FrodoKEM, X-Wing and X25519 follow the constant-time structure of
their reference code, and the P-384 code of ECDH and MLKEM1024-P384 makes no
branch and no memory access that depends on the private key, but the Dart
runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
Consider where your code runs before you rely on them where side channels
matter.

`DH` raises a number to a private key in a time that depends on the length
of the key and not on its value, on the arithmetic of the RSA keys; the
check of the other side's public key takes a time that depends on that
key, which is public.

`RSAOAEP.decrypt` and `RSAKEM.decaps` run the private-key operation of an
`RSAPrivateKey`, in a time that depends on the size of the key and not on
its value or on the ciphertext. `decrypt` zeroes the padded message it
read, and `encaps` and `decaps` the number they derive the secret from. The
private key holds its numbers until its `dispose()`.

With its AES sets, FrodoKEM makes its public matrix with the table-driven
AES of this library, under a seed that is part of the public key: no
secret reaches those tables.

`HPKE` holds no key either. Each call zeroes the private key of the one-use
key pair, the Diffie-Hellman secret and every secret of the key schedule
when it ends or fails. A context holds the cipher key, the base nonce and
the exporter secret until its `dispose()`; `seal` and `open` dispose
theirs.

`MLKEM`, `FrodoKEM`, `EFrodoKEM`, `XWing`, `MLKEM1024P384`, `X25519`,
`ECDH` and `DH` hold no key, so they have no `dispose()`. `decaps` works on a copy of the decapsulation
key, and X25519, ECDH and DH on a copy of the private key, and each zeroes
its copy, as `XWing` and `MLKEM1024P384` zero the keys they derive. The key
pairs and the secrets they return are yours to keep or clear, as
[Secrets in memory](secrets-and-memory.md) describes.

## Next

- [Authenticated encryption](authenticated-encryption.md): seal and open
  with the key you derived.
- [Secrets in memory](secrets-and-memory.md): what cipherlib zeroes and
  what it cannot.
- [Signatures](signatures.md): sign and verify with ECDSA on the same
  curve.
- The runnable [ML-KEM example](../example/mlkem_example.dart),
  [X-Wing example](../example/xwing_example.dart),
  [MLKEM1024-P384 example](../example/mlkem1024p384_example.dart),
  [FrodoKEM example](../example/frodokem_example.dart),
  [X25519 example](../example/x25519_example.dart),
  [ECDH example](../example/ecdh_example.dart),
  [DH example](../example/dh_example.dart),
  [HPKE example](../example/hpke_example.dart) and
  [RSA encryption example](../example/rsa_encryption_example.dart).

[All guides](README.md) · Next: [Signatures](signatures.md)
