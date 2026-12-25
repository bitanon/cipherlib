# Secrets in memory

A key can outlive its use in memory: in a list the garbage collector has not
reused yet, or in a crash dump. cipherlib keeps its own copy of each key in
the object that uses it, zeroes the working memory of every call, and gives
you `dispose()` for the copy it keeps. This guide says what is copied, what
is zeroed and when, and what no Dart code can wipe.

## What cipherlib copies

A cipher takes its own copy of the key when you make it, in the form it
works with:

- `AES` reads the key straight into its round keys, whose first words are
  the key itself, and makes no other copy.
- `Blowfish` and `Twofish` expand the key into their key schedule.
- `ChaCha20`, `XChaCha20`, `Salsa20`, `XSalsa20` and their AEADs keep the
  key in their state.
- `XOR` keeps the key, repeated to a whole number of 32-bit words.

cipherlib never keeps or changes the list you passed, so you can zero it as
soon as the object exists:

```dart
final aead = XChaCha20Poly1305(key);
final box = aead.seal(message);
key.fillRange(0, key.length, 0); // zero your list
aead.open(box); // the message
```

Each call copies the nonce when it starts, and a converter copies its nonce
or IV and its additional data when you make it. A message is copied once
into the output, which is then encrypted or decrypted in place. The modes
that pad (ECB, CBC, PCBC and IGE) make one more copy, which they do not
zero: encryption copies a message that is not a `Uint8List` before it pads
it, and decryption with a padding other than `Padding.none` returns the
message without its pad as a copy of the blocks it decrypted. Your lists can
change, or be zeroed, while a stream runs, and cipherlib zeroes only its own
copies, never a list of yours.

## What each call zeroes

Each call, and each stream once its message ends, zeroes the memory it
worked in:

- the blocks of keystream, and the masks of AES-XTS;
- the Poly1305 one-time keys, and the state of the MAC, GHASH and POLYVAL;
- the keys that XChaCha20, XSalsa20 and AES-GCM-SIV derive for each nonce;
- the key of each `sealer` and `opener` stream;
- the AES block in which AES key wrap's `unwrap` decrypts the key data;
- the CBC-MAC state of AES-CMAC, and the bytes its sink holds back for the
  last block, once the tag is made;
- the S2V state of AES-SIV, its tag and its counter block;
- the counter block of AES-EAX, its OMAC states, and the bytes it holds
  back for the last block;
- the offsets of AES-OCB, the checksum of its message, and the hash of its
  additional data;
- ML-KEM's seeds, messages, keys and secret polynomials, and its copy of the
  decapsulation key;
- FrodoKEM's seeds, the bytes its samples are read from, its secret and
  error matrices and the sums made of them, the message and the
  re-encryption of a decapsulation, and its copy of the decapsulation key;
- X25519's copy of the private key, and the field elements of its ladder
  or, for the base point on the VM, its digits and points;
- HPKE's one-use private key, its Diffie-Hellman secret, the secrets of
  its key schedule and its copy of a pre-shared key, when the call ends,
  and the cipher key, base nonce and exporter secret of a context at its
  `dispose()`;
- X-Wing's copy of the seed, the ML-KEM-768 and X25519 keys it derives from
  it, the encapsulation randomness, and the secrets of both halves;
- MLKEM1024-P384's the same, with the ML-KEM-1024 key and the P-384
  private key;
- the copy of the private key that ECDH and ECDSA work on, and the points
  and table of their scalar multiplications, and a random seed `keygen`
  draws;
- the copy of the private key that DH works on, the table of its powers
  and the scratch of its products, and a random seed `keygen` draws;
- ECDSA's nonce, the keys and state of its HMAC-DRBG, the copies of the
  private key and the hash it feeds that, and its random bytes;
- ECVRF's copy of the private key, its nonce and what makes it, the
  HMAC-DRBG on P-256 and the hash of the key on edwards25519, and the
  points and tables of its multiplications by either.

When a tag does not match, no byte of the message comes out. AES-GCM,
AES-EAX and the Poly1305 AEADs check the tag before they decrypt. AES-CCM,
AES-GCM-SIV, AES-SIV and AES-OCB make the tag from the message, so they
decrypt first, and zero the output when the tag does not match. An
`opener` zeroes the chunk that failed. AES key wrap's `unwrap` also
decrypts first, and zeroes the key data when its check fails.

A stream zeroes its state when its message ends, and only then. Through
`stream.transform(converter)`, the message ends when the source ends, when
it fails, or when you cancel the subscription. A source that fails, or a
cancel, ends the message unfinished: no last chunk and no tag come out, so
what came out so far never passes for a whole message. `XOR`'s converter,
which holds no key of its own, keeps Dart's own `transform`.

A sink you take from `startChunkedConversion` ends only at `close()`, and
until then keeps its state, the keystream or the stream key included. So
does a converter you `fuse` with another: Dart's own `transform` for it
closes the sink at the end of the source even after the source failed,
which gives the message its tag, and never reaches the sink on a cancel.

A stream that has ended has zeroed its state, and a chunk after `close()`
would be encrypted with a keystream anyone can work out. So a converter's
sink refuses one:

```dart
final sink = aead.sealer().startChunkedConversion(output);
sink.add(message);
sink.close(); // zeroes the key of the stream
sink.add(message); // throws
// StateError: Bad state: The message was already closed
```

A second `close()` does nothing.

## Objects that keep a key: dispose()

An object keeps its copy of the key until you call `dispose()`:

| Object                                                      | `dispose()` zeroes                                                                                 |
| ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `AES`                                                       | the round keys for encryption and decryption, the GHASH table, the CMAC subkeys and the EAX blocks |
| `AESXTS`, from `AES.xts`                                    | the round keys of both halves of the key                                                           |
| `AESSIV`, from `AES.siv`                                    | the round keys of both halves of the key, the CMAC subkeys and dbl(CMAC(0))                        |
| `Blowfish`, `Twofish`                                       | the key schedule                                                                                   |
| `ChaCha20`, `XChaCha20`, `Salsa20`, `XSalsa20`              | the cipher's copy of the key                                                                       |
| `ChaCha20Poly1305`, `XChaCha20Poly1305`, `XSalsa20Poly1305` | the cipher's copy of the key                                                                       |
| `XOR`                                                       | the cipher's copy of the key                                                                       |

After `dispose()`, every call on the object, or on a mode or converter made
from it, throws a `StateError` instead of going on with a zeroed key. So
does a stream that is still running, at its next chunk. A second
`dispose()` does nothing. The modes of AES, Blowfish and Twofish share the
key schedule of the object that made them, and have no `dispose()` of their
own, so dispose that object:

```dart
final aes = AES(key);
final gcm = aes.gcm();
aes.dispose();
gcm.seal(message); // throws
// StateError: Bad state: The cipher is disposed
```

`AESCMAC` has the `dispose()` that every MAC of hashlib has, which does
nothing for it: its key and subkeys belong to the `AES` object.

## Keys you hold

The key, the nonces, the messages and the outputs in your lists are yours
to zero, with `fillRange(0, list.length, 0)`, when you are done with them.
The key data that `unwrap` returns is a view of the list it decrypted in,
past the 8 bytes it checked, so cipherlib keeps no other copy of it.

`MLKEM`, `FrodoKEM`, `EFrodoKEM`, `XWing`, `MLKEM1024P384`, `X25519`,
`ECDH` and `ECDSA` hold no key, so they have no `dispose()`. Their
`keygen` gives you the decapsulation key or the private key as a
`Uint8List`, yours to zero.
`encaps`, `decaps` and `sharedSecret` give the shared secret as a
`HashDigest`, whose `dispose()` zeroes its bytes, and every list that
shares them. A key derived from it with `hkdf`, from
`package:cipherlib/hashlib.dart`, is a `HashDigest` too:

```dart
final secret = kem.decaps(pair.decapsulationKey, cipherText);
final key = hkdf(secret.bytes, info: toUtf8('chat key'), keyLength: 32);
secret.dispose();
final aead = XChaCha20Poly1305(key.bytes);
key.dispose(); // the cipher keeps its own copy
```

## What cannot be wiped

- **Strings.** A Dart `String` cannot be changed, so text stays in memory
  until the garbage collector reuses the space. `sealString`,
  `encryptString`, `openString` and `decryptString` do not zero the bytes
  they encode the text into or decode it from. Keep secrets as bytes where
  you can, and zero them yourself.
- **Copies the runtime made.** The garbage collector may move a list and
  leave the old copy behind. Zeroing lowers the number of copies; it cannot
  promise none is left.
- **Objects you drop.** An object you never dispose keeps its key until the
  garbage collector reuses its memory.
- **Other code.** A secret you pass to another package, print or log is out
  of cipherlib's reach.

## Errors

An error names what is wrong and gives its length, never the bytes of a
key, a nonce or a message. A 20-byte key for `AES` throws:

```text
Invalid argument (key): length must be one of [16, 24, 32] bytes: 20
```

The `invalidValue` of the `ArgumentError` is the length, 20. An
`AuthenticationException` says only
`AuthenticationException: Message authentication check failed`: not which
check failed, and no byte of the message, the tag or the key.

## Timing

How long an operation takes can leak a secret too:

- Every AEAD compares every byte of a correctly sized tag, even when the
  first byte differs. An incorrectly sized tag can be rejected immediately.
- Compare shared secrets with `isEqual`. It can return immediately for
  identical objects or different byte lengths. For distinct digests of
  equal length it scans both byte arrays in full. Decode text first.
  Parsing, list access and runtime optimizations can all affect timing.
- ML-KEM's decapsulation compares every byte and on a mismatch returns an
  unrelated secret instead of failing.
- FrodoKEM's decapsulation does the same over every number of the two
  matrices, and picks the secret with a mask. Its sampler compares each
  random value with the whole table, with no branch. Its AES sets run the
  table-driven AES below on public values only.
- X25519 runs the same 255 ladder steps for every private key, and swaps
  with a mask instead of a branch. On the VM, the base point takes 64 table
  additions instead: each reads every entry of its table row and keeps one
  with masks, and negates it with a mask, so no table position depends on
  the key.
- ECDH and ECDSA multiply a point by a secret number 4 bits at a time:
  each step reads all 16 entries of its table and keeps one with masks,
  and adds points with complete formulas, the same steps for any two
  points, so no branch or table position depends on the private key or
  the nonce. `verify` works only on public values, and skips steps where
  they are zero.
- DH raises a number to a private key 4 bits at a time, with the same
  masked read of a 16-entry table, and `keygen` and `publicKey` a bit at a
  time, with a masked doubling. The steps depend on the length of the key
  and not on its value. The check of the other side's public key works
  only on that key, and its time depends on it.
- AES looks up tables at positions that depend on the key and the data, and
  so do GHASH and POLYVAL, with a table built from the hash key. Blowfish
  and Twofish look up their key-dependent S-boxes at positions given by the
  data. A cache-timing attack can read such positions.
- AES-FF1 also divides numbers made from the message with the CPU's
  division, which on many processors takes longer for some values.
- ChaCha20 and Salsa20 use only additions, rotations and XORs, with no
  table to look up. Where an attacker can time many operations closely,
  prefer `XChaCha20Poly1305`.
- `AES.xts` compares the two halves of its key in full, even after a
  mismatch.
- Pure Dart makes no promise of constant time: the compilers and the CPU
  decide. Weigh that where side channels matter, for ML-KEM, FrodoKEM,
  X-Wing, MLKEM1024-P384, X25519, ECDH, DH and ECDSA too.

[SECURITY.md](../SECURITY.md) describes the security model and how to
report a vulnerability.

## Next

- [The stream format](stream-format.md): the stream key that a `sealer`
  derives and zeroes.
- [Nonces and limits](nonces-and-limits.md): why a nonce never repeats.
- [Key encapsulation](key-encapsulation.md): the keys of ML-KEM, X-Wing,
  MLKEM1024-P384, FrodoKEM, X25519, ECDH and DH.
- [Signatures](signatures.md): the keys and nonces of ECDSA.

[All guides](README.md) · Next: [The stream format](stream-format.md)
