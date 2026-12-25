# Architecture

This guide is for people who change cipherlib itself. It shows where the
code lives, how a call reaches the loop that encrypts, and the rules that
keep secrets out of errors and out of memory. [AGENTS.md](../AGENTS.md), the
repository's rules, holds them in full, with the code that looks like a
mistake and is not.

## Where the code lives

```text
lib/
  cipherlib.dart          the public library: exports src/cipherlib_base.dart
  codecs.dart, hashlib.dart, random.dart
                          re-export hashlib, the one runtime dependency
  src/
    cipherlib_base.dart   exports each family library through a show list
    aes.dart, blowfish.dart, chacha20.dart, ec.dart, ecvrf.dart,
    frodokem.dart, hpke.dart, hybrid.dart, mlkem.dart, rsa.dart,
    salsa20.dart, twofish.dart, x25519.dart, xor.dart
                          one library per family: its imports and parts
    xchacha20.dart, chacha20_poly1305.dart, xchacha20_poly1305.dart,
    xsalsa20.dart, xsalsa20_poly1305.dart
                          parts of the chacha20 and salsa20 libraries
    algorithms/           the ciphers and modes, as parts; padding.dart
    core/                 the code the families share, one concern a file
    utils/                nonce.dart (the Nonce helpers) and wipe.dart
```

A family is one library whose files are its `part`s, such as `chacha20.dart`
with ChaCha20, XChaCha20 and their two AEADs. Parts see each other's private
names, so the code a family shares, such as `_chachaState` and
`_ChaChaStream`, stays private. Nothing is public until
`cipherlib_base.dart` names it in a `show` list, kept in alphabetical order
for the `combinators_ordering` lint. A test that needs an internal imports it
from `package:cipherlib/src/`, as the tests of `AESCore` and of the ML-KEM
hooks do; an internal never goes into a `show` list for a test.

A name that starts with `_` is private to its library. One that starts with
`$`, such as `CipherSink.$process` or `AESCore.$encryptAt`, is internal to
the package: public so that another library can call or override it, and
never exported. A public class that nothing extends is `final`. `Padding`
and `KEMBase` stay open for users, and a user's own cipher is a plain
`Converter<List<int>, List<int>>`, as `test_integration/src/extending.dart`
shows.

## The shared code

| File in `core/`                 | What it holds                                                                   |
| ------------------------------- | ------------------------------------------------------------------------------- |
| `checks.dart`                   | `lengthError`, `disposedError` and `validateLength`                             |
| `converter.dart`                | `CipherConverter` and `CipherSink`, under the converters of every cipher        |
| `block_modes.dart`              | `padMessage`, and the padded sinks `BlockEncryptSink` and `BlockDecryptSink`    |
| `aead.dart`                     | the public `AEAD` interface and `AuthenticationException`                       |
| `aead_core.dart`                | `AEADCore` and `AEADMessage`; its part `aead_stream.dart` is the chunked stream |
| `poly1305_aead.dart`            | `Poly1305AEAD`, `Poly1305Layout` and `Keystream`                                |
| `kem.dart`                      | `KEMBase`, `KEMKeyPair` and `KEMSecret`                                         |
| `key_pair.dart`                 | `KeyPair`, the private and public key of X25519, ECDH, DH and ECDSA             |
| `signature.dart`                | `SignatureBase`, which `ECDSA` extends                                          |
| `der.dart`, `pem.dart`          | the strict DER reader and writer, and the PEM text of RFC 7468, under RSA keys  |
| `aes.dart`                      | `AESCore`, a library of its own, outside the exports                            |
| `blowfish.dart`, `twofish.dart` | the block functions, parts of their family libraries                            |

The tables in `core/aes.dart`, `core/blowfish.dart` and `core/twofish.dart`
come after a line that names the tool which printed them, such as
``// Output from `dart run tool/aes_cache_gen.dart` ``. To change a table,
change its generator, run it, and paste what it prints.

## From a call to an engine

Every cipher has one of five shapes:

- **Stream cipher:** `XOR`, `ChaCha20`, `XChaCha20`, `Salsa20`, `XSalsa20`.
  A keyed object with `encrypt`, `decrypt`, `encryptor()` and `decryptor()`.
- **Block mode:** `AESCBC` and every other mode of `AES`, `Blowfish` and
  `Twofish`, made from the keyed object and sharing its round keys.
- **AEAD:** `ChaCha20Poly1305`, `XChaCha20Poly1305`, `XSalsa20Poly1305`,
  `AESGCM`, `AESCCM`, `AESGCMSIV`, `AESSIV`, `AESEAX` and `AESOCB`. Each
  implements `AEAD` and hands every call to a private subclass of
  `AEADCore`.
  `AESSIV`, the part `aes_modes/siv.dart`, holds an `AES` object for each
  half of its key, and runs S2V on the CMAC steps of `aes_modes/cmac.dart`.
  `AESEAX`, the part `aes_modes/eax.dart`, runs OMAC on the same steps,
  from three blocks the `AES` object makes on the first `eax()`, and
  holds back the last 1 to 16 bytes of the ciphertext as CMAC's sink does.
  `AESOCB`, the part `aes_modes/ocb.dart`, takes the offsets L_$ and L_0
  from the CMAC subkeys, makes the others each message needs, and
  encrypts or decrypts each block once, feeding its checksum as it goes.
- **Key wrap:** `AESKW` and `AESKWP`, the parts `aes_modes/kw.dart` and
  `aes_modes/kwp.dart`, with `wrap` and `unwrap` and no converter: each
  call reads the key data six times, so it has no stream. `AESKWP` runs
  the steps of `AESKW` on its padded input, or one AES block when that
  input is 8 bytes.
  `AESFF1`, the part `aes_modes/ff1.dart`, has the same shape: `encrypt`
  and `decrypt` on numerals, and no converter. Its ten rounds change the
  two halves of one copy of the input in turn. While r^v is at most 2^31,
  as for a card number, each half is one `int`; longer input takes limbs
  that stay below 2^31, exact on the web, and divides by multiplying with
  a reciprocal wherever the product fits in 64 bits.
- **MAC:** `AESCMAC`, the part `aes_modes/cmac.dart`, a MAC of hashlib: it
  extends `HashBase` with `MACHashBase`, so `sign`, `verify`, `string` and
  `bind` come from hashlib, and its sink extends `MACSinkBase`. The sink
  holds back the last 1 to 16 bytes until more come or the tag is asked
  for, as the last block takes a subkey.

`ChaCha20(key)` checks the key and reads it into a `Uint32List`, which is
all the object holds. `encrypt(message, nonce: nonce)` then builds the input
block for the nonce and counter, which checks the nonce and that the object
is not disposed. It checks that the message ends before the counter wraps,
copies the message once into a new list, and XORs the keystream into that
list in place, whole 64-byte blocks a 32-bit word at a time. Last, it zeroes
the input block and the keystream block.

That loop is the engine. Each mode has one, whose sink runs a chunk in one
pass and carries to the next chunk only what the mode needs: a keystream
position, a partial block, a chain value or a counter. `encrypt` runs the
same engine over the whole message, and a separate one-shot loop stays only
where a measurement shows the engine slower.

`encryptor()` returns a `CipherConverter`. Its `convert` does what `encrypt`
does, and each chunked conversion, which `Stream.transform` starts, gets a
new `CipherSink`:

- `add` passes the output of each chunk on as one new list, never a reused
  buffer, and skips an empty one.
- `close` passes on what `$finish()` returns, such as a padded last block or
  a tag. After it, `add` throws `StateError('The message was already
  closed')`.
- Every converter is a `Converter<List<int>, List<int>>` whose lists are
  `Uint8List`s, so its stream pipes into an `IOSink`.
- A converter bound to an IV or a nonce is made with `once:`, and a second
  use throws, such as `StateError('The IV of this encryptor was already
  used')`. A decryptor can be used again.

A block mode works the same way. `AES(key)` computes the round keys once,
`aes.cbc()` shares them, and `cbc.encrypt(message, iv: iv)` pads the message
into a new list with `padMessage`, then encrypts its words in place. The
stream sink of a padded mode extends `BlockEncryptSink`, which keeps a
partial block between chunks and pads it at the end, or `BlockDecryptSink`,
which holds back the last block until the end to remove its pad.

## The AEAD core

A subclass of `AEADCore` gives its sizes (`nonceSize`, `tagSize`,
`maxLength`), `check()`, which throws after `dispose()`, and
`begin(nonce, aad, length)`. `begin` starts one message and returns an
`AEADMessage`: its keystream (`xor`), its MAC (`authenticate`), `finish()`,
which returns the tag, and `erase()`.

The core does the rest, once for every AEAD:

- It checks the nonce, the additional data and the length, and copies the
  nonce. `seal` draws a random nonce and puts it in front, and refuses a
  nonce under 12 bytes (`canSeal`).
- It puts the tag after the ciphertext, or in front of it (`tagFirst`).
- It compares tags in `_sameTag`, which reads all `tagSize` bytes whatever
  they hold.
- It checks the tag before it decrypts a byte, as the MAC reads the
  ciphertext. CCM, GCM-SIV, SIV and OCB MAC the message (`macsMessage`),
  so the core decrypts first and zeroes the output if the tag does not
  match. GCM-SIV and SIV also override `AEADMessage.decrypt`, as their
  keystream starts from the received tag. OCB decrypts its blocks in
  `xor`, which feeds its checksum too, so its `authenticate` does nothing.
- It holds `encryptor` and `unverifiedDecryptor`, the single-tag streams,
  which only `AESGCM`, `ChaCha20Poly1305` and `XChaCha20Poly1305` expose.
  The unverified sink holds back the last `tagSize` bytes and checks the
  tag when the stream ends.

A failed check throws `AuthenticationException`, which never says which
check failed.

## The Poly1305 AEADs

`Poly1305AEAD` is the `AEADCore` of the three Poly1305 ciphers, with a
16-byte tag. A cipher gives its `layout`, and `start(nonce, otk)`, which
returns the `Keystream` of one message and writes its 32-byte one-time key
into `otk`. `Poly1305Message` feeds hashlib's `Poly1305Sink` in the order
the layout sets, and zeroes the one-time key once Poly1305 has read it.

| `Poly1305Layout` | Used by                                 | The tag covers                                                                    |
| ---------------- | --------------------------------------- | --------------------------------------------------------------------------------- |
| `padded`         | `ChaCha20Poly1305`, `XChaCha20Poly1305` | the AAD and the ciphertext, each padded with zeros to 16 bytes, then both lengths |
| `unpadded`       | `ChaCha20Poly1305.original`             | the AAD, its length, the ciphertext and its length, with no padding               |
| `secretbox`      | `XSalsa20Poly1305`                      | the ciphertext alone, and the tag goes in front                                   |

Each length is 8 bytes, least significant first. In ChaCha20, block 0 of the
keystream makes the one-time key and the message starts at block 1; in
secretbox, the first 32 bytes do, and the message starts at byte 32. A
change to what the tag covers, or its order, needs the vectors of RFC 8439
first.

## The chunked stream

`sealer` and `opener` live in `core/aead_stream.dart`, and every AEAD gets
them from the core. A cipher adds `streamName`, such as `AES-GCM`,
`streamKey()`, a copy of its key, and `streamCore(key)`, the same algorithm
under another key with a 12- or 24-byte nonce and a 16-byte tag.
`ChaCha20Poly1305.original` refuses in `checkStream()`: its 8-byte nonce
does not fit the format.

A stream starts with a random 16-byte salt. HKDF-SHA256 of the key, with
the salt and the info `cipherlib/stream/v1/` and `streamName`, gives the key
of the stream, and each chunk of 64 KiB is sealed under it with a nonce of
its number and a last-chunk flag. The sealer holds back one chunk until a
byte after it shows that it is not the last. The opener gives a chunk out
only once its tag matches and the next byte, or the end, shows whether it
was the last; after a failed check, every later call throws.

The format is frozen. Data sealed by one release must open in every later
one, and a change to the format would still round-trip, so no test of the
code alone would catch it. The salt, the info, the chunk size, the tag size
and the nonce change only with a new version string.
`test/aead_chunked_contract.dart` builds streams by hand to hold the code to
the format, and [The stream format](stream-format.md) gives it byte by byte.

## Checks and errors

`core/checks.dart` holds the errors every cipher shares. `lengthError`
throws an `ArgumentError` that names the parameter and gives its length,
never its bytes: `Invalid argument (key): length must be one of [16, 24, 32]
bytes: 20`. `disposedError` throws `StateError('The cipher is disposed')`.
No error in `lib/` holds a key, a nonce, a keystream or internal state.

| Error                     | Thrown for                                                                      |
| ------------------------- | ------------------------------------------------------------------------------- |
| `ArgumentError`           | a key, nonce, IV, counter or tag of the wrong size, and input past a limit      |
| `RangeError`              | an option outside its range, such as `counterBits`, `sbyte` or GCM's `tagSize`  |
| `AuthenticationException` | a tag that does not match, or input too short to hold one                       |
| `StateError`              | a disposed cipher, a reused encryptor, and a wrong pad or input size in a mode  |
| `UnsupportedError`        | `seal` with a nonce under 12 bytes, and the chunked stream of the original form |

The tests assert each type and message exactly. A change to one is a
decision for the maintainer, never a cleanup.

## Keys, wipes and dispose

- An object holds only its key and the key's schedule. The nonce, IV, tweak
  and additional data come with each call. A key made from a nonce, such as
  the HChaCha20 subkey of XChaCha20, or the key of a chunked stream, is made
  for its call or stream and never kept.
- The factory copies the key once. A call copies what it keeps, and never
  changes the caller's lists.
- Round keys, GHASH tables, CMAC subkeys and key states belong to the
  keyed object, and only `dispose()` zeroes them. It then marks the object
  disposed: every later call throws, and so does a running stream, at its
  next chunk.
- What a call makes for itself is zeroed when it ends or fails:
  `AEADMessage.erase()` after the tag, `AEADCore.eraseKey()` when a chunked
  stream ends or fails, and a sink's keystream or MAC in `$finish`.
- A stream that goes on after an error, such as a chunk refused for its
  length, keeps its state: zeroed state would encrypt the next chunk with a
  known keystream. For the same reason, `CipherSink` refuses `add` after
  `close`.

`wipe()` in `utils/wipe.dart` zeroes any typed list: a `Uint32List` of up to
256 words in place, 8 words a step, and anything else as bytes. Its two
loops and every `erase()` are never inlined. They run once per message, and
inlined they made the functions that call them several times larger.
[Secrets in memory](secrets-and-memory.md) describes what users see.

## ML-KEM, X25519, the hybrids, the curves and the web twins

`src/mlkem.dart` is one library: `MLKEM` on `KEMBase`, the K-PKE layer and
the encodings, as parts in `algorithms/mlkem/`. Its kernels, the NTTs, the
products in the NTT domain and the samplers, have two versions, and the app
picks one when it is compiled:

```dart
import 'algorithms/mlkem/arith_64bit.dart'
    if (dart.library.js_interop) 'algorithms/mlkem/arith_32bit.dart';
```

`dart.library.js_interop` is true on dart2js and on dart2wasm, so both run
the 32-bit file. It follows the reference implementation, with products in
the Montgomery domain that stay exact in a double, below 2^53, and never
shifts a value that may be negative, which dart2js can turn into its
unsigned 32-bit form. The 64-bit file keeps every value in the normal
domain: a product by a known zeta takes Shoup's form, a dot product sums in
64 bits and reduces once, and the samplers write the words of hashlib's
Keccak state and read its output words, with no copy. The two files stay
separate libraries, not parts, so that the import can choose. They agree on
every value the K-PKE layer reads as it is, and `mlkem_arith_test.dart`
runs both on the VM against the algorithms of FIPS 203 and against each
other; a change to the 32-bit file is also tested with `dart test -p node`.

`src/x25519.dart` does the same for X25519. Its `algorithms/x25519/`
twins each hold the field arithmetic modulo 2^255 - 19 and the whole
ladder: `arith_64bit.dart` keeps an element in ten limbs of 26 and 25
bits, whose products fit in 64 bits, and `arith_32bit.dart` in sixteen
limbs of 16 bits, whose products stay below 2^53. Since each twin holds the
ladder, a VM test runs both against every vector. For the base point, which
`keygen` and `publicKey` multiply, `arith_64bit.dart` takes ref10's
fixed-base method instead: 64 additions of points from a 60 KiB table,
built on first use, on the Edwards form of the curve, 2.65x faster than
its ladder. The web twin keeps the ladder, and a VM test checks the two
paths against each other.

`src/hybrid.dart` holds the hybrid KEMs, as parts in `algorithms/hybrid/`.
It builds `XWing` on the two, with no arithmetic of its own:
`MLKEM.kem768()` makes the keys and decapsulates, the `$encapsInternal`
hook encapsulates from the given randomness, and `X25519` and the
unchecked `$x25519` hook make the other half. So both twins of each run
under it, as the platform picks. The two KEMs share the seed expansion and
the combiner, which differ only in a length and a label.

`src/ec.dart` holds the curves of the form y^2 = x^3 - 3x + b, P-256,
P-384 and P-521, and secp256k1, y^2 = x^3 + 7, with `ECDH` and `ECDSA` on
them and `Schnorr` on the last, as parts in `algorithms/ec/`. The points,
the scalar multiplications and the algorithms are shared code, written
once for any such curve; a curve is its constants and sizes, in
`p256.dart`, `p384.dart`, `p521.dart` and `secp256k1.dart`. The point
formulas alone differ by form: `curve.dart` has those of a = -3, and
`curve_a0.dart` those of a = 0.
The Brainpool curves, whose a is a random number, run on the twisted
curves of RFC 5639, where a is -3: `bp256.dart`, `bp384.dart` and
`bp512.dart` hold the constants of the twists. A point (x, y) of the
curve is (x u^2, y u^3) on its twist, and those factors are folded into
the constants that take a coordinate into Montgomery form and back, so
the twist costs nothing and everything between is the code of a = -3.
Under them, the twins in `algorithms/ec/` hold Montgomery multiplication
modulo any odd number, the same names in each, with the constants of the
curves as limbs: `arith_64bit.dart` in 32-bit limbs, whose products fit
in 64 bits, and `arith_32bit.dart` in 16-bit limbs, whose products stay
below 2^53. The VM twin also has the products, squares, sums and
differences of each curve written out, in its parts `p256_64bit.dart`,
`p384_64bit.dart`, `p521_64bit.dart`, `k256_64bit.dart`,
`bp256_64bit.dart`, `bp384_64bit.dart` and `bp512_64bit.dart`. A VM test
checks both twins against `BigInt`. The twins
of ML-KEM, X25519 and the curves are the only code tuned for the web.

`src/hybrid.dart` builds `MLKEM1024P384` as it builds `XWing`, with no
arithmetic of its own: `MLKEM.kem1024()` and
`$encapsInternal` make the ML-KEM-1024 half, and the `$p384Group` hook of
`src/ec.dart` the P-384 half. That hook takes the private key from a seed
as the hybrid KEM draft's RandomScalar does, refusing 0 and n or more,
then makes its public point and, for an uncompressed point it has checked,
the x-coordinate of the product.

`src/frodokem.dart` holds `FrodoKEM` and `EFrodoKEM`, as parts in
`algorithms/frodokem/`: the two classes over one private parameter set,
the three algorithms of the draft in `scheme.dart`, and the sampler, the
packing and the small products in `matrix.dart`. Nearly all of an
operation is one product with the n by n matrix A, which is made a row at
a time from a seed and never kept, and that product has twins,
`matrix_64bit.dart` and `matrix_32bit.dart`. The web twin multiplies
number by number, with sums that stay below 2^31. The VM twin keeps a row
of A in 64-bit words, puts two rows of the secret matrix into one
multiplier, so that one multiplication gives two sums, writes the words of
hashlib's Keccak state for a SHAKE128 row, and takes the first two rounds
of AES for a row from two small tables made once a key, which
`AESCore.$byteMix` and `$encryptFromRound2` allow: the blocks of a row
differ in two bytes only. `frodokem_matrix_test.dart` runs both twins on
the VM against the matrix and the products of the draft.

`src/hpke.dart` holds `HPKE` and its two contexts, as parts in
`algorithms/hpke/`: the suite and the public classes in `hpke.dart`, the
Diffie-Hellman KEMs in `dhkem.dart`, the key schedule and the context in
`context.dart`, and the labeled extract and expand that both use in
`labeled.dart`. It adds no arithmetic of its own: the groups are
those of `x25519.dart` and `ec.dart`, the ciphers are `AESGCM` and
`ChaCha20Poly1305`, and the labeled extract and expand run on hashlib's
HMAC and HKDF. Each `HPKEKEM` value holds its group as a constant object,
and each `HPKEAEAD` value the constructor of its cipher, so a program
that names one suite links one curve and one cipher.

`src/ecvrf.dart` holds `ECVRF`, in `algorithms/ecvrf/ecvrf.dart`: the
class and its two suites as constant objects, so a program that names one
curve links only that one. The work is in the libraries of the curves.
`algorithms/ec/vrf.dart`, a part of `ec.dart`, has the P-256 suites on
the work list and the multiplications of ECDSA, with the simplified SWU
map written as moves under masks; its nonces are those of
`algorithms/ec/rfc6979.dart`, which ECDSA shares.
`algorithms/ed25519/vrf.dart`, a part of `ed25519.dart`, has the
edwards25519 suites, and the twins
`vrf_64bit.dart` and `vrf_32bit.dart`, parts of the X25519 twins, the
four steps on the curve that Ed25519 lacks: a multiple of any point by a
secret scalar, a double multiple by public ones, the cofactor, and the
Elligator 2 map. `core/xmd.dart` is expand_message_xmd of RFC 9380,
which both maps read their field element from.

`src/rsa.dart` holds the RSA keys, as parts in `algorithms/rsa/`:
`key.dart` reads, checks and writes them, `keygen.dart` makes them, and
`bignum.dart` holds the numbers under both, as limbs in a `Uint32List`,
with every step that touches a secret taken in a fixed order: the masked
sums, the division a bit at a time, the greatest common divisor in a fixed
number of steps, and the exponentiation by a fixed window of 4 bits whose
table is read whole. `BigInt` is not used, since its time follows its
values. The twins hold the Montgomery product and square modulo any odd
number: `arith_64bit.dart` in 28-bit limbs, four rows a pass, with the
carries left in 64-bit slots for 64 rows, and `arith_32bit.dart` in 20-bit
limbs kept as doubles, summed a column at a time below 2^53. A private-key
operation works modulo each prime, on an input blinded by a random number
that the key keeps and squares from one use to the next, and checks its
result with the public key before it returns. `signature.dart` holds
`RSAPSS` and `RSAPKCS1`: each encodes a digest as RFC 8017 does and runs one
operation of a key, and a verification builds or opens the encoding from
public values only. `encryption.dart` holds `RSAOAEP` and `RSAKEM`:
RSAES-OAEP gathers every check of a decoded message into one number, reads
each byte whatever it holds, and branches once at the end, and RSA-KEM
draws numbers of as many bits as the modulus until one is below it. The
hooks `$rsaPrivate` and `$rsaPublic` are the two operations of RFC 8017
with no padding, and `$rsaPssSign`, `$rsaOaepEncrypt` and `$rsaKemEncaps`
run with the salt, the seed or the number given, for the tests and the
benchmark.

`DH` is in the same library, as parts in `algorithms/dh/`, on the same
numbers. `groups.dart` holds the ten groups as two constants, the first
8064 bits of e and of pi in words of 32 bits: a prime of RFC 7919 or RFC 3526 is 64 bits of
ones, a run of those bits plus a small number, and 64 bits of ones.
`dh.dart` builds the prime of a call, raises 2 to a private key by a square
and a masked doubling a bit, and a public key by the fixed window of RSA,
over the bits of the key alone. It checks that a public key has the order
q by its Legendre symbol, which for a safe prime says the same as the q-th
power and takes a small part of its time; that check works on a public
value, and its time follows it.

## Speed

The VM comes first: a change that makes the VM faster is wanted even when
the web gets slower, as long as the web stays correct. Hot state lives in
`Uint32List` words, rounds are unrolled into local variables, and small hot
functions carry both `@pragma('vm:prefer-inline')` and
`@pragma('dart2js:prefer-inline')`. The AES modes copy each block into a plain
`Uint32List` before the block function, because one mode that passed a view
made every AES mode slower. Duplicated helpers, such as `_rotl32` in each
file, are on purpose too.

## Next

- [Contributing](contributing.md): the checks every change passes, and
  adding a cipher end to end.
- [Testing](testing.md): the outside references and the contract tests.
- [The stream format](stream-format.md): the chunked format, byte by byte.

[All guides](README.md) · Next: [Contributing](contributing.md)
