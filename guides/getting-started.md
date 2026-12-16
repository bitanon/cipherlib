# Getting started

This guide installs cipherlib, makes a key, encrypts a message and a string
so that any change to them is caught, and shows what happens when it is.

## Install

```sh
dart pub add cipherlib
```

One import brings in every cipher:

```dart
import 'package:cipherlib/cipherlib.dart';
```

Three more libraries re-export the packages cipherlib is built on, so you
need no other dependency. `codecs.dart` holds the hex and UTF-8 codecs of
[convertlib](https://pub.dev/packages/convertlib), `random.dart` the secure
random values of [hashlib](https://pub.dev/packages/hashlib), and
`hashlib.dart` its hashes, MACs and key derivations:

```dart
import 'package:cipherlib/codecs.dart'; // toHex, fromHex, toUtf8, fromUtf8
import 'package:cipherlib/random.dart'; // randomBytes
import 'package:cipherlib/hashlib.dart'; // sha256, hkdf, ...
```

cipherlib is pure Dart, so the same code runs on the VM, in Flutter on
mobile and desktop, and on the web, compiled with dart2js or dart2wasm.

## Make a key

A key for the cipher of this guide is 32 random bytes:

```dart
final key = randomBytes(32);
```

`randomBytes` reads a secure random generator. Anyone with the key can
open every box sealed with it, and seal boxes that open as genuine, so keep
it secret.

## Seal and open a message

`seal` encrypts a message and adds a tag that proves the result was not
changed. `open` checks the tag, then returns the message:

```dart
final aead = XChaCha20Poly1305(key);
final box = aead.seal(toUtf8('Meet me at noon'));
final message = aead.open(box);
fromUtf8(message); // 'Meet me at noon'
```

`seal` picks a new random nonce for every message, so sealing the same
message twice gives two different boxes. The box holds that nonce, then the
ciphertext, then the tag: 24 + 15 + 16 = 55 bytes here. `open` reads the
nonce from the front of the box, and checks the tag before it returns any
byte of the message.

XChaCha20-Poly1305 is the cipher to start with, and
[Choosing a cipher](choosing-a-cipher.md) explains why. Every authenticated
cipher in cipherlib has the same calls, so `AES(key).gcm()` in place of
`XChaCha20Poly1305(key)` leaves the rest of the code as it is.

## Seal and open text

`sealString` encodes text as UTF-8 and seals it, and `openString` opens the
box and decodes the text:

```dart
final sealed = aead.sealString('Meet me at noon');
aead.openString(sealed); // 'Meet me at noon'
```

Both take another `Charset` from `codecs.dart` as `encoding:`.

## A changed box

When a byte of the box changes on the way, `open` refuses it:

```dart
box[30] ^= 1;
aead.open(box); // throws
```

```text
AuthenticationException: Message authentication check failed
```

It throws the same exception for a box made with another key, a box cut
short, or a box opened with other additional data (below), and returns no
byte of the message. Catch it where your program reads boxes it did not
make itself:

```dart
try {
  final message = aead.open(box);
} on AuthenticationException {
  // the box was changed, or not made with this key
}
```

Additional data is bytes that the tag covers but that are not encrypted,
such as a header sent in the clear. `open` needs the same bytes:

```dart
final box = aead.seal(message, aad: toUtf8('to: alice'));
aead.open(box, aad: toUtf8('to: alice')); // the message
aead.open(box); // throws AuthenticationException
```

## Dispose

When you are done with a key, `dispose()` zeroes the cipher's copy of it.
Any later call throws `StateError: Bad state: The cipher is disposed`:

```dart
aead.dispose();
```

An AES mode shares the key of its `AES` object, so call `dispose()` on that
object: `aes.dispose()` stops every mode made from it.

## Next

- [Choosing a cipher](choosing-a-cipher.md): which cipher fits your task.
- [Large data and files](large-data.md): seal a file that does not fit in
  memory.
- The runnable [examples](../example/), such as
  [cipherlib_example.dart](../example/cipherlib_example.dart) and
  [sealer_example.dart](../example/sealer_example.dart).

[All guides](README.md) · Next: [Choosing a cipher](choosing-a-cipher.md)
