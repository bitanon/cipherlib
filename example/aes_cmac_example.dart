import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  // A key shared by the sender and the receiver, and nothing else: CMAC
  // needs no nonce, and it encrypts nothing
  final aes = AES(randomBytes(16));
  final cmac = aes.cmac();

  // The sender sends the message with its 16-byte tag. A message sent
  // again keeps a valid tag, so it carries a counter that goes up with
  // each message, and the receiver refuses one it has seen
  const message = 'n=1042; turn the heating to 21 degrees';
  final tag = cmac.string(message);
  print('${cmac.name}: ${tag.hex()}');

  // The receiver checks the tag, then the counter, before it acts on the
  // message
  print('unchanged: ${cmac.verify(tag.bytes, toUtf8(message))}');
  print('changed: ${cmac.verify(tag.bytes, toUtf8('$message!'))}');

  // A sink takes the message in chunks, as it arrives
  final sink = cmac.createSink()
    ..add(toUtf8('n=1042; turn the heating '))
    ..add(toUtf8('to 21 degrees'));
  print('in chunks: ${sink.digest().hex() == tag.hex()}');

  // A protocol may fix a shorter tag, the start of the full one, such as
  // LoRaWAN's 4 bytes; a guess passes it once in about 4 billion tries
  final mic = aes.cmac(tagSize: 4).string(message);
  print('4-byte tag: ${mic.hex()}');

  aes.dispose();
}
