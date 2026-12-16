import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

Future<void> main() async {
  final aes = AES(randomBytes(32));
  final gcm = aes.gcm();
  final aad = toUtf8('backup-2026-12.tar');

  // 200 KiB in pieces of 64 KiB, as File.openRead gives them
  final data = randomBytes(200 * 1024);
  final pieces = [
    for (int i = 0; i < data.length; i += 65536)
      data.sublist(i, i + 65536 < data.length ? i + 65536 : data.length),
  ];

  // Each chunk of 64 KiB is sealed on its own, under a key derived for this
  // stream from a new random salt.
  final sealed = await Stream<List<int>>.fromIterable(pieces)
      .transform(gcm.sealer(aad: aad))
      .expand((chunk) => chunk)
      .toList();

  // The opener gives out a chunk only once its tag matches.
  final opened = await Stream<List<int>>.value(sealed)
      .transform(gcm.opener(aad: aad))
      .expand((chunk) => chunk)
      .toList();

  print('AES-256-GCM sealer and opener');
  print('message: ${data.length} bytes');
  print('sealed : ${sealed.length} bytes (16 salt, 4 tags of 16)');
  print('opened : ${toHex(opened) == toHex(data)}');

  // A stream cut at a chunk boundary does not open.
  try {
    gcm.opener(aad: aad).convert(sealed.sublist(0, 16 + 65536 + 16));
    print('cut    : opened (unexpected)');
  } on AuthenticationException {
    print('cut    : rejected');
  }
  aes.dispose();
}
