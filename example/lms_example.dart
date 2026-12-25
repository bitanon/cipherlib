import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';

// The first test case of RFC 9858, appendix A: a key of one level, a tree
// of 32 one-time keys on SHA-256/192 (LMS_SHA256_M24_H5 with
// LMOTS_SHA256_N24_W8)
final publicKey = fromHex(
  '000000010000000a00000008202122232425262728292a2b2c2d2e2f2c571450'
  'aed99cfb4f4ac285da14882796618314508b12d2',
);

final signature = fromHex(
  '0000000000000005000000080b5040a18c1b5cabcbc85b047402ec6294a30dd8'
  'da8fc3dae13b9f0875f09361dc77fcc4481ea463c073716249719193614b835b'
  '4694c059f12d3aedd34f3db93f3580fb88743b8b3d0648c0537b7a50e433d7ea'
  '9d6672fffc5f42770feab4f98eb3f3b23fd2061e4d0b38f832860ae76673ad1a'
  '1a52a9005dcf1bfb56fe16ff723627612f9a48f790f3c47a67f870b81e919d99'
  '919c8db48168838cece0abfb683da48b9209868be8ec10c63d8bf80d36498dfc'
  '205dc45d0dd870572d6d8f1d90177cf5137b8bbf7bcb67a46f86f26cfa5a44cb'
  'caa4e18da099a98b0b3f96d5ac8ac375d8da2a7c248004ba11d7ac775b921835'
  '9cddab4cf8ccc6d54cb7e1b35a36ddc9265c087063d2fc6742a7177876476a32'
  '4b03295bfed99f2eaf1f38970583c1b2b616aad0f31cd7a4b1bb0a51e477e94a'
  '01bbb4d6f8866e2528a159df3d6ce244d2b6518d1f0212285a3c2d4a927054a1'
  'e1620b5b02aab0c8c10ed48ae518ea73cba81fcfff88bff461dac51e7ab4ca75'
  'f47a6259d24820b9995792d139f61ae2a8186ae4e3c9bfe0af2cc717f424f41a'
  'a67f03faedb0665115f2067a46843a4cbbd297d5e83bc1aafc18d1d03b3d894e'
  '8595a6526073f02ab0f08b99fd9eb208b59ff6317e5545e6f9ad5f9c183abd04'
  '3d5acd6eb2dd4da3f02dbc3167b468720a4b8b92ddfe7960998bb7a0ecf2a26a'
  '37598299413f7b2aecd39a30cec527b4d9710c4473639022451f50d01c045712'
  '5da0fa4429c07dad859c846cbbd93ab5b91b01bc770b089cfede6f651e86dd7c'
  '15989c8b5321dea9ca608c71fd862323072b827cee7a7e28e4e2b999647233c3'
  '456944bb7aef9187c96b3f5b79fb98bc76c3574dd06f0e95685e5b3aef3a54c4'
  '155fe3ad817749629c30adbe897c4f4454c86c490000000ae9ca10eaa811b22a'
  'e07fb195e3590a334ea64209942fbae338d19f152182c807d3c40b189d3fcbea'
  '942f44682439b191332d33ae0b761a2a8f984b56b2ac2fd4ab08223a69ed1f77'
  '19c7aa7e9eee96504b0e60c6bb5c942d695f0493eb25f80a5871cffd131d0e04'
  'ffe5065bc7875e82d34b40b69dd9f3c1',
);

void main() {
  // HSS and LMS verify: signing and key generation belong in a hardware
  // module, which keeps the state of the key
  const hss = HSS();

  // 1. A device holds the 52-byte public key of its vendor. The key names
  //    its own parameter set, so there is nothing to choose
  final message = toUtf8('Test message for SHA256-192\n');
  print('${hss.name}, a ${signature.length}-byte signature');

  // 2. It checks that an update comes from the vendor, unchanged
  final ok = hss.verify(publicKey, message, signature);
  print('  the message verifies: $ok'); // true

  // 3. A changed message fails
  final changed = toUtf8('Test message for SHA256-192');
  final forged = hss.verify(publicKey, changed, signature);
  print('  a changed message verifies: $forged'); // false

  // 4. A key of one level is an LMS key behind 4 bytes, the number of
  //    levels, and its signature an LMS signature behind 4 bytes
  const lms = LMS();
  final inner = lms.verify(publicKey.sublist(4), message, signature.sublist(4));
  print('${lms.name}: the tree inside verifies: $inner'); // true
}
