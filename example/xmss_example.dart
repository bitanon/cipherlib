import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';

// A key of XMSS-SHA2_10_192, a tree of 1024 one-time keys on SHA-256/192
// (NIST SP 800-208), and the signature of its one-time key number 5, made
// with go-xmssmt and checked with the reference code of RFC 8391
final publicKey = fromHex(
  '0000000d30ed8b0da04b908ec55011c9609445f29077d17441baabd636593ae6'
  'e89ecfd5a330ca8fc5f19b3b0b8aa88ef31845bb',
);

final signature = fromHex(
  '00000005fb4563aaabffaa575c2662645e6087128d5532dd501a5cdb74661076'
  'c86af87c7d115016075eb7aa367c70c7f10bdb01270c75b52d555a2e51e5b15c'
  '55a51bf818af94017b6f0bfb12a3dc3a4db17f1c20a89ae0ac146c3264184509'
  'aa5d42b65018c6755f62d7bdc35661b7a2f7f05211043937eac40d97bc36c87a'
  '0a157d8e83331d73f53a254d3ec043f5c19a6555008405d7b1939a1e95410f01'
  '4acfc78b06899823fa5b3dcf5a457202cc4f89d0edf96c651378ffe07db52c42'
  '23a652d320c72e8386eaa1e7c8d26b0c58d830756d05c023f5505b940b1007c0'
  '06bc00ce4b9cfd07afd4db0662acc52e7c1c17f37080446605eb498c20a390cc'
  'db5c672e0825a8f1ec6a7ca8b59110261fda1249c95b2d74a6c76b46bbf0ea97'
  '786e8878638e07140a7b49afbcef3e56fc022dde4e962df5080622123f4e1fdb'
  'a584b0126e78258305b3a2b069a2c77c5a7713b1e9d787e84b27d264ad52bb02'
  '42041ce71f9b696bdc1ba04d8e178153587f770133d6714eb3bee2df93ef6a54'
  '027b654e468166aecf23684c1a6cbb4808affd5c9ced98a0cab0805bf00b48c6'
  '38e79f4285ffcbc9d071f17d2461d0ef646f13af6ab7815d41dc221ec30f426c'
  '886ca5c2656782a2e656db3cfc26bfcad929c0224f5b4352eed9a5089816f2e3'
  '55d24b18b7397f245ef7ca7de81b6bea9a83cfe45b44eb171af5fb37994b9d34'
  '97f381026af06c9c5e92806da37fd661ea23bcf19754541fd262e6da7fed1538'
  '63a4170b2a6c465b378ad2eef29029d031cc62b37fcec03347de2cbe91d05755'
  'e3a01b7effc13da2213067762519802173a2e9b09ff59ad39691ecaac2ec1454'
  '856bf154e14d7a44bdbd954dde82a1214318f38c4eacb9c0ea3ac5ad5de162c1'
  'e10b43b0aa347eff61aeb7765cdba99bbadd9ff204be33fc44e50926d48657d5'
  'e2f6d73939c91a216cafa0d5fe3992f60d54a1658cb0ca9ba74382df08325125'
  'b9777c0128a79f71f68bc41a7dbc6cab17392fb291e737e806a9950b074ce372'
  '1e5643cb3a41f50b3d70741ab2750bf89d0dbe7355d89cabde6ee81a51dcb8be'
  '8d1261aa4bb8ad22b94118fa5d2e6b6a75350f7694edb100973f597b5a129c21'
  '53734eca86773009936df7eaa4ee7e2e00b890026287214518bc3ad1615978d1'
  'e517ae77d0f541581b32cb75520ac18e43a91cd536d8dc5d4276592af745771c'
  'b5417d6e175c6de6120ec2c1159a21d57dae11acbd95600cc19de55005938d9c'
  'a366ba32c28440535dbebe239524f5503fc2004d9f5ea475d85a75744f6740c5'
  '15bbe1e299308295d17917d30bc0c41baca5d6a7f798acd65d07ed96aab12006'
  '3f7ff4c172c3f31f8fa4100f25db70024f22266acefddf199abff753d99609ae'
  'f48aff981cde03099e62ebf2ddfc5e485d217d6f70efe0033a203d7c9518f0f2'
  'e764c7a1eaa6806f6759ec8c2dc122f3dce65bf2ebd341f77e3247136cab664e'
  '1666782d9b671ca6d8e05ec4ba9ee036cc78d330ddc1b044dec2c609f3988d8a'
  '020509624c040bf2cd28be453dae1bf65d9f5faa7b03e001d1035182fd0bbd89'
  '599f7f100a1c4c0bd31faea65e9b06d052ac68de131486fbe549dd7aa1ec2941'
  '693ff907b2e3553de77ff1264c3a233c2861c66b1a71b614aabe2561380359a7'
  '3c8b4850544f33d715b4870966b5d3e8787834a768800a7a08caa52b11b53716'
  'e34e47d6de5740badda1cd78dc8243d7e2a4c37606d0adac8b78078f27fbeb96'
  '5140a509d6f984be62ac55ed2fd09ea13415beae055102e6668f92af83009f8c'
  '1faa0ee8324a4de90127d0fc89412e4b332417db0217755d3ffddf1ad667fa29'
  'e02a19340c745fe34aee0bcac6484766a3b804d05268385f4ba6fb9917e385e1'
  '8d4a52d6336006da2467fd4041da0c4afeb0bd1147589cf59b24f522c45cdce7'
  '4cde7c1ecbdc2493528f330a7bdab4cc76f393735bf90532a33dd79cf22a28b3'
  'e0ee224c88923214be9fd8d93016b3f944164415864cfad0f04bbf3722fb2c22'
  '73c5104b8783a25a00d0c7402ff0d2e22be8f82b0a3e4a75c34077792db8b7a5'
  'a672248d454f66693a04386b304e811e7e305f95',
);

void main() {
  // XMSS verifies: signing and key generation belong in a hardware module,
  // which keeps the state of the key
  const xmss = XMSS();

  // 1. A device holds the 52-byte public key of its vendor. The key names
  //    its own parameter set, so there is nothing to choose
  final message = toUtf8('Test message for XMSS-SHA2_10_192');
  print('${xmss.name}, a ${signature.length}-byte signature');

  // 2. It checks that an update comes from the vendor, unchanged
  final ok = xmss.verify(publicKey, message, signature);
  print('  the message verifies: $ok'); // true

  // 3. A changed message fails
  final changed = toUtf8('Test message for XMSS-SHA2_10_193');
  final forged = xmss.verify(publicKey, changed, signature);
  print('  a changed message verifies: $forged'); // false

  // 4. XMSS^MT, a tree of trees with a key of the same form, takes the
  //    same call. It numbers its parameter sets apart, so a key goes to
  //    the scheme it was made for: this one is not a key of XMSS^MT
  const xmssmt = XMSSMT();
  try {
    xmssmt.verify(publicKey, message, signature);
  } on ArgumentError catch (e) {
    print('${xmssmt.name} refuses the key: ${e.message}');
  }
}
