// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Hashing to an elliptic curve: the test vectors of RFC 9380.
// https://www.rfc-editor.org/rfc/rfc9380

/// encode_to_curve of two suites of RFC 9380, appendices J.1.2 and J.5.2,
/// by the name of the suite: the tag `dst`, then for each message `msg`,
/// as text, the affine `x` and `y` of its point, big-endian.
const hashToCurveVectors = <String, List<Map<String, String>>>{
  'P256_XMD:SHA-256_SSWU_NU_': [
    {
      'dst': 'QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_NU_',
      'msg': '',
      'x': 'f871caad25ea3b59c16cf87c1894902f7e7b2c822c3d3f73596c5ace8ddd14d1',
      'y': '87b9ae23335bee057b99bac1e68588b18b5691af476234b8971bc4f011ddc99b',
    },
    {
      'dst': 'QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_NU_',
      'msg': 'abc',
      'x': 'fc3f5d734e8dce41ddac49f47dd2b8a57257522a865c124ed02b92b5237befa4',
      'y': 'fe4d197ecf5a62645b9690599e1d80e82c500b22ac705a0b421fac7b47157866',
    },
    {
      'dst': 'QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_NU_',
      'msg': 'abcdef0123456789',
      'x': 'f164c6674a02207e414c257ce759d35eddc7f55be6d7f415e2cc177e5d8faa84',
      'y': '3aa274881d30db70485368c0467e97da0e73c18c1d00f34775d012b6fcee7f97',
    },
    {
      'dst': 'QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_NU_',
      'msg':
          'q128_qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
      'x': '324532006312be4f162614076460315f7a54a6f85544da773dc659aca0311853',
      'y': '8d8197374bcd52de2acfefc8a54fe2c8d8bebd2a39f16be9b710e4b1af6ef883',
    },
    {
      'dst': 'QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_NU_',
      'msg':
          'a512_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'x': '5c4bad52f81f39c8e8de1260e9a06d72b8b00a0829a8ea004a610b0691bea5d9',
      'y': 'c801e7c0782af1f74f24fc385a8555da0582032a3ce038de637ccdcb16f7ef7b',
    },
  ],
  'edwards25519_XMD:SHA-512_ELL2_NU_': [
    {
      'dst': 'QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_NU_',
      'msg': '',
      'x': '1ff2b70ecf862799e11b7ae744e3489aa058ce805dd323a936375a84695e76da',
      'y': '222e314d04a4d5725e9f2aff9fb2a6b69ef375a1214eb19021ceab2d687f0f9b',
    },
    {
      'dst': 'QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_NU_',
      'msg': 'abc',
      'x': '5f13cc69c891d86927eb37bd4afc6672360007c63f68a33ab423a3aa040fd2a8',
      'y': '67732d50f9a26f73111dd1ed5dba225614e538599db58ba30aaea1f5c827fa42',
    },
    {
      'dst': 'QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_NU_',
      'msg': 'abcdef0123456789',
      'x': '1dd2fefce934ecfd7aae6ec998de088d7dd03316aa1847198aecf699ba6613f1',
      'y': '2f8a6c24dd1adde73909cada6a4a137577b0f179d336685c4a955a0a8e1a86fb',
    },
    {
      'dst': 'QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_NU_',
      'msg':
          'q128_qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
      'x': '35fbdc5143e8a97afd3096f2b843e07df72e15bfca2eaf6879bf97c5d3362f73',
      'y': '2af6ff6ef5ebba128b0774f4296cb4c2279a074658b083b8dcca91f57a603450',
    },
    {
      'dst': 'QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_NU_',
      'msg':
          'a512_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'x': '6e5e1f37e99345887fc12111575fc1c3e36df4b289b8759d23af14d774b66bff',
      'y': '2c90c3d39eb18ff291d33441b35f3262cdd307162cc97c31bfcc7a4245891a37',
    },
  ],
};

/// expand_message_xmd of RFC 9380, appendices K.1 and K.3, by the name of
/// the hash: the tag `dst`, then the message `msg`, as text, the count of
/// bytes `length`, and the bytes `out`.
const expandMessageXmdVectors = <String, List<Map<String, String>>>{
  'SHA-256': [
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA256-128',
      'msg': '',
      'length': '32',
      'out': '68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA256-128',
      'msg': 'abc',
      'length': '32',
      'out': 'd8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA256-128',
      'msg': 'abcdef0123456789',
      'length': '32',
      'out': 'eff31487c770a893cfb36f912fbfcbff40d5661771ca4b2cb4eafe524333f5c1',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA256-128',
      'msg':
          'q128_qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
      'length': '32',
      'out': 'b23a1d2b4d97b2ef7785562a7e8bac7eed54ed6e97e29aa51bfe3f12ddad1ff9',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA256-128',
      'msg':
          'a512_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'length': '32',
      'out': '4623227bcc01293b8c130bf771da8c298dede7383243dc0993d2d94823958c4c',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA256-128',
      'msg': '',
      'length': '128',
      'out':
          'af84c27ccfd45d41914fdff5df25293e221afc53d8ad2ac06d5e3e29485dadbee0d121587713a3e0dd4d5e69e93eb7cd4f5df4cd103e188cf60cb02edc3edf18eda8576c412b18ffb658e3dd6ec849469b979d444cf7b26911a08e63cf31f9dcc541708d3491184472c2c29bb749d4286b004ceb5ee6b9a7fa5b646c993f0ced',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA256-128',
      'msg': 'abc',
      'length': '128',
      'out':
          'abba86a6129e366fc877aab32fc4ffc70120d8996c88aee2fe4b32d6c7b6437a647e6c3163d40b76a73cf6a5674ef1d890f95b664ee0afa5359a5c4e07985635bbecbac65d747d3d2da7ec2b8221b17b0ca9dc8a1ac1c07ea6a1e60583e2cb00058e77b7b72a298425cd1b941ad4ec65e8afc50303a22c0f99b0509b4c895f40',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA256-128',
      'msg': 'abcdef0123456789',
      'length': '128',
      'out':
          'ef904a29bffc4cf9ee82832451c946ac3c8f8058ae97d8d629831a74c6572bd9ebd0df635cd1f208e2038e760c4994984ce73f0d55ea9f22af83ba4734569d4bc95e18350f740c07eef653cbb9f87910d833751825f0ebefa1abe5420bb52be14cf489b37fe1a72f7de2d10be453b2c9d9eb20c7e3f6edc5a60629178d9478df',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA256-128',
      'msg':
          'q128_qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
      'length': '128',
      'out':
          '80be107d0884f0d881bb460322f0443d38bd222db8bd0b0a5312a6fedb49c1bbd88fd75d8b9a09486c60123dfa1d73c1cc3169761b17476d3c6b7cbbd727acd0e2c942f4dd96ae3da5de368d26b32286e32de7e5a8cb2949f866a0b80c58116b29fa7fabb3ea7d520ee603e0c25bcaf0b9a5e92ec6a1fe4e0391d1cdbce8c68a',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA256-128',
      'msg':
          'a512_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'length': '128',
      'out':
          '546aff5444b5b79aa6148bd81728704c32decb73a3ba76e9e75885cad9def1d06d6792f8a7d12794e90efed817d96920d728896a4510864370c207f99bd4a608ea121700ef01ed879745ee3e4ceef777eda6d9e5e38b90c86ea6fb0b36504ba4a45d22e86f6db5dd43d98a294bebb9125d5b794e9d2a81181066eb954966a487',
    },
  ],
  'SHA-512': [
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA512-256',
      'msg': '',
      'length': '32',
      'out': '6b9a7312411d92f921c6f68ca0b6380730a1a4d982c507211a90964c394179ba',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA512-256',
      'msg': 'abc',
      'length': '32',
      'out': '0da749f12fbe5483eb066a5f595055679b976e93abe9be6f0f6318bce7aca8dc',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA512-256',
      'msg': 'abcdef0123456789',
      'length': '32',
      'out': '087e45a86e2939ee8b91100af1583c4938e0f5fc6c9db4b107b83346bc967f58',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA512-256',
      'msg':
          'q128_qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
      'length': '32',
      'out': '7336234ee9983902440f6bc35b348352013becd88938d2afec44311caf8356b3',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA512-256',
      'msg':
          'a512_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'length': '32',
      'out': '57b5f7e766d5be68a6bfe1768e3c2b7f1228b3e4b3134956dd73a59b954c66f4',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA512-256',
      'msg': '',
      'length': '128',
      'out':
          '41b037d1734a5f8df225dd8c7de38f851efdb45c372887be655212d07251b921b052b62eaed99b46f72f2ef4cc96bfaf254ebbbec091e1a3b9e4fb5e5b619d2e0c5414800a1d882b62bb5cd1778f098b8eb6cb399d5d9d18f5d5842cf5d13d7eb00a7cff859b605da678b318bd0e65ebff70bec88c753b159a805d2c89c55961',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA512-256',
      'msg': 'abc',
      'length': '128',
      'out':
          '7f1dddd13c08b543f2e2037b14cefb255b44c83cc397c1786d975653e36a6b11bdd7732d8b38adb4a0edc26a0cef4bb45217135456e58fbca1703cd6032cb1347ee720b87972d63fbf232587043ed2901bce7f22610c0419751c065922b488431851041310ad659e4b23520e1772ab29dcdeb2002222a363f0c2b1c972b3efe1',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA512-256',
      'msg': 'abcdef0123456789',
      'length': '128',
      'out':
          '3f721f208e6199fe903545abc26c837ce59ac6fa45733f1baaf0222f8b7acb0424814fcb5eecf6c1d38f06e9d0a6ccfbf85ae612ab8735dfdf9ce84c372a77c8f9e1c1e952c3a61b7567dd0693016af51d2745822663d0c2367e3f4f0bed827feecc2aaf98c949b5ed0d35c3f1023d64ad1407924288d366ea159f46287e61ac',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA512-256',
      'msg':
          'q128_qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
      'length': '128',
      'out':
          'b799b045a58c8d2b4334cf54b78260b45eec544f9f2fb5bd12fb603eaee70db7317bf807c406e26373922b7b8920fa29142703dd52bdf280084fb7ef69da78afdf80b3586395b433dc66cde048a258e476a561e9deba7060af40adf30c64249ca7ddea79806ee5beb9a1422949471d267b21bc88e688e4014087a0b592b695ed',
    },
    {
      'dst': 'QUUX-V01-CS02-with-expander-SHA512-256',
      'msg':
          'a512_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'length': '128',
      'out':
          '05b0bfef265dcee87654372777b7c44177e2ae4c13a27f103340d9cd11c86cb2426ffcad5bd964080c2aee97f03be1ca18e30a1f14e27bc11ebbd650f305269cc9fb1db08bf90bfc79b42a952b46daf810359e7bc36452684784a64952c343c52e5124cd1f71d474d5197fefc571a92929c9084ffe1112cf5eea5192ebff330b',
    },
  ],
};
