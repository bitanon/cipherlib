// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// BIP 340, the test vectors: 19 cases, the ones with a private key to
// sign with its auxiliary bytes, and every one to verify.
// https://github.com/bitcoin/bips/blob/79c931ea252c154f3afee2e2ca2c174f329e97cc/bip-0340/test-vectors.csv
final schnorrBip340Vectors = [
  {
    "index": "0",
    "private":
        "0000000000000000000000000000000000000000000000000000000000000003",
    "public":
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
    "aux": "0000000000000000000000000000000000000000000000000000000000000000",
    "message":
        "0000000000000000000000000000000000000000000000000000000000000000",
    "signature":
        "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
    "result": "TRUE",
    "comment": "",
  },
  {
    "index": "1",
    "private":
        "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef",
    "public":
        "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
    "aux": "0000000000000000000000000000000000000000000000000000000000000001",
    "message":
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    "signature":
        "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a",
    "result": "TRUE",
    "comment": "",
  },
  {
    "index": "2",
    "private":
        "c90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b14e5c9",
    "public":
        "dd308afec5777e13121fa72b9cc1b7cc0139715309b086c960e18fd969774eb8",
    "aux": "c87aa53824b4d7ae2eb035a2b5bbbccc080e76cdc6d1692c4b0b62d798e6d906",
    "message":
        "7e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
    "signature":
        "5831aaeed7b44bb74e5eab94ba9d4294c49bcf2a60728d8b4c200f50dd313c1bab745879a5ad954a72c45a91c3a51d3c7adea98d82f8481e0e1e03674a6f3fb7",
    "result": "TRUE",
    "comment": "",
  },
  {
    "index": "3",
    "private":
        "0b432b2677937381aef05bb02a66ecd012773062cf3fa2549e44f58ed2401710",
    "public":
        "25d1dff95105f5253c4022f628a996ad3a0d95fbf21d468a1b33f8c160d8f517",
    "aux": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "message":
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "signature":
        "7eb0509757e246f19449885651611cb965ecc1a187dd51b64fda1edc9637d5ec97582b9cb13db3933705b32ba982af5af25fd78881ebb32771fc5922efc66ea3",
    "result": "TRUE",
    "comment": "test fails if msg is reduced modulo p or n",
  },
  {
    "index": "4",
    "private": "",
    "public":
        "d69c3509bb99e412e68b0fe8544e72837dfa30746d8be2aa65975f29d22dc7b9",
    "aux": "",
    "message":
        "4df3c3f68fcc83b27e9d42c90431a72499f17875c81a599b566c9889b9696703",
    "signature":
        "00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c6376afb1548af603b3eb45c9f8207dee1060cb71c04e80f593060b07d28308d7f4",
    "result": "TRUE",
    "comment": "",
  },
  {
    "index": "5",
    "private": "",
    "public":
        "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34",
    "aux": "",
    "message":
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    "signature":
        "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e17776969e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
    "result": "FALSE",
    "comment": "public key not on the curve",
  },
  {
    "index": "6",
    "private": "",
    "public":
        "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
    "aux": "",
    "message":
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    "signature":
        "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a14602975563cc27944640ac607cd107ae10923d9ef7a73c643e166be5ebeafa34b1ac553e2",
    "result": "FALSE",
    "comment": "has_even_y(R) is false",
  },
  {
    "index": "7",
    "private": "",
    "public":
        "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
    "aux": "",
    "message":
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    "signature":
        "1fa62e331edbc21c394792d2ab1100a7b432b013df3f6ff4f99fcb33e0e1515f28890b3edb6e7189b630448b515ce4f8622a954cfe545735aaea5134fccdb2bd",
    "result": "FALSE",
    "comment": "negated message",
  },
  {
    "index": "8",
    "private": "",
    "public":
        "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
    "aux": "",
    "message":
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    "signature":
        "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769961764b3aa9b2ffcb6ef947b6887a226e8d7c93e00c5ed0c1834ff0d0c2e6da6",
    "result": "FALSE",
    "comment": "negated s value",
  },
  {
    "index": "9",
    "private": "",
    "public":
        "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
    "aux": "",
    "message":
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    "signature":
        "0000000000000000000000000000000000000000000000000000000000000000123dda8328af9c23a94c1feecfd123ba4fb73476f0d594dcb65c6425bd186051",
    "result": "FALSE",
    "comment":
        "sG - eP is infinite. Test fails in single verification if has_even_y(inf) is defined as true and x(inf) as 0",
  },
  {
    "index": "10",
    "private": "",
    "public":
        "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
    "aux": "",
    "message":
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    "signature":
        "00000000000000000000000000000000000000000000000000000000000000017615fbaf5ae28864013c099742deadb4dba87f11ac6754f93780d5a1837cf197",
    "result": "FALSE",
    "comment":
        "sG - eP is infinite. Test fails in single verification if has_even_y(inf) is defined as true and x(inf) as 1",
  },
  {
    "index": "11",
    "private": "",
    "public":
        "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
    "aux": "",
    "message":
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    "signature":
        "4a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
    "result": "FALSE",
    "comment": "sig[0:32] is not an X coordinate on the curve",
  },
  {
    "index": "12",
    "private": "",
    "public":
        "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
    "aux": "",
    "message":
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    "signature":
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
    "result": "FALSE",
    "comment": "sig[0:32] is equal to field size",
  },
  {
    "index": "13",
    "private": "",
    "public":
        "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
    "aux": "",
    "message":
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    "signature":
        "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
    "result": "FALSE",
    "comment": "sig[32:64] is equal to curve order",
  },
  {
    "index": "14",
    "private": "",
    "public":
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30",
    "aux": "",
    "message":
        "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
    "signature":
        "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e17776969e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
    "result": "FALSE",
    "comment":
        "public key is not a valid X coordinate because it exceeds the field size",
  },
  {
    "index": "15",
    "private":
        "0340034003400340034003400340034003400340034003400340034003400340",
    "public":
        "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
    "aux": "0000000000000000000000000000000000000000000000000000000000000000",
    "message": "",
    "signature":
        "71535db165ecd9fbbc046e5ffaea61186bb6ad436732fccc25291a55895464cf6069ce26bf03466228f19a3a62db8a649f2d560fac652827d1af0574e427ab63",
    "result": "TRUE",
    "comment": "message of size 0 (added 2022-12)",
  },
  {
    "index": "16",
    "private":
        "0340034003400340034003400340034003400340034003400340034003400340",
    "public":
        "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
    "aux": "0000000000000000000000000000000000000000000000000000000000000000",
    "message": "11",
    "signature":
        "08a20a0afef64124649232e0693c583ab1b9934ae63b4c3511f3ae1134c6a303ea3173bfea6683bd101fa5aa5dbc1996fe7cacfc5a577d33ec14564cec2bacbf",
    "result": "TRUE",
    "comment": "message of size 1 (added 2022-12)",
  },
  {
    "index": "17",
    "private":
        "0340034003400340034003400340034003400340034003400340034003400340",
    "public":
        "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
    "aux": "0000000000000000000000000000000000000000000000000000000000000000",
    "message": "0102030405060708090a0b0c0d0e0f1011",
    "signature":
        "5130f39a4059b43bc7cac09a19ece52b5d8699d1a71e3c52da9afdb6b50ac370c4a482b77bf960f8681540e25b6771ece1e5a37fd80e5a51897c5566a97ea5a5",
    "result": "TRUE",
    "comment": "message of size 17 (added 2022-12)",
  },
  {
    "index": "18",
    "private":
        "0340034003400340034003400340034003400340034003400340034003400340",
    "public":
        "778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117",
    "aux": "0000000000000000000000000000000000000000000000000000000000000000",
    "message":
        "99999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999",
    "signature":
        "403b12b0d8555a344175ea7ec746566303321e5dbfa8be6f091635163eca79a8585ed3e3170807e7c03b720fc54c7b23897fcba0e9d0b4a06894cfd249f22367",
    "result": "TRUE",
    "comment": "message of size 100 (added 2022-12)",
  },
];

// Signatures by the reference implementation of BIP 340 (reference.py):
// the keys n - 1 and 1, then random ones, messages of 0 to 200 bytes,
// and auxiliary bytes that are random, or zeros in every fourth.
// https://github.com/bitcoin/bips/blob/79c931ea252c154f3afee2e2ca2c174f329e97cc/bip-0340/reference.py
final schnorrReferenceVectors = [
  {
    "private":
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
    "public":
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "aux": "0000000000000000000000000000000000000000000000000000000000000000",
    "message": "",
    "signature":
        "c77be847b5fd7c789048160bc419c590365d479b5ef579cff35c809c40e25ea9241c66d70a0d007f9b0d50faf8196477f6b65fc958ab287a72de32016617407f",
  },
  {
    "private":
        "0000000000000000000000000000000000000000000000000000000000000001",
    "public":
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "aux": "137314359b5a650a8d0ff47743d4fcb55c37f092630e50f4054ff36389e4c301",
    "message": "3d",
    "signature":
        "851fabf3a7531f3ec1461b76bf0eae7e2bb4ff5ab1054ffcb594d4698ba3d01e15b6e2c919c9c859aee6ff81bf9a304b20f7387c55fb28cf0466b1f178aca369",
  },
  {
    "private":
        "be9930f4900c6f9170dcd5f342bfc697746dc9dd7e8ed97ff9ded8b4e3532973",
    "public":
        "5da27908c82ad59e0c690db76f10e4861abd3a927e205afbf715581ff4b3eab4",
    "aux": "7338877b84e3e92ffaf96ab35867376c267f2de0af0093de9c3e849b36e39dcf",
    "message": "4cbd2a5285ef2d44e2cc4c277e8c56a207e3b4e2a1f121c3bacc1acbcd705d",
    "signature":
        "ed8374a5991c95848ea64331c5985f40b74c4023a26f12603acf8e01994a4a660133e932d9d16a3418b744ec41e2750301c94acaa09c07d5f696ccd5073a431d",
  },
  {
    "private":
        "08bfce64bad2f8994091e521e69869028d6c6b45e0ae8ec67d3722fa5e5a8da2",
    "public":
        "dd63a5229e7332fd1609674f3187628a71e37844d582d8864906494eb3fd5269",
    "aux": "4602cbca938903cfa4a8be61c763064cd3817bab7b843615ea99e37c2b146134",
    "message":
        "29a95e27f0c54eb3df6e60cfb839cc3f5cac0c413a11172d802f1b0f82efb1df",
    "signature":
        "dfff8755e17afef510a5c7e580aef98e4190dd0b2c82f5ed02f6569ca4269d9e2a58b35dac1405d07adddc698efbec39a2ccab4e00f7a04cd9f97493fadaab13",
  },
  {
    "private":
        "8dd6ef07069fac3b4eec03c0621e2d4a3a725360973eb4d091e3dc04509d1f11",
    "public":
        "b4bdc8ce39859f64a2c47e9478e4e3b77a562527dfd69952261309d8b08f69f4",
    "aux": "0000000000000000000000000000000000000000000000000000000000000000",
    "message":
        "1c9b39f899e1ba6ef1eb7959c9cfc188211a2c685143b4f6b0c9339061dc7d4eda",
    "signature":
        "540a4cf823c50f20a15463ed1c7fa5b8c4678f658b5a0b1b2753061b126bf57f5f1516a682df95af213b1ac3fb4e8128a9cd012f9d50b3c048d953a039117042",
  },
  {
    "private":
        "4acaaef543c3c4e70f3b01ae30442923e92654bc6e20b032a792edfbea965521",
    "public":
        "45b4abfcf91f46efcd720a5ac5a434fe9bbcb06e0510f0b66f01d39d72fb3eaa",
    "aux": "c7e96f62ce12a401f10230315171c20082a73561bfda95dbf2f345b160b697a2",
    "message":
        "02ebb516ea512a2cf561300db6e5c71cd340f7873ffe2bbba03a69a5c583fc903e819fb0afca068987da86fd11377173d388d95873276c",
    "signature":
        "0353a7e2c9a2a0219fa3f89c63af1021347796f641b8451add13f00837a676d9c23d2815029f6dd533f46722933d3c6ed6cf9012bb21e512b357127584783b2b",
  },
  {
    "private":
        "ca38a9878125ccd171b73935697f1ef9dcf5249b30049c7169249730fc9265fc",
    "public":
        "614ddb491d12f2a02bedcb7c2fbbe58262bb361e75357c6cc452fd1e7a83d034",
    "aux": "ac5ec41a651ffcc0b05936df6b0198ea7b894e79cc822887f557388797fe5fb7",
    "message":
        "720495036d7898998246728fe122366876b127b3c337d6a8bd16e559d528475c61e115d2ca0154d7d76c8160cdd582e20d1b65ed80adc56e",
    "signature":
        "768fe592b6b9d0c153d7bd708cc983cb54f546246e51dbc7f497a28d650fa539b3fb10ca03fac12763bf3e830ce2877b3a220d9f33663438aab75b7cd927badf",
  },
  {
    "private":
        "d856242c3f19e732b83140826f34e5d2c71cdb32f4b9eaddaa164a6ea00458f5",
    "public":
        "2e9cb0f17ab2e03d33b127b75a8739cd03b46adafad99bb805b06d3718e6d4ac",
    "aux": "f9cef7060df54fc5387bfaba029100d773bd3b48afd8b19dd399d59bee33bd32",
    "message":
        "2c8f7d981ee814bb832f337946495906ab4e40a334498f0bc09bd75a92a13d376785d1ea5e6349132a6b166c8ac470f2ea3644f36774c9d639e159e95d1f7a4f",
    "signature":
        "4398e2bed4e88acd70715290fa71dada51c8c4709fd0f0eb250abf2a97582007ca414eb3a0006d43be65c66ef348a22293c9cc17b40589c969cc83851d521b85",
  },
  {
    "private":
        "55a1492389c8855998aad8ae1b2f1013b1b597730dff5d305c8d3d995992f931",
    "public":
        "a3dff910d919174fe00cedb903cded9743b40525750f4f070769168c38d6823e",
    "aux": "0000000000000000000000000000000000000000000000000000000000000000",
    "message":
        "e95876bb18c031dd81d4d320d0fa52f1e6c2225755e05c3f1f8798b88144dd0e0f66e101f10564ac65b0fcca4f3f7d44b68c39575ace0a208f7726f71057a1c550e79740fc3ca920f59e98d8fe60ba85ac0f2140875e590602a9b014a425262d3b9c7003",
    "signature":
        "8b1178cc54fe404909afcaa990b157330870d08e9d9e8f1307f991472753801693f8a1b715487c59b46922039127144f68694ef677ead3c74e21d815d1e5f6af",
  },
  {
    "private":
        "162aec276b80aecbd6c772538eeb7fd5b42120643abaebf0cd2766bd90b906ce",
    "public":
        "7c616db6beb0cf40b137ff3dac4a3326a81b2d7bc60f91a4d73d3199542910fa",
    "aux": "be4d5c091f461e995c8558e7ab6a51b1258c7c12dcaeb9974706ee2a04951a54",
    "message":
        "4c072421a86dbfcdae76822ad4e2fdee7368ddef1f4d9321655ba3bdd05e0449ffce9f0316cfa200ca3c1cb113edf4a70936df9240f1665e6eaf28d86d9d32d7716eee270e6f55b64541b6e604b43a3aa455cad046820078c195494833e2a25f3d07bed9a4487ab875a471bbb2551d0b4a47e8d1565dfc",
    "signature":
        "3180a38ced3ae902e77dd390c5a75c55ae7782e2bc24c3dd082566c6d314017c35ddce249fe8146ae6e73dd3960850f9e93828856954eef36c9be3596f36d31b",
  },
  {
    "private":
        "f4980ab2c5760c97f4224ea9a4f1d9473b608ff808a95732f29f880a4f40e1c7",
    "public":
        "69647303f95cff0dc73d3d03d4201dc75ef70afe81e3ba51d6f1a8268522bde1",
    "aux": "6d2273a3866c91d86316fdc390c019fd8ecc58bd537ebe75b3bd145036307ea1",
    "message":
        "e58a7cb370e612f4d5d7d4d2c753596c697347219cc6d8a235833b625a18a1ff5d21c0da8c7b29c7b057adac63e48866fadf7e66ee68b31b3a0769077e62f108a57573a689b1a4b706522afe357cd75845a2d068e474920487c052c665676047a5ab6554354aad2554017f7ea89ffd5399c3f05885ab8c59",
    "signature":
        "f87bc576012d9d6eac64185608334067cd2120ebf1acc134ebe267946e3e65eb0e7343d7244296068accc1dafd53a971abf934abadaf09c79ac99a37f6578988",
  },
  {
    "private":
        "cf175f561939d3b45a8f8afe9b321ace9f2dfa72ed281e38af714d25b10a0268",
    "public":
        "0a4a93b5233104edff363c544650589867a843b2823a6fe0d2d8038a1d00203c",
    "aux": "9e92153b18ddac93aac88092320a58445f8cd6a6a1ec48fe7d7e08fc11831dfb",
    "message":
        "090c71c7a78282443015ea0f453efcb4250e9d08e442e6a6c3593fad8b9e82c11245a534f48f59639da2ab41aabb417e74d9ffe41f4b6fccd4ae2949d0a33d3861637d6f978251514d0b353f7656b1ec4307cb07082c57d782629f40dd2e2a04ada7c8859f64cd01b010c7c1369297e61fb9a202c35958a5a4f85fea946890220521d95c16014ddbc558457f427254a02c06ccc01ed0c04f024d7ed6e523f32a0ae5fa1130c4b6f3922235982bfdddffc271e8c49569e0f6e116c1fda39803e990939254e0e2fca6",
    "signature":
        "f52ca2333d8b6700994d75251dc6058a1406d3c858f44c081a760d2d9bab69fef0fc590d48333f42f23b8b0893007bcf00bf299d0f4882b7ad5603e70cd6cb03",
  },
  {
    "private":
        "94bdd9dd3bf24876f142cfb616c640d933ceb1b1f6518cedfc015cc35671ecf2",
    "public":
        "74e2ac13b05d5e21f7482f10d174cd9ace185693da268c370687b15df1c23c6e",
    "aux": "0000000000000000000000000000000000000000000000000000000000000000",
    "message":
        "cb6ba7b3a93fa58995f6f4e4a74e6a83ac14684aee96dc59383c7c13d8a6f39e",
    "signature":
        "9c4df7159479c3ebc49e1301e406427a487fd42c90fd6ed7944541bfcaf830bdc0a7040f8a2909fdee6715c4dbeacf0e807cf42710c7310264d6fb08582f822a",
  },
  {
    "private":
        "76072aee477550330c690c48bed09fe343130d69c72e27984485a23a433f744c",
    "public":
        "e65f3326b35a946884e0aa58e7d623c7fca3212f1dd20d27c39c9c204019f157",
    "aux": "60363daf8a96ae66f1bca06f7116de67932e0b13517f83b7783810d54ee3b0bc",
    "message":
        "6da378ef12ceeb3fbcf49a601c3d9dcf2b2d09ea7c9346fef9a39ee03ee88a4d",
    "signature":
        "118d382b16c282da7c1950d261b04670e1c13a73e935abe3ebd7371a14142e0f359aa491a183cd10503bd1335266791fb3e3a9580aa66baff0412f9feeb85b1d",
  },
  {
    "private":
        "37640a6b1179d43ef903571a5cb71908563d379f4b066f425e64da29b0892702",
    "public":
        "bb7664cb9523ccb51770775ead39063b8b765f27ac7643173eb0e636b452b6bf",
    "aux": "857d9548dabba438aff52c24f8e2f2601c420c60130e809eb1e466c17fdbf10b",
    "message":
        "0f3d744b6c5ad1161f30fa2c06848e91806404f58c76d1209356048b94a292ca",
    "signature":
        "9fb3f9ce72e165feaf99466457fea70dcb276d19aaff59b65a979acc7ce278648117760216d9bff4f0578018651196fa4c2d0393b8e6838729bad9fb32b3fc91",
  },
  {
    "private":
        "9409f6fc30409829701bab14b039d62adcc496b97a80db777b30488170060f7e",
    "public":
        "ad3efd7d99f34e47691adfa8d0f4e9a99a0aa00c606723d3e181ab3259b5b5c5",
    "aux": "2689de95fab70da25be0b195fcb14bf4aeb285fe07b9084ba8be46e752ffca71",
    "message":
        "c10fb3476e498d27a0f4850999b944cbfe319f5f1fb9451c02e207d19897dad2",
    "signature":
        "a2be8033f2af1a155e3bef9cc84fd38ee055f721e1dfebc633522fcaf4c3bbb8bc5d0faab2970e5096baaca394e90079da99c2f7eb4b8c704d212bfd30e17909",
  },
];
