// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Ed25519 known answers. Where a source leaves the outcome to the verifier
// ("acceptable" in Wycheproof, every case of speccheck), "expect" is what
// libsodium's rules give, from a Python model of RFC 8032, section 5.1,
// with the cofactored check, canonical A, R and S, and small-order A and R
// refused. That model gives every outcome the sources do fix, and
// libsodium's row of the speccheck table: "badkey" when the public key is
// refused, then "valid" or "invalid".

// RFC 8032, sections 7.1 to 7.3: Ed25519, Ed25519ctx and Ed25519ph.
// https://www.rfc-editor.org/rfc/rfc8032#section-7
final ed25519RfcVectors = [
  {
    "algorithm": "Ed25519",
    "name": "TEST 1",
    "secret":
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "public":
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "message": "",
    "context": "",
    "signature":
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
  },
  {
    "algorithm": "Ed25519",
    "name": "TEST 2",
    "secret":
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    "public":
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "message": "72",
    "context": "",
    "signature":
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
  },
  {
    "algorithm": "Ed25519",
    "name": "TEST 3",
    "secret":
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    "public":
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    "message": "af82",
    "context": "",
    "signature":
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
  },
  {
    "algorithm": "Ed25519",
    "name": "TEST 1024",
    "secret":
        "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
    "public":
        "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
    "message":
        "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed185ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f27088d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128bab27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb751fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34dff7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e488acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380db2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0",
    "context": "",
    "signature":
        "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03",
  },
  {
    "algorithm": "Ed25519",
    "name": "TEST SHA(abc)",
    "secret":
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
    "public":
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
    "message":
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    "context": "",
    "signature":
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
  },
  {
    "algorithm": "Ed25519ctx",
    "name": "foo",
    "secret":
        "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
    "public":
        "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
    "message": "f726936d19c800494e3fdaff20b276a8",
    "context": "666f6f",
    "signature":
        "55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d",
  },
  {
    "algorithm": "Ed25519ctx",
    "name": "bar",
    "secret":
        "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
    "public":
        "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
    "message": "f726936d19c800494e3fdaff20b276a8",
    "context": "626172",
    "signature":
        "fc60d5872fc46b3aa69f8b5b4351d5808f92bcc044606db097abab6dbcb1aee3216c48e8b3b66431b5b186d1d28f8ee15a5ca2df6668346291c2043d4eb3e90d",
  },
  {
    "algorithm": "Ed25519ctx",
    "name": "foo2",
    "secret":
        "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
    "public":
        "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
    "message": "508e9e6882b979fea900f62adceaca35",
    "context": "666f6f",
    "signature":
        "8b70c1cc8310e1de20ac53ce28ae6e7207f33c3295e03bb5c0732a1d20dc64908922a8b052cf99b7c4fe107a5abb5b2c4085ae75890d02df26269d8945f84b0b",
  },
  {
    "algorithm": "Ed25519ctx",
    "name": "foo3",
    "secret":
        "ab9c2853ce297ddab85c993b3ae14bcad39b2c682beabc27d6d4eb20711d6560",
    "public":
        "0f1d1274943b91415889152e893d80e93275a1fc0b65fd71b4b0dda10ad7d772",
    "message": "f726936d19c800494e3fdaff20b276a8",
    "context": "666f6f",
    "signature":
        "21655b5f1aa965996b3f97b3c849eafba922a0a62992f73b3d1b73106a84ad85e9b86a7b6005ea868337ff2d20a7f5fbd4cd10b0be49a68da2b2e0dc0ad8960f",
  },
  {
    "algorithm": "Ed25519ph",
    "name": "TEST abc",
    "secret":
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
    "public":
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
    "message": "616263",
    "context": "",
    "signature":
        "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae4131f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406",
  },
];

// Project Wycheproof, Ed25519, 210 cases.
// https://github.com/C2SP/wycheproof/blob/a3d5d1423f2592d6646836a45a21a1b209da9f4d/testvectors_v1/ed25519_test.json
final ed25519WycheproofVectors = [
  {
    "tcId": "1",
    "comment": "",
    "flags": "Valid",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "",
    "sig":
        "d4fbdb52bfa726b44d1786a8c0d171c3e62ca83c9e5bbe63de0bb2483f8fd6cc1429ab72cafc41ab56af02ff8fcc43b99bfe4c7ae940f60f38ebaa9d311c4007",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "2",
    "comment": "",
    "flags": "Valid",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "78",
    "sig":
        "d80737358ede548acb173ef7e0399f83392fe8125b2ce877de7975d8b726ef5b1e76632280ee38afad12125ea44b961bf92f1178c9fa819d020869975bcbe109",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "3",
    "comment": "",
    "flags": "Valid",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b30d",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "4",
    "comment": "",
    "flags": "Valid",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "48656c6c6f",
    "sig":
        "1c1ad976cbaae3b31dee07971cf92c928ce2091a85f5899f5e11ecec90fc9f8e93df18c5037ec9b29c07195ad284e63d548cd0a6fe358cc775bd6c1608d2c905",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "5",
    "comment": "",
    "flags": "Valid",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2bf0cf5b3a289976458a1be6277a5055545253b45b07dcc1abd96c8b989c00f301",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "6",
    "comment": "",
    "flags": "Valid",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "000000000000000000000000",
    "sig":
        "d46543bfb892f84ec124dcdfc847034c19363bf3fc2fa89b1267833a14856e52e60736918783f950b6f1dd8d40dc343247cd43ce054c2d68ef974f7ed0f3c60f",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "7",
    "comment": "",
    "flags": "Valid",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg":
        "6161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "sig":
        "879350045543bc14ed2c08939b68c30d22251d83e018cacbaf0c9d7a48db577e80bdf76ce99e5926762bc13b7b3483260a5ef63d07e34b58eb9c14621ac92f00",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "8",
    "comment": "",
    "flags": "Valid",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg":
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60",
    "sig":
        "7bdc3f9919a05f1d5db4a3ada896094f6871c1f37afc75db82ec3147d84d6f237b7e5ecc26b59cfea0c7eaf1052dc427b0f724615be9c3d3e01356c65b9b5109",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "9",
    "comment": "",
    "flags": "Valid",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "ffffffffffffffffffffffffffffffff",
    "sig":
        "5dbd7360e55aa38e855d6ad48c34bd35b7871628508906861a7c4776765ed7d1e13d910faabd689ec8618b78295c8ab8f0e19c8b4b43eb8685778499e943ae04",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "10",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "11",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "00000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "12",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "0000000000000000000000000000000000000000000000000000000000000000ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "13",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "0000000000000000000000000000000000000000000000000000000000000000edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "14",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "0000000000000000000000000000000000000000000000000000000000000000edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "15",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "16",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "01000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "17",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "0100000000000000000000000000000000000000000000000000000000000000ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "18",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "0100000000000000000000000000000000000000000000000000000000000000edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "19",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "0100000000000000000000000000000000000000000000000000000000000000edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "20",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "edd3f55c1a631258d69cf7a2def9de14000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "21",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "edd3f55c1a631258d69cf7a2def9de14000000000000000000000000000000100100000000000000000000000000000000000000000000000000000000000000",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "22",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "23",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "24",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "25",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f0000000000000000000000000000000000000000000000000000000000000000",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "26",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f0100000000000000000000000000000000000000000000000000000000000000",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "27",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7fecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "28",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7fedd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "29",
    "comment": "special values for r and s",
    "flags": "InvalidSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "3f",
    "sig":
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7fedffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "30",
    "comment": "empty signature",
    "flags": "TruncatedSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig": "",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "31",
    "comment": "s missing",
    "flags": "TruncatedSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig": "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab0",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "32",
    "comment": "signature too short",
    "flags": "TruncatedSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "33",
    "comment": "signature too long",
    "flags": "SignatureWithGarbage",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b30d2020",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "34",
    "comment": "include pk in signature",
    "flags": "SignatureWithGarbage",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b30d7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "35",
    "comment": "prepending 0 byte to signature",
    "flags": "SignatureWithGarbage",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "007c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b30d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "36",
    "comment": "prepending 0 byte to s",
    "flags": "SignatureWithGarbage",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab0007a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b30d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "37",
    "comment": "appending 0 byte to signature",
    "flags": "SignatureWithGarbage",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b30d00",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "38",
    "comment": "removing 0 byte from signature",
    "flags": "CompressedSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "546573743137",
    "sig":
        "93de3ca252426c95f735cb9edd92e83321ac62372d5aa5b379786bae111ab6b17251330e8f9a7c30d6993137c596007d7b001409287535ac4804e662bc58a3",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "39",
    "comment": "removing 0 byte from signature",
    "flags": "CompressedSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374313236",
    "sig":
        "dffed33a7f420b62bb1731cfd03be805affd18a281ec02b1067ba6e9d20826569e742347df59c88ae96db1f1969fb189b0ec34381d85633e1889da48d95e0e",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "40",
    "comment": "removing leading 0 byte from signature",
    "flags": "CompressedSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "546573743530",
    "sig":
        "6e170c719577c25e0e1e8b8aa7a6346f8b109f37385cc2e85dc3b4c0f46a9c6bcafd67f52324c5dbaf40a1b673fb29c4a56052d2d6999d0838a8337bccb502",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "41",
    "comment": "dropping byte from signature",
    "flags": "CompressedSignature",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374333437",
    "sig":
        "b0928b46e99fbbad3f5cb502d2cd309d94a7e86cfd4d84b1fcf4cea18075a9c36993c0582dba1e9e519fae5a8654f454201ae0c3cb397c37b8f4f8eef18400",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "42",
    "comment":
        "modified bit 0 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "647c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2b1d125e5538f38afbcc1c84e489521083041d24bc6240767029da063271a1ff0c",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "43",
    "comment":
        "modified bit 1 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "677c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2bc108ca4b87a49c9ed2cf383aecad8f54a962b2899da891e12004d7993a627e01",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "44",
    "comment":
        "modified bit 2 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "617c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2b9ce23fc6213ed5b87912e9bbf92f5e2c780eae26d15c50a112d1e97d2ea33c06",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "45",
    "comment":
        "modified bit 7 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "e57c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2bbb3eb51cd98dddb235a5f46f2bded6af184a58d09cce928bda43f41d69118a03",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "46",
    "comment":
        "modified bit 8 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657d1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2bcd237dda9a116501f67a5705a854b9adc304f34720803a91b324f2c13e0f5a09",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "47",
    "comment":
        "modified bit 16 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1592402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2b6b167bbdc0d881cc04d28905552c1876f3709851abc5007376940cc8a435c300",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "48",
    "comment":
        "modified bit 31 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1412402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2b7fd2ac7da14afffcceeb13f2a0d6b887941cb1a5eb57a52f3cb131a16cce7b0e",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "49",
    "comment":
        "modified bit 32 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492412ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2b7373ba13ebbef99cd2a8ead55ce735c987d85a35320925a8e871702dc7c5c40d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "50",
    "comment":
        "modified bit 63 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492402ab54e03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2bd35bd331c03f0855504ca1cab87b83c36a028425a3cf007ede4f4254c261cb00",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "51",
    "comment":
        "modified bit 64 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492402ab5ce02e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2bcb35101f73cf467deac8c1a03b6c3dc35af544132734b7e57ab20c89b2e4750d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "52",
    "comment":
        "modified bit 97 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492402ab5ce03e2c3a7f2384d051b9cf3570f1207fc78c1bcc98c281c2bb58d2e8878290bff8d3355fdd4ea381924ee578752354eb6dee678ab4011c301",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "53",
    "comment":
        "modified bit 127 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492402ab5ce03e2c3a7f0384d851b9cf3570f1207fc78c1bcc98c281c2bb978c866187ffb1cc7b29a0b4045aefc08768df65717194ff0c6e63f4dea0d02",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "54",
    "comment":
        "modified bit 240 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281d2b0576ecf8eaf675f00f3dfbe19f75b83b7607a6c96414f6821af920a2498d0305",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "55",
    "comment":
        "modified bit 247 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c289c2be5241a345c7b5428054c74b7c382fa10d4a5f1e8f8b79a71d3fdea2254f1ff0e",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "56",
    "comment":
        "modified bit 248 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2a63950c85cd6dc96364e768de50ff7732b538f8a0b1615d799190ab600849230e",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "57",
    "comment":
        "modified bit 253 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c0b543bd3da0a56a8c9c152f59c9fec12f31fa66434d48b817b30d90cb4efa8b501",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "58",
    "comment":
        "modified bit 254 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c6b8da07efd07a6dafb015ed6a32fe136319a972ffbc341f3a0beae97ccf8136505",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "59",
    "comment":
        "modified bit 255 in R. This flips the sign of x and yields the canonical encoding of the negated R point. Accepted only by verifiers that ignore the sign of x when comparing R to the recovered R.",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "657c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281cab227aedf259f910f0f3a759a335062665217925d019173b88917eae294f75d40f",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "60",
    "comment": "R==0",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "0000000000000000000000000000000000000000000000000000000000000000e0b8e7770d51c7a36375d006c5bffd6af43ff54aaf47e4330dc118c71d61ec02",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "61",
    "comment": "invalid R",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff463a1908382e7eb7693acef9884f7cf931a215e0791876be22c631a59881fd0e",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "62",
    "comment": "all bits flipped in R",
    "flags": "InvalidEncoding",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "313233343030",
    "sig":
        "9a83eb6dbfd54a31fc1d3c580fc7b2fae4630ca8f0edf803873e433673d7e3d40e94254586cb6188c5386c3febed477cb9a6cb29e3979adc4cb27cf5278fb70a",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "63",
    "comment":
        "the encoded s was replaced by s + L. The scalar is unchanged mod L. Accepted only by verifiers that fail to enforce s < L. See RFC 8032, Section 5.1.7.",
    "flags": "SignatureMalleability",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab067654bce3832c2d76f8f6f5dafc08d9339d4eef676573336a5c51eb6f946b31d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "64",
    "comment":
        "the encoded s was replaced by s + 2L. The scalar is unchanged mod L. Accepted only by verifiers that fail to enforce s < L. See RFC 8032, Section 5.1.7.",
    "flags": "SignatureMalleability",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab05439412b5395d42f462c67008eba6ca839d4eef676573336a5c51eb6f946b32d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "65",
    "comment":
        "the encoded s was replaced by s + 4L. The scalar is unchanged mod L. Accepted only by verifiers that fail to enforce s < L. See RFC 8032, Section 5.1.7.",
    "flags": "SignatureMalleability",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab02ee12ce5875bf9dff26556464bae2ad239d4eef676573336a5c51eb6f946b34d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "66",
    "comment":
        "the encoded s was replaced by s + 8L. The scalar is unchanged mod L. Accepted only by verifiers that fail to enforce s < L. See RFC 8032, Section 5.1.7.",
    "flags": "SignatureMalleability",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab0e2300459f1e742404cd934d2c595a6253ad4eef676573336a5c51eb6f946b38d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "67",
    "comment":
        "the encoded s was replaced by s + 2^253. The scalar differs from the valid s mod L, so verification fails even without a range check on s. Accepted only by parsers that silently clear bit 253 of s.",
    "flags": "SignatureMalleability",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b32d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "68",
    "comment":
        "the encoded s was replaced by s + 2^254. The scalar differs from the valid s mod L, so verification fails even without a range check on s. Accepted only by parsers that silently clear bit 254 of s.",
    "flags": "SignatureMalleability",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b34d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "69",
    "comment":
        "the encoded s was replaced by s + 2^255. The scalar differs from the valid s mod L, so verification fails even without a range check on s. Accepted only by parsers that silently clear bit 255 of s.",
    "flags": "SignatureMalleability",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b38d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "70",
    "comment":
        "the encoded s was replaced by s + p where p is the field prime 2^255 - 19. The scalar differs from the valid s mod L, so verification fails even without a range check on s. Accepted only by verifiers that reduce s mod p instead of checking s < L.",
    "flags": "SignatureMalleability",
    "pk": "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
    "msg": "54657374",
    "sig":
        "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab0679155711ecfaf7f99f277bad0c6ae7e39d4eef676573336a5c51eb6f946b38d",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "71",
    "comment": "",
    "flags": "Valid",
    "pk": "a12c2beb77265f2aac953b5009349d94155a03ada416aad451319480e983ca4c",
    "msg": "",
    "sig":
        "5056325d2ab440bf30bbf0f7173199aa8b4e6fbc091cf3eb6bc6cf87cd73d992ffc216c85e4ab5b8a0bbc7e9a6e9f8d33b7f6e5ac0ffdc22d9fcaf784af84302",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "72",
    "comment": "",
    "flags": "Valid",
    "pk": "a12c2beb77265f2aac953b5009349d94155a03ada416aad451319480e983ca4c",
    "msg": "78",
    "sig":
        "481fafbf4364d7b682475282f517a3ac0538c9a6b6a562e99a3d8e5afb4f90a559b056b9f07af023905753b02d95eb329a35c77f154b79abbcd291615ce42f02",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "73",
    "comment": "",
    "flags": "Valid",
    "pk": "a12c2beb77265f2aac953b5009349d94155a03ada416aad451319480e983ca4c",
    "msg": "54657374",
    "sig":
        "8a9bb4c465a3863abc9fd0dd35d80bb28f7d33d37d74679802d63f82b20da114b8d765a1206b3e9ad7cf2b2d8d778bb8651f1fa992db293c0039eacb6161480f",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "74",
    "comment": "",
    "flags": "Valid",
    "pk": "a12c2beb77265f2aac953b5009349d94155a03ada416aad451319480e983ca4c",
    "msg": "48656c6c6f",
    "sig":
        "d839c20abfda1fd429531831c64f813f84b913e9928540310cf060b44c3dbf9457d44a7721fdc0d67724ff81cb450dd39b10cfb65db15dda4b8bf09d26bd3801",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "75",
    "comment": "",
    "flags": "Valid",
    "pk": "a12c2beb77265f2aac953b5009349d94155a03ada416aad451319480e983ca4c",
    "msg": "313233343030",
    "sig":
        "9bbb1052dcfa8ad2715c2eb716ae4f1902dea353d42ee09fd4c0b4fcb8b52b5219e2200016e1199d0061891c263e31b0bc3b55673c19610c4e0fa5408004160b",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "76",
    "comment": "",
    "flags": "Valid",
    "pk": "a12c2beb77265f2aac953b5009349d94155a03ada416aad451319480e983ca4c",
    "msg": "000000000000000000000000",
    "sig":
        "f63b5c0667c7897fc283296416f7f60e84bbde9cbd832e56be463ed9f568069702b17a2f7c341ebf590706a6388ac76ac613c1675ec0f2c7118f2573422a500b",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "77",
    "comment": "",
    "flags": "Valid",
    "pk": "a12c2beb77265f2aac953b5009349d94155a03ada416aad451319480e983ca4c",
    "msg":
        "6161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "sig":
        "1bc44d7001e6b5b9090fef34b2ca480f9786bbefa7d279353e5881e8dfb91b803ccd46500e270ef0109bfd741037558832120bc2a4f20fbe7b5fb3c3aaf23e08",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "78",
    "comment": "",
    "flags": "Valid",
    "pk": "a12c2beb77265f2aac953b5009349d94155a03ada416aad451319480e983ca4c",
    "msg":
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60",
    "sig":
        "ea8e22143b02372e76e99aece3ed36aec529768a27e2bb49bdc135d44378061e1f62d1ac518f33ebf37b2ee8cc6dde68a4bd7d4a2f4d6cb77f015f71ca9fc30d",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "79",
    "comment": "",
    "flags": "Valid",
    "pk": "a12c2beb77265f2aac953b5009349d94155a03ada416aad451319480e983ca4c",
    "msg": "ffffffffffffffffffffffffffffffff",
    "sig":
        "8acd679e1a914fc45d5fa83d3021f0509c805c8d271df54e52f43cfbd00cb6222bf81d58fe1de2de378df67ee9f453786626961fe50a9b05f12b6f0899ebdd0a",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "80",
    "comment": "draft-josefsson-eddsa-ed25519-02: Test 1",
    "flags": "Ktv",
    "pk": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "msg": "",
    "sig":
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "81",
    "comment": "draft-josefsson-eddsa-ed25519-02: Test 2",
    "flags": "Ktv",
    "pk": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "msg": "72",
    "sig":
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "82",
    "comment": "draft-josefsson-eddsa-ed25519-02: Test 3",
    "flags": "Ktv",
    "pk": "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    "msg": "af82",
    "sig":
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "83",
    "comment": "draft-josefsson-eddsa-ed25519-02: Test 1024",
    "flags": "Ktv",
    "pk": "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
    "msg":
        "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed185ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f27088d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128bab27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb751fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34dff7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e488acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380db2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0",
    "sig":
        "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "84",
    "comment": "Signature with S just under the bound. [David Benjamin]",
    "flags": "Ktv",
    "pk": "100fdf47fb94f1536a4f7c3fda27383fa03375a8f527c537e6f1703c47f94f86",
    "msg": "124e583f8b8eca58bb29c271b41d36986bbc45541f8e51f9cb0133eca447601e",
    "sig":
        "dac119d6ca87fc59ae611c157048f4d4fc932a149dbe20ec6effd1436abf83ea05c7df0fef06147241259113909bc71bd3c53ba4464ffcad3c0968f2ffffff0f",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "85",
    "comment": "Signature with S just above the bound. [David Benjamin]",
    "flags": "InvalidKtv",
    "pk": "100fdf47fb94f1536a4f7c3fda27383fa03375a8f527c537e6f1703c47f94f86",
    "msg": "6a0bc2b0057cedfc0fa2e3f7f7d39279b30f454a69dfd1117c758d86b19d85e0",
    "sig":
        "0971f86d2c9c78582524a103cb9cf949522ae528f8054dc20107d999be673ff4e25ebf2f2928766b1248bec6e91697775f8446639ede46ad4df4053000000010",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "86",
    "comment": "Random test failure 1",
    "flags": "Ktv",
    "pk": "8fd659b77b558ed93882c1157438450ac86ec62d421d568e98ee236f3810295a",
    "msg":
        "b0729a713593a92e46b56eaa66b9e435f7a09a8e7de03b078f6f282285276635f301e7aaafe42187c45d6f5b13f9f16b11195cc125c05b90d24dfe4c",
    "sig":
        "7db17557ac470c0eda4eedaabce99197ab62565653cf911f632ee8be0e5ffcfc88fb94276b42e0798fd3aa2f0318be7fc6a29fae75f70c3dcdc414a0ad866601",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "87",
    "comment": "Random test failure 2",
    "flags": "Ktv",
    "pk": "2a606bf67ac770c607038b004101b325edb569efd3413d2d1f2c3e6b4e6e3082",
    "msg":
        "a8546e50ba31cae3234310d32672447be213fad91a227a19669c53d309b959782b0e6b71f8791fdb470043b58122003157d2d96a43a6cbd7d3a8d86bf4c97391883e268d50af80e1e6e12939c2bd50ca746cdadfad4edf1bda875299740724148efb1ebe73fb60088cda890317658627a5f7ab5a0c075d9d8f3f97b6492b35519e50ff6b38377432a7081f9176bb1c29a862deac1336ca20b097a47829cec10a6a7cec178eda2d12f6dc6c87f910454af0123555ba184e68804d9cced60fd5c8c90943e56599c8f0ba59a38491ba5e5a53460682474c07e40ca142983314fd762856bb1093f359da6eb0a756bd93a3160c10dd8feea6b97e7c6a17cb54bd5d7649c05c66d7bdee056671dfdaf689fa3945bb8e29a429f4bd5d355dce9687b06f01d5e33e3999f0e8",
    "sig":
        "67d84d4c3945aaf06e06d524be63acbfb5dbb1988c4aea96a5ee9f7a9b9eecc29df4f66b8aa1d9e8607a58fb1ef0c2ad69aac005b4f58e34103344a9c8871a09",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "88",
    "comment": "Random test failure 3",
    "flags": "Ktv",
    "pk": "c9c946cbc5544ac74eef491f07c5881c16faf7ec31ce4aa91bb60ae7b4539051",
    "msg":
        "cd2212eddb0706f62c995cef958634f0cb7793444cbf4d30e81c27c41ebea6cb02607510131f9c015692dfd521b148841e9a2d3564d20ac401f6cb8e40f520fe0cafbeaa88840b83013369d879f013463fe52a13267aa0c8c59c45cde9399cd1e6be8cc64cf48315ac2eb31a1c567a4fb7d601746d1f63b5ac020712adbbe07519bded6f",
    "sig":
        "24087d47f3e20af51b9668ae0a88ce76586802d0ec75d8c0f28fc30962b5e1d1a1d509571a1624ed125a8df92a6e963728d6b5de99200b8e285f70feb6f05207",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "89",
    "comment": "Random test failure 4",
    "flags": "Ktv",
    "pk": "32ad026f693d0d2afe7f4388d91c4c964426fcb9e3665c3ebd8650009b815c8e",
    "msg": "ec5c7cb078",
    "sig":
        "d920d421a5956b69bfe1ba834c025e2babb6c7a6d78c97de1d9bb1116dfdd1185147b2887e34e15578172e150774275ea2aad9e02106f7e8ca1caa669a066f0c",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "90",
    "comment": "Random test failure 5",
    "flags": "Ktv",
    "pk": "32ad026f693d0d2afe7f4388d91c4c964426fcb9e3665c3ebd8650009b815c8e",
    "msg": "4668c6a76f0e482190a7175b9f3806a5fe4314a004fa69f988373f7a",
    "sig":
        "4f62daf7f7c162038552ad7d306e195baa37ecf6ca7604142679d7d1128e1f8af52e4cb3545748c44ef1ff1c64e877e4f4d248259b7f6eb56e3ef72097dc8e0c",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "91",
    "comment": "Random test failure 6",
    "flags": "Ktv",
    "pk": "c29ec1894e06d27b4e40486b4fa5063d66a746c7f9c323b12203c03b72b8b78a",
    "msg": "0f325ffd87e58131ffa23c05ea4579513b287fdba87b44",
    "sig":
        "6669acf94667c5b541afe5307bde9476b13ae7e0e6058a772101ac8eb0a94331428eb4db0a2c68a9b6c1763b8624dab259b0876cdcfaeacc17b21a18e3fc010a",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "92",
    "comment": "Random test failure 7",
    "flags": "Ktv",
    "pk": "cfda5b899e35764c5229e59295fe1222b7ddce176643697c29e46ecbba10cf10",
    "msg": "ec5c7cb078",
    "sig":
        "30490c28f806298225df62103521dcee047153912c33ab8ab8bbdd1ffabd70fd4fdb360f05be535b067d1cf4e78c2cb432206bf280aab3bd21aaa1cb894c5b06",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "93",
    "comment": "Random test failure 8",
    "flags": "Ktv",
    "pk": "32ad026f693d0d2afe7f4388d91c4c964426fcb9e3665c3ebd8650009b815c8e",
    "msg": "5dc9bb87eb11621a93f92abe53515697d2611b2eef73",
    "sig":
        "deecafb6f2ede73fec91a6f10e45b9c1c61c4b9bfbe6b6147e2de0b1df6938971f7896c3ab83851fb5d9e537037bff0fca0ccb4a3cc38f056f91f7d7a0557e08",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "94",
    "comment": "Random test failure 9",
    "flags": "Ktv",
    "pk": "cfda5b899e35764c5229e59295fe1222b7ddce176643697c29e46ecbba10cf10",
    "msg": "67484059b2490b1a0a4f8dee77979e26",
    "sig":
        "4cd4f77ed473a6647387f3163541c67a1708a3c3bd1673247cb87f0cb68b3c56f04bfa72970c8a483efe659c87009ab4020b590b6641316b3deddb5450544e02",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "95",
    "comment": "Random test failure 10",
    "flags": "Ktv",
    "pk": "32ad026f693d0d2afe7f4388d91c4c964426fcb9e3665c3ebd8650009b815c8e",
    "msg":
        "7dcfe60f881e1285676f35b68a1b2dbcdd7be6f719a288ababc28d36e3a42ac3010a1ca54b32760e74",
    "sig":
        "7f8663cf98cbd39d5ff553f00bcf3d0d520605794f8866ce75714d77cc51e66c91818b657d7b0dae430a68353506edc4a714c345f5ddb5c8b958ba3d035f7a01",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "96",
    "comment": "Random test failure 11",
    "flags": "Ktv",
    "pk": "cfda5b899e35764c5229e59295fe1222b7ddce176643697c29e46ecbba10cf10",
    "msg":
        "a020a4381dc9141f47ee508871ab7a8b5a3648727c4281ae9932376f23a8e1bcda0626b7129197d864178631ec89c4332dbb18",
    "sig":
        "1e41a24fe732bd7cab14c2a2f5134ee8c87fcbd2e987e60957ed9239e5c32404d56977e1b4282871896cb10625a1937468e4dc266e16a9c1b8e9891177eca802",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "97",
    "comment": "Random test failure 12",
    "flags": "Ktv",
    "pk": "32ad026f693d0d2afe7f4388d91c4c964426fcb9e3665c3ebd8650009b815c8e",
    "msg":
        "58e456064dff471109def4ca27fa8310a1df32739655b624f27e6418d34b7f007173f3faa5",
    "sig":
        "6aab49e5c0bc309b783378ee03ffda282f0185cdf94c847701ff307a6ee8d0865411c44e0a8206f6a5f606107451940c2593af790ce1860f4c14ab25b2deae08",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "98",
    "comment": "Random test failure 13",
    "flags": "Ktv",
    "pk": "529919c9c780985a841c42ba6c180ff2d67a276ccfbe281080e47ab71a758f56",
    "msg": "e1cbf2d86827825613fb7a85811d",
    "sig":
        "01abfa4d6bbc726b196928ec84fd03f0c953a4fa2b228249562ff1442a4f63a7150b064f3712b51c2af768d2c2711a71aabf8d186833e941a0301b82f0502905",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "99",
    "comment": "Random test failure 14",
    "flags": "Ktv",
    "pk": "cfda5b899e35764c5229e59295fe1222b7ddce176643697c29e46ecbba10cf10",
    "msg": "a25176b3afea318b2ec11ddacb10caf7179c0b3f8eabbfa2895581138d3c1e0e",
    "sig":
        "2a833aadecd9f28235cb5896bf3781521dc71f28af2e91dbe1735a61dce3e31ac15ca24b3fc47817a59d386bbbb2ce60a6adc0a2703bb2bdea8f70f91051f706",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "100",
    "comment": "Random test failure 15",
    "flags": "Ktv",
    "pk": "32ad026f693d0d2afe7f4388d91c4c964426fcb9e3665c3ebd8650009b815c8e",
    "msg": "a1",
    "sig":
        "1a74ed2cbdc7d8f3827014e8e6ecf8fd2698ac8f86833acccdd400df710fe0d6b0543c9cfa00d52bf024ab7ce0d91981944097233ec134d5c7abbd44bfd32d0d",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "101",
    "comment": "Random test failure 16",
    "flags": "Ktv",
    "pk": "2252b3d57c74cbf8bc460dc2e082847926bc022f09ab6ae95756362bfd1167c1",
    "msg": "975ef941710071a9e1e6325a0c860becd7c695b5117c3107b686e330e5",
    "sig":
        "af0fd9dda7e03e12313410d8d8844ebb6fe6b7f65141f22d7bcba5695a25414a9e54326fb44d59fb14707899a8aae70857b23d4080d7ab2c396ef3a36d45ce02",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "102",
    "comment": "Random test failure 17",
    "flags": "Ktv",
    "pk": "c0a773110f975de3732355bb7ec7f0c41c091c0252966070205516693b992a4a",
    "msg": "",
    "sig":
        "0280427e713378f49d478df6373c6cac847b622b567daa2376c839e7ac10e22c380ab0fa8617c9dcfe76c4d9db5459b21dc1413726e46cc8f387d359e344f407",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "103",
    "comment": "Random test failure 18",
    "flags": "Ktv",
    "pk": "cfda5b899e35764c5229e59295fe1222b7ddce176643697c29e46ecbba10cf10",
    "msg":
        "a9e6d94870a67a9fe1cf13b1e6f9150cdd407bf6480ec841ea586ae3935e9787163cf419c1",
    "sig":
        "c97e3190f83bae7729ba473ad46b420b8aad735f0808ea42c0f898ccfe6addd4fd9d9fa3355d5e67ee21ab7e1f805cd07f1fce980e307f4d7ad36cc924eef00c",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "104",
    "comment": "Random test failure 19",
    "flags": "Ktv",
    "pk": "32ad026f693d0d2afe7f4388d91c4c964426fcb9e3665c3ebd8650009b815c8e",
    "msg":
        "11cb1eafa4c42a8402c4193c4696f7b2e6d4585e4b42dcf1a8b67a80b2da80bc9d4b649fb2f35eaf1f56c426fd0b",
    "sig":
        "14ceb2eaf4688d995d482f44852d71ad878cd7c77b41e60b0065fd01a59b054ee74759224187dbde9e59a763a70277c960892ef89fba997aba2576b2c54ba608",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "105",
    "comment": "Random test failure 20",
    "flags": "Ktv",
    "pk": "c9c946cbc5544ac74eef491f07c5881c16faf7ec31ce4aa91bb60ae7b4539051",
    "msg": "27d465bc632743522aefa23c",
    "sig":
        "c2656951e2a0285585a51ff0eda7e9a23c2dfd2ffa273aee7808f4604e8f9a8c8ea49e9fce4eb2d8d75d36b7238fe6fc13b6c5d9427dd58f8c6615d033c0bd0f",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "106",
    "comment": "Random test failure 21",
    "flags": "Ktv",
    "pk": "c29ec1894e06d27b4e40486b4fa5063d66a746c7f9c323b12203c03b72b8b78a",
    "msg": "5ffa",
    "sig":
        "931e5152fcef078c22cc5d6a3a65f06e396289f6f5f2d1efa6340254a53526ef5dc6874eeddf35c3f50991c53cd02bf06313e37d93ee1f7022128ffa3b8f300b",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "107",
    "comment": "Random test failure 22",
    "flags": "Ktv",
    "pk": "529919c9c780985a841c42ba6c180ff2d67a276ccfbe281080e47ab71a758f56",
    "msg": "25",
    "sig":
        "e4ae21f7a8f4b3b325c161a8c6e53e2edd7005b9c2f8a2e3b0ac4ba94aa80be6f2ee22ac8d4a96b9a3eb73a825e7bb5aff4a3393bf5b4a38119e9c9b1b041106",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "108",
    "comment": "Random test failure 23",
    "flags": "Ktv",
    "pk": "2252b3d57c74cbf8bc460dc2e082847926bc022f09ab6ae95756362bfd1167c1",
    "msg": "80fdd6218f29c8c8f6bd820945f9b0854e3a8824",
    "sig":
        "e097e0bd0370bff5bde359175a11b728ee9639095d5df8eda496395565616edfe079977f7d4dc8c75d6113a83d6a55e6e1676408c0967a2906339b43337dcb01",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "109",
    "comment": "Random test failure 24",
    "flags": "Ktv",
    "pk": "2a606bf67ac770c607038b004101b325edb569efd3413d2d1f2c3e6b4e6e3082",
    "msg": "b477b0480bb84642608b908d29a51cf2fce63f24ee95",
    "sig":
        "28fafbb62b4d688fa79e1ac92851f46e319b161f801d4dc09acc21fdd6780a2c4292b8c1003c61c2bcebe7f3f88ccc4bb26d407387c5f27cb8c94cf6ce810405",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "110",
    "comment": "Random test failure 25",
    "flags": "Ktv",
    "pk": "32ad026f693d0d2afe7f4388d91c4c964426fcb9e3665c3ebd8650009b815c8e",
    "msg": "aa365b442d12b7f3c925",
    "sig":
        "83c40ce13d483cc58ff65844875862d93df4bd367af77efa469ec06a8ed9e6d7905a04879535708ddf225567a815c9b941d405c98e918fd0c151165cea7fb101",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "111",
    "comment": "Random test failure 26",
    "flags": "Ktv",
    "pk": "54cda623245759ad6d43e620a606908befc633d60792bc7798447a0ef38e7311",
    "msg": "27e792b28b2f1702",
    "sig":
        "14d9b497c19b91d43481c55bb6f5056de252d9ecb637575c807e58e9b4c5eac8b284089d97e2192dc242014363208e2c9a3435edf8928fb1d893553e9be4c703",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "112",
    "comment": "Random test failure 27",
    "flags": "Ktv",
    "pk": "2362bac514d5fad33802642e979a1e82de6eb6f1bcbf6a5b304f2bb02b9e57fe",
    "msg": "eef3bb0f617c17d0420c115c21c28e3762edc7b7fb048529b84a9c2bc6",
    "sig":
        "242ddb3a5d938d07af690b1b0ef0fa75842c5f9549bf39c8750f75614c712e7cbaf2e37cc0799db38b858d41aec5b9dd2fca6a3c8e082c10408e2cf3932b9d08",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "113",
    "comment": "Random test failure 28",
    "flags": "Ktv",
    "pk": "32ad026f693d0d2afe7f4388d91c4c964426fcb9e3665c3ebd8650009b815c8e",
    "msg": "475f",
    "sig":
        "71a4a06a34075f2fd47bc3abf4714d46db7e97b08cb6180d3f1539ac50b18ce51f8af8ae95ed21d4fa0daab7235925631ecea1fd9d0d8a2ba7a7583fd04b900c",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "114",
    "comment": "Test case for overflow in signature generation",
    "flags": "Ktv",
    "pk": "037b55b427dc8daa0f80fcebaf0846902309f8a6cf18b465c0ce9b6539629ac8",
    "msg": "01234567",
    "sig":
        "c964e100033ce8888b23466677da4f4aea29923f642ae508f9d0888d788150636ab9b2c3765e91bbb05153801114d9e52dc700df377212222bb766be4b8c020d",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "115",
    "comment": "Test case for overflow in signature generation",
    "flags": "Ktv",
    "pk": "9c0007698f177998a7666c7cf7973e2b88e9c4946e33804a7bbe8968d2394b2e",
    "msg": "9399a6db9433d2a28d2b0c11c8794ab7d108c95b",
    "sig":
        "176065c6d64a136a2227687d77f61f3fca3b16122c966276fd9a8b14a1a2cea4c33b3533d11101717016684e3810efbea63bb23773f7cc480174199abd734f08",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "116",
    "comment": "Test case for overflow in signature generation",
    "flags": "Ktv",
    "pk": "ed3a6f9721dc9729c1f76635bcf080d7036e1c2f0228654ccbbe1e738c17b963",
    "msg": "7af783afbbd44c1833ab7237ecaf63b94ffdd003",
    "sig":
        "7ca69331eec8610d38f00e2cdbd46966cb359dcde98a257ac6f362cc00c8f4fe85c02285fe4d66e31a44cadb2bf474e1a7957609eb4fe95a71473fe6699aa70d",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "117",
    "comment": "Test case for overflow in signature generation",
    "flags": "Ktv",
    "pk": "4abfb535313705a6570018440cdec1a3ae33e51f352112fa6acbd0c6bc3ea859",
    "msg": "321b5f663c19e30ee7bbb85e48ecf44db9d3f512",
    "sig":
        "f296715e855d8aecccba782b670163dedc4458fe4eb509a856bcac450920fd2e95a3a3eb212d2d9ccaf948c39ae46a2548af125f8e2ad9b77bd18f92d59f9200",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "118",
    "comment": "Test case for overflow in signature generation",
    "flags": "Ktv",
    "pk": "4f2162e6bf03a712db0efa418b7e7006e23871d9d7ec555a313885c4afd96385",
    "msg": "c48890e92aeeb3af04858a8dc1d34f16a4347b91",
    "sig":
        "367d07253a9d5a77d054b9c1a82d3c0a448a51905343320b3559325ef41839608aa45564978da1b2968c556cfb23b0c98a9be83e594d5e769d69d1156e1b1506",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "119",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "4abfb535313705a6570018440cdec1a3ae33e51f352112fa6acbd0c6bc3ea859",
    "msg": "321b5f663c19e30ee7bbb85e48ecf44db9d3f512",
    "sig":
        "f296715e855d8aecccba782b670163dedc4458fe4eb509a856bcac450920fd2e95a3a3eb212d2d9ccaf948c39ae46a2548af125f8e2ad9b77bd18f92d59f9200",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "120",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "4f2162e6bf03a712db0efa418b7e7006e23871d9d7ec555a313885c4afd96385",
    "msg": "c48890e92aeeb3af04858a8dc1d34f16a4347b91",
    "sig":
        "367d07253a9d5a77d054b9c1a82d3c0a448a51905343320b3559325ef41839608aa45564978da1b2968c556cfb23b0c98a9be83e594d5e769d69d1156e1b1506",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "121",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "0717d75ce27ea181ed5a30e6456c649b5cf453a6b4c12cd3f9fd16b31e0c25cd",
    "msg": "26d5f0631f49106db58c4cfc903691134811b33c",
    "sig":
        "9588e02bc815649d359ce710cdc69814556dd8c8bab1c468f40a49ebefb7f0de7ed49725edfd1b708fa1bad277c35d6c1b9c5ec25990997645780f9203d7dd08",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "122",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "db5b9eab7e84e5a13505865fa711c9c896c898609fc11fc9bc1e55028f9496df",
    "msg": "2a71f064af982a3a1103a75cef898732d7881981",
    "sig":
        "2217a0be57dd0d6c0090641496bcb65e37213f02a0df50aff0368ee2808e1376504f37b37494132dfc4d4887f58b9e86eff924040db3925ee4f8e1428c4c500e",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "123",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "7bac18f6d2625d3915f233434cda38a577247a7332a5170b37142a34644145e0",
    "msg": "bf26796cef4ddafcf5033c8d105057db0210b6ad",
    "sig":
        "1fda6dd4519fdbefb515bfa39e8e5911f4a0a8aa65f40ef0c542b8b34b87f9c249dc57f320718ff457ed5915c4d0fc352affc1287724d3f3a9de1ff777a02e01",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "124",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "7bac18f6d2625d3915f233434cda38a577247a7332a5170b37142a34644145e0",
    "msg": "bf26796cef4ddafcf5033c8d105057db0210b6ad",
    "sig":
        "1fda6dd4519fdbefb515bfa39e8e5911f4a0a8aa65f40ef0c542b8b34b87f9c249dc57f320718ff457ed5915c4d0fc352affc1287724d3f3a9de1ff777a02e01",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "125",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "38ead304624abebf3e2b31e20e5629531e3fc659008887c9106f5e55adbbc62a",
    "msg": "ae03da6997e40cea67935020152d3a9a365cc055",
    "sig":
        "068eafdc2f36b97f9bae7fbda88b530d16b0e35054d3a351e3a4c914b22854c711505e49682e1a447e10a69e3b04d0759c859897b64f71137acf355b63faf100",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "126",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "e9bc95049af7e4817b17c402269ba5e767b7348757ac8002fec9e08390c0a9cf",
    "msg": "489d473f7fb83c7f6823baf65482517bccd8f4ea",
    "sig":
        "43670abc9f09a8a415e76f4a21c6a46156f066b5a37b3c1e867cf67248c7b927e8d13a763e37abf936f5f27f7a8aa290539d21f740efd26b65fd5ad27085f400",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "127",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "ee8155ca4e8fe7bc5bca5992044eab7f8c3c6a13db1176f42f46c29da5b064f4",
    "msg": "1b704d6692d60a07ad1e1d047b65e105a80d3459",
    "sig":
        "56388f2228893b14ce4f2a5e0cc626591061de3a57c50a5ecab7b9d5bb2caeea191560a1cf2344c75fdb4a085444aa68d727b39f498169eaa82cf64a31f59803",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "128",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "db507bfcc9576393f7157bb360532b05c5fcf2e764b690cc6698a4a30d349095",
    "msg": "dc87030862c4c32f56261e93a367caf458c6be27",
    "sig":
        "553e5845fc480a577da6544e602caadaa00ae3e5aa3dce9ef332b1541b6d5f21bdf1d01e98baf80b8435f9932f89b3eb70f02da24787aac8e77279e797d0bd0b",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "129",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "994eaf03309d6ad9d95a656bc1744e2886f029023a3750b34f35086b3c7227f8",
    "msg": "7f41ef68508343ef18813cb2fb332445ec6480cd",
    "sig":
        "bc10f88081b7be1f2505b6e76c5c82e358cf21ec11b7df1f334fb587bada465b53d9f7b4d4fec964432ee91ead1bc32ed3c82f2167da1c834a37515df7fe130e",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "130",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "127d37e406e0d83e4b55a09e21e8f50fb88af47e4a43f018cdebffc1948757f0",
    "msg": "e1ce107971534bc46a42ac609a1a37b4ca65791d",
    "sig":
        "00c11e76b5866b7c37528b0670188c1a0473fb93c33b72ae604a8865a7d6e094ff722e8ede3cb18389685ff3c4086c29006047466f81e71a329711e0b9294709",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "131",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "d83ba84edfb4bec49f29be31d80a64b7c0b5a502438cdb1d0dd1e0e3e55786de",
    "msg": "869a827397c585cf35acf88a8728833ab1c8c81e",
    "sig":
        "0a6f0ac47ea136cb3ff00f7a96638e4984048999ee2da0af6e5c86bffb0e70bb97406b6ad5a4b764f7c99ebb6ec0fd434b8efe253b0423ef876c037998e8ab07",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "132",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "d3c9aa2f3d6ef217a166e8ae403ed436c37facbbe3beceb78df6eb439f8fa04a",
    "msg": "619d8c4f2c93104be01cd574a385ceca08c33a9e",
    "sig":
        "b7cbb942a6661e2312f79548224f3e44f5841c6e880c68340756a00ce94a914e8404858265985e6bb97ef01d2d7e5e41340309606bfc43c8c6a8f925126b3d09",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "133",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "d53280367c1c0b95ac4112218b92c6a71c51fb6312ce668de196c7d52a136155",
    "msg": "5257a0bae8326d259a6ce97420c65e6c2794afe2",
    "sig":
        "27a4f24009e579173ff3064a6eff2a4d20224f8f85fdec982a9cf2e6a3b51537348a1d7851a3a932128a923a393ea84e6b35eb3473c32dceb9d7e9cab03a0f0d",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "134",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "94ac2336ba97a476fb4c9f2b5563e4167ca292c6e99e422350a911ae3172c315",
    "msg": "5acb6afc9b368f7acac0e71f6a4831c72d628405",
    "sig":
        "985b605fe3f449f68081197a68c714da0bfbf6ac2ab9abb0508b6384ea4999cb8d79af98e86f589409e8d2609a8f8bd7e80aaa8d92a84e7737fbe8dcef41920a",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "135",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "e1e7316d231f7f275bdf403360304da1509fdf1af1fd25ca214eaac0a289398f",
    "msg": "3c87b3453277b353941591fc7eaa7dd37604b42a",
    "sig":
        "1c8fbda3d39e2b441f06da6071c13115cb4115c7c3341704cf6513324d4cf1ef4a1dd7678a048b0dde84e48994d080befcd70854079d44b6a0b0f9fa002d130c",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "136",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "fffbeea71215efaf9888fec2cc68edb3703ff11a66fd629b53cbda5eabc18750",
    "msg": "0a68e27ef6847bfd9e398b328a0ded3679d4649d",
    "sig":
        "59097233eb141ed948b4f3c28a9496b9a7eca77454ecfe7e46737d1449a0b76b15aacf77cf48af27a668aa4434cfa26c504d75a2bcc4feac46465446234c0508",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "137",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "19ccc0527599cb032e0b4c4d74e60f13901768a99df041c3bc1bf6c0ef271169",
    "msg": "4e9bef60737c7d4dd10bd52567e1473a36d3573d",
    "sig":
        "519105608508fe2f1b6da4cc8b23e39798b1d18d25972beed0404cec722e01ba1b6a0f85e99e092cca8076b101b60d4ac5035684357f4d0daacdc642da742a06",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "138",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "0e726e27047563aa0a1a9c2e085d8d26af2acba129d0869c65031e3e6cac329a",
    "msg": "cc82b3163efda3ba7e9240e765112caa69113694",
    "sig":
        "d8b03ee579e73f16477527fc9dc37a72eaac0748a733772c483ba013944f01ef64fb4ec5e3a95021dc22f4ae282baff6e9b9cc8433c6b6710d82e7397d72ef04",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "139",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "e77717b54a2b5e5bce5bccb8f0c5fdb5fd7df77ac254020fc9120dc0d4df4178",
    "msg": "923a5c9e7b5635bb6c32c5a408a4a15b652450eb",
    "sig":
        "26da61fdfd38e6d01792813f27840c8b4766b0faaed39d0ee898cb450d94a5d5f57e58b6a003d7f9b56b20561954c6edcf66492d116b8b5e91f205a3a6449d0b",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "140",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "6220972d3f7d150b36790d7d522384876d64d640cd9913186815e1629582ed36",
    "msg": "6f2f0245de4587062979d0422d349f93ccdc3af2",
    "sig":
        "4adeaff7a58c5010a5a067feea0ae504d37b0c6a76c6c153e222f13409dff2df0fab69bc5059b97d925dc1b89e9851d7c627cb82d65585f9fd976124553f8902",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "141",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "7b64a28c50ec7678a90e3e1a21522e30ac9db7b5215aea2bfb33bea037eab987",
    "msg": "6e911edb27a170b983d4dee1110554f804330f41",
    "sig":
        "4204d620cde0c3008c0b2901f5d6b44f88f0e3cb4f4d62252bf6f3cb37c1fb150a9ccb296afe5e7c75f65b5c8edd13dc4910ffe1e1265b3707c59042cf9a5902",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "142",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "724452210a9e4c994819229bf12bf84e95768a3a97c08d8d8f5f939a4cad34c5",
    "msg": "b8cf807eea809aaf739aa091f3b7a3f2fd39fb51",
    "sig":
        "f8a69d3fd8c2ff0a9dec41e4c6b43675ce08366a35e220b1185ffc246c339e22c20ac661e866f52054015efd04f42eca2adcee6834c4df923b4a62576e4dff0e",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "143",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "bad265b294ed2f422cb6a141694086238fbfe987571aa765d8b4f3a24105aa01",
    "msg": "01a2b5f7fee813b4e9bd7fc25137648004795010",
    "sig":
        "61792c9442bc6338ac41fd42a40bee9b02ec1836503d60ff725128c63d72808880c36e6190b7da525cbee5d12900aa043547dd14a2709ef9e49d628f37f6b70c",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "144",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "0aaee4b723db9b51ba7d22eb23eb8a76a5ac02f4fc9dd06f77bea42e1d37ec5a",
    "msg": "0fbf5d47cb5d498feace8f98f1896208da38a885",
    "sig":
        "fa3cd41e3a8c00b19eecd404a63c3cb787cd30de0dfc936966cff2117f5aff18db6bef80fcfd8856f3fb2e9c3dc47593e9471103032af918feee638a33d40505",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "145",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "812344af15a91ba83c2c91e96f1727ac0f3c4c41385b9fa84efa399ada5168be",
    "msg": "36e67c1939750bffb3e4ba6cb85562612275e862",
    "sig":
        "97fbbcd7a1d0eb42d2f8c42448ef35a2c2472740556b645547865330d6c57068af377fced08aaf810c08cd3c43d296f1975710312e9334c98b485f831efa4103",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "146",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "0ee5cb5597fbdf8dccc48b01485e39b33aa133b52d30d23740277267cfec3e3e",
    "msg": "13945c894c1d3fe8562e8b20e5f0efaa26ade8e3",
    "sig":
        "d7dbaa337ffd2a5fd8d5fd8ad5aeccc0c0f83795c2c59fe62a40b87903b1ae62ed748a8df5af4d32f9f822a65d0e498b6f40eaf369a9342a1164ee7d08b58103",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "147",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "9fba1de92b60b5b4703089763d0d6f9125e4dd7efae41f08a22882aef96892c4",
    "msg": "4de142af4b8402f80a47fa812df84f42e283cee7",
    "sig":
        "09a2ed303a2fa7027a1dd7c3b0d25121eeed2b644a2fbc17aa0c8aea4524071ede7e7dd7a536d5497f8165d29e4e1b63200f74bbae39fbbbccb29889c62c1f09",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "148",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "7582ab1b52e1316e5c13671f43b39ca36b28133cd0832831bcddd0b0f23398cb",
    "msg": "563357f41b8b23b1d83f19f5667177a67da20b18",
    "sig":
        "e6884a6e6b2e60a0b5862251c001e7c79d581d777d6fc11d218d0aecd79f26a30e2ca22cc7c4674f8b72655bc4ee5cb5494ca07c05177656142ac55cc9d33e02",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "149",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "dd2d678bae222f3fb6e8278f08cc9e1a66339c926c29ac0a16f9717f5ee18cd8",
    "msg": "931bbf9c877a6571cf7d4609fc3eb867edd43f51",
    "sig":
        "6124c206d864507ea5d984b363b4cf583314db6856a45ded5e61eebff4d5e337e0b4c82b445ae2e52d549d2d961eace2ea01f81158e09a9686baa040db65ad08",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "150",
    "comment": "regression test for arithmetic error",
    "flags": "TinkOverflow",
    "pk": "ccbe7cb2e4bc215cee2f885e1d22f7e0d582b2bbbd782c104e548b152d26fc69",
    "msg": "44530b0b34f598767a7b875b0caee3c7b9c502d1",
    "sig":
        "cfbd450a2c83cb8436c348822fe3ee347d4ee937b7f2ea11ed755cc52852407c9eec2c1fa30d2f9aef90e89b2cc3bcef2b1b9ca59f712110d19894a9cf6a2802",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "151",
    "comment":
        "R encodes y = 1 with the sign bit of x set. The only point with y = 1 has x = 0, so decoding must fail (RFC 8032, Section 5.1.3). Accepted only by verifiers that ignore the sign of x.",
    "flags": "InvalidEncoding",
    "pk": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "msg": "313233343030",
    "sig":
        "0100000000000000000000000000000000000000000000000000000000000080c803ee1f2342aa96ff698a393d1ab5e66f3eda101d6d120b394c3fd32c117d0a",
    "result": "invalid",
    "expect": "invalid",
  },
  {
    "tcId": "152",
    "comment": "identity public key universal forgery",
    "flags": "SmallOrderPublicKey",
    "pk": "0100000000000000000000000000000000000000000000000000000000000000",
    "msg": "6d657373616765",
    "sig":
        "58666666666666666666666666666666666666666666666666666666666666660100000000000000000000000000000000000000000000000000000000000000",
    "result": "acceptable",
    "expect": "badkey",
  },
  {
    "tcId": "153",
    "comment": "canonical Ed25519 torsion point 1 of 7 (order 8)",
    "flags": "SmallOrderPublicKey",
    "pk": "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "msg": "746f7273696f6e2d312d3134",
    "sig":
        "b63dd4baa9c75ea9f3f1021ada3bf7dd6872e4cfbdac9653965ef78c4be9845d27df2ce4101220ec96bc5ccbcefa1336871b76e6ef52a0fb35745bb187b1a10d",
    "result": "acceptable",
    "expect": "badkey",
  },
  {
    "tcId": "154",
    "comment": "canonical Ed25519 torsion point 2 of 7 (order 4)",
    "flags": "SmallOrderPublicKey",
    "pk": "0000000000000000000000000000000000000000000000000000000000000080",
    "msg": "",
    "sig":
        "c459280d27f66a3285aa648ca1cc444cdfcde27a6062d117c6cb399e0969d6edf8b80551824c3e7275922ac8751e59a42793406560453c4e366999f900480506",
    "result": "acceptable",
    "expect": "badkey",
  },
  {
    "tcId": "155",
    "comment": "canonical Ed25519 torsion point 3 of 7 (order 8)",
    "flags": "SmallOrderPublicKey",
    "pk": "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "msg": "746f7273696f6e2d332d34",
    "sig":
        "afd0270f467226b517fa8f911d1d320906df0065fe0045593c8fd0394770b83e6bb6f264bca826f9a4631816571f8f42681a94db6d3f032e64721265a06c7009",
    "result": "acceptable",
    "expect": "badkey",
  },
  {
    "tcId": "156",
    "comment": "canonical Ed25519 torsion point 4 of 7 (order 2)",
    "flags": "SmallOrderPublicKey",
    "pk": "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "msg": "",
    "sig":
        "f8cea2efb481e92ca61b8972098e07aa1c16f2166cbd8da7ae682b55e433693920b491d7e08ab6c8e521b2f0300befbfcbfd7078340bc153a251896ef8b7c805",
    "result": "acceptable",
    "expect": "badkey",
  },
  {
    "tcId": "157",
    "comment": "canonical Ed25519 torsion point 5 of 7 (order 8)",
    "flags": "SmallOrderPublicKey",
    "pk": "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "msg": "746f7273696f6e2d352d3231",
    "sig":
        "54df79ed63c1bfdc39fd6408ad5f04143bcfc22b7e1dd0e5ea3bc00eccbbbf8260faa75789f6428d7a8a5a3b850b6779171de7edd504ffcfb5db320dd9864b06",
    "result": "acceptable",
    "expect": "badkey",
  },
  {
    "tcId": "158",
    "comment": "canonical Ed25519 torsion point 6 of 7 (order 4)",
    "flags": "SmallOrderPublicKey",
    "pk": "0000000000000000000000000000000000000000000000000000000000000000",
    "msg": "",
    "sig":
        "520679470254237dbe8f93dc12e8b05363f5236b5671ebff01251649930f6c287531efeb34b73a6fe0f3170a211ce386ae269b0d145d5a7e63bb4ba15ce0c408",
    "result": "acceptable",
    "expect": "badkey",
  },
  {
    "tcId": "159",
    "comment": "canonical Ed25519 torsion point 7 of 7 (order 8)",
    "flags": "SmallOrderPublicKey",
    "pk": "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "msg": "746f7273696f6e2d372d39",
    "sig":
        "b57aca4330dc58dcfd4ca75a1f7f3161aaf394a57769c7a9e9837d27cf7a80f7e88557a67e0b4792628285f53ed0f4fac97bc187e436fac5ea0513d320d5560f",
    "result": "acceptable",
    "expect": "badkey",
  },
  {
    "tcId": "160",
    "comment": "prime-order point 1 plus nonidentity torsion point 1",
    "flags": "MixedOrderPublicKey",
    "pk": "15deb30729eb3e465c88f11b57d0c8d36eb0f670c3b22d2f80ea6049eeb2c23b",
    "msg": "6d697865642d6f726465722d302d312d38",
    "sig":
        "49b0d4daf5493b98c7220f7b785fdf10f4befad3262e00f2cd6813c90d1319f6a7c6c0d69149f691d0c6b428642bb08d7046e0abff7e68e6b83547129f51080b",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "161",
    "comment": "prime-order point 1 plus nonidentity torsion point 2",
    "flags": "MixedOrderPublicKey",
    "pk": "31f20adf0f25a04f6d0940d2eb6a0b7d4aa2f18c9571a6f7eb74bf059b0d7215",
    "msg": "",
    "sig":
        "d9f1148f0b13b3e801455c65d8314e7103706166ac6844ad43ead64ee310cc9f04e345b79bca79e83fbe7511fb5d17b347e2a2a98c247a92ba81b4a182116b0f",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "162",
    "comment": "prime-order point 1 plus nonidentity torsion point 3",
    "flags": "MixedOrderPublicKey",
    "pk": "db3274482b52f4937b405c00496b0511a364c58d4798ceae171262803d465729",
    "msg": "6d697865642d6f726465722d302d332d31",
    "sig":
        "989e808156e71fb17c146080890b2726d0e9ba1ab29a0832b680bac5849c41e04e97cb8d756d0890b1c8d7eff77de4b1a0301404338874b8819c4bb5bf204a08",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "163",
    "comment": "prime-order point 1 plus nonidentity torsion point 4",
    "flags": "MixedOrderPublicKey",
    "pk": "fb8ae86afa72f86ab074c3a51440df0d72c13c44cd1c4ae510681b419504974a",
    "msg": "",
    "sig":
        "df0ea594369382b35dd6c26bb71a7984f0fda2890a19bbb69bbbaf62242ee74dd7f1bba3c0da7caa20ebf1337bcc2d39a2547e4e95e132a2daaf272439af8a05",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "164",
    "comment": "prime-order point 1 plus nonidentity torsion point 5",
    "flags": "MixedOrderPublicKey",
    "pk": "d8214cf8d614c1b9a3770ee4a82f372c914f098f3c4dd2d07f159fb6114d3dc4",
    "msg": "6d697865642d6f726465722d302d352d32",
    "sig":
        "f31beed5c32641a1baca414ba1f6a39cd4e0da3fe95027d937a41df3d6a6e5a7f70d47674a0fb90b618e6465e7bd133f1615ae72eb790b05082342e12021180d",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "165",
    "comment": "prime-order point 1 plus nonidentity torsion point 6",
    "flags": "MixedOrderPublicKey",
    "pk": "bc0df520f0da5fb092f6bf2d1495f482b55d0e736a8e5908148b40fa64f28dea",
    "msg": "",
    "sig":
        "bef3aa8b7c0a70ef4b689bc839aff99c7cb5d62b3ec733079338400ec5deb0ccabaafcae9ecd7d8cff17c1094353e85ec9d201e41f308589a3141c23895c030d",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "166",
    "comment": "prime-order point 1 plus nonidentity torsion point 7",
    "flags": "MixedOrderPublicKey",
    "pk": "12cd8bb7d4ad0b6c84bfa3ffb694faee5c9b3a72b8673151e8ed9d7fc2b9a8d6",
    "msg": "6d697865642d6f726465722d302d372d33",
    "sig":
        "71e7486ab6df0686580902797c785ffcfb2fe3b61d46c8e5da432e168e05d9c59ec91d092c7c8c635de89a97b37e383a4cec89d3c6015fb3fa7fbf43900dae04",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "167",
    "comment": "prime-order point 2 plus nonidentity torsion point 1",
    "flags": "MixedOrderPublicKey",
    "pk": "c1b047f0106ff174487ba336a56d48127ed0563dcca139fd555cf113f609ac71",
    "msg": "",
    "sig":
        "3c48db3cce8f2f154ddfe665a697de2f8dce6dd965eb0a18dbb95e90df01f2d595225ab03a2452216368b9f6f7590b72b804bb8d3258c4c9caa15922e3bff50a",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "168",
    "comment": "prime-order point 2 plus nonidentity torsion point 2",
    "flags": "MixedOrderPublicKey",
    "pk": "280fa1145bb421c1586eeadfb0f96ba1a25673111eca768773dafedf9b4e5a38",
    "msg": "6d697865642d6f726465722d312d322d38",
    "sig":
        "5c56e4644b99902901a9666a72c52ab6b029d4e81b07bb84b875c39f8f911938db1068dfa06b293fdeadafa97613fe10b2684b85184f5fccc6503096c316ba00",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "169",
    "comment": "prime-order point 2 plus nonidentity torsion point 3",
    "flags": "MixedOrderPublicKey",
    "pk": "66f35e3ae56c736132dde77ae1faaeb01ebfc1bd79c98d43737e945b0744aaed",
    "msg": "",
    "sig":
        "5caa2cb4b66f9db52ca1dfa1a3068e36ba0fa66f3a5912d7ab9a55808edb6fe29be93e6714f72d9a0d83e736b88a4a74bd7237d739c85edbbfa99d5c518c7505",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "170",
    "comment": "prime-order point 2 plus nonidentity torsion point 4",
    "flags": "MixedOrderPublicKey",
    "pk": "c243dfb46f771baa41247bdb387f07475c78b8b9bb99b1089be6fd371420ccc3",
    "msg": "6d697865642d6f726465722d312d342d31",
    "sig":
        "66250edaea83744886f3dfa139424148ced9e0646be033ab72b75d8413afbea453eefb6735dabe1491aff1f308bbd73060c669c3c3772ae2f94ab4f387642a02",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "171",
    "comment": "prime-order point 2 plus nonidentity torsion point 5",
    "flags": "MixedOrderPublicKey",
    "pk": "2c4fb80fef900e8bb7845cc95a92b7ed812fa9c2335ec602aaa30eec09f6538e",
    "msg": "",
    "sig":
        "fc91f328ca137afe81ff69d75118b89455b96d6fd6cb88a46b99fc68074175b1ac6be310033c348fe42f41cbef8c004774563c77ab781217c165d13fc273b202",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "172",
    "comment": "prime-order point 2 plus nonidentity torsion point 6",
    "flags": "MixedOrderPublicKey",
    "pk": "c5f05eeba44bde3ea79115204f06945e5da98ceee13589788c25012064b1a5c7",
    "msg": "6d697865642d6f726465722d312d362d34",
    "sig":
        "cc93d04669be4a2b68dd7d82944563b4468fa1392ae97fa36fe388d89e3d81a59588aa307e357bd12635702d077014daf525afd7400acb78d0c9a2f9f506c60a",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "173",
    "comment": "prime-order point 2 plus nonidentity torsion point 7",
    "flags": "MixedOrderPublicKey",
    "pk": "870ca1c51a938c9ecd2218851e05514fe1403e42863672bc8c816ba4f8bb5512",
    "msg": "",
    "sig":
        "c28aa73d32d98a6f0f956392279cd13fc35d9d67ea54c99941eadea5d08ba760398f5845bbbb509102326b53ab93e33398b6c673331a194dd85173495e13ff0a",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "174",
    "comment": "prime-order point 3 plus nonidentity torsion point 1",
    "flags": "MixedOrderPublicKey",
    "pk": "85e7bfc77e932799ae948a1abd8ea287c56dd48fb8b4221931e4f8652e1eea20",
    "msg": "6d697865642d6f726465722d322d312d30",
    "sig":
        "e85ba67b317ad0f48848892ce0a585d2d47ccd49e7895bf93629bf3e4723f92c3de51cdced1b12654fc834d3e675488e98f2628fa0a01b058f17dfb81603c300",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "175",
    "comment": "prime-order point 3 plus nonidentity torsion point 2",
    "flags": "MixedOrderPublicKey",
    "pk": "349a3840d09eb68a97b06eae781f4fbece569c6ffd70c238ff8406ec82fb587d",
    "msg": "",
    "sig":
        "1505ddb0ea2479d7751bdb60693727d448d1c22193cfe548ce6905f8c5da1a0c13a889c2a7d2b30c3b78015086972386d377060c9a97ea15d6dd8da04f8c7702",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "176",
    "comment": "prime-order point 3 plus nonidentity torsion point 3",
    "flags": "MixedOrderPublicKey",
    "pk": "0cf1b0a8da530a0f0b30f5b130391652f249680e0f3f7c80284bdc5ab955cfa3",
    "msg": "6d697865642d6f726465722d322d332d33",
    "sig":
        "793423634e1945c284aa538008fa41767a46964acf14fddabc2ac7eeb3733b4a81b3075118fcaaf8499749a992df4949bc866de91ab0b1a98cae9459db2f710f",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "177",
    "comment": "prime-order point 3 plus nonidentity torsion point 4",
    "flags": "MixedOrderPublicKey",
    "pk": "628c21a85bec28f1d0c0ea44b2c6e731f47a1b01be58d1028892f947351bfa61",
    "msg": "",
    "sig":
        "f8410c87623213d696e74b9a23b30926fbf8036a931678db8155956440ac192e4ed451d782a41df339f56cd4e8482de55601eefd92301d55bb067e90bb5db009",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "178",
    "comment": "prime-order point 3 plus nonidentity torsion point 5",
    "flags": "MixedOrderPublicKey",
    "pk": "68184038816cd866516b75e542715d783a922b70474bdde6ce1b079ad1e115df",
    "msg": "6d697865642d6f726465722d322d352d38",
    "sig":
        "a02a0c28d4735b1fa7803ce1e1f410828ffd07018b0b1f5255fe69381a04d788d575682aceb9efe1c12f158b920ef213bfbcc53cdbb36dbd81383ecd91b7dc03",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "179",
    "comment": "prime-order point 3 plus nonidentity torsion point 6",
    "flags": "MixedOrderPublicKey",
    "pk": "b965c7bf2f614975684f915187e0b04131a96390028f3dc7007bf9137d04a782",
    "msg": "",
    "sig":
        "358d21d481ef812343dffa2b55b1398ade7d630c64ff2a4f48c9a634f7ae9b9f99766d982121c3ea719b338e942d95557cf41e3385c269ba6f51aa31a4956e0a",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "180",
    "comment": "prime-order point 3 plus nonidentity torsion point 7",
    "flags": "MixedOrderPublicKey",
    "pk": "e10e4f5725acf5f0f4cf0a4ecfc6e9ad0db697f1f0c0837fd7b423a546aa305c",
    "msg": "6d697865642d6f726465722d322d372d32",
    "sig":
        "abce1d42c9c8da97d4ecebbbf58934b5d0f86a775a43c57fc0261b39be7a1ea1b0f208edcf4093ef5c61c9552bbcdd2946be36d1a1e7878d669a42bc523c5d0d",
    "result": "acceptable",
    "expect": "valid",
  },
  {
    "tcId": "181",
    "comment": "valid control paired with torsion point 0",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "6d657373616765",
    "sig":
        "854619fb2351b7a4f6ff982512e3be8c35bbb551991f42d241d44c7406dab4398188e758a19c325d24d683556dec79f7d72291a8e5c65f0ea440a95a28d4470d",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "182",
    "comment": "valid control paired with torsion point 1",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "746f7273696f6e2d312d3134",
    "sig":
        "e1427249d2d8f07b7ed4ef639de59e17c823e821ad0d0b1e693b826bdc4cf29e94a83d6d3f382dfe0a0c1f18b73d6a1b501bb9bcd1f7232cd60db05c8a9dc009",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "183",
    "comment": "valid control paired with torsion point 2",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "",
    "sig":
        "8dfc13f28ef98fc6a766f3bbd0c80cde4f9cafe4ba7687e7a993851f82338844a371f634c6f2e16292429426226090347e4d19c6ce60eb0e169fe9a00003d30b",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "184",
    "comment": "valid control paired with torsion point 3",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "746f7273696f6e2d332d34",
    "sig":
        "b149c4197787df8113491f36cb24dc5f11c1e80f9f51e1ae0031e674ea279f499df81717719f9c27b44611042cf20abb9bf0cbf0449a3b8040ea0fdaf1e93f01",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "185",
    "comment": "valid control paired with torsion point 4",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "",
    "sig":
        "7274931dbc8c3a18a739ff8f187bdb5e6b524320c6d3976b70ce7fc016449344cdfd9e0cc96ba9efe1bf71d8ef5339d9b70f8bceacfc66547e3b94d4e2deef06",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "186",
    "comment": "valid control paired with torsion point 5",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "746f7273696f6e2d352d3231",
    "sig":
        "7e17e7cdfda11ab37b2bf09f724b0bc2c61bbbbe6516d261b291f44ac35238502071de037a3296bba04ee65258ae39b63407aba333342775a1d7b830b11c9a0a",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "187",
    "comment": "valid control paired with torsion point 6",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "",
    "sig":
        "42558ff4b1a47724c98fb3c15e1d64f68b49ab538b37c33f1c11d0fb44cc201d1b7557b725655fec353a5ae7a47d37e92ef62f9870ccd845298acb2e12246202",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "188",
    "comment": "valid control paired with torsion point 7",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "746f7273696f6e2d372d39",
    "sig":
        "37dcc58c48d0bae5b932bcda52d52361abc2a5616bf77508a3978af9ca42964b9a481ff328c8b2263fdfd6e4a15cfa66908edb16891c9c05183cdfb87ea0fa0a",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "189",
    "comment": "valid control paired with mixed-order point 1/1",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "6d697865642d6f726465722d302d312d38",
    "sig":
        "0ae8d293de2640c14c01f5a8c7c56d5a756128e90e436d3a2ffece7fd5830ba17181539db012fdf463ed03af9f531c663639fb86a9e2c3fee98690db160ae90a",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "190",
    "comment": "valid control paired with mixed-order point 1/2",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "",
    "sig":
        "61c6d52a5a68f19f24ba14e5cf78fd8a7152ca7d3d40094d58852b2adef86e6959159edc65f0e997d058f1921fe7a042a70e0b4663008187a531ecd3e83a8604",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "191",
    "comment": "valid control paired with mixed-order point 1/3",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "6d697865642d6f726465722d302d332d31",
    "sig":
        "ec00e7504ffa36aec4fb8e721b7f808ec6ca0cfc04a5017af6cdd48efc73d730c40e1874e3e43ff521d62142c8d5dfcbcc214ba2c47f7b5825f2956bd9f19505",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "192",
    "comment": "valid control paired with mixed-order point 1/4",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "",
    "sig":
        "4be9edab3535cc97587f84f2ed5881338755702cdc975a572e328352a5450dd56ff0fb42afb2cb9a1028eebb3ee0fba061789d4f7abaab06ca38ea332b1ed90c",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "193",
    "comment": "valid control paired with mixed-order point 1/5",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "6d697865642d6f726465722d302d352d32",
    "sig":
        "fe7c8cfaefecc01cae674fb2fc92626d175752824d9756548dd601be73e4353072fd18da1e55e552d1becb2d3be3fe7bb60a2748fd648faa5f08a46d1b963004",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "194",
    "comment": "valid control paired with mixed-order point 1/6",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "",
    "sig":
        "a0a03118b7d9746f89b3d5a0deb5147c0f440e7d914ceb181232b972a099caefad8258c0fb0fef3e1da74d413d1da6c38a06f2a93abf3cec796ea701c1b1d601",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "195",
    "comment": "valid control paired with mixed-order point 1/7",
    "flags": "Valid",
    "pk": "f2741795058d07954f8b3c5aebbf20f28d3ec3bb32e3b51aef97e4be6afb68b5",
    "msg": "6d697865642d6f726465722d302d372d33",
    "sig":
        "944b48f67a3d51c002e3781990778b57bf71017639e0441de7ae467c55fabc26bef8cf69bfda88633828d56751cfd6c8c8180cec5efe057f97fc6c20b2a5290a",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "196",
    "comment": "valid control paired with mixed-order point 2/1",
    "flags": "Valid",
    "pk": "2bbc204b9088e455bedb8424c780f8b8a387474644664ef7641902c8ebdf333c",
    "msg": "",
    "sig":
        "98b7602a3e45efb7d899687ee0ec2f81f7afe8056837a720e703b3e803cf1f8f3bbb3adeeaf502dd7222db467d04c0a8859a6a80f67c33a84674e2d0476a860e",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "197",
    "comment": "valid control paired with mixed-order point 2/2",
    "flags": "Valid",
    "pk": "2bbc204b9088e455bedb8424c780f8b8a387474644664ef7641902c8ebdf333c",
    "msg": "6d697865642d6f726465722d312d322d38",
    "sig":
        "c0f317d6b580cfd42ac199e94ce489706b6f33bb31c5300b5e13e97ca93a3e5b1268b95e1c103624704528f1c56d456bf957f7b627b4a4c33ff53a4ffe3ea007",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "198",
    "comment": "valid control paired with mixed-order point 2/3",
    "flags": "Valid",
    "pk": "2bbc204b9088e455bedb8424c780f8b8a387474644664ef7641902c8ebdf333c",
    "msg": "",
    "sig":
        "920dc46731eabe1a17f4ecc0c494fdf61f75e25f11e04de75f632d574a5d51fc61d298f11ca8e5c3f9ccae708b5b2dedb525bf543cfa7b15a0fee46450544e0c",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "199",
    "comment": "valid control paired with mixed-order point 2/4",
    "flags": "Valid",
    "pk": "2bbc204b9088e455bedb8424c780f8b8a387474644664ef7641902c8ebdf333c",
    "msg": "6d697865642d6f726465722d312d342d31",
    "sig":
        "26eb6f36777f5d04275cc0e5743c8ab428799288c2df0d5b8700aaebbfc0c664ffa55f90637bc6817390c114526dadfd3bd8a49e1512ddaf0b1b975778f1ea0b",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "200",
    "comment": "valid control paired with mixed-order point 2/5",
    "flags": "Valid",
    "pk": "2bbc204b9088e455bedb8424c780f8b8a387474644664ef7641902c8ebdf333c",
    "msg": "",
    "sig":
        "f107a692bf3ce4f10338f7b546bc16a194f625bf034e57ea9259b6102bfd9082c74224294c828a41ff069bac623f26b815cafe1b4af1bc0cf8297d0e39ea0505",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "201",
    "comment": "valid control paired with mixed-order point 2/6",
    "flags": "Valid",
    "pk": "2bbc204b9088e455bedb8424c780f8b8a387474644664ef7641902c8ebdf333c",
    "msg": "6d697865642d6f726465722d312d362d34",
    "sig":
        "4683fec91d18d841760debf390e7d41cd92ea386b9bb095a5e4629ea7a0f1c41c1daeb539b4a9373858d5f4b843022e91051dbd461b1359c20e2a0775a671300",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "202",
    "comment": "valid control paired with mixed-order point 2/7",
    "flags": "Valid",
    "pk": "2bbc204b9088e455bedb8424c780f8b8a387474644664ef7641902c8ebdf333c",
    "msg": "",
    "sig":
        "390a6f169020d371c8a63ff2580fac5b24cccda3929ccf88d9481aa97d32be2fe410f91c0a22ce4a008e2191a3fc1d6ea2f26afb6d764328c478b40f1322a804",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "203",
    "comment": "valid control paired with mixed-order point 3/1",
    "flags": "Valid",
    "pk": "8b73de57a413d70e2f3f15bb4d3918ce0b85e4fe41a72efd776d06b8cae4059e",
    "msg": "6d697865642d6f726465722d322d312d30",
    "sig":
        "d637793ab7d172e2156000955e1fa77c3ba0641d9f6dd20362d208c8eb6d5de62d67eeebb72fe8fc50a77b5e7862dca0c5e40f1fde27a29e9a9c9fe81c545007",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "204",
    "comment": "valid control paired with mixed-order point 3/2",
    "flags": "Valid",
    "pk": "8b73de57a413d70e2f3f15bb4d3918ce0b85e4fe41a72efd776d06b8cae4059e",
    "msg": "",
    "sig":
        "46d9381b0b3838aa7ee64fe8a1c7cfed680dc4c40e087417d5afe9bb38352ac06dfbfe9fac07dc83e62c61c1a75cfffee394644c5e3ff8431d3f41a119448b05",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "205",
    "comment": "valid control paired with mixed-order point 3/3",
    "flags": "Valid",
    "pk": "8b73de57a413d70e2f3f15bb4d3918ce0b85e4fe41a72efd776d06b8cae4059e",
    "msg": "6d697865642d6f726465722d322d332d33",
    "sig":
        "c12e8b07833d88c5c016117273fc60a9531c39ebf89de916839ae8789b535bbc6ebac6f1bc2f3523afa93142573d93643cb20a57f56a4c22dac587da32ddfd04",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "206",
    "comment": "valid control paired with mixed-order point 3/4",
    "flags": "Valid",
    "pk": "8b73de57a413d70e2f3f15bb4d3918ce0b85e4fe41a72efd776d06b8cae4059e",
    "msg": "",
    "sig":
        "ea080c9adc37a7c93155883251286c8fd6dced33073582f6042c5a8cf02790f3b923a0a877b56c5dec0f79b7152f0192f74f3902281f165a4ccff2953d36590b",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "207",
    "comment": "valid control paired with mixed-order point 3/5",
    "flags": "Valid",
    "pk": "8b73de57a413d70e2f3f15bb4d3918ce0b85e4fe41a72efd776d06b8cae4059e",
    "msg": "6d697865642d6f726465722d322d352d38",
    "sig":
        "f6e379c50289cf1ac8c5c8caab924740c6bc07475104c9b714bda0288f7a91e986c33153568615a8d0f519d6a65b8821d2fcc7b1d8dc8d93fdef3f2142df100d",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "208",
    "comment": "valid control paired with mixed-order point 3/6",
    "flags": "Valid",
    "pk": "8b73de57a413d70e2f3f15bb4d3918ce0b85e4fe41a72efd776d06b8cae4059e",
    "msg": "",
    "sig":
        "c275256bd5699eea59126cd9f5b22c540ebb873c80c046eb4dc7523bd2367a982283d5edbc2042101e67b803a9725e9f7b23f809172845e9ce670d511fab580f",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "209",
    "comment": "valid control paired with mixed-order point 3/7",
    "flags": "Valid",
    "pk": "8b73de57a413d70e2f3f15bb4d3918ce0b85e4fe41a72efd776d06b8cae4059e",
    "msg": "6d697865642d6f726465722d322d372d32",
    "sig":
        "845813c2ac916dc3977f05862e28fccb403d32f71fbcc817ae3ebe10d841c189dc8b663018aaa36438193f081ea7f57c904d32af78eb2fb20394d8eb640e6f06",
    "result": "valid",
    "expect": "valid",
  },
  {
    "tcId": "210",
    "comment": "sodium_compat v2.5.1 mixed-order subgroup regression",
    "flags": "MixedOrderPublicKey",
    "pk": "d1e06adf4e05e248e1e52beca14b6be4da0af01b41645d2849b407ec22f41d47",
    "msg": "af82",
    "sig":
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    "result": "invalid",
    "expect": "invalid",
  },
];

// The 12 cases of ed25519-speccheck, in order; libsodium's row of its
// table is XXXVVVXXXXXX.
// https://github.com/novifinancial/ed25519-speccheck/blob/5e4bfc4542293286e9ad3cb2b805badee00503de/cases.json
final ed25519SpeccheckVectors = [
  {
    "pk": "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "msg": "8c93255d71dcab10e8f379c26200f3c7bd5f09d9bc3068d3ef4edeb4853022b6",
    "sig":
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a0000000000000000000000000000000000000000000000000000000000000000",
    "expect": "badkey",
  },
  {
    "pk": "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "msg": "9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
    "sig":
        "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
    "expect": "badkey",
  },
  {
    "pk": "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
    "msg": "aebf3f2601a0c8c5d39cc7d8911642f740b78168218da8471772b35f9d35b9ab",
    "sig":
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa8c4bd45aecaca5b24fb97bc10ac27ac8751a7dfe1baff8b953ec9f5833ca260e",
    "expect": "invalid",
  },
  {
    "pk": "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
    "msg": "9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
    "sig":
        "9046a64750444938de19f227bb80485e92b83fdb4b6506c160484c016cc1852f87909e14428a7a1d62e9f22f3d3ad7802db02eb2e688b6c52fcd6648a98bd009",
    "expect": "valid",
  },
  {
    "pk": "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
    "msg": "e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c",
    "sig":
        "160a1cb0dc9c0258cd0a7d23e94d8fa878bcb1925f2c64246b2dee1796bed5125ec6bc982a269b723e0668e540911a9a6a58921d6925e434ab10aa7940551a09",
    "expect": "valid",
  },
  {
    "pk": "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
    "msg": "e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c",
    "sig":
        "21122a84e0b5fca4052f5b1235c80a537878b38f3142356b2c2384ebad4668b7e40bc836dac0f71076f9abe3a53f9c03c1ceeeddb658d0030494ace586687405",
    "expect": "valid",
  },
  {
    "pk": "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623",
    "msg": "85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40",
    "sig":
        "e96f66be976d82e60150baecff9906684aebb1ef181f67a7189ac78ea23b6c0e547f7690a0e2ddcd04d87dbc3490dc19b3b3052f7ff0538cb68afb369ba3a514",
    "expect": "invalid",
  },
  {
    "pk": "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623",
    "msg": "85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40",
    "sig":
        "8ce5b96c8f26d0ab6c47958c9e68b937104cd36e13c33566acd2fe8d38aa19427e71f98a473474f2f13f06f97c20d58cc3f54b8bd0d272f42b695dd7e89a8c22",
    "expect": "invalid",
  },
  {
    "pk": "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
    "msg": "9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41",
    "sig":
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff03be9678ac102edcd92b0210bb34d7428d12ffc5df5f37e359941266a4e35f0f",
    "expect": "invalid",
  },
  {
    "pk": "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
    "msg": "9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41",
    "sig":
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffca8c5b64cd208982aa38d4936621a4775aa233aa0505711d8fdcfdaa943d4908",
    "expect": "invalid",
  },
  {
    "pk": "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "msg": "e96b7021eb39c1a163b6da4e3093dcd3f21387da4cc4572be588fafae23c155b",
    "sig":
        "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dca5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
    "expect": "badkey",
  },
  {
    "pk": "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "msg": "39a591f5321bbe07fd5a23dc2f39d025d74526615746727ceefd6e82ae65c06f",
    "sig":
        "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dca5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
    "expect": "badkey",
  },
];

// NIST ACVP-Server, EDDSA on ED-25519, every case:
// https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/EDDSA-KeyGen-1.0/internalProjection.json
// https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/EDDSA-SigGen-1.0/internalProjection.json
// https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/EDDSA-SigVer-1.0/internalProjection.json
// https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/EDDSA-KeyVer-1.0/internalProjection.json
final ed25519AcvpKeyGenVectors = [
  {
    "tcId": "1",
    "d": "19165f660a63d78678924f2685fc0e868cff1c8969a1889e30705a425d7d9869",
    "q": "1b2d8a0851500fbef13b18ae3e0a418d45bb803b1635012c906ddc96519c83f4",
  },
  {
    "tcId": "2",
    "d": "640ca510093f24625b8e43289d35b6df0e7b34365344796edd08afb3d08cb874",
    "q": "9929129ef72fe01841d2df2b75c80e8a5095efd5758cac6352731282832a5b7d",
  },
  {
    "tcId": "3",
    "d": "76564304e0bc04e32f65568894d01662c5fcb3afcd77705a6447c767bbb5deea",
    "q": "edee7099ae2c4476cf78c9728e7a23e20da651feb2f2af9734096a4dc7ab4cbf",
  },
];

final ed25519AcvpSigGenVectors = [
  {
    "tgId": "1",
    "tcId": "1",
    "preHash": "false",
    "d": "60b9c57ea605c9147656883781ed28c847682faa3c7ad8fbe2fd9daf263c803c",
    "q": "b3ebfe9ad81341a6c0eeea0b3f49115684d97f165535b2027cb5afce53ff944a",
    "message":
        "f495660a1fc6a591b0e2fb90574e3a28e485152ecf6c5745c137e2c53e619832d58a5f101b3eeaf88887df1552ab16613e87aa4f38c91453a5824809be2e198ff84e3c6eaf79af8fd44ef7e4c0fdc70941a0f457f1908011f80e89cbcebe47806c9f131ab5580132de9be0b9db0d622f4d16c805ae852f0b68f1c6b1ab8e2bb4",
    "context": "",
    "signature":
        "f9593859640fd47fa3a67f6cf00184b9696a2928f0013a72411325d7356af72460c26ddeb3b6a6c1bc89224179f72f75c8e3be6d2f9ef6002f29bce680c0b203",
  },
  {
    "tgId": "1",
    "tcId": "2",
    "preHash": "false",
    "d": "60b9c57ea605c9147656883781ed28c847682faa3c7ad8fbe2fd9daf263c803c",
    "q": "b3ebfe9ad81341a6c0eeea0b3f49115684d97f165535b2027cb5afce53ff944a",
    "message":
        "6baba4cfeef3c747f71e43fd41438a081cb9262b3c51e813854acfc33f71c34165376e914b69e45e20f226ac133b858202a9725713ac42da3df038d252e73a1ecb5639c7c58db18e1039d77e2b2503bd1d21aa7a8f8e989efe341ffdf8f498f77151d216f9a3a4ad2402e6ab4a400f5ced30c7ebdeac709d6d326a6a3ad591f6",
    "context": "",
    "signature":
        "35059ced0a61b1580d0b19299c8217e747ff6421a40448355f22340badc0b10ec42a9bfcf32d96eb10c44d1ee71a2111daeefd872e8fb99279a82bd17de4a609",
  },
  {
    "tgId": "1",
    "tcId": "3",
    "preHash": "false",
    "d": "60b9c57ea605c9147656883781ed28c847682faa3c7ad8fbe2fd9daf263c803c",
    "q": "b3ebfe9ad81341a6c0eeea0b3f49115684d97f165535b2027cb5afce53ff944a",
    "message":
        "08d3f2222c15200aa6a2dd209ce903bfbf3459f9734f545ec13f2fd663a8d5bcbc7ca3dfcd2263a6103c5503e4f14b98c72959804ae731abb3bf4490bb3146fca6c111e782cae819b5a3e1a4fb071e06cfeb07a9a47b7dcd6425a9b63b194af2e0500a02f71b84cfd3fefcc7b595d15d7580a90623274cb1c309020699bc18b2",
    "context": "",
    "signature":
        "f4aa3101e0206353340736ade692153f155c82d49d87c0ad21916cb5de832c621cabcac532a46b034a080c0910a4e8dd711205917c081d5e4fce9e8f92b17b0a",
  },
  {
    "tgId": "1",
    "tcId": "4",
    "preHash": "false",
    "d": "60b9c57ea605c9147656883781ed28c847682faa3c7ad8fbe2fd9daf263c803c",
    "q": "b3ebfe9ad81341a6c0eeea0b3f49115684d97f165535b2027cb5afce53ff944a",
    "message":
        "832e91f7fe7642e01a05e7311b81288b44f5d70486c8c94c122430498b7b48d21a372ba87e6e6481bccbb4fca17f09b9fd8409c63de814aed60f6563f7ffaccf0188b1253b25104ebb15ed9a769f5b77872749374b495acb5c66ce8ebc2096aa652b9cfcf791e146bc541098b47014a59d22838ea912fa9d85a8b61c6ccca2cc",
    "context": "",
    "signature":
        "a07e6d2aa865c4a029664839bdf4e6a00d235b76f051469d819b67aa1ca4cf0566f35b4915634cbc310c3819f00c2c387ee58b583b61720701229f9f871d2b02",
  },
  {
    "tgId": "1",
    "tcId": "5",
    "preHash": "false",
    "d": "60b9c57ea605c9147656883781ed28c847682faa3c7ad8fbe2fd9daf263c803c",
    "q": "b3ebfe9ad81341a6c0eeea0b3f49115684d97f165535b2027cb5afce53ff944a",
    "message":
        "b9c891968269fbc12c682a82c8236c84119aa3ad5ff222102a674027bf73b06c6a4404ce418aef92016c065e38d5d37493499dbb411213bd97d22072fcfc2d33c763579b97ffceaf56e4c072b0b9e34ad93c23eda677cfc2df9bce0f394577c1dfb6181b20acb1b637443310d5f35965e25ab773be0deadf7f784849b605f48a",
    "context": "",
    "signature":
        "89b542ce49289fce2e2186e578549e1442b1f801f194b4b7a778d212f2fe241fc69956c548c885bed1c350b197713deda6cf6b58a2ad7c8f640029a785448e09",
  },
  {
    "tgId": "1",
    "tcId": "6",
    "preHash": "false",
    "d": "60b9c57ea605c9147656883781ed28c847682faa3c7ad8fbe2fd9daf263c803c",
    "q": "b3ebfe9ad81341a6c0eeea0b3f49115684d97f165535b2027cb5afce53ff944a",
    "message":
        "d369d566b676d0e904e6b3e9131f134a966abbe064fb87f6a5c1f85c6d69cd1ec0d9c4e16e910a33d54716c1926db545df592b62f0d07e974b43f8c1aaa5301ba84557c864f3a4c1ccabb0e293d2399d82a2029e85756417a128d41252d7de862aa994cb0a37e7e1f8b0d854e720c020564a98892c5bc53c1161004cd49c71a4",
    "context": "",
    "signature":
        "c3e9b9a3c5b909b51e265a2b0ef45aade817656829f1949d5b424105151516c86088536c077864b1605d9fa936925f17943c6c8dd5a34c4b0d5ea907b00b460a",
  },
  {
    "tgId": "1",
    "tcId": "7",
    "preHash": "false",
    "d": "60b9c57ea605c9147656883781ed28c847682faa3c7ad8fbe2fd9daf263c803c",
    "q": "b3ebfe9ad81341a6c0eeea0b3f49115684d97f165535b2027cb5afce53ff944a",
    "message":
        "9cd1620b674aed81cc46b81a0b30a61abe25a4e8bb52bdd8c10d32d4b34726b7072c943481051ca5990e33981f28665649b920ef9bbba53006e31084f0869000dfd8437187f0d3de1540a46082c3bbd291225a4347068f4b9e1b2454e431e53d6fb65cdbfbf779a4fd67f52b07434c2a38f5b6d5c3ffb63bb33f690094d1460a",
    "context": "",
    "signature":
        "e955c1058a9662673dd535dd6ae9c222fa518cf366155f29ff0254b0003aac2a4b972b60deac42aadb308960c8d27e859edd57e3502e97e2bf496ecdd2f8dd0e",
  },
  {
    "tgId": "1",
    "tcId": "8",
    "preHash": "false",
    "d": "60b9c57ea605c9147656883781ed28c847682faa3c7ad8fbe2fd9daf263c803c",
    "q": "b3ebfe9ad81341a6c0eeea0b3f49115684d97f165535b2027cb5afce53ff944a",
    "message":
        "65b02cda9f07c5451e0c601d8bcd6ecad99d7165771986d458ef7f36c34db57260b73e01029ee4dfb5307f04154dc1fca55ef94ade5eaea4b12f7884e77a759e11756b4dca1429d2e850c425be3804d07367b139ecc7e7cc0509162c70cd3079563e3c191e35635797e511c62ab3adc75ce85117f4ccdc4d8e8a832d6bc1b8fa",
    "context": "",
    "signature":
        "888129ed9cd76401557d6434be84ce63383d273b315af231be33910cee7d0c7ef60aef2f5a41878af8c12463fc7c2bc47e233699187c22f05b894e6b0ed8b00d",
  },
  {
    "tgId": "1",
    "tcId": "9",
    "preHash": "false",
    "d": "60b9c57ea605c9147656883781ed28c847682faa3c7ad8fbe2fd9daf263c803c",
    "q": "b3ebfe9ad81341a6c0eeea0b3f49115684d97f165535b2027cb5afce53ff944a",
    "message":
        "e522bf3a82f1ede40d8927002b06d1689e59d289eb7e19318c5407e787b1374b0211b11ca9adb5c0b9b369f8ddfcf1751af21b71219308973e69e837b1a798768205fd1d7ceb5bbacbf41cf415579a748cb98e1f28b950ff2f2d08046781b4d6a87e5077717e2fa911432b719338c5476d50b8657d40f5d27c6e9bab956cfdf6",
    "context": "",
    "signature":
        "91a4f07ad83374d2f84696f606c5906927f1b3f946b7ce4f0a8f9c4f530f3899162c114661a46c54406dd5a4619fbf1b92cfe2f6023cd60c26a4604f5430dc07",
  },
  {
    "tgId": "1",
    "tcId": "10",
    "preHash": "false",
    "d": "60b9c57ea605c9147656883781ed28c847682faa3c7ad8fbe2fd9daf263c803c",
    "q": "b3ebfe9ad81341a6c0eeea0b3f49115684d97f165535b2027cb5afce53ff944a",
    "message":
        "ada10a8b44f99a0bb6f24945e7e07313833a5b5fec444c70b6e1f6919c9838069af878288398dff9816fd3f582b17f7b3953b5a5d23cc426ca8e2424f31b7a89e7ccf6665cad6638df2e9cb16b16feda05e9ad172120d2905fd4d5e9d1bf271d213e0b818c8465e66ad6c5a5cd23fba078f5e31b399cc8f34d82ebc194d10fa5",
    "context": "",
    "signature":
        "390d70c93699be9084328646eece105c1b323152b1fb4d82bf87753a6dc15032e723815053cd1e7ae2e08650dfde5cf433b701957afa42f0c6f296a8c26d070d",
  },
  {
    "tgId": "2",
    "tcId": "11",
    "preHash": "true",
    "d": "2af03e7691051d68c7423e541d62b99983c21207f18ac0226681f01b4c26a7cd",
    "q": "67becded71a8e11186f7ff68dff8a974464f641d70ba7f8b60f5902992f0daf2",
    "message":
        "e6bd522fb23aab7c0628e12f40faca29c1db25a23e5c978f09ff8839f9727728c8438b3aeb51e96cec1c4c95ed7c0e32715723e5b20b6071f83d819ba6989952becfac4f2c3b81e5c0d8ad9ece8fcc8a9b2ed192c436f77492b7766c36a9459abb1a25ba07aa6143eae81caa80f2296ea9b745ec33546de489b3f98d7e6bcedc",
    "context":
        "e7e7ca4f58b5061f8cac39a85a2cdd5525c4ddd240def77fa0aaebbd7a252199c25baae2451e43a91a564d90a0a4f3619e162a82bb305092ca106d9b5f2075d93cd94d4e8d7c6b4f4799029070c28f0e464adef0fe5e730fa9385eb16d8a431d",
    "signature":
        "7b10b072b07b5896c0fccf620f3f699eb348761ad9b33b82cc073fe6e79592bca46f3ff3316653bd4086f5d14818e96af7b2b5dfe22c387d7167c1cd1ff21709",
  },
  {
    "tgId": "2",
    "tcId": "12",
    "preHash": "true",
    "d": "2af03e7691051d68c7423e541d62b99983c21207f18ac0226681f01b4c26a7cd",
    "q": "67becded71a8e11186f7ff68dff8a974464f641d70ba7f8b60f5902992f0daf2",
    "message":
        "25a415d671eb5991b87cf42fedf08b7ae004a1dba57cbdd9d93fa38cadf11c75d47ab377fa0e588d2ddafa794cf9517c604774eec70735d91b10e4c978876bb3f540283f6cebc155f369e2da56d9e9be091c1419a412b6fdba1f63bb634bf610b4505235b75b98756019017e04eff97fcc48156f9820044876e09b0560216ef4",
    "context":
        "47d084e1dd5333078ea0a6c8a9ae233e3ede3983b753cdacebbf2ca018b41f3cbd231c8d8d32417fc0916875bd4a55d0f87db682f5d7fa645d12131ed3f498f7156313fe7f1bbcf4602e5bb2b72bbfffdeff94b0ab359fd0229ba94a26a2ae1c4320a17d4933d08d2e62b895a81c00075c3ac18110db17b6e05d314fa9ea5719c303ceb7321c399f81a58cc3ec802d54eb52347dbb721f12d8d49983d25132ba",
    "signature":
        "a1b952121b943c794689e10090f31e6a7a97a18d6bf72124c0b60f9baf287e84001aa90a5305c9d6a4a2935972b01d0f0ea7d64c4ed30e997d3db5b3c19b6a0e",
  },
  {
    "tgId": "2",
    "tcId": "13",
    "preHash": "true",
    "d": "2af03e7691051d68c7423e541d62b99983c21207f18ac0226681f01b4c26a7cd",
    "q": "67becded71a8e11186f7ff68dff8a974464f641d70ba7f8b60f5902992f0daf2",
    "message":
        "c34e91875c75585e408bc1c8de15c78d035e03fa9a0107b029b901ad1ae993ce98f5f716e6e76ececdaf1473be4ff50b0726a9b6d72877ba64776ecb43260e55ff7f18d420ceb3ac14db2212bb6c28988545d3283e934eb0c918e59a9483a9efc2d0e0e7e87b50da4fe84926d840d34912024fed16d025e067004f71a902955e",
    "context": "095a0bbf22098f82",
    "signature":
        "b4b3cc3ffc6ce520690ed843a91fb6785c36cfc435683e3dbd80e9640349f298c80705962107c1176015208ae2834d0cb19b2335091882648076e00d8b0cf809",
  },
  {
    "tgId": "2",
    "tcId": "14",
    "preHash": "true",
    "d": "2af03e7691051d68c7423e541d62b99983c21207f18ac0226681f01b4c26a7cd",
    "q": "67becded71a8e11186f7ff68dff8a974464f641d70ba7f8b60f5902992f0daf2",
    "message":
        "8ef9e6064078ecfca0cefdbc41b5a753ad34e604118a67575a373f4b59bfd694c06f03cc3a463c61f4ab77b75e83492d1b3f111ff161c292c5214d7dd9e1a817865b408be3c293bf53d865d31c2d79a8b4192c02d65cef00fae78fce058f395a7f94e5d72bfe464841e87ce162bd7955ef530d133b28ab6b336b892a0bd4a7cf",
    "context":
        "3cb481902bd533343a39b5a220181fcbe47c40d69af31ca7dfaa408d533ad1ba43525760f19d9a6f0114eab4a5bbf175a8ec41b0e8e4eb9315732dc545344825ee5b5d118ec7b8252c28ba8586311a0d7085c29c5fbf15a163e528aac3c697bb9971e5bfc861fa6b88a16ffd854f783d1df08cdcf0e296d41a2672883341c69c2540d4ff6e37fefc62b37ef6942fc8d66e5beb8963bdfc6d7054f7c75e5c1e0797042d4d25e798087af09aec50072811edd0e552485da053",
    "signature":
        "602d75a143e3a38b76db2e133eb671a49eb08ad8966eee7076d4401c6565530abe6fe27fc101d9cf98f0132ffb0d724f7aa01bf2c73d94f5eb188eec19230e03",
  },
  {
    "tgId": "2",
    "tcId": "15",
    "preHash": "true",
    "d": "2af03e7691051d68c7423e541d62b99983c21207f18ac0226681f01b4c26a7cd",
    "q": "67becded71a8e11186f7ff68dff8a974464f641d70ba7f8b60f5902992f0daf2",
    "message":
        "3a56d3833045016e8f0acd4068f7fb4fb90b74b508509e69a51f28472563d69c5de4eb04bb33d201f5585cbaf902d78af888a96b3552d5265a8eb70346f6c6ebc4c6423f81f3d86276aa08dd77f8f85d226e3eec4f9b639f246df7939649abfd36d3b3f15ffaf83674f80799f2f99452214d4cf1f4fcbf78b7a1397a294c5b7e",
    "context":
        "9522eee346b6d4cccf1c7cf4096b79c78c3f4f0c1c8f5cb862b062459598f5f0",
    "signature":
        "3ca6f529a5531770e36d0af452f6be9ad3ff3e74bb787ce1fcace17c28f78f28aa80620d769819f45e4d17ae09aff604d18e16d5a5132eb1a226b017c4f06601",
  },
  {
    "tgId": "2",
    "tcId": "16",
    "preHash": "true",
    "d": "2af03e7691051d68c7423e541d62b99983c21207f18ac0226681f01b4c26a7cd",
    "q": "67becded71a8e11186f7ff68dff8a974464f641d70ba7f8b60f5902992f0daf2",
    "message":
        "68ab53643e7887a2c2fb2ce3c3d946fce86c44116e2340b0c4c64c8de649dd3d01a49e979427d9cc224454e51420e938a0a7e68ee905170743e78c1844aae616e04003ad12e7a3cefa2d17852a849751df9038cc5fbe7e0451b17e37f6d4f93ac97e69ac71c8c9d974464d680a69b8c21f83ed3ee4b0954aec7475dbc0171547",
    "context":
        "fddf6639e520410800b4e57362785989219614077cd47a312aa50bfe6bfad2bf37cd8c26b199401bd7544b36c9aae18f0084b6889e42d2890617d3263b185d4beaae1e4307590ed71eb24a4f5e8049fdcb4617c946bc6e5610947fc0715fcd21a3aab612a8acd6174dfd450c99e31d86d84585093a01f6a0c1c7f0de715cd563bfe4327c062143515051ca3d5d2f1d0172f11c46c28c05d627bc34ebfe2669183aa23bb6e48f77f58b489640d71d5df5b3ef04da750f06fa9b170c7d16ce9ae691a25aba24d0f076cc9156c887a0ed333a4aba980cfbbb955d6087d4064386e2111ee0c551983f6d8711d630a4635b22eb12c19db1ab0472",
    "signature":
        "42773dd61d113b6b6e8e518ca81778731a16920a745037e4374aba2b764998120ff8f2bbe63bbbd87aaed1e4c54ba94623317e3d198d39bf2f36fa7dcb3dfc01",
  },
  {
    "tgId": "2",
    "tcId": "17",
    "preHash": "true",
    "d": "2af03e7691051d68c7423e541d62b99983c21207f18ac0226681f01b4c26a7cd",
    "q": "67becded71a8e11186f7ff68dff8a974464f641d70ba7f8b60f5902992f0daf2",
    "message":
        "277a950fb14679a76fb2d3bb4f7af70684ce9a36dd9832a190f70c1d5f0578d81d4d566dc41ec38f68312e21feacac5bbae8fe10e2ce727de85a2e74d5e1d89ed4d167fcd6b2ee83df7c054f151afbbe6be1ff37a34caa85492c1fb3a2a20c6d81443cf96b183db91fa25c8c54bca9080dd016e14f59e310cbd314136c0e253b",
    "context": "0562fddb75be9af4f4315396ef5d1cb54f9d89f99709b124",
    "signature":
        "e17736923d2a2671625ace527b45c8624497383b7390ca62dc538d0c9815d700249f22eaddb9beb5057415449788d15e00460e01e14a69d16e68c5bd5bbaa600",
  },
  {
    "tgId": "2",
    "tcId": "18",
    "preHash": "true",
    "d": "2af03e7691051d68c7423e541d62b99983c21207f18ac0226681f01b4c26a7cd",
    "q": "67becded71a8e11186f7ff68dff8a974464f641d70ba7f8b60f5902992f0daf2",
    "message":
        "58e4798f662967f298f5c241843deeea3eecd82264c4a85b55d9cc66e48fb20117e137da16b80a2299295d2fd43ba68cdb020b37ad714e8fbe8f47704b011cf524967c2bcac9ed4a248693b25466ea9d4a18680084d698930c02a303022fa82ddcb196bfd8f1a54303900e45045b9162934a9ff42ff9a6ba56541c700df0da33",
    "context": "4977c5988679e5ccbf741e7c85ac5a6d",
    "signature":
        "96c80c0cf84b507f904bbe123ca9aec3ef0289f49971b4311bf0a2c331ce7a8a45c09c7532859c1b2afb161ca013483b408f8d541268cc452aa8474c15a8f30a",
  },
  {
    "tgId": "2",
    "tcId": "19",
    "preHash": "true",
    "d": "2af03e7691051d68c7423e541d62b99983c21207f18ac0226681f01b4c26a7cd",
    "q": "67becded71a8e11186f7ff68dff8a974464f641d70ba7f8b60f5902992f0daf2",
    "message":
        "018f592cac764207dd0940944fa25babb6fc9dba665a02b4681c44520ded80b1ef03a44aeb8a495be9b2ed55ed9657ca681c1891d4c8aba5d945b7f5d12bbacb5f2e2aa66dc3c7cf8d728311ffdcf91f12157ec7b8dfdf1aaa110db35ad6ce6cc3ed32e7b669e0e6e3d170b4e355b7e7f911cc9f987db89115e1104da9aba1fd",
    "context":
        "dd1651108845cefde26295805b7cf71ac952f035d9511e6d50fbc7238a94bc2ee5bf5b2b748975cd7aa5506da227a65aae8724b519c8bf3942c59afe1349a232cf38a802d6a5a2ed080afd998a6032ebf9da6c2dc78b668dc132d116777dd7783edbcdd513a0341bb5eb418056816b13db117bebc1e10e9c0dbba20bc057d9498a531af6730efd75c62e0fd5287449643e916e50c762cb59d241e41015fb49c4c069f49fe5aaa44962434d8d3ae0def1cbb8060a1c9ab27ef3ffa018585fb814bb4ab50766141c449b8aea7ae0be58725a3c6fce0f050f76705ab401ef40d44dbd2e4c9353392e3b86160f2b1123d9a7",
    "signature":
        "cce427ca7ad3fdd7f101050602b6be2f2462f19eb95f377e7ec7f4e7f3213de471124bfdb2e4f67beb0c307ce8c3e3548b25de559da87a7d0470ebe02bfb2b01",
  },
  {
    "tgId": "2",
    "tcId": "20",
    "preHash": "true",
    "d": "2af03e7691051d68c7423e541d62b99983c21207f18ac0226681f01b4c26a7cd",
    "q": "67becded71a8e11186f7ff68dff8a974464f641d70ba7f8b60f5902992f0daf2",
    "message":
        "052a34bfdd873d0c1355086f144a51dd250da33668fa8e8913410270e03a121843b9d655e8369ab8f3cb7871c35164bcf64cda585a3cf3dc7f1cf5784031d78cc7cbc079064729ff66fd735bd60ea608ba43a1b8c6d9e30433dd9d123501b667264f7f6a5a1fff9704a1323e4126b91d2f2a7af798fddb46351a9806df2ea098",
    "context": "b9866ba04542f939",
    "signature":
        "e5862ab43d63d645e81091268c0c80f4bb5af086d4d6391c98e5fbf94d2f84ee9c3f3763dd08ede96b3dc72c2384d575cd84288f93ae3a6374d944f1ac2c3e05",
  },
  {
    "tgId": "5",
    "tcId": "41",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9639cc",
    "context": "",
    "signature":
        "3e48268c7308c4ab67968f05231c6a3d3761011be3085481f84bd877546267cf0266d9953ecc5bcb7b7abb8f9d56e3ffade1bc41d620da58a1993b1f64fb2603",
  },
  {
    "tgId": "5",
    "tcId": "42",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9639cd",
    "context": "",
    "signature":
        "f55136a9662a54669ccf73439238c62d6beabf11771c9ada690e5ed6383ef7630cde8082537c7ee3946834a8b4399f1bf96b4db5483dc7fa2b4a7f195e364b0f",
  },
  {
    "tgId": "5",
    "tcId": "43",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9639c8",
    "context": "",
    "signature":
        "d6a98fc636e68f748d90ab53285deb32070546c3f346b9d22fcff3da18adb3f836dc35901531ac72004840b3e512b345830332ac7a5a38a760cad7bcdfd41a04",
  },
  {
    "tgId": "5",
    "tcId": "44",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9639ce",
    "context": "",
    "signature":
        "3309cd302988ff6b4ca926181b219af6573acebcb0eed0774f8fb62f1099d22ec151fca172159622da0fa35fa41de6c3c6ee0356c5d7429e9259381152ad4401",
  },
  {
    "tgId": "5",
    "tcId": "45",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9639c4",
    "context": "",
    "signature":
        "9e07747cf10b864d5cf31300ecc23b65234107eef816b627b0cc408fcf86bc9b92a7eb49a26bad7b95b120117f9ad217a443005ea26438b55a0efda98f209507",
  },
  {
    "tgId": "5",
    "tcId": "46",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9639dc",
    "context": "",
    "signature":
        "f90f7f3acf28f24938bb3c8c97206ca352e453a3a550280cba6aeabe9a627f177a474c4be8c6b761360b8482de3bec3bf5f2ea4fca6c73194d058be525801300",
  },
  {
    "tgId": "5",
    "tcId": "47",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9639ec",
    "context": "",
    "signature":
        "12c3fc56519fd6580c1bc83b610e46faedfd2169d24b80b08d521e29ca05c63d24d3a7110346e5001b4e1fea452dc7740582fb5401743fbe7119575a7e94da09",
  },
  {
    "tgId": "5",
    "tcId": "48",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b96398c",
    "context": "",
    "signature":
        "3eb82ff098f769a0d17bd5d5a7a343ca5d403f8543fc6dcc21c984fb4f5226ef5972152ead6c04ec1f24eae1263debe7d52087ca9aa46ccd3351e7534d87b30e",
  },
  {
    "tgId": "5",
    "tcId": "49",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b96394c",
    "context": "",
    "signature":
        "5fb7fa316ee71dd6dfd7266691c7105829349e8cc16f6d202768cacd83994d7cc36e6a5274c23ea90b756bc5b346fb5618b5ffd9c44a0b555d81b8b8c0a3c10d",
  },
  {
    "tgId": "5",
    "tcId": "50",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9638cc",
    "context": "",
    "signature":
        "d6db2c1e43bc732e41d42f3aa88531dc6933773ed3951cd6d032208a587b5004d1c7c65614d5c4443861c4384f792352fe21add48b2670c98a95c7e204025806",
  },
  {
    "tgId": "5",
    "tcId": "51",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b963bcc",
    "context": "",
    "signature":
        "5ad4de23c755c79a629843ebba6470483904728482767c0c38c35f0fed63df114198fadec4d063d71579f920d074c7d04874854715ad3b9eaf668289a59a7a08",
  },
  {
    "tgId": "5",
    "tcId": "52",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b963dcc",
    "context": "",
    "signature":
        "929fd044cf0342ac8f72f93e2cf5b56b69853f4dc3ad180bbd97c1b3de7d9c0777e352c3fca71a503a0308d0d0f11815221fdd49b6a6845673e7f08441bd1100",
  },
  {
    "tgId": "5",
    "tcId": "53",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9631cc",
    "context": "",
    "signature":
        "7030551315325428e84d99a48d3d9ddda961b7bc02f38d588bce6cda2c1aa9a706649dd1028464c7e820185711a7524fb8042d051e0071a02b66f8957d5c5d0b",
  },
  {
    "tgId": "5",
    "tcId": "54",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9629cc",
    "context": "",
    "signature":
        "7eb2d5a21dc5c2c19f0027c73921bbb4912bc70e78eaa1da727343dbc2ee78e6578d6b029aa0d6108e8a7f4ac31e25b6e92faeaacfb3b2953967b8589e06fe0d",
  },
  {
    "tgId": "5",
    "tcId": "55",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9619cc",
    "context": "",
    "signature":
        "6e7431343caa99710012e9c34a2b7143a7e990d5f97e5294c0ddbd0cb4bd4bb385fe58260c0035b713d27fb3386617e75f8572818897eafee410e4834ba0f608",
  },
  {
    "tgId": "5",
    "tcId": "56",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9679cc",
    "context": "",
    "signature":
        "a042593bab2b1eb3afc93432506cac9f31029c17337328c7a1d808419f57718e897456298429a44dd31cb3936bc324b51d97d4adb38547762c95eb729692de0a",
  },
  {
    "tgId": "5",
    "tcId": "57",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b96b9cc",
    "context": "",
    "signature":
        "5999e01b7157ef66df7abe657757113337861a877ca3dc882b4fd6a31b6ab0438dc6e62d0f1f1b55bb3cf2eb3adc96d47e5234b22d9b42444ca5e9003d09a809",
  },
  {
    "tgId": "5",
    "tcId": "58",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9739cc",
    "context": "",
    "signature":
        "b1b7536b93cfffc6988723c00c05ee79be6bd4398f82649d490766ff4601752a1f6ace8b2e90af0d67c7308523745e61dccdd16b77b8a73df3fd1330a7c8ca01",
  },
  {
    "tgId": "5",
    "tcId": "59",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9439cc",
    "context": "",
    "signature":
        "a07970d486073e5b39051b880b6940e839391e5632282fcef47bf4bad101254addd21135637ab34bb9a2c6fc515503a8fd76e631a0364432343b5eae678c3808",
  },
  {
    "tgId": "5",
    "tcId": "60",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9239cc",
    "context": "",
    "signature":
        "e021bf206d52542d09f31f7187cd82ef0cfc2586bebed6df2b287594ec7b39270c29dd37e4e15e968e58aa06d5b9826e6f32b9b8a69f96b1c0b81209d5ff870d",
  },
  {
    "tgId": "5",
    "tcId": "61",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b9e39cc",
    "context": "",
    "signature":
        "23430c8bff658a3b9ba16319b0b0c7b7dd00143dd6c82c5c7ea4915a3839b1123fd4f84c35b1fa0009dddf6cce994f874faa1304248aacf7cd437bf866cf3603",
  },
  {
    "tgId": "5",
    "tcId": "62",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b8639cc",
    "context": "",
    "signature":
        "824d2a7e5d17b6736d7f35d56ec627880aa97ba0df28e155a729d9f2ab0c066a88c4fdbd75d87bfc39e29135f9cc093d787266896d1685969bbc96b7e8ccac01",
  },
  {
    "tgId": "5",
    "tcId": "63",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6bb639cc",
    "context": "",
    "signature":
        "c4acb4d9ddfe27611d10063b659fa7dd2dd36459ddb2805c03d6e998c1b0b8257493fed1d642d3544d8567f438b389d1df0642549d405d291d812e78b00af40b",
  },
  {
    "tgId": "5",
    "tcId": "64",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6bd639cc",
    "context": "",
    "signature":
        "d16c17b05e7580399c216dbad1c176c28a00bfca38db217b3b33b8f1ab18cfd5e60d2a81e15c906e85f593644e74750eccc9cfad34d30ff8646d49f4e3421801",
  },
  {
    "tgId": "5",
    "tcId": "65",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6b1639cc",
    "context": "",
    "signature":
        "1570e78a3f0087800a0d0638227b96cd6425d02b69a968b5769eb08a9e7ae276cdf683b8385d896fab3252073bd249d4cbf9c4bed8ebc9d961c77eb65829330d",
  },
  {
    "tgId": "5",
    "tcId": "66",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6a9639cc",
    "context": "",
    "signature":
        "82ac5b962f7cb89513d8a90f56018ba4b24d9079b9836323500a019cedb1dfda72dd460d615f3f97f418ff82ea8d6feae75fa4365c6a02c5bafa109ea3869609",
  },
  {
    "tgId": "5",
    "tcId": "67",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "699639cc",
    "context": "",
    "signature":
        "d94e29012079ec69331387f04e5a2f2665fc39dbf8e41716242e9d1ec7830529c73a3686e22f770b57b24a4d66ae76fd3c2938d028932df9c4471054a2f04206",
  },
  {
    "tgId": "5",
    "tcId": "68",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "6f9639cc",
    "context": "",
    "signature":
        "d32bfb3d6900e65d47686a3913d01ee9cc7684274bb55d0e01973148763fffbae3bc4d8784543891cf302794e621632f85420495d4daf307acaaba1ec57f5804",
  },
  {
    "tgId": "5",
    "tcId": "69",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "639639cc",
    "context": "",
    "signature":
        "e9802ed235d88aed23282188953f686782b37b3573b0308002da4ebac0ca06ffd666ef34f249ec61fbe0184d75ea53fa2fb8fcbc2e7af2b3f12af6fd5e112205",
  },
  {
    "tgId": "5",
    "tcId": "70",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "7b9639cc",
    "context": "",
    "signature":
        "a32e38e8b409b105287be517c42f97c459b5c5536cb64fd1ce01b4681347d2916ef58f08ddceb398c4392edff404e9b08e41d4125c3e7d8190e5572a6cf2e106",
  },
  {
    "tgId": "5",
    "tcId": "71",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "4b9639cc",
    "context": "",
    "signature":
        "35af23acf7db83b9826d806bbd14731af33ef79717696cdd66c537a36f06796be6ce7bca1c03d9c5d4f5330c6e1142ad4ad9e9821b6fb2ab3a2da13b011b9a05",
  },
  {
    "tgId": "5",
    "tcId": "72",
    "preHash": "false",
    "d": "69ccc759711a22b26e7d245375c68ce79eeeafee36c4ce8b253bda5134db0650",
    "q": "5f9cf54332d80fb53e38510cd008de93b250d07208ba83c280941c25c01d8301",
    "message": "2b9639cc",
    "context": "",
    "signature":
        "82ac9d04fe64f278bae1825543fa935a73baed9b1095f47298ef37d1dc20d89eb30e4b16e78089f1b59fa68fd6cf9656344282b2cd4677a2c4ec1f30b8523203",
  },
  {
    "tgId": "7",
    "tcId": "105",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "577c0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "e7d12afb7e607ab07f0f6d4c665453e96b61875588bc1ed056880158b2af0e5880a03787e8b012aedfa9ed574f65fc44fe99bfabcc0e38dd2ef769f9cf767c00",
  },
  {
    "tgId": "7",
    "tcId": "106",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "57bc0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "a1f1fab4c58ef21aa48f8171c52d890dae405d966cb298cb8404bcc01ea5d967ec3e47d60369365dec930d42c6d6982f0f92ddc9667479d7ef7e54172bccd803",
  },
  {
    "tgId": "7",
    "tcId": "107",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "563c0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "38e1d54252fec90986e10ed8a9ae99d1136ffd2a5d514da8e95460dda6b47fe68a773d7b7f54e784a2afc1514b28b8d2e68dc6f4bffc0804a7b590642fb5a604",
  },
  {
    "tgId": "7",
    "tcId": "108",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "553c0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "af0ea03241901c73958bc5bb47b542534203d636d4efb9849c79362cc32e16190eeb1dfe3fba4e656e4196df1c2a6e12b629a9d29cf7cb69683507f21fdddf03",
  },
  {
    "tgId": "7",
    "tcId": "109",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "533c0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "7654a7544385b48d45e9135ad708b3e692466bf6ffe9856586fb8924fd6c6027ab23de41a8a4c78a1490a24cb45519b9073c65cc49c8cfe88ee2075faa8ad20f",
  },
  {
    "tgId": "7",
    "tcId": "110",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "5f3c0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "d4ebe46e4cf12691b28430f971131fe8162b32da48455edc0bb5664766368eab397bdfff873325b7eacdba1391d151b2977d1b1305356d7064fff4dd7b968102",
  },
  {
    "tgId": "7",
    "tcId": "111",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "5f3c0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "d4ebe46e4cf12691b28430f971131fe8162b32da48455edc0bb5664766368eab397bdfff873325b7eacdba1391d151b2977d1b1305356d7064fff4dd7b968102",
  },
  {
    "tgId": "7",
    "tcId": "112",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "473c0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "f7378610427953ea5b9404df0f6e86a3295fb5bdd7919267aefba22ff6224010106dbb5ff3dc2c417577f4bd0acea8579a62b8431d6e819b2efdc6000dde710e",
  },
  {
    "tgId": "7",
    "tcId": "113",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "571c0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "9dc336c51fb1ff9dc9bc94835d302b0620fc0dfa6aa13c43dae4f22c164b902bf258c2a5390a4eafb32bc2ec1d2f630b18924214c4baae156c920a77815eaf05",
  },
  {
    "tgId": "7",
    "tcId": "114",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "572c0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "ff3dc2bde420acb00f02f3770534968acd2dd282385020e48ee7b96ad910797a78d58f67288a5893d997fd34d6ce8eee55c991f019b638a3baf053641a06e90f",
  },
  {
    "tgId": "7",
    "tcId": "115",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "57340d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "1161c7d5db64d1b62fceeb332278ee7139bba0cfc230d1bf893f57a76fedad94b67a5a8521316fdcb9031176968d40de7f53a397e2be3f3abd63e70b197a800d",
  },
  {
    "tgId": "7",
    "tcId": "116",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "57380d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "d4a7d62a1f07e473c2c8073a4ef7618a8d4746df8412aad912249a42d58734a6cb24db42e940f04a421334e30868ca0453aaa8b169a084c2bcb48eec997d7c04",
  },
  {
    "tgId": "7",
    "tcId": "117",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573e0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "7a55e1a4cec1fd1a7c1833ed365b1e4ead08f0795c3074276153016fde521c2eb71f277e356b1d456f8ba31bc0574db0b84c0a2b0b4f554471cf1ddd02d19d03",
  },
  {
    "tgId": "7",
    "tcId": "118",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573d0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "f5caf12a11c5277e0d8620ddfa3c8a047cc12dc2fe65bf518b9a52029a189ffc4f7ee0160278d4303271b2d3c05de31f3ae9dda06cdcb2b6b92a008a8d61ca06",
  },
  {
    "tgId": "7",
    "tcId": "119",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c8d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "9d57be1fe6b3d16a893cc64479edbca565f6077155c229f3d5bc43a85ff67142c6c659e540b28d73700a9be3370f89a8ccbc1c85430307cca0edf0cddcd37409",
  },
  {
    "tgId": "7",
    "tcId": "120",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c4d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "af237b7e080191391cca381fdaa2e7edf82114d26977bfddcc8f4aaea35618e80db532c012ff21a6beb55416a3dc7cf7e7bc455d213666e162bf0bd98796d108",
  },
  {
    "tgId": "7",
    "tcId": "121",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c2d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "1da31c7dde0967ed2f5bc4a7729241c95f1efd75eee20fc6c9808cfb0fbc77dd96af8152aa5ffde2f12aa4be23f33ec36e0d06f82a3a1c42239e490b0044bd0b",
  },
  {
    "tgId": "7",
    "tcId": "122",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0596",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "fc4b706c3248130eda6753c1a327e8feb80ab31d56afed95de185b666f01fe7eb4fd30537690844aba6c39cda03619d9596b4ae9ed065ddcf13f40e12bb6df06",
  },
  {
    "tgId": "7",
    "tcId": "123",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0f96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "e8a66e5a701e4cca3a39bb28b6e891f706bdc793743bea41210ecd35e914fe25c0e210ba02dce20f6958b53d930d97afcde3cc103086eb77c3e81e264078ac00",
  },
  {
    "tgId": "7",
    "tcId": "124",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "efadb371998c0aa261b14e9bb607a2548034e822c5233654b35da10456aadd6b2a9c5b12f84a8bf2ca0df96ec79b7faa29e945a818557fc2132aa1ce43eb0304",
  },
  {
    "tgId": "7",
    "tcId": "125",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0d9e",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "7a3d532103ca69b74f1eda64f63c29b4e352bb304aa47c19403db3598681d7ebb1f265d280a656181cccff7ec1a0ed36f477d60d81f3ea8a37ed0383a6bbef09",
  },
  {
    "tgId": "7",
    "tcId": "126",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0d97",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "1d6e4f79a8491e2c2e928440f8c439b4aaceab05c18226dd46a4210637a58fc37d7957c0e02791ac556d4162194fe92218e7fdae099fa7e63142e8fd57e0020a",
  },
  {
    "tgId": "7",
    "tcId": "127",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0d94",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "14b8a72013196c3912b168a5ee53480c3f6db82d314446d4e43762b790deea960a6c6efa7916ac95cd55f9635f6f4da88bd83da8a68791f025edd65f4bc78302",
  },
  {
    "tgId": "7",
    "tcId": "128",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "773c0d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "ffed794813988171d4284eee9b6c51e66bee7dbe5a6b9f2b5fedc2d2d836f3079e5fbba390da16d05e63a571fa9edfbcc8514685149524d80a94ddc6828cd00f",
  },
  {
    "tgId": "7",
    "tcId": "129",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0d92",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "bfcc729cff4d6cc696ab1783e97ed144c34ae9c1795e0a7295e7a8b9cfab10a201601cd1a93744bf4548e416069faf4cf28c12dab9a74150ad3808fb84144c0f",
  },
  {
    "tgId": "7",
    "tcId": "130",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0d86",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "fdfa18aba30136323820025009edd8ef65eac17d5e8e16ad6a3809337145db10d7401f81476783154992aad90fc1de09f58eb7d107281664d17ae2768d8b6502",
  },
  {
    "tgId": "7",
    "tcId": "131",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0db6",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "63e921e0b36cec61efed8d04fd2733190d52fbbb175ae4b9b6b88a9d9cd3e66fbe2ad94ea7f53aee328bd43d23af47ba79e9b70813c88eae11df172e67b53e01",
  },
  {
    "tgId": "7",
    "tcId": "132",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0dd6",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "74e28b79080b2beb3389436687798d581360b8f2d603b8f6e74d12258a392f0277678c898f67982c7e048739f74f7aaaea5b37d30ba8b4c5e477459fdd22ce03",
  },
  {
    "tgId": "7",
    "tcId": "133",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0c96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "30ee20542845c20d80448a6e9107b191ea0b34ac722997b3f83f735f1fc22fe1abb07749ef763f2d3e931ef301a7cfeb3c9dd7441c777a94738528b60e4de20c",
  },
  {
    "tgId": "7",
    "tcId": "134",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0d16",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "c254a33dc5d630737c3733e7aeafd3b4ef92ba408d651d8954162129119d59ebbe8553678b0ba79dcd1892c5554ad9e70257cf6eaa2fc93a212dfc0e63ce010a",
  },
  {
    "tgId": "7",
    "tcId": "135",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c1d96",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "baf18039f11c5c7c6a6d372cbee3321006955ad980def5a5aefd8035b08c5b6d507a722ceba416b16739caa95718a9b0a1daf6be6a8abe5b26fa2990e7eb2603",
  },
  {
    "tgId": "7",
    "tcId": "136",
    "preHash": "true",
    "d": "21a49a6e5069dbc5ef87591e71d6385cd47f25cde889f168d41730f3f14f0a1a",
    "q": "454086ed09f364b590c5b0c5bdba0e206048769de01642dcc16c4ee280c2ba2e",
    "message": "573c0996",
    "context":
        "735238ba6c3139343455624d624a2bf7999eb402f8b806eda5ca56d328b4f7834d59b5f1231bdb0a066177affefffd02493cb9957d53b629435cd6483b4095ab05604d5f4c743453343256aee24a497b129213be60fce49bb90165576f103c5c1059fa477b0f945dfb199261ee6f2aa9b34558789ca605ffa8c96fe1d12f6dc694441e0cf3fdc16a0ab06465fc8c6428e23787dcd6d1a02f",
    "signature":
        "a7cf47b6e3c1ea2a7000da72bbdb4ed51f70ee2102cfa432646eccb2ee0fcc53e9df084a9040dd1a041dd3c3ff3ab8dab5854ba571f6f6fa04e88e08be8ce706",
  },
];

final ed25519AcvpSigVerVectors = [
  {
    "tgId": "1",
    "tcId": "1",
    "preHash": "false",
    "q": "745ea92e8a785dd7bf72f70b3cad17be04f966f33dfb8382aa7856305a61d97a",
    "message":
        "db37c7a01f6534e762ecf81f2c27294667215c9ea699808cf8c61efd86475d7036b52ccf09587f5fdb24b676ebafcde708a617886794bf0806d1f89ec50f0b1862e4cff90e32ec7eaac33266a2875df065e30c9260bf5505af3b01f6d729230d8b58fe49a032cb15387748bc996f4408c7cfc8e81d9771602d6f2cd94825f6f3",
    "signature":
        "190295502ca30a54fce82d67ed8f18b89f0b300769bbef8dd42f4ba75260658246916a6191391815111932ce1fdfae705474434d11ea4e8b7db02e8ae47d9b00",
    "reason": "none",
    "expect": "valid",
  },
  {
    "tgId": "1",
    "tcId": "2",
    "preHash": "false",
    "q": "c7204c7c14a49d7d9975ad72d8715505a09b1de1f4d528b32cf86df9d5c66554",
    "message":
        "148614c89c0f94e39b73cccc2ed89dc30e3adb2595edf05f3d96dec7fd5eca6b34afe018f3da907b1c2d08b373afbed6e6d419b7bc6872f59e07a32d8ab011a4263f7cedaf839728f2988d07e28e66e0c468780f02f0abb09c909c8b028313aa35eb42d990823f5ee31ca867180e853a92a6b09e5b469069190c6fefe27b449a",
    "signature":
        "548e36d06a4d6579348d3e64cc9219ce39cbe8d67540d544274c7141eef77cd90f41495cb236f3fc1ed1c0b6e8c4e330e8411a09b06af3f8cd2aabb8f4cc4cc5",
    "reason": "modify s",
    "expect": "invalid",
  },
  {
    "tgId": "1",
    "tcId": "3",
    "preHash": "false",
    "q": "b9c11dc381084d66e5a7a658b451137d99f2685b7271fb4360f08619cbc1ceab",
    "message":
        "827fe0aef3879332bbb51019f171e6e5edf96e6da29c293e3c3bfbcead8dd3d3d78ef223a13816def032e732b270ea5fcc69c1453dcdb075a381e609658365a2e7c389dbd1b24eaf3fab3b5212cdbf23456151122fbb976169c4d5f0e8558a2c85f9ff72932fc11e7cf101d42f1a3a7971cf5fefb0ea9be7361d0b92d0cba140",
    "signature":
        "96692e768052a8248f5a0a86fe5e1d9460722d49e449e57348f3c5fee965511ad998d04e03ae7d4abaaa8255824a9d6c9a6a00471f70d56638eb73795e066a0b",
    "reason": "modify key",
    "expect": "invalid",
  },
  {
    "tgId": "1",
    "tcId": "4",
    "preHash": "false",
    "q": "ff6de18f3faa19fd5de7cd5ed880fec3f29649ddab0c3c03f09e21bd5b737e52",
    "message":
        "af3b1077344a64d07bc6be08c59bcddc586928e2a4e9d531c6768f6c9c7b2d26fdf650c76b305026a82a39f552669c4003b990a3fa6dc7ff027ba884700dfbb5bc106e62dbd096e80c23506be9d8ac6efbff799731e9366c582b9701195c49f89622cdfed497407d50c28c31d91f2b9a7dc2e1b90691d7890f43f91b4de6ab99",
    "signature":
        "f09c9088560368d515113969576ffa22dd726d9ac840fae1ce1b2668d31bc640b97aec9af405b96b49a61a98f3ba3d4bc24869c59d78f1560b97df575208740d",
    "reason": "modify message",
    "expect": "invalid",
  },
  {
    "tgId": "1",
    "tcId": "5",
    "preHash": "false",
    "q": "5b34b40e8d08eb94eb48649ef78c0e242b8968c4ef370fcb71b0ea05cda6977a",
    "message":
        "3a189e375111e26f305d33aa4881f75dcc11db997ebec5b466a6e06a4fd3f09209c14ffb96de5b6251160839f1f73035d7b86bcbb61f4889143515ac743486399725a278b7ce1637dc92b8c648d9e97c53549ed50d87b7ab3906caac1538f509dd5012db73838a768d78526eca8290dee22be4693d638aa90016fc4145a3b02f",
    "signature":
        "1db56ba5a586d21fbd87d3b9e77ebf11fcd8a744a924fd7686b99bfd8e23351106648206e7bd71f239663976fa7a6855841ee8a09c03b37d768b66363af8f6f4",
    "reason": "modify r",
    "expect": "invalid",
  },
  {
    "tgId": "2",
    "tcId": "6",
    "preHash": "true",
    "q": "e744f13f78c291edce122e15e71e1b0bc03518a945a435d9bf800d9205ca666c",
    "message":
        "7bf2b740e8f098cc998cca26910dcd7594a70243f8a4af795cde31c249c81d8c22e6da0f7cad1f7f4f9c444c58fbaca784c6b20cebd64a560134ee086fe768ddd822213db5523b47b3ed1a42fbb1ad4be6a0a9b2a6f6af44249062b8f5d36c69de3ffd054692472d7858029b1b6ee664ede3dbdc50471dd62868d0fc7fb4a0b6",
    "signature":
        "92aef3d134dbf0a4a886da3dbef6f00288b3cbf737cac11cd0691394999003cfddca059d5d1a844259835d08b6d5da819c552c995e9cb2f2461486594260f200",
    "reason": "modify message",
    "expect": "invalid",
  },
  {
    "tgId": "2",
    "tcId": "7",
    "preHash": "true",
    "q": "44a974bc2f0b1c17f75d5c92fea810032395880d23c8bb6a099b5b771dbbab51",
    "message":
        "01736a29f0c9e7422f269a9e4688aba137e6fda73eb93c3fc4669c8bfc3855fa48a7d2c3f7dfe60d3d8650fe9fd08e699e0e3db627a1bcd3366209d7d724c87f25396ed4f149b0749d2548fb8d73a1cd3e73b0c5b87b33b77cc30ca75484328681dd71409eccdd4ed3f5315b583997430a5d5b0aaa495d967a0da1ce98846ace",
    "signature":
        "171da6472ff3f9ff2406bb33fb2c692e698836d18d962b501888820d887c383b03a21da7d6a36c319704e55616d711252f9e2e348ad9e07b3c5e80b44f6ab9e3",
    "reason": "modify r",
    "expect": "invalid",
  },
  {
    "tgId": "2",
    "tcId": "8",
    "preHash": "true",
    "q": "59502f445c12e2b9c9b7977b39dfd938846ae5029abc407f09407b7379196622",
    "message":
        "e18e2d3986923b050b9428695c9bc1943b11cf9f134edd53f54a72ab2f32872f05629d937092f513b59132a2708ed9d72b5bc40873b0f07e219ecc7ca5f0973d3799f83672ecefff1a434f03cdfff2c2c6189cc670bfc9fd98108060920f560595ffa26350a0efc72134c73dae898ea1ff5f8cfcf62d3ddafd49d662b41134e1",
    "signature":
        "64f0c05df644b5a2377018d58d5f76e3c1eeba72d46a1149b8c987e7a1ac644107ddabe88690f26d40d711d0979c7386a5462cb7df090ae037f4cb948831a4da",
    "reason": "modify s",
    "expect": "invalid",
  },
  {
    "tgId": "2",
    "tcId": "9",
    "preHash": "true",
    "q": "f1b3596c5e9316d9fd5e981d757d7d762f8d411e0b9398de04fd6958ddc618bb",
    "message":
        "3b9a32b103f077cb44f4b4d1b8a2ddc5d82d95ae0bc0743246a23e71a38e3297d327b71030cca2b278423a2383dc3d32af13c79c4d742ef2ab627da5a2ef0d7f1738aef6d58cd9a0cae32239b21f94c448e061b10e4acf811d8c9d096c6c959b7bed4217a1861210c4d6e61df64b7f486bea12378b896d5a4f4f7ce79c9d76b1",
    "signature":
        "8c40f3c271b6f191ab4166b38ef46674966c22ae36c95e51185abd0876f4d2b39cd253b5aff3eb544b97bbb54ace84f285b3a8cde53200e7d5f91a69cb251a0d",
    "reason": "modify key",
    "expect": "invalid",
  },
  {
    "tgId": "2",
    "tcId": "10",
    "preHash": "true",
    "q": "9b4d6b4d333d30928f8b5379676dd6b64e4f9d0ad2f4b610fc4313f32fbd0e55",
    "message":
        "2227d29dd370703c7177310894ee8969870fc48bf2da3e5def6a73889b23125c2d6b618a363bc41613328ca6bb87c2101dff1dd339dde684b108d99787846efd1eed9057ffa669a4e2fd69d95ef066c902fa0c09203049bec260319fe0a7147c0beb972250c50b29093e04839ca8e5e3a8ba3e9b0079e8b50fe11c0ad072e2e7",
    "signature":
        "6e462589dc20f73a61ead929d468e1cbc74e7abf858f723974a36d95858ae8ec449ffff878db8ac6409395c1b6ae2d36a684140c81c8982cd025171ffb58470e",
    "reason": "none",
    "expect": "valid",
  },
];

final ed25519AcvpKeyVerVectors = [
  {
    "tcId": "1",
    "q": "5bc0d8831f8d7fb200e32daf36c54bf2808e69d40bd48bd915df585b2696c166",
    "reason": "point not on curve",
    "testPassed": "false",
  },
  {
    "tcId": "2",
    "q": "cf1bd87814e4113e9cab4d5b95a4f85ea04bac9eb70053023b1d201a85225072",
    "reason": "none",
    "testPassed": "true",
  },
  {
    "tcId": "3",
    "q": "eb0e59a5d0ec784b3efc7e5a86dfbd244789e5b384a652a43dc0968974e83571",
    "reason": "none",
    "testPassed": "true",
  },
  {
    "tcId": "4",
    "q": "fbb4f7945f521a5cb169883477e9dfafa14767fd4d973d8fd3667c46253f5943",
    "reason": "point not on curve",
    "testPassed": "false",
  },
];

// Hedged signing, as draft-irtf-cfrg-det-sigs-with-noise-05, section 3,
// has it, from the Python model: the draft has no vectors yet. The keys are
// those of RFC 8032, and z is the 32 random bytes.
// https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-det-sigs-with-noise-05
final ed25519HedgedVectors = [
  {
    "algorithm": "Ed25519",
    "secret":
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "public":
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "message": "",
    "context": "",
    "z": "5f5f29cd28a0cd1d1146d75fa986d13dd5aa31c06f29dc2dee3d7853d88faa16",
    "signature":
        "a1dd9d9ebca3eea7959874b4c368e866bde2c0da9866d7c585ebfecee4488494a6397d1f48a5c211a894930b6fddc640fa80225d93b838489875566a33ea6300",
  },
  {
    "algorithm": "Ed25519",
    "secret":
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    "public":
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "message": "616263",
    "context": "",
    "z": "6c1fd4025730ece83cb5844c75e2cf54f2107958c0a6592ff4847ecab81e8a71",
    "signature":
        "ab1e8b76cab26d6896a01e0da94a2760179b6a44e8fafa4b87eb7dbc5e09020fe741cff70193344fcee45d6e3484456ec46e8b78f7436188c97d24de893a0007",
  },
  {
    "algorithm": "Ed25519ctx",
    "secret":
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    "public":
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    "message": "f726",
    "context": "666f6f",
    "z": "613f1c40eb55b0d67866b049950443bef5164175d7c52e9bc12ded5d8a8a5f15",
    "signature":
        "e615af151aa2c958e5b5bb26e6e48ed421989cb225e0738eb651cd9f3201f0a1925f4ddfadc765526a32b2726ab027bb94f38baeefa33d4db3357c707b47780f",
  },
  {
    "algorithm": "Ed25519ctx",
    "secret":
        "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
    "public":
        "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
    "message": "686564676564",
    "context":
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfe",
    "z": "32981de2cdb2922a0f62b7378acb40ab72ab6682ddbbdf5292fa6ef6ca3a0d55",
    "signature":
        "c858ac9b86cd7581b9c0bb077c82ff6ece2fa02f87fffb01ba67a4217fffc4f4a8832d166c736b72b0a5466717ac8a9a874dce19d251173976469b35a553de03",
  },
  {
    "algorithm": "Ed25519ph",
    "secret":
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
    "public":
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
    "message": "616263",
    "context": "",
    "z": "f7cd9a8c61238d72d676c7888753f7867524e36d02634b89d8f4c8aa54d6959d",
    "signature":
        "6c486ea2a8fe93b20239cc014c8ff7ac0889564e90152cb6fee45adae693ab6903328dbac07f921778c68e864213d090cb5e84369b71a1f16179e518395d200d",
  },
  {
    "algorithm": "Ed25519ph",
    "secret":
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "public":
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "message": "",
    "context": "626172",
    "z": "5618f4851c03a642690dde01042764ad31fe45d7c981ad2bff5cf55f25549562",
    "signature":
        "54e0f7a57cfad0fd91e2e4d19b47c9e1a2f8b9896f91ffeb3fbd9b02fb2141413a07c4c2c70558ca34bc36653c2fdbbb042d960b7b427a2a8c69c4033e67640a",
  },
];
