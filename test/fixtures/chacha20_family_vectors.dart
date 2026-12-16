// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Known answers for the ChaCha20 family, made outside Dart.
//
// Inputs: key = 80 81 .. 9f; nonce = 070000004041424344454647 (12 bytes),
// 4041424344454647 (8 bytes) or 40 41 .. 57 (24 bytes); message byte i is
// (i * 7 + 3) & 0xFF and additional data byte i is (i * 13 + 5) & 0xFF.
//
// - raw_ietf_*: Go golang.org/x/crypto/chacha20 v0.31.0 and Python
//   `cryptography` (OpenSSL) agree; c0 and c7 start at counter 0 and 7.
// - raw_orig_*: OpenSSL with the libsodium state of an 8-byte nonce: a
//   64-bit counter, then the nonce.
// - raw_x_*: Go golang.org/x/crypto/chacha20 with a 24-byte nonce.
// - aead_ietf_<m>_<a>: libsodium (PyNaCl 1.6.2)
//   crypto_aead_chacha20poly1305_ietf_encrypt, OpenSSL and Go
//   chacha20poly1305.New agree. <m> message bytes, <a> additional bytes.
// - aead_orig_*: libsodium crypto_aead_chacha20poly1305_encrypt.
// - aead_x_*: libsodium crypto_aead_xchacha20poly1305_ietf_encrypt and Go
//   chacha20poly1305.NewX agree.
//
// The AEAD outputs are the ciphertext, then the tag.

const chacha20FamilyVectors = <String, String>{
  'aead_ietf_0_0': 'a0784d7a4716f3feb4f64e7f4b39bf04',
  'aead_ietf_1_12': '9cb1a2de0f72f9f72fea7449090a9a379d',
  'aead_ietf_63_17':
      '9c71f8451edb6d8e2ea0c6ab61df6fc2b2ba09b78697f37a76386947924cd679'
          'ad743ac05388533fa3f89b3fcde517a4265ed306d11f10cbeb361c6fb616ae1f'
          '7d7e27335dbc1ed3bd63736b70981c',
  'aead_ietf_64_0':
      '9c71f8451edb6d8e2ea0c6ab61df6fc2b2ba09b78697f37a76386947924cd679'
          'ad743ac05388533fa3f89b3fcde517a4265ed306d11f10cbeb361c6fb616aee5'
          '5204ddf1793d408dbe9d53ffe6292cb3',
  'aead_ietf_65_12':
      '9c71f8451edb6d8e2ea0c6ab61df6fc2b2ba09b78697f37a76386947924cd679'
          'ad743ac05388533fa3f89b3fcde517a4265ed306d11f10cbeb361c6fb616aee5'
          '3f1666a8275031cecbc25e350008b25879',
  'aead_ietf_200_17':
      '9c71f8451edb6d8e2ea0c6ab61df6fc2b2ba09b78697f37a76386947924cd679'
          'ad743ac05388533fa3f89b3fcde517a4265ed306d11f10cbeb361c6fb616aee5'
          '3f7b15879dff03581768d7d359784c54bde1008cd3f55c854c92d52bbcca2c53'
          'ff2c0a2d5fadc0264bf85fb51355e32e06222d2be1035193ed243a9bba818a18'
          'f67eeecee6386077e4aeef8f869d95cf3373154e14cefd7ede25ecee7ee8afe8'
          'e4270388a63cb45fe4facd4b4c65bcb4857bbff3d2e5340e61b87fa3f027b38a'
          'c0389b4ba6754f18f20e3fff49a8b78060bb7578a634d593',
  'aead_orig_0_0': '5a700f88e787fe1c1ef664e601ba935f',
  'aead_orig_1_12': 'eb3dcb740f3dc85b1bca4aa0e13a1b421d',
  'aead_orig_63_17':
      'eb12be2518dc4b83a12243990a7ee5bd39ab97d61747ae6ff2571d6a0ef362c5'
          '1e0b664dbebb11a091ae36c37762d29baf51968225b04c5132e2ad01cb0ce360'
          'd2eafe0695847612bd090e1142bc79',
  'aead_orig_64_0':
      'eb12be2518dc4b83a12243990a7ee5bd39ab97d61747ae6ff2571d6a0ef362c5'
          '1e0b664dbebb11a091ae36c37762d29baf51968225b04c5132e2ad01cb0ce3b3'
          '9452024182bbeff23d8d462211e9127f',
  'aead_orig_65_12':
      'eb12be2518dc4b83a12243990a7ee5bd39ab97d61747ae6ff2571d6a0ef362c5'
          '1e0b664dbebb11a091ae36c37762d29baf51968225b04c5132e2ad01cb0ce3b3'
          '07a9a1cdcc7c6e2a0318d1e42ea425babb',
  'aead_orig_200_17':
      'eb12be2518dc4b83a12243990a7ee5bd39ab97d61747ae6ff2571d6a0ef362c5'
          '1e0b664dbebb11a091ae36c37762d29baf51968225b04c5132e2ad01cb0ce3b3'
          '071a39c8221f957c7d6c6e2c96f56104517c0a1db4add534c1c7c6c964549827'
          'e062533578b30f7389c07a019af48ab521733a3c784091e6bc9d3301b5781159'
          'b07c6bc2df1bf914b694f90f4cc8d61394976cb230d755312e547afd5620dbb4'
          '7c115afc02dcfcf44e7717ae46eeda9838e22454fb0552c496e58d2cb94433c6'
          '84bae36db8e32d9bd82ea72f54f881ca74a5d6cfda9e0778',
  'aead_x_0_0': '1dac8f73146d1e9da796cb7f7221a5df',
  'aead_x_1_12': 'f20872372852a8a5bde3d6162041c33ac2',
  'aead_x_63_17':
      'f20662ec44d6d96ec0503e83a1f0f839413df3e68ad2014861084ccc859bd814'
          'e3d6e185d46b92692af1c87959ad1b16924bcb7cc34dd9f425760ef7dac82135'
          'a91f1e369d823d81079c42e1a448e5',
  'aead_x_64_0':
      'f20662ec44d6d96ec0503e83a1f0f839413df3e68ad2014861084ccc859bd814'
          'e3d6e185d46b92692af1c87959ad1b16924bcb7cc34dd9f425760ef7dac82181'
          '201ae1c2cf7dd74c42040104c32f7b99',
  'aead_x_65_12':
      'f20662ec44d6d96ec0503e83a1f0f839413df3e68ad2014861084ccc859bd814'
          'e3d6e185d46b92692af1c87959ad1b16924bcb7cc34dd9f425760ef7dac82181'
          '829665570c90d84c15f0ccc9ac0e4b1106',
  'aead_x_200_17':
      'f20662ec44d6d96ec0503e83a1f0f839413df3e68ad2014861084ccc859bd814'
          'e3d6e185d46b92692af1c87959ad1b16924bcb7cc34dd9f425760ef7dac82181'
          '822a335cbd3d51913e701089f3b0ec92786d8843ea4a619e6fa56d9591280416'
          'e121b2914685c712d8069f26805dae76d21aeb1b99394f02d1c9e6d34c3740eb'
          'c5c0b9b5ead97c6720fb19d282916742ae60c8ef5a3edf39d3ee968630988485'
          '860fb81338f7787ad30ed35c9f005ef49de3cbd3f3043945d579cebbb9954096'
          '47f3fb96e6f768cfb581486328129e9894b0c3d7ca7c5479',
  'raw_ietf_c0':
      '78a63a3d32926a9b32f43305f3b730e8799b57fb9fe3444f8121ccb8f91b8623'
          '41943d2652dd40a0ca35b5d4fe350694efedf5e4243d000ff664be99950adcaa'
          '5cb13885de1bad4eeee086eb219f2f82f2fac977465733bab6f8a907d20c9639'
          'ed347a80134893ff63385bff0d2557e4661e9346915f500b2bf6dcaf76d66e25'
          '7f3b55c7ddbf431857a8171399b88c947d2140cc93b51cc50cd295eb7c0aec93'
          '3feccaed9fed80660bb81ff5531523eec6e2edeb21c391d3ad647adbfac1ca58'
          '36be2e0e26f8a0b7',
  'raw_ietf_c7':
      '491d84d117c92b58b74f52d46420e1f23433ebebd9379c4a13b578a6530dc3e1'
          '674365a9ad78ab49894817899fbf8a1882b96bccaff76dfac7e0dc74c1bb93f6'
          'b6e67fcbc05275edd417c2a6817ac5fecef71c4b6758d201bb6e2f249343c3f4'
          'fafebe1a56d17d69ff045c6e8e20a98351d0c8dcf17a8ccf5d9faa4faaec0c2b'
          'f490838e965dad53d20f9e870fcbc00d4924b1cd927fc0a34a5f251c064e0e4f'
          '0a13233dd0df04f340c37fbd7f99bb6abbfabd1da71c76f95d6a4066c8d566fb'
          '71a566fd9545d798',
  'raw_orig_c0':
      '593814addf9d1497477b788a7208365d1f8b4909b8cb6bbce8dc1e1993403e81'
          '18844ca3550af6c3f418aae5c27eb0e3779142b112d271be9191a44dc200dd59'
          '2bd27ee5d81c8b43616203d94a3ea5fd79eb5716d7876eaf3297dd2a4eb32285'
          '5e4b260dfe7bd160516ef603b7a292dbef11d6c265f00c91f2226dc10bcc2373'
          '475a7988625fd53c3dacaeec5635a1c491bc4a5df4ed957481878609a49458e7'
          '20a293f5b8f34f33c9803a41dab44a75e1b3fafcb88051a6fcdd7341f5385119'
          '70bcab021fdb39d4',
  'raw_orig_c7':
      '4140a31f3f278a59c6929e2f34fcc055689670664db5b510aa898b8811cbc1e5'
          '04279c739697d6e74608138dc7b92358d5a62e58dd3011fd3606c1b27f217712'
          'eaaecac6379bd05fafbcb833505496b03f6627c7eabab680dffe2aa306b9886f'
          'ef042294b2f2a05da1e5b0570668e97cfe49e17092cf5e9f9a5e0f4fd97cce8c'
          'c21f142f37f837503a8609fdf9d2d4eca2369359e0916dbba723e5370816cc2d'
          '9277499f0ab34e60e5958b42b7dfee948693be34808c8a1f54eff007885eb179'
          '29de0454952d7066',
  'raw_x_c0': '78130e98ec47ddad320d261bd8e7189434b6e9fb27642c3476c139b14437d209'
      '4221d6c0a4063f8b66fe3b406ee8cd6902fb418f0c652f6d3baa8cd24efea0e6'
      '32c6a22c841619ae00107ec3e1b0b879017d33264a12c188a1c88c8cc5db9854'
      'a396a1c594ab52a9ea3108b9996d5b56d20b8b3c830d9934e5b6ce371a08e141'
      'c26a731cfd7d11d17eb0d04933702c52b8adc803aa0a21de2fe52d5551e8c4d6'
      '21e1725186c587529846df66c01d6eb612da2bdb59f98f429189a6930c7700ab'
      '050079752a19bca7',
  'raw_x_c7': 'eefd41abfdf97848a579c440db166ecdb17eb404a8a99e3e8addf7f986517298'
      '85abf860092441041324d19ef8380143bceb251b1e745577ca3fb167eb9fde46'
      '46a89c1093805baa4af45bbf1be74e607a1989e582db7cb4f6083c61c26a0303'
      'e9df7c462922ef83b6f599e3e63f28ab34c40d967320d8af032d869f9437e061'
      'fc59b707c39fad1b7d6554d62da1a8faa9d4025a89fb1ed57e4e202eefb8822f'
      'a5c478adf47018ca3289d786e5c7f41e1b614e337786362e628f1a64c6d36d9b'
      '20cb927984b5d731',
};
