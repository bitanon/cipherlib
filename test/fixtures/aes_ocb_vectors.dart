// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// RFC 7253, Appendix A: AES-128 under the key 000102...0f, with 12-byte
// nonces, additional data and messages of 0 to 40 bytes and 16-byte tags;
// then the last sample, under the key 0f0e...00, with a 12-byte tag.
// https://www.rfc-editor.org/rfc/rfc7253#appendix-A
final aesOcbRfcVectors = [
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa99887766554433221100",
    "aad": "",
    "msg": "",
    "ct": "",
    "tag": "785407bfffc8ad9edcc5520ac9111ee6",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa99887766554433221101",
    "aad": "0001020304050607",
    "msg": "0001020304050607",
    "ct": "6820b3657b6f615a",
    "tag": "5725bda0d3b4eb3a257c9af1f8f03009",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa99887766554433221102",
    "aad": "0001020304050607",
    "msg": "",
    "ct": "",
    "tag": "81017f8203f081277152fade694a0a00",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa99887766554433221103",
    "aad": "",
    "msg": "0001020304050607",
    "ct": "45dd69f8f5aae724",
    "tag": "14054cd1f35d82760b2cd00d2f99bfa9",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa99887766554433221104",
    "aad": "000102030405060708090a0b0c0d0e0f",
    "msg": "000102030405060708090a0b0c0d0e0f",
    "ct": "571d535b60b277188be5147170a9a22c",
    "tag": "3ad7a4ff3835b8c5701c1ccec8fc3358",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa99887766554433221105",
    "aad": "000102030405060708090a0b0c0d0e0f",
    "msg": "",
    "ct": "",
    "tag": "8cf761b6902ef764462ad86498ca6b97",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa99887766554433221106",
    "aad": "",
    "msg": "000102030405060708090a0b0c0d0e0f",
    "ct": "5ce88ec2e0692706a915c00aeb8b2396",
    "tag": "f40e1c743f52436bdf06d8fa1eca343d",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa99887766554433221107",
    "aad": "000102030405060708090a0b0c0d0e0f1011121314151617",
    "msg": "000102030405060708090a0b0c0d0e0f1011121314151617",
    "ct": "1ca2207308c87c010756104d8840ce1952f09673a448a122",
    "tag": "c92c62241051f57356d7f3c90bb0e07f",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa99887766554433221108",
    "aad": "000102030405060708090a0b0c0d0e0f1011121314151617",
    "msg": "",
    "ct": "",
    "tag": "6dc225a071fc1b9f7c69f93b0f1e10de",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa99887766554433221109",
    "aad": "",
    "msg": "000102030405060708090a0b0c0d0e0f1011121314151617",
    "ct": "221bd0de7fa6fe993eccd769460a0af2d6cded0c395b1c3c",
    "tag": "e725f32494b9f914d85c0b1eb38357ff",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa9988776655443322110a",
    "aad": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "msg": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "ct": "bd6f6c496201c69296c11efd138a467abd3c707924b964deaffc40319af5a485",
    "tag": "40fbba186c5553c68ad9f592a79a4240",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa9988776655443322110b",
    "aad": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "msg": "",
    "ct": "",
    "tag": "fe80690bee8a485d11f32965bc9d2a32",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa9988776655443322110c",
    "aad": "",
    "msg": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "ct": "2942bfc773bda23cabc6acfd9bfd5835bd300f0973792ef46040c53f1432bcdf",
    "tag": "b5e1dde3bc18a5f840b52e653444d5df",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa9988776655443322110d",
    "aad":
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
    "msg":
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
    "ct":
        "d5ca91748410c1751ff8a2f618255b68a0a12e093ff454606e59f9c1d0ddc54b65e8628e568bad7a",
    "tag": "ed07ba06a4a69483a7035490c5769e60",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa9988776655443322110e",
    "aad":
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
    "msg": "",
    "ct": "",
    "tag": "c5cd9d1850c141e358649994ee701b68",
  },
  {
    "key": "000102030405060708090a0b0c0d0e0f",
    "nonce": "bbaa9988776655443322110f",
    "aad": "",
    "msg":
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
    "ct":
        "4412923493c57d5de0d700f753cce0d1d2d95060122e9f15a5ddbfc5787e50b5cc55ee507bcb084e",
    "tag": "479ad363ac366b95a98ca5f3000b1479",
  },
  {
    "key": "0f0e0d0c0b0a09080706050403020100",
    "nonce": "bbaa9988776655443322110d",
    "aad":
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
    "msg":
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
    "ct":
        "1792a4e31e0755fb03e31b22116e6c2ddf9efd6e33d536f1a0124b0a55bae884ed93481529c76b6a",
    "tag": "d0c515f4d1cdd4fdac4f02aa",
  },
];

// RFC 7253, Appendix A: the output of the iterated test, for each key
// size and tag size in bytes. Its key is zeros, then the tag size in
// bits as the last byte.
// https://www.rfc-editor.org/rfc/rfc7253#appendix-A
final aesOcbIteratedVectors = [
  {
    "keySize": "16",
    "tagSize": "16",
    "output": "67e944d23256c5e0b6c61fa22fdf1ea2",
  },
  {
    "keySize": "24",
    "tagSize": "16",
    "output": "f673f2c3e7174aae7bae986ca9f29e17",
  },
  {
    "keySize": "32",
    "tagSize": "16",
    "output": "d90eb8e9c977c88b79dd793d7ffa161c",
  },
  {
    "keySize": "16",
    "tagSize": "12",
    "output": "77a3d8e73589158d25d01209",
  },
  {
    "keySize": "24",
    "tagSize": "12",
    "output": "05d56ead2752c86be6932c5e",
  },
  {
    "keySize": "32",
    "tagSize": "12",
    "output": "5458359ac23b0cba9e6330dd",
  },
  {
    "keySize": "16",
    "tagSize": "8",
    "output": "192c9b7bd90ba06a",
  },
  {
    "keySize": "24",
    "tagSize": "8",
    "output": "0066bc6e0ef34e24",
  },
  {
    "keySize": "32",
    "tagSize": "8",
    "output": "7d4ea5d445501cbe",
  },
];
