## 🚀 Benchmarks

### Libraries

- **Cipherlib** : https://pub.dev/packages/cipherlib
- **PointyCastle** : https://pub.dev/packages/pointycastle
- **Cryptography** : https://pub.dev/packages/cryptography
- **PQCrypto** : https://pub.dev/packages/pqcrypto

> RSA signing, decryption and decapsulation in cipherlib run in a time that does not depend on the key, with blinding and a check of the result against the public key. PointyCastle calls `BigInt.modPow`, whose time depends on the key and the input, and does neither.

### Stream Ciphers

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>1 MiB message</th>
    <th>1 KiB message</th>
    <th>32 B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>XOR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.17 GB/s</b> ±5.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.25 GB/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>575 MB/s</b> ±3.2% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>329 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>328 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>80.9 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>85.6 MB/s ±0.8% &#128315;3.85x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>75.8 MB/s ±1.9% &#128315;4.33x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>15.5 MB/s ±3.4% &#128315;5.23x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>41.7 MB/s ±0.8% &#128315;7.9x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>40 MB/s ±3.7% &#128315;8.21x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>12.3 MB/s ±9.2% &#128315;6.59x</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>238 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>212 MB/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>36 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>37.7 MB/s ±0.5% &#128315;6.31x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>32.4 MB/s ±3.3% &#128315;6.55x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>7.51 MB/s ±2.3% &#128315;4.8x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>29.4 MB/s ±1.8% &#128315;8.08x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>27.5 MB/s ±2.6% &#128315;7.72x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>6.25 MB/s ±4.2% &#128315;5.76x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>330 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>310 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>57 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>86 MB/s ±0.9% &#128315;3.84x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>72.8 MB/s ±1.5% &#128315;4.26x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>12.4 MB/s ±3.1% &#128315;4.59x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>237 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>205 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>30.2 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>37.7 MB/s ±0.5% &#128315;6.28x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>31.4 MB/s ±2.6% &#128315;6.51x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>6.08 MB/s ±2.9% &#128315;4.97x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Salsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>316 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>320 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>108 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>30.1 MB/s ±1.2% &#128315;10.48x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>30.1 MB/s ±2% &#128315;10.64x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>11.1 MB/s ±1.8% &#128315;9.7x</small></td>
  </tr>
  <tr>
    <td>XSalsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>313 MB/s</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>303 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>66.2 MB/s</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>XSalsa20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>219 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>200 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>43.7 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** cryptography 5.03x slower (12 cells) · PointyCastle 8.19x slower (9 cells)

### AES

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>1 MiB message</th>
    <th>1 KiB message</th>
    <th>32 B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="3">AES-128 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>105 MB/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>89.3 MB/s</b> ±10.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>23.3 MB/s</b> ±4.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.8 MB/s ±0.7% &#128315;5.57x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>30.2 MB/s ±2.8% &#128315;2.95x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>7.81 MB/s ±1.5% &#128315;2.98x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.39 MB/s ±0.6% &#128315;75.39x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.35 MB/s ±0.2% &#128315;66.26x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>972 kB/s ±1.3% &#128315;23.96x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>93.3 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>82.2 MB/s</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>22 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.5 MB/s ±0.7% &#128315;5.05x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>29.1 MB/s ±3.2% &#128315;2.82x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>7.38 MB/s ±1.6% &#128315;2.99x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.38 MB/s ±0.5% &#128315;67.73x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.32 MB/s ±1.3% &#128315;62.42x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>953 kB/s ±1.2% &#128315;23.14x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>87.3 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>77.2 MB/s</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>20.9 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.4 MB/s ±0.5% &#128315;4.75x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>28.1 MB/s ±2.2% &#128315;2.75x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>7 MB/s ±1.7% &#128315;2.98x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.37 MB/s ±0.1% &#128315;63.8x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.32 MB/s ±0.6% &#128315;58.59x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>925 kB/s ±1.6% &#128315;22.57x</small></td>
  </tr>
  <tr>
    <td>AES-128 / GCM-SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>101 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>84.3 MB/s</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>14.9 MB/s</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / GCM-SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>83.6 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>67.4 MB/s</b> ±3.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.8 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>185 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>174 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>37.8 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█████████████░░░</code> <br> <small>154 MB/s ±0.4% &#128315;1.2x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>116 MB/s ±1.8% &#128315;1.5x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>12.7 MB/s ±1.4% &#128315;2.97x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>21.6 MB/s ±0.6% &#128315;8.56x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.3 MB/s ±2% &#128315;9x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>4 MB/s ±1.1% &#128315;9.47x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>152 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>141 MB/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>33.7 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████████████░░</code> <br> <small>134 MB/s ±0.5% &#128315;1.14x</small></td>
    <td><code>████████████░░░░</code> <br> <small>101 MB/s ±1.4% &#128315;1.39x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>11.3 MB/s ±1.9% &#128315;2.98x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>18.9 MB/s ±1.4% &#128315;8.05x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.8 MB/s ±1.6% &#128315;8.35x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.62 MB/s ±1.6% &#128315;9.29x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>137 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>128 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>30.2 MB/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████████████░░</code> <br> <small>118 MB/s ±0.4% &#128315;1.16x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>90.3 MB/s ±1.8% &#128315;1.41x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>10.5 MB/s ±2.1% &#128315;2.87x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.7 MB/s ±0.5% &#128315;8.2x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15 MB/s ±1.7% &#128315;8.48x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.33 MB/s ±1.4% &#128315;9.06x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>103 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>92.8 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.6 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.5 MB/s ±1.2% &#128315;9.75x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.43 MB/s ±1.7% &#128315;9.84x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>2.06 MB/s ±2.5% &#128315;13.38x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>82.9 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>74.5 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>24.1 MB/s</b> ±3.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.21 MB/s ±1.5% &#128315;9x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.22 MB/s ±2.7% &#128315;9.05x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.84 MB/s ±3.9% &#128315;13.06x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>73.1 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>67.6 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>22.3 MB/s</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.17 MB/s ±1.7% &#128315;8.95x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.37 MB/s ±2% &#128315;9.17x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.68 MB/s ±2.6% &#128315;13.25x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>97.4 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>93.9 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>59.2 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>117 kB/s ±9.4% &#128315;835.5x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.3 MB/s ±1.6% &#128315;9.11x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.75 MB/s ±1.8% &#128315;12.47x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>78.7 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>75.9 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>50.1 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>117 kB/s ±9.9% &#128315;675.22x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.98 MB/s ±2.1% &#128315;8.45x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.35 MB/s ±2.6% &#128315;11.51x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>70.4 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>69.2 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>46.2 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>115 kB/s ±9.8% &#128315;610.14x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.99 MB/s ±1.9% &#128315;8.66x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.05 MB/s ±1.3% &#128315;11.41x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>98.3 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>95.1 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>60.4 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>11.2 MB/s ±1.4% &#128315;8.74x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.8 MB/s ±1.2% &#128315;8.83x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.81 MB/s ±1.3% &#128315;12.57x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>78.9 MB/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>76.9 MB/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>51.5 MB/s</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.73 MB/s ±2.1% &#128315;8.11x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.41 MB/s ±1.5% &#128315;8.17x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.42 MB/s ±2.5% &#128315;11.65x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>71.2 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>70 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>47.4 MB/s</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.6 MB/s ±1.5% &#128315;8.28x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.33 MB/s ±2.3% &#128315;8.41x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.1 MB/s ±1.8% &#128315;11.58x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>199 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>191 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>68.6 MB/s</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>63.3 MB/s ±0.7% &#128315;3.15x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>52.7 MB/s ±2.3% &#128315;3.63x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.4 MB/s ±1.9% &#128315;8.16x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>20.5 MB/s ±3.4% &#128315;9.71x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.6 MB/s ±4% &#128315;9.76x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.43 MB/s ±2.1% &#128315;9.22x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>159 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>153 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>65 MB/s</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>60 MB/s ±1% &#128315;2.65x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>50.7 MB/s ±2% &#128315;3.02x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.15 MB/s ±1.9% &#128315;7.97x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>18.2 MB/s ±2.9% &#128315;8.77x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.4 MB/s ±3.5% &#128315;8.81x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>6.84 MB/s ±1.3% &#128315;9.5x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>144 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>138 MB/s</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>60.1 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>56.4 MB/s ±1% &#128315;2.55x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>47.6 MB/s ±2.5% &#128315;2.9x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.78 MB/s ±2% &#128315;7.73x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.1 MB/s ±3.5% &#128315;8.96x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.4 MB/s ±4.3% &#128315;8.94x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>6.33 MB/s ±2% &#128315;9.5x</small></td>
  </tr>
  <tr>
    <td>AES-128 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>191 MB/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>172 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>38.7 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>140 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>29.9 MB/s</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>188 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>177 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>39.4 MB/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>23.4 MB/s ±1.4% &#128315;8.03x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>20.7 MB/s ±1.3% &#128315;8.54x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>4.18 MB/s ±1.3% &#128315;9.43x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>154 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>34.9 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>20.2 MB/s ±1.2% &#128315;7.63x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.9 MB/s ±1.3% &#128315;7.93x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.77 MB/s ±1.8% &#128315;9.26x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>139 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>129 MB/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>30.8 MB/s</b> ±2.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.7 MB/s ±1.7% &#128315;7.83x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.8 MB/s ±2.2% &#128315;8.16x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.42 MB/s ±2.5% &#128315;9.01x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>183 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>173 MB/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>41.8 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.4 MB/s ±2.4% &#128315;9.47x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.3 MB/s ±1.7% &#128315;10.01x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>3.84 MB/s ±1.8% &#128315;10.89x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>151 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>141 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>36.5 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.2 MB/s ±0.9% &#128315;8.78x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.5 MB/s ±1.6% &#128315;9.12x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.52 MB/s ±1.5% &#128315;10.37x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>136 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>127 MB/s</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>33.1 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.4 MB/s ±1.2% &#128315;8.8x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>13.9 MB/s ±1.9% &#128315;9.13x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.23 MB/s ±1.8% &#128315;10.25x</small></td>
  </tr>
  <tr>
    <td>AES-128 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>183 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>176 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>43 MB/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-192 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>151 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>37.6 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>136 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>128 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>33.6 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CMAC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>219 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>201 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>75.9 MB/s</b> ±3.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>22.2 MB/s ±1.1% &#128315;9.87x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>20.9 MB/s ±2.1% &#128315;9.59x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>6.99 MB/s ±1.2% &#128315;10.85x</small></td>
  </tr>
  <tr>
    <td>AES-256 / CMAC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>154 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>143 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>61.6 MB/s</b> ±2.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>104 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>91.5 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>19.7 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>73.6 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>65.6 MB/s</b> ±2.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>16.1 MB/s</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / EAX</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>103 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>88.8 MB/s</b> ±4.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>19.1 MB/s</b> ±3.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.7 MB/s ±1.9% &#128315;9.6x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>7.44 MB/s ±2.7% &#128315;11.93x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>719 kB/s ±7.5% &#128315;26.6x</small></td>
  </tr>
  <tr>
    <td>AES-256 / EAX</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>73 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>64.2 MB/s</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>15.3 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / OCB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>181 MB/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>156 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>25.8 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / OCB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>135 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>115 MB/s</b> ±2.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>20.7 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** cryptography 2.91x slower (27 cells) · PointyCastle 13.57x slower (78 cells)

### Key Wrap

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Wrap</th>
    <th>Unwrap</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>AES-128 / KW</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>480 kops/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>451 kops/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / KWP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>480 kops/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>447 kops/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / KW</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>351 kops/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>330 kops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / KWP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>350 kops/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>329 kops/s</b> ±1.5% &#127775;</small></td>
  </tr>
</tbody>
</table>

### Format-Preserving Encryption

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Encrypt</th>
    <th>Decrypt</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>AES-128 / FF1 / 6 digits</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>933 kops/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>937 kops/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / FF1 / 16 digits</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>904 kops/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>905 kops/s</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / FF1 / 256 bytes</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>5.57 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>5.55 kops/s</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / FF1 / 6 digits</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>708 kops/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>716 kops/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / FF1 / 16 digits</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>691 kops/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>692 kops/s</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / FF1 / 256 bytes</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>5.39 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>5.38 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
</tbody>
</table>

### Blowfish & Twofish

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>1 MiB message</th>
    <th>1 KiB message</th>
    <th>32 B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">Blowfish-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.5 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>53.9 kB/s ±8.1% &#128315;2780.69x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.66 MB/s ±1.7% &#128315;3.29x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>330 kB/s ±1.7% &#128315;3.26x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>149 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.4 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>53.7 kB/s ±7.3% &#128315;2767.59x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.68 MB/s ±2% &#128315;3.28x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>329 kB/s ±1.9% &#128315;3.27x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.4 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>55 kB/s ±10.4% &#128315;2730.3x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.61 MB/s ±2% &#128315;3.29x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>329 kB/s ±2.1% &#128315;3.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>147 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.4 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>111 kB/s ±11.2% &#128315;1323.47x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.45 MB/s ±0.9% &#128315;3.36x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>328 kB/s ±1.3% &#128315;3.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>146 MB/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>107 kB/s ±7.1% &#128315;1363.82x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.42 MB/s ±1.5% &#128315;3.34x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>329 kB/s ±1.4% &#128315;3.27x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>146 MB/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.3 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>108 kB/s ±10.5% &#128315;1353.96x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.47 MB/s ±1.4% &#128315;3.34x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>330 kB/s ±1.9% &#128315;3.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.4 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>42 MB/s ±6% &#128315;3.56x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.53 MB/s ±1% &#128315;3.33x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>329 kB/s ±1.6% &#128315;3.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>151 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.3 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.08 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>41.9 MB/s ±5.8% &#128315;3.59x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.53 MB/s ±1.4% &#128315;3.32x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>330 kB/s ±2% &#128315;3.26x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>42.2 MB/s ±5.9% &#128315;3.57x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.47 MB/s ±1.9% &#128315;3.32x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>329 kB/s ±1.6% &#128315;3.26x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>204 MB/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>131 MB/s</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.4 MB/s</b> ±1.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>52.9 kB/s ±7.3% &#128315;3843.87x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>39.3 MB/s ±2.8% &#128315;3.33x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.52 MB/s ±1.9% &#128315;2.3x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>201 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>116 MB/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.96 MB/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>53.3 kB/s ±7.9% &#128315;3769.21x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>37 MB/s ±3.3% &#128315;3.15x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.65 MB/s ±2.1% &#128315;2.18x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>202 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>109 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.78 MB/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>53.2 kB/s ±6.7% &#128315;3802.33x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>34.5 MB/s ±1.9% &#128315;3.16x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.02 MB/s ±1.9% &#128315;2.24x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>191 MB/s</b> ±3.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>124 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.1 MB/s</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>107 kB/s ±7.2% &#128315;1791.12x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>36 MB/s ±3.2% &#128315;3.45x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.37 MB/s ±1.7% &#128315;2.32x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>191 MB/s</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>113 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.9 MB/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>107 kB/s ±7.3% &#128315;1783.56x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>34.1 MB/s ±1.1% &#128315;3.3x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.56 MB/s ±1.2% &#128315;2.22x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>191 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>105 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.77 MB/s</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>107 kB/s ±7% &#128315;1785.27x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>32.3 MB/s ±1.5% &#128315;3.26x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>2.97 MB/s ±1.3% &#128315;2.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>185 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>122 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10 MB/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.3 MB/s ±0.6% &#128315;4.07x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>35.4 MB/s ±0.6% &#128315;3.44x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.33 MB/s ±1.2% &#128315;2.31x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>185 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>110 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.86 MB/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.2 MB/s ±1% &#128315;4.1x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>33.4 MB/s ±0.4% &#128315;3.31x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.54 MB/s ±1.2% &#128315;2.22x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>185 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>102 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.62 MB/s</b> ±6.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.3 MB/s ±0.7% &#128315;4.08x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>31.4 MB/s ±1.1% &#128315;3.26x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>2.92 MB/s ±1.4% &#128315;2.26x</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 13.4x slower (54 cells)

### Key Encapsulation

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Key Generation</th>
    <th>Encapsulation</th>
    <th>Decapsulation</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">ML-KEM-512</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>41.2 kops/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>36.4 kops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>26.8 kops/s</b> ±0.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>3.21 kops/s ±2.9% &#128315;12.84x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>3 kops/s ±2% &#128315;12.16x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>2.36 kops/s ±1% &#128315;11.34x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-768</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>27.3 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>23.9 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>18.1 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.91 kops/s ±1.2% &#128315;14.29x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.75 kops/s ±1.9% &#128315;13.66x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.44 kops/s ±1.6% &#128315;12.6x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-1024</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>17.9 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>16.2 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>12.7 kops/s</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.18 kops/s ±1.7% &#128315;15.15x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.1 kops/s ±5.7% &#128315;14.7x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>941 ops/s ±1.5% &#128315;13.45x</small></td>
  </tr>
  <tr>
    <td>X-Wing</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>15.8 kops/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.24 kops/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>5.33 kops/s</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>MLKEM1024-P384</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>3.84 kops/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>963 ops/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>899 ops/s</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-640-AES</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>258 ops/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>242 ops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>241 ops/s</b> ±0.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-640-SHAKE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>319 ops/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>295 ops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>294 ops/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-976-AES</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>114 ops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>107 ops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>107 ops/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-976-SHAKE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>143 ops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>133 ops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>132 ops/s</b> ±0.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-1344-AES</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>61.1 ops/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>57.6 ops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>58 ops/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>FrodoKEM-1344-SHAKE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>79 ops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>73.6 ops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>72.4 ops/s</b> ±1.9% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** pqcrypto 13.3x slower (9 cells)

### Key Agreement

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Key Generation</th>
    <th>Shared Secret</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">X25519</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>39.6 kops/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>14.9 kops/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>2.14 kops/s ±2% &#128315;18.49x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>2.14 kops/s ±2.1% &#128315;6.97x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH P-256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>13.8 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.45 kops/s</b> ±9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>293 ops/s ±1.3% &#128315;47.23x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>297 ops/s ±5.3% &#128315;11.63x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH P-384</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>5.14 kops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.34 kops/s</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 ops/s ±1% &#128315;45.16x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 ops/s ±1.1% &#128315;11.75x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH P-521</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.04 kops/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>526 ops/s</b> ±1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>55.8 ops/s ±0.6% &#128315;36.59x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>54.8 ops/s ±0.6% &#128315;9.58x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH secp256k1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>14.5 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.79 kops/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>275 ops/s ±0.4% &#128315;52.59x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>284 ops/s ±0.2% &#128315;16.86x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH brainpoolP256r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>9.67 kops/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.46 kops/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>270 ops/s ±1.2% &#128315;35.83x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>278 ops/s ±0.3% &#128315;8.86x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH brainpoolP384r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.98 kops/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>747 ops/s</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>110 ops/s ±1.9% &#128315;27.06x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>109 ops/s ±0.7% &#128315;6.83x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH brainpoolP512r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.26 kops/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>319 ops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>54.3 ops/s ±1.6% &#128315;23.18x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>54.5 ops/s ±1.9% &#128315;5.85x</small></td>
  </tr>
  <tr>
    <td>DH ffdhe2048</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.42 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>894 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>DH ffdhe3072</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>549 ops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>353 ops/s</b> ±0.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>DH ffdhe4096</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>265 ops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>175 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 18.86x slower (14 cells)

### HPKE

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Key Generation</th>
    <th>Seal 1 KiB</th>
    <th>Open 1 KiB</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>HPKE X25519 / SHA-256 / ChaCha20Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>33.4 kops/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>8.18 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>8.55 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>HPKE P-256 / SHA-256 / AES-128-GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>13.3 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.57 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.61 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>HPKE P-384 / SHA-384 / AES-256-GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.62 kops/s</b> ±3.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>929 ops/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>939 ops/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>HPKE P-521 / SHA-512 / AES-256-GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.98 kops/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>399 ops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>385 ops/s</b> ±7.5% &#127775;</small></td>
  </tr>
</tbody>
</table>

### Signatures

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Key Generation</th>
    <th>Sign</th>
    <th>Verify</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">ECDSA P-256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>13.6 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.1 kops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.41 kops/s</b> ±0.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>297 ops/s ±0.2% &#128315;45.88x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>292 ops/s ±0.2% &#128315;34.71x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>196 ops/s ±0.3% &#128315;17.35x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA P-384</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.76 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.73 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.19 kops/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>117 ops/s ±0.6% &#128315;40.64x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>109 ops/s ±0.2% &#128315;34.17x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>76.4 ops/s ±0.6% &#128315;15.52x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA P-521</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.04 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.57 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>501 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>57.7 ops/s ±0.4% &#128315;35.39x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>55 ops/s ±0.3% &#128315;28.59x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>37.9 ops/s ±0.2% &#128315;13.2x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA secp256k1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>14.3 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.5 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.69 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>284 ops/s ±0.3% &#128315;50.37x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>280 ops/s ±0.2% &#128315;37.6x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>189 ops/s ±0.2% &#128315;24.85x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA brainpoolP256r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>9.78 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.61 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.39 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>282 ops/s ±0.3% &#128315;34.65x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>282 ops/s ±0.3% &#128315;26.98x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>192 ops/s ±0.3% &#128315;12.48x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA brainpoolP384r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>3.01 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.43 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>736 ops/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>118 ops/s ±0.2% &#128315;25.4x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>112 ops/s ±0.1% &#128315;21.68x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>78.6 ops/s ±0.3% &#128315;9.37x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDSA brainpoolP512r1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.28 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.04 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>311 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>59.8 ops/s ±0.2% &#128315;21.46x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>55.8 ops/s ±0.4% &#128315;18.62x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>39.6 ops/s ±0.2% &#128315;7.86x</small></td>
  </tr>
  <tr>
    <td>Schnorr secp256k1</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>14.3 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.15 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.86 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">Ed25519</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>39.5 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>20.9 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>13.2 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.17 kops/s ±0.3% &#128315;33.89x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>574 ops/s ±0.6% &#128315;36.48x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>548 ops/s ±0.4% &#128315;24.11x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-DSA-44</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>14 kops/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.54 kops/s</b> ±3.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>12.7 kops/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>872 ops/s ±1.8% &#128315;16.03x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>282 ops/s ±1.2% &#128315;16.13x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>820 ops/s ±0.5% &#128315;15.48x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-DSA-65</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>8.07 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.28 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.74 kops/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>494 ops/s ±0.3% &#128315;16.34x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>123 ops/s ±0.6% &#128315;18.56x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>486 ops/s ±0.3% &#128315;15.92x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-DSA-87</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.84 kops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.95 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.68 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>292 ops/s ±0.4% &#128315;16.61x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>99.7 ops/s ±0.3% &#128315;19.58x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>287 ops/s ±0.2% &#128315;16.31x</small></td>
  </tr>
  <tr>
    <td rowspan="2">HashML-DSA-44-with-SHA-256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>14.1 kops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.31 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>12.7 kops/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>884 ops/s ±0.3% &#128315;16x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>135 ops/s ±0.5% &#128315;17.14x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>820 ops/s ±0.2% &#128315;15.43x</small></td>
  </tr>
  <tr>
    <td rowspan="2">HashML-DSA-65-with-SHA-384</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>8.14 kops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.85 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.75 kops/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>496 ops/s ±0.4% &#128315;16.42x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>161 ops/s ±0.3% &#128315;17.7x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>487 ops/s ±0.2% &#128315;15.89x</small></td>
  </tr>
  <tr>
    <td rowspan="2">HashML-DSA-87-with-SHA-512</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.91 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.99 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.68 kops/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>293 ops/s ±0.4% &#128315;16.75x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>174 ops/s ±0.3% &#128315;17.21x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>286 ops/s ±0.3% &#128315;16.36x</small></td>
  </tr>
  <tr>
    <td rowspan="2">SLH-DSA-SHA2-128s</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>10.6 ops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.38 ops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.44 kops/s</b> ±0.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>1.76 ops/s ±1.8% &#128315;6.02x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>0.232 ops/s ±1.7% &#128315;5.94x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>247 ops/s ±2% &#128315;5.81x</small></td>
  </tr>
  <tr>
    <td rowspan="2">SLH-DSA-SHA2-128f</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>675 ops/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.8 ops/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>456 ops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>114 ops/s ±1.6% &#128315;5.89x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>4.82 ops/s ±1.4% &#128315;5.97x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>77.8 ops/s ±1.8% &#128315;5.86x</small></td>
  </tr>
  <tr>
    <td rowspan="2">SLH-DSA-SHAKE-128s</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>7.11 ops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>0.937 ops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>965 ops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>0.381 ops/s ±1.1% &#128315;18.65x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>0.0506 ops/s ±0.8% &#128315;18.53x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>53 ops/s ±0.5% &#128315;18.23x</small></td>
  </tr>
  <tr>
    <td rowspan="2">SLH-DSA-SHAKE-128f</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>457 ops/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>19.6 ops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>329 ops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>24.8 ops/s ±1.6% &#128315;18.38x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.05 ops/s ±1.9% &#128315;18.63x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>17.9 ops/s ±1.5% &#128315;18.38x</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 23.65x slower (21 cells) · pqcrypto 13.81x slower (30 cells)

### LMS Verification

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>W = 1</th>
    <th>W = 2</th>
    <th>W = 4</th>
    <th>W = 8</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>LMS SHA-256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>11.8 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>13 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.96 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>973 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>LMS SHA-256/192</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>15.8 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>15.7 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>8.51 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.11 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>LMS SHAKE256/256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>8.3 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.43 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.7 kops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>416 ops/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>LMS SHAKE256/192</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>11.7 kops/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.1 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.49 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>559 ops/s</b> ±0.3% &#127775;</small></td>
  </tr>
</tbody>
</table>

### XMSS Verification

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>XMSS, h = 10</th>
    <th>XMSS, h = 20</th>
    <th>XMSS^MT, 20/2</th>
    <th>XMSS^MT, 60/12</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>XMSS SHA-256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.73 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.37 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>845 ops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>132 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>XMSS SHA-256/192</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.9 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.67 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>949 ops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>150 ops/s</b> ±0.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>XMSS SHAKE256/256</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.23 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.11 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>589 ops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>95.6 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>XMSS SHAKE256/192</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.36 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.45 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>736 ops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 ops/s</b> ±0.4% &#127775;</small></td>
  </tr>
</tbody>
</table>

### ECVRF

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Prove</th>
    <th>Verify</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>ECVRF-P256-SHA256-TAI</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.42 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.12 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>ECVRF-P256-SHA256-SSWU</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.39 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.01 kops/s</b> ±0.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>ECVRF-EDWARDS25519-SHA512-TAI</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>5.08 kops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.54 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>ECVRF-EDWARDS25519-SHA512-ELL2</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>5.04 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.42 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
</tbody>
</table>

### RSA

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Sign</th>
    <th>Verify</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">RSA-2048 / PSS</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>448 ops/s ±0.2%</small></td>
    <td><code>████████████████</code> <br> <small><b>15.8 kops/s</b> ±0.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>684 ops/s</b> ±0.6% &#128314;1.53x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>10.4 kops/s ±0.4% &#128315;1.52x</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-2048 / PKCS1-v1_5</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>449 ops/s ±0.2%</small></td>
    <td><code>████████████████</code> <br> <small><b>17 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>699 ops/s</b> ±0.4% &#128314;1.55x</small></td>
    <td><code>█████████████░░░</code> <br> <small>13.6 kops/s ±1% &#128315;1.25x</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-3072 / PSS</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>147 ops/s ±0.2%</small></td>
    <td><code>████████████████</code> <br> <small><b>7.52 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>236 ops/s</b> ±0.2% &#128314;1.6x</small></td>
    <td><code>████████████░░░░</code> <br> <small>5.79 kops/s ±0.3% &#128315;1.3x</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-3072 / PKCS1-v1_5</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>148 ops/s ±0.3%</small></td>
    <td><code>████████████████</code> <br> <small><b>7.91 kops/s</b> ±0.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>238 ops/s</b> ±0.1% &#128314;1.61x</small></td>
    <td><code>██████████████░░</code> <br> <small>7.07 kops/s ±1% &#128315;1.12x</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-4096 / PSS</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>64 ops/s ±0.5%</small></td>
    <td><code>████████████████</code> <br> <small><b>4.31 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>106 ops/s</b> ±0.2% &#128314;1.66x</small></td>
    <td><code>██████████████░░</code> <br> <small>3.7 kops/s ±0.6% &#128315;1.16x</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-4096 / PKCS1-v1_5</td>
    <td>cipherlib</td>
    <td><code>██████████░░░░░░</code> <br> <small>63.5 ops/s ±0.2%</small></td>
    <td><code>████████████████</code> <br> <small><b>4.49 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████████</code> <br> <small><b>107 ops/s</b> ±0.1% &#128314;1.68x</small></td>
    <td><code>████████████████</code> <br> <small>4.41 kops/s ±0.9% &#128315;1.02x</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 1.15x faster (12 cells)

### RSA Encryption

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>Encrypt</th>
    <th>Decrypt</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">RSA-2048 / OAEP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>15.7 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>446 ops/s ±0.2%</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███████████░░░░░</code> <br> <small>10.5 kops/s ±0.3% &#128315;1.49x</small></td>
    <td><code>████████████████</code> <br> <small><b>688 ops/s</b> ±0.1% &#128314;1.54x</small></td>
  </tr>
  <tr>
    <td>RSA-2048 / KEM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>15 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>449 ops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-3072 / OAEP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>7.48 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>148 ops/s ±0.3%</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████████████░░░░</code> <br> <small>5.6 kops/s ±0.4% &#128315;1.34x</small></td>
    <td><code>████████████████</code> <br> <small><b>236 ops/s</b> ±0.2% &#128314;1.6x</small></td>
  </tr>
  <tr>
    <td>RSA-3072 / KEM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>7.28 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>148 ops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">RSA-4096 / OAEP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.29 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>63.8 ops/s ±0.6%</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████████████░░░</code> <br> <small>3.59 kops/s ±0.4% &#128315;1.19x</small></td>
    <td><code>████████████████</code> <br> <small><b>105 ops/s</b> ±0.6% &#128314;1.65x</small></td>
  </tr>
  <tr>
    <td>RSA-4096 / KEM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.22 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>63.7 ops/s</b> ±0.5% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 1.09x faster (6 cells)

> Measured on 16 logical processors; windows "Windows 10 Pro for Workstations" 10.0 (Build 19045); Dart 3.14.4 (stable) (Tue Dec 15 00:00:34 2026 -0800) on "windows_x64", AOT; peak memory 64.2 MiB
