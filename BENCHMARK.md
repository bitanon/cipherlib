## 🚀 Benchmarks

### Libraries

- **Cipherlib** : https://pub.dev/packages/cipherlib
- **PointyCastle** : https://pub.dev/packages/pointycastle
- **Cryptography** : https://pub.dev/packages/cryptography
- **PQCrypto** : https://pub.dev/packages/pqcrypto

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
    <td><code>████████████████</code> <br> <small><b>2.23 GB/s</b> ±5.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.19 GB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>591 MB/s</b> ±3.1% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>321 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>328 MB/s</b> ±2.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>82.7 MB/s</b> ±2.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>88.6 MB/s ±2.5% &#128315;3.62x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>77.9 MB/s ±4.4% &#128315;4.21x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>15.5 MB/s ±0.8% &#128315;5.33x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>42.9 MB/s ±1% &#128315;7.49x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>40.7 MB/s ±2.7% &#128315;8.06x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>12.8 MB/s ±3.8% &#128315;6.44x</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>236 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>213 MB/s</b> ±2.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>37 MB/s</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>37.8 MB/s ±0.4% &#128315;6.24x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>32.1 MB/s ±4.1% &#128315;6.63x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>7.45 MB/s ±3.3% &#128315;4.97x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>30.1 MB/s ±1.3% &#128315;7.83x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>27.7 MB/s ±2.7% &#128315;7.67x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>6.34 MB/s ±2.5% &#128315;5.84x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>317 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>311 MB/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>56.4 MB/s</b> ±2.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>88.4 MB/s ±0.6% &#128315;3.59x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>75.7 MB/s ±2.2% &#128315;4.11x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>12.6 MB/s ±2.2% &#128315;4.49x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>232 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>207 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>31.1 MB/s</b> ±3.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>37.8 MB/s ±0.5% &#128315;6.12x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>31.6 MB/s ±3.7% &#128315;6.54x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>6.07 MB/s ±2.6% &#128315;5.12x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Salsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>313 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>321 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>108 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>33.6 MB/s ±1.3% &#128315;9.32x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>33.4 MB/s ±1.9% &#128315;9.62x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>11.9 MB/s ±2.8% &#128315;9.1x</small></td>
  </tr>
  <tr>
    <td>XSalsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>310 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>304 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>66.7 MB/s</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>XSalsa20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>219 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>200 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>43.2 MB/s</b> ±3.7% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** cryptography 4.97x slower (12 cells) · PointyCastle 7.83x slower (9 cells)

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
    <td><code>████████████████</code> <br> <small><b>105 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>93.6 MB/s</b> ±3.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>24 MB/s</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.5 MB/s ±0.3% &#128315;5.65x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>29.2 MB/s ±2.9% &#128315;3.21x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>7.57 MB/s ±2.8% &#128315;3.17x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.48 MB/s ±0.7% &#128315;70.99x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.44 MB/s ±0.8% &#128315;64.98x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.1 MB/s ±2.5% &#128315;21.74x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>93.7 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>83.5 MB/s</b> ±3.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>22.3 MB/s</b> ±3.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.3 MB/s ±0.3% &#128315;5.13x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>28.1 MB/s ±2.7% &#128315;2.97x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>7.18 MB/s ±2.9% &#128315;3.1x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.46 MB/s ±0.7% &#128315;64.02x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.42 MB/s ±0.9% &#128315;58.91x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.06 MB/s ±3.2% &#128315;21.03x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>87.1 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>77.5 MB/s</b> ±3.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>21.1 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>18.1 MB/s ±0.5% &#128315;4.81x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>27 MB/s ±2.7% &#128315;2.87x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>6.78 MB/s ±1.7% &#128315;3.12x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.44 MB/s ±1.3% &#128315;60.52x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.4 MB/s ±1.6% &#128315;55.18x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.04 MB/s ±2.3% &#128315;20.3x</small></td>
  </tr>
  <tr>
    <td>AES-128 / GCM-SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>102 MB/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>85.7 MB/s</b> ±3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>15.3 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / GCM-SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>84.2 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>68.4 MB/s</b> ±3.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.8 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>175 MB/s</b> ±18.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>172 MB/s</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>39 MB/s</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████████████░░</code> <br> <small>150 MB/s ±5.6% &#128315;1.17x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>113 MB/s ±1.8% &#128315;1.52x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>12.5 MB/s ±1.5% &#128315;3.13x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>22.2 MB/s ±1.1% &#128315;7.88x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.7 MB/s ±1.7% &#128315;8.76x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>4.1 MB/s ±2.1% &#128315;9.52x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>152 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>34.4 MB/s</b> ±2.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████████████░░</code> <br> <small>130 MB/s ±1.2% &#128315;1.16x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>99.7 MB/s ±2.3% &#128315;1.42x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>11.1 MB/s ±2.1% &#128315;3.09x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.4 MB/s ±1.3% &#128315;7.81x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.3 MB/s ±2% &#128315;8.2x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.72 MB/s ±2.5% &#128315;9.25x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>135 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 MB/s</b> ±3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>30.7 MB/s</b> ±3.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████████████░░</code> <br> <small>115 MB/s ±1.3% &#128315;1.17x</small></td>
    <td><code>███████████░░░░░</code> <br> <small>88.7 MB/s ±3.5% &#128315;1.42x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>10.3 MB/s ±4.2% &#128315;2.98x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.2 MB/s ±1.5% &#128315;7.84x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.4 MB/s ±4.8% &#128315;8.18x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.4 MB/s ±2.5% &#128315;9.04x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>104 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>94.5 MB/s</b> ±3.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.8 MB/s ±1.1% &#128315;9.57x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.7 MB/s ±3.1% &#128315;9.75x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>2.05 MB/s ±2.3% &#128315;13.73x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>83 MB/s</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>76.3 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>24.7 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.5 MB/s ±1% &#128315;8.74x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.52 MB/s ±1.8% &#128315;8.96x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.88 MB/s ±1.9% &#128315;13.18x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>73.6 MB/s</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>67.8 MB/s</b> ±3.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>22.7 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.46 MB/s ±1.1% &#128315;8.71x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.62 MB/s ±2.1% &#128315;8.9x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.67 MB/s ±1.9% &#128315;13.54x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>98.1 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>95.5 MB/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>60.3 MB/s</b> ±1.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 kB/s ±6.6% &#128315;859.26x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.6 MB/s ±2.2% &#128315;9.01x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.88 MB/s ±2.9% &#128315;12.36x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>79.2 MB/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>77.9 MB/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>51.5 MB/s</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>113 kB/s ±6.2% &#128315;703.92x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.28 MB/s ±2.4% &#128315;8.4x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.46 MB/s ±3.3% &#128315;11.55x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>72.5 MB/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>72.1 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>47.6 MB/s</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>104 kB/s ±0.9% &#128315;697.3x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.45 MB/s ±0.2% &#128315;8.54x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.08 MB/s ±5% &#128315;11.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>90.7 MB/s</b> ±19.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>95.1 MB/s</b> ±4.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>59.7 MB/s</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>11.3 MB/s ±5.9% &#128315;8.01x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.9 MB/s ±4.6% &#128315;8.76x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.82 MB/s ±4.9% &#128315;12.37x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>78 MB/s</b> ±3.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>76.9 MB/s</b> ±5.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>50.2 MB/s</b> ±7.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.68 MB/s ±5.7% &#128315;8.06x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>9.51 MB/s ±3.1% &#128315;8.08x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.43 MB/s ±6.9% &#128315;11.33x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>69.8 MB/s</b> ±3.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>69.6 MB/s</b> ±3.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>46.5 MB/s</b> ±4.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.75 MB/s ±4% &#128315;7.98x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.53 MB/s ±3% &#128315;8.17x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>4.12 MB/s ±4.7% &#128315;11.29x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>183 MB/s</b> ±9.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>190 MB/s</b> ±4.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>72.8 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>60.8 MB/s ±5.7% &#128315;3.01x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>52.3 MB/s ±5.1% &#128315;3.62x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.36 MB/s ±2.5% &#128315;8.7x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>20.7 MB/s ±4.3% &#128315;8.82x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.8 MB/s ±5.2% &#128315;9.58x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.42 MB/s ±3.2% &#128315;9.81x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>155 MB/s</b> ±4.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>151 MB/s</b> ±3.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>64.4 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>58.4 MB/s ±4.4% &#128315;2.65x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>50 MB/s ±3.9% &#128315;3.03x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>8.1 MB/s ±2% &#128315;7.95x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>18.4 MB/s ±4.9% &#128315;8.43x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.6 MB/s ±3.5% &#128315;8.59x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>6.93 MB/s ±3% &#128315;9.29x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>138 MB/s</b> ±3.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>60.6 MB/s</b> ±2.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>56.1 MB/s ±1.7% &#128315;2.53x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>47.8 MB/s ±3.7% &#128315;2.88x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>7.77 MB/s ±2.4% &#128315;7.8x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.7 MB/s ±2% &#128315;8.49x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.9 MB/s ±4.2% &#128315;8.66x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>6.36 MB/s ±3.9% &#128315;9.52x</small></td>
  </tr>
  <tr>
    <td>AES-128 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>184 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>170 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>39.1 MB/s</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>135 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>30.5 MB/s</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>182 MB/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>175 MB/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>40.6 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>24.3 MB/s ±1.3% &#128315;7.5x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>21.4 MB/s ±1.9% &#128315;8.19x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>4.28 MB/s ±2.1% &#128315;9.48x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>151 MB/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>144 MB/s</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>35.2 MB/s</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>21 MB/s ±1.6% &#128315;7.22x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>18.6 MB/s ±2.5% &#128315;7.74x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.87 MB/s ±2.7% &#128315;9.1x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>135 MB/s</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>128 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>32 MB/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>18.4 MB/s ±2.4% &#128315;7.35x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.4 MB/s ±2.3% &#128315;7.78x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.53 MB/s ±2.1% &#128315;9.06x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>179 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>172 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>42 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>19.9 MB/s ±1.3% &#128315;9.03x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.8 MB/s ±2% &#128315;9.68x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.95 MB/s ±2.7% &#128315;10.63x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>37 MB/s</b> ±3.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>17.7 MB/s ±1% &#128315;8.5x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.9 MB/s ±2% &#128315;8.96x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.59 MB/s ±2.9% &#128315;10.32x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>134 MB/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 MB/s</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>32.6 MB/s</b> ±3.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>15.8 MB/s ±0.8% &#128315;8.48x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>14.3 MB/s ±2.2% &#128315;8.8x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.29 MB/s ±3.3% &#128315;9.89x</small></td>
  </tr>
  <tr>
    <td>AES-128 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>180 MB/s</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>173 MB/s</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>43.2 MB/s</b> ±3.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-192 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>143 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>37.7 MB/s</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>134 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 MB/s</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>33.8 MB/s</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CMAC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>209 MB/s</b> ±7.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>202 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>78.8 MB/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>22.6 MB/s ±1.9% &#128315;9.23x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>21.8 MB/s ±0.3% &#128315;9.26x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>6.88 MB/s ±0.7% &#128315;11.46x</small></td>
  </tr>
  <tr>
    <td>AES-256 / CMAC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>149 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>142 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>60.7 MB/s</b> ±0.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>101 MB/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>91.7 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>20.2 MB/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / SIV</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>71.1 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>65.9 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>16.6 MB/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / EAX</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>102 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>92.9 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>20 MB/s</b> ±0.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>10.9 MB/s ±0.7% &#128315;9.42x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>7.7 MB/s ±0.2% &#128315;12.07x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>717 kB/s ±0.8% &#128315;27.83x</small></td>
  </tr>
  <tr>
    <td>AES-256 / EAX</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>73.3 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>66.6 MB/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>15.7 MB/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / OCB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>179 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>158 MB/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.1 MB/s</b> ±0.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / OCB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>137 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>119 MB/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>21.6 MB/s</b> ±0.8% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** cryptography 2.97x slower (27 cells) · PointyCastle 13.26x slower (78 cells)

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
    <td><code>████████████████</code> <br> <small><b>484 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>445 kops/s</b> ±1.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / KWP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>481 kops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>449 kops/s</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / KW</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>355 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>327 kops/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / KWP</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>353 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>321 kops/s</b> ±0.9% &#127775;</small></td>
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
    <td><code>████████████████</code> <br> <small><b>939 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>940 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / FF1 / 16 digits</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>909 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>916 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / FF1 / 256 bytes</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>5.72 kops/s</b> ±0.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>5.7 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / FF1 / 6 digits</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>715 kops/s</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>719 kops/s</b> ±0.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / FF1 / 16 digits</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>696 kops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>700 kops/s</b> ±0.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / FF1 / 256 bytes</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>5.54 kops/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>5.52 kops/s</b> ±0.7% &#127775;</small></td>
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
    <td><code>████████████████</code> <br> <small><b>149 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.2 MB/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>57 kB/s ±11.4% &#128315;2609.07x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.3 MB/s ±2.9% &#128315;3.39x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>314 kB/s ±2.6% &#128315;3.42x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.06 MB/s</b> ±3.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>58.1 kB/s ±12.2% &#128315;2581.03x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.32 MB/s ±2.7% &#128315;3.38x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>312 kB/s ±2.6% &#128315;3.4x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>148 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.2 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>57.3 kB/s ±12.5% &#128315;2586.35x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.32 MB/s ±2.8% &#128315;3.39x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>314 kB/s ±2% &#128315;3.41x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>145 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.8 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.06 MB/s</b> ±3.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>113 kB/s ±11.3% &#128315;1287.47x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.08 MB/s ±2.7% &#128315;3.44x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>311 kB/s ±3.1% &#128315;3.4x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>145 MB/s</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.06 MB/s</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>110 kB/s ±9.6% &#128315;1317.85x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.09 MB/s ±2.7% &#128315;3.47x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>309 kB/s ±2.6% &#128315;3.43x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>146 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 kB/s ±11.4% &#128315;1284.87x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.12 MB/s ±2.2% &#128315;3.46x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>313 kB/s ±2.1% &#128315;3.43x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>149 MB/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.2 MB/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>42.3 MB/s ±1.3% &#128315;3.52x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.24 MB/s ±2% &#128315;3.42x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>313 kB/s ±2.2% &#128315;3.42x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>150 MB/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.1 MB/s</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>42.3 MB/s ±1.2% &#128315;3.54x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.25 MB/s ±2.5% &#128315;3.4x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>313 kB/s ±2.7% &#128315;3.41x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>149 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>28.2 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.07 MB/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>42.3 MB/s ±1.5% &#128315;3.52x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>8.23 MB/s ±1.9% &#128315;3.43x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>313 kB/s ±2.5% &#128315;3.42x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>200 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>129 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.3 MB/s</b> ±4.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>56.6 kB/s ±12.3% &#128315;3539.41x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>39.6 MB/s ±2.4% &#128315;3.25x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.48 MB/s ±0.9% &#128315;2.29x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>201 MB/s</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>116 MB/s</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.9 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>56.5 kB/s ±12.9% &#128315;3560.38x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>36.9 MB/s ±3% &#128315;3.13x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.67 MB/s ±1.7% &#128315;2.15x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>201 MB/s</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>108 MB/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.84 MB/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>56.6 kB/s ±12.1% &#128315;3551.68x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>34.7 MB/s ±2% &#128315;3.11x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.07 MB/s ±1% &#128315;2.23x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>193 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 MB/s</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.1 MB/s</b> ±0.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>112 kB/s ±9.5% &#128315;1719.81x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>36.6 MB/s ±1.8% &#128315;3.41x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.38 MB/s ±1.6% &#128315;2.31x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>194 MB/s</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>112 MB/s</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.81 MB/s</b> ±2.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 kB/s ±10% &#128315;1707.13x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>34.5 MB/s ±1.7% &#128315;3.25x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.59 MB/s ±1.3% &#128315;2.18x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>193 MB/s</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>105 MB/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.73 MB/s</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 kB/s ±10.6% &#128315;1690.64x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>32.6 MB/s ±1.8% &#128315;3.22x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.01 MB/s ±1.7% &#128315;2.24x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>186 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>121 MB/s</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>9.91 MB/s</b> ±3.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.3 MB/s ±1% &#128315;4.12x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>35.6 MB/s ±2.3% &#128315;3.41x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>4.35 MB/s ±1.5% &#128315;2.28x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>187 MB/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>110 MB/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>7.72 MB/s</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.4 MB/s ±0.9% &#128315;4.11x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>33.6 MB/s ±2.8% &#128315;3.27x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>3.56 MB/s ±1.9% &#128315;2.17x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>185 MB/s</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>102 MB/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.63 MB/s</b> ±3.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>45.2 MB/s ±0.9% &#128315;4.09x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>31.7 MB/s ±3.3% &#128315;3.23x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>2.99 MB/s ±2.1% &#128315;2.22x</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** PointyCastle 13.34x slower (54 cells)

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
    <td><code>████████████████</code> <br> <small><b>32.1 kops/s</b> ±3.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.1 kops/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>20.2 kops/s</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.26 kops/s ±1.4% &#128315;9.87x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.01 kops/s ±1.8% &#128315;9.02x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>2.39 kops/s ±2% &#128315;8.44x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-768</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>20.2 kops/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>17.4 kops/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>13.3 kops/s</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.93 kops/s ±0.8% &#128315;10.47x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.76 kops/s ±0.8% &#128315;9.88x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.44 kops/s ±1.5% &#128315;9.25x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-1024</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>13.1 kops/s</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>11.7 kops/s</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>9.19 kops/s</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>1.2 kops/s ±0.8% &#128315;10.93x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.12 kops/s ±0.7% &#128315;10.39x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>952 ops/s ±1% &#128315;9.65x</small></td>
  </tr>
  <tr>
    <td>X-Wing</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>13.4 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>6.73 kops/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.67 kops/s</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>MLKEM1024-P384</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>3.67 kops/s</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>958 ops/s</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>875 ops/s</b> ±0.7% &#127775;</small></td>
  </tr>
</tbody>
</table>

> **Geomean vs baseline:** pqcrypto 9.74x slower (9 cells)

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
    <td><code>████████████████</code> <br> <small><b>40.7 kops/s</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>15.2 kops/s</b> ±0.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>2.15 kops/s ±2.2% &#128315;18.89x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>2.17 kops/s ±0.2% &#128315;7.01x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ECDH P-384</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.47 kops/s</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.24 kops/s</b> ±0.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>116 ops/s ±0.5% &#128315;38.45x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>114 ops/s ±0.5% &#128315;10.87x</small></td>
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
    <td rowspan="2">ECDSA P-384</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>4.51 kops/s</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>3.76 kops/s</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.03 kops/s</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>117 ops/s ±0.3% &#128315;38.47x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>109 ops/s ±0.4% &#128315;34.61x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>74.7 ops/s ±1.3% &#128315;13.73x</small></td>
  </tr>
</tbody>
</table>

> Measured on 16 logical processors; windows "Windows 10 Pro for Workstations" 10.0 (Build 19045); Dart 3.14.3 (stable) (Tue Dec 8 00:01:08 2026 -0800) on "windows_x64", AOT; peak memory 63.2 MiB
