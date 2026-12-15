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
    <th>1MB message</th>
    <th>1KB message</th>
    <th>32B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td>XOR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>17.55 Gbps</b> ±5.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>24.19 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>5.34 Gbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="2">Salsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.38 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.43 Gbps</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>756 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>255 Mbps ±1.2% &#128315;9.33x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>256 Mbps ±2.3% &#128315;9.51x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>93.73 Mbps ±2.7% &#128315;8.06x</small></td>
  </tr>
  <tr>
    <td>Salsa20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.69 Gbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.54 Gbps</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>296 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>XSalsa20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.43 Gbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.32 Gbps</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>483 Mbps</b> ±3.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>XSalsa20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.66 Gbps</b> ±4.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.49 Gbps</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>243 Mbps</b> ±2.3% &#127775;</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.46 Gbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.41 Gbps</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>588 Mbps</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>716 Mbps ±0.6% &#128315;3.43x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>629 Mbps ±2.4% &#128315;3.83x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>123 Mbps ±1.9% &#128315;4.77x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>344 Mbps ±0.6% &#128315;7.15x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>326 Mbps ±2.4% &#128315;7.37x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>105 Mbps ±2% &#128315;5.59x</small></td>
  </tr>
  <tr>
    <td rowspan="3">ChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.78 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.59 Gbps</b> ±3.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>263 Mbps</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>304 Mbps ±1.2% &#128315;5.86x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>260 Mbps ±4% &#128315;6.12x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>60.82 Mbps ±3.1% &#128315;4.32x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>239 Mbps ±1.4% &#128315;7.46x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>221 Mbps ±2.2% &#128315;7.21x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>50.5 Mbps ±2.5% &#128315;5.21x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>2.42 Gbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>2.3 Gbps</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>432 Mbps</b> ±3.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>712 Mbps ±0.8% &#128315;3.39x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>605 Mbps ±2.3% &#128315;3.8x</small></td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>99.89 Mbps ±3.2% &#128315;4.33x</small></td>
  </tr>
  <tr>
    <td rowspan="2">XChaCha20 / Poly1305</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.77 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.56 Gbps</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>229 Mbps</b> ±3.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>304 Mbps ±0.8% &#128315;5.81x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>256 Mbps ±3% &#128315;6.09x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>49.58 Mbps ±2.7% &#128315;4.61x</small></td>
  </tr>
</tbody>
</table>

### AES

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>1MB message</th>
    <th>1KB message</th>
    <th>32B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="3">AES-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.34 Gbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.25 Gbps</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>281 Mbps</b> ±2.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████████████░</code> <br> <small>1.24 Gbps ±1.1% &#128315;1.08x</small></td>
    <td><code>████████████░░░░</code> <br> <small>934 Mbps ±2.3% &#128315;1.34x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>102 Mbps ±1.8% &#128315;2.77x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>173 Mbps ±6% &#128315;7.73x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>157 Mbps ±2.5% &#128315;7.97x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>32.43 Mbps ±2.9% &#128315;8.67x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.11 Gbps</b> ±2.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.03 Gbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>249 Mbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████████████████</code> <br> <small>1.08 Gbps ±1% &#128315;1.02x</small></td>
    <td><code>█████████████░░░</code> <br> <small>823 Mbps ±3% &#128315;1.25x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>92.36 Mbps ±2.1% &#128315;2.7x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>154 Mbps ±1.5% &#128315;7.18x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>138 Mbps ±2.5% &#128315;7.44x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>29.34 Mbps ±2.7% &#128315;8.5x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>992 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>914 Mbps</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>221 Mbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████████████░</code> <br> <small>951 Mbps ±1.8% &#128315;1.04x</small></td>
    <td><code>█████████████░░░</code> <br> <small>734 Mbps ±2.6% &#128315;1.25x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>86.17 Mbps ±2.8% &#128315;2.57x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>137 Mbps ±1.6% &#128315;7.24x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>123 Mbps ±2.4% &#128315;7.44x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>26.98 Mbps ±2.7% &#128315;8.19x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>426 Mbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>403 Mbps</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>160 Mbps</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>85.19 Mbps ±1.4% &#128315;5x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>76.66 Mbps ±2.5% &#128315;5.25x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>16.35 Mbps ±1.8% &#128315;9.77x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>370 Mbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>351 Mbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>144 Mbps</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>74.66 Mbps ±1.4% &#128315;4.95x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>66.99 Mbps ±2.6% &#128315;5.23x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>14.82 Mbps ±2.4% &#128315;9.7x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>345 Mbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>328 Mbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>131 Mbps</b> ±3.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>66.42 Mbps ±1.2% &#128315;5.19x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>59.96 Mbps ±2.8% &#128315;5.48x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>13.34 Mbps ±2.2% &#128315;9.82x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>595 Mbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>584 Mbps</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>375 Mbps</b> ±4.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>928 Kbps ±11.6% &#128315;640.97x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>83.64 Mbps ±3.5% &#128315;6.98x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>38.6 Mbps ±4% &#128315;9.72x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>498 Mbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>492 Mbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>342 Mbps</b> ±3.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>910 Kbps ±8.1% &#128315;547.4x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>73.76 Mbps ±2.9% &#128315;6.67x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>35.54 Mbps ±3.3% &#128315;9.62x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / CFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>451 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>449 Mbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>302 Mbps</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>918 Kbps ±6.9% &#128315;491.49x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>65.81 Mbps ±2.9% &#128315;6.82x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>33.08 Mbps ±2.7% &#128315;9.13x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.41 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.38 Gbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>528 Mbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>531 Mbps ±0.4% &#128315;2.66x</small></td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>438 Mbps ±2.3% &#128315;3.15x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>67.48 Mbps ±2.1% &#128315;7.82x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>166 Mbps ±1.8% &#128315;8.5x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>159 Mbps ±2% &#128315;8.69x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>60.32 Mbps ±2.5% &#128315;8.75x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.15 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.09 Gbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>480 Mbps</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████░░░░░░░░░</code> <br> <small>502 Mbps ±0.2% &#128315;2.29x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>415 Mbps ±1.9% &#128315;2.62x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>65.54 Mbps ±1.7% &#128315;7.33x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>146 Mbps ±1.5% &#128315;7.86x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>139 Mbps ±2% &#128315;7.81x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>55.29 Mbps ±2.4% &#128315;8.69x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.03 Gbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>982 Mbps</b> ±3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>418 Mbps</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>███████░░░░░░░░░</code> <br> <small>475 Mbps ±0.2% &#128315;2.17x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>395 Mbps ±2.1% &#128315;2.48x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>63.05 Mbps ±2.4% &#128315;6.63x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>131 Mbps ±1.7% &#128315;7.88x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>125 Mbps ±2% &#128315;7.85x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>51.38 Mbps ±2.2% &#128315;8.14x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.35 Gbps</b> ±1.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.27 Gbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>302 Mbps</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>192 Mbps ±0.7% &#128315;7.04x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>171 Mbps ±2.2% &#128315;7.45x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>34.27 Mbps ±2.2% &#128315;8.82x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.12 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.04 Gbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>266 Mbps</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>166 Mbps ±1.6% &#128315;6.77x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>148 Mbps ±2.3% &#128315;7.03x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>30.79 Mbps ±2.5% &#128315;8.64x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.01 Gbps</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>923 Mbps</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>240 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>146 Mbps ±1.5% &#128315;6.87x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>131 Mbps ±2.2% &#128315;7.07x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>28.11 Mbps ±2.4% &#128315;8.53x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-128 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>682 Mbps</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>596 Mbps</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>143 Mbps</b> ±3% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>150 Mbps ±0.2% &#128315;4.56x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>240 Mbps ±2% &#128315;2.48x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>61.87 Mbps ±2.7% &#128315;2.31x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.63 Mbps ±0.9% &#128315;58.63x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.32 Mbps ±0.4% &#128315;52.66x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>8.26 Mbps ±2.3% &#128315;17.3x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-192 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>617 Mbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>527 Mbps</b> ±2.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>133 Mbps</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>147 Mbps ±0.3% &#128315;4.21x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>230 Mbps ±1.5% &#128315;2.29x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>58.7 Mbps ±3.1% &#128315;2.27x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.54 Mbps ±0.3% &#128315;53.45x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.17 Mbps ±0.4% &#128315;47.22x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>8.01 Mbps ±2.6% &#128315;16.67x</small></td>
  </tr>
  <tr>
    <td rowspan="3">AES-256 / GCM</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>577 Mbps</b> ±0.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>503 Mbps</b> ±3.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 Mbps</b> ±2.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>cryptography</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>146 Mbps ±0.2% &#128315;3.94x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>223 Mbps ±2.8% &#128315;2.26x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>55.74 Mbps ±2.4% &#128315;2.24x</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.41 Mbps ±0.4% &#128315;50.57x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>11.08 Mbps ±0.8% &#128315;45.43x</small></td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>7.85 Mbps ±2% &#128315;15.93x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.32 Gbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.25 Gbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>312 Mbps</b> ±2.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>159 Mbps ±1.1% &#128315;8.28x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>143 Mbps ±1.9% &#128315;8.76x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>31.46 Mbps ±2.7% &#128315;9.93x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.09 Gbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1 Gbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>268 Mbps</b> ±3.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>141 Mbps ±1.1% &#128315;7.75x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>127 Mbps ±2.2% &#128315;7.93x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>28.26 Mbps ±3% &#128315;9.49x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / IGE</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>977 Mbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>909 Mbps</b> ±2.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>242 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>126 Mbps ±1.7% &#128315;7.74x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>114 Mbps ±2.1% &#128315;8x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>26.25 Mbps ±2.7% &#128315;9.23x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-128 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>611 Mbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>600 Mbps</b> ±1.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>403 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>91.76 Mbps ±1.4% &#128315;6.66x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>88.56 Mbps ±2.4% &#128315;6.78x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>39.43 Mbps ±2.4% &#128315;10.23x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-192 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>504 Mbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>494 Mbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>331 Mbps</b> ±2.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>79.52 Mbps ±2.3% &#128315;6.33x</small></td>
    <td><code>███░░░░░░░░░░░░░</code> <br> <small>77.37 Mbps ±2% &#128315;6.38x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>36.17 Mbps ±2.3% &#128315;9.14x</small></td>
  </tr>
  <tr>
    <td rowspan="2">AES-256 / OFB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>456 Mbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>452 Mbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>295 Mbps</b> ±3.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>70.55 Mbps ±1.7% &#128315;6.46x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>68.52 Mbps ±1.8% &#128315;6.6x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>33.5 Mbps ±2.4% &#128315;8.79x</small></td>
  </tr>
  <tr>
    <td>AES-128 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.33 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.28 Gbps</b> ±1.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>330 Mbps</b> ±2.8% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-192 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.1 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.03 Gbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>287 Mbps</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / PCBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>987 Mbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>918 Mbps</b> ±2.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>251 Mbps</b> ±2.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-128 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.35 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1.23 Gbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>286 Mbps</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-192 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.11 Gbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>1000 Mbps</b> ±2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>258 Mbps</b> ±2.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>AES-256 / XTS</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>993 Mbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>897 Mbps</b> ±2.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>222 Mbps</b> ±2.6% &#127775;</small></td>
  </tr>
</tbody>
</table>

### Blowfish & Twofish

<table>
<thead>
  <tr>
    <th>Algorithm</th>
    <th>Library</th>
    <th>1MB message</th>
    <th>1KB message</th>
    <th>32B message</th>
  </tr>
</thead>
<tbody>
  <tr>
    <td rowspan="2">Twofish-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.49 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>744 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>42.68 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>438 Kbps ±9.1% &#128315;3399.96x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>313 Mbps ±1.1% &#128315;2.38x</small></td>
    <td><code>██████████████░░</code> <br> <small>36.14 Mbps ±1.2% &#128315;1.18x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.5 Gbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>639 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>32.95 Mbps</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>437 Kbps ±9.5% &#128315;3425.46x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>293 Mbps ±0.8% &#128315;2.19x</small></td>
    <td><code>██████████████░░</code> <br> <small>29.35 Mbps ±1.4% &#128315;1.12x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.49 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>570 Mbps</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.42 Mbps</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>437 Kbps ±9.7% &#128315;3414.27x</small></td>
    <td><code>████████░░░░░░░░</code> <br> <small>275 Mbps ±1% &#128315;2.07x</small></td>
    <td><code>██████████████░░</code> <br> <small>24.63 Mbps ±2% &#128315;1.11x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.47 Gbps</b> ±0.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>736 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>42.37 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>925 Kbps ±13.4% &#128315;1592.87x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>291 Mbps ±1.2% &#128315;2.53x</small></td>
    <td><code>█████████████░░░</code> <br> <small>34.76 Mbps ±0.9% &#128315;1.22x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.48 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>634 Mbps</b> ±2.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>32.69 Mbps</b> ±2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>924 Kbps ±13.2% &#128315;1598.19x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>274 Mbps ±2.4% &#128315;2.31x</small></td>
    <td><code>██████████████░░</code> <br> <small>28.38 Mbps ±2.9% &#128315;1.15x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.48 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>565 Mbps</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.26 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>932 Kbps ±12.2% &#128315;1586.27x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>260 Mbps ±1.7% &#128315;2.17x</small></td>
    <td><code>██████████████░░</code> <br> <small>23.9 Mbps ±2.2% &#128315;1.14x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.49 Gbps</b> ±0.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>723 Mbps</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>42.51 Mbps</b> ±1.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>353 Mbps ±1.9% &#128315;4.22x</small></td>
    <td><code>██████░░░░░░░░░░</code> <br> <small>276 Mbps ±3.2% &#128315;2.62x</small></td>
    <td><code>█████████████░░░</code> <br> <small>34.41 Mbps ±1.6% &#128315;1.24x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-192 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.49 Gbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>630 Mbps</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>33.09 Mbps</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>353 Mbps ±1.5% &#128315;4.21x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>262 Mbps ±2.7% &#128315;2.41x</small></td>
    <td><code>██████████████░░</code> <br> <small>28.35 Mbps ±1.9% &#128315;1.17x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Twofish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.48 Gbps</b> ±0.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>562 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>27.45 Mbps</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>████░░░░░░░░░░░░</code> <br> <small>353 Mbps ±1.8% &#128315;4.21x</small></td>
    <td><code>███████░░░░░░░░░</code> <br> <small>249 Mbps ±2.5% &#128315;2.26x</small></td>
    <td><code>██████████████░░</code> <br> <small>23.87 Mbps ±1.9% &#128315;1.15x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.17 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.4 Mbps</b> ±0.9% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>465 Kbps ±12.5% &#128315;2511.56x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>69.43 Mbps ±2.3% &#128315;1.82x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.62 Mbps ±2.3% &#128315;1.68x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.16 Gbps</b> ±0.7% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.37 Mbps</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>464 Kbps ±12% &#128315;2510.82x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>69.37 Mbps ±2.5% &#128315;1.81x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.61 Mbps ±2.3% &#128315;1.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / ECB</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.17 Gbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.36 Mbps</b> ±1.5% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>463 Kbps ±13% &#128315;2535.19x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>69.52 Mbps ±2.3% &#128315;1.81x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.61 Mbps ±2.3% &#128315;1.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.16 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.37 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>920 Kbps ±13% &#128315;1259.98x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>67.31 Mbps ±2.1% &#128315;1.86x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.61 Mbps ±2.2% &#128315;1.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.16 Gbps</b> ±1.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.39 Mbps</b> ±1.1% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>925 Kbps ±13% &#128315;1251.25x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>67.18 Mbps ±2.4% &#128315;1.88x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.6 Mbps ±2.3% &#128315;1.69x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CBC</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.16 Gbps</b> ±1.2% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>125 Mbps</b> ±1.5% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.37 Mbps</b> ±1.3% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█░░░░░░░░░░░░░░░</code> <br> <small>908 Kbps ±10.6% &#128315;1273.22x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>67.51 Mbps ±2% &#128315;1.86x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.61 Mbps ±2.1% &#128315;1.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-128 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.22 Gbps</b> ±0.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>127 Mbps</b> ±1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.37 Mbps</b> ±1.6% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>344 Mbps ±1.9% &#128315;3.53x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>68.08 Mbps ±1.7% &#128315;1.86x</small></td>
    <td><code>██████████░░░░░░</code> <br> <small>2.61 Mbps ±2.6% &#128315;1.67x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-256 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.22 Gbps</b> ±0.9% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.39 Mbps</b> ±1.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>343 Mbps ±1.1% &#128315;3.54x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>68.24 Mbps ±2.2% &#128315;1.85x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.6 Mbps ±2.3% &#128315;1.69x</small></td>
  </tr>
  <tr>
    <td rowspan="2">Blowfish-448 / CTR</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>1.22 Gbps</b> ±0.8% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>126 Mbps</b> ±1.6% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>4.38 Mbps</b> ±1.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>PointyCastle</td>
    <td><code>█████░░░░░░░░░░░</code> <br> <small>345 Mbps ±1.4% &#128315;3.53x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>68.04 Mbps ±2.1% &#128315;1.85x</small></td>
    <td><code>█████████░░░░░░░</code> <br> <small>2.6 Mbps ±2.3% &#128315;1.69x</small></td>
  </tr>
</tbody>
</table>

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
    <td><code>████████████████</code> <br> <small><b>29.2K ops/s</b> ±2.1% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>24.94K ops/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>19.67K ops/s</b> ±1.7% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.31K ops/s ±0.2% &#128315;8.83x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>3.04K ops/s ±1.4% &#128315;8.21x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>2.41K ops/s ±1.5% &#128315;8.16x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-768</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>18.42K ops/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>16.05K ops/s</b> ±2.3% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>13.02K ops/s</b> ±2.2% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.94K ops/s ±0.9% &#128315;9.47x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.78K ops/s ±0.5% &#128315;9x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.46K ops/s ±1.3% &#128315;8.93x</small></td>
  </tr>
  <tr>
    <td rowspan="2">ML-KEM-1024</td>
    <td>cipherlib</td>
    <td><code>████████████████</code> <br> <small><b>12.05K ops/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>10.8K ops/s</b> ±2.4% &#127775;</small></td>
    <td><code>████████████████</code> <br> <small><b>8.96K ops/s</b> ±2.4% &#127775;</small></td>
  </tr>
  <tr>
    <td>pqcrypto</td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.21K ops/s ±0.4% &#128315;9.97x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>1.13K ops/s ±0.7% &#128315;9.55x</small></td>
    <td><code>██░░░░░░░░░░░░░░</code> <br> <small>959.82 ops/s ±0.6% &#128315;9.34x</small></td>
  </tr>
</tbody>
</table>

> Measured on AMD Ryzen 7 5800X 8-Core Processor, 16 logical processors; windows "Windows 10 Pro for Workstations" 10.0 (Build 19045); Dart 3.14.3 (stable) (Tue Dec 8 00:01:08 2026 -0800) on "windows_x64", AOT
