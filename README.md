# ATTT – Cài đặt các thuật toán mật mã

Mã nguồn cài đặt các thuật toán mật mã được trình bày trong báo cáo môn **An toàn thông tin**:

| File | Thuật toán | Nhóm | Tiêu chuẩn tham khảo |
|---|---|---|---|
| [`AES_128.py`](AES_128.py) | AES-128 | Mã hóa khóa đối xứng | NIST FIPS 197 |
| [`RSA.py`](RSA.py) | RSA | Mã hóa khóa bất đối xứng | — |
| [`SHA_256.py`](SHA_256.py) | SHA-256 | Hàm băm mật mã | NIST FIPS 180-4 |
| [`ECDSA.py`](ECDSA.py) | ECDSA | Chữ ký số | NIST FIPS 186-5 |

Toàn bộ thuật toán được viết **từ đầu bằng Python thuần**, không dùng thư viện mật mã có sẵn, để có thể theo dõi từng bước tính toán giống như trong báo cáo.

> ⚠️ **Lưu ý:** Đây là các bản cài đặt *giáo khoa* (textbook) phục vụ mục đích học tập. Mã nguồn chưa được tối ưu và chưa có các biện pháp chống tấn công thực tế, **không được dùng trong hệ thống thật**.

## Yêu cầu

- Python 3 (đã chạy thử với Python 3.14)
- Không cần cài thêm thư viện nào

## Cách chạy

```bash
git clone https://github.com/Square-Z165/ATTT.git
cd ATTT
python AES_128.py
```

Mỗi file là một chương trình độc lập, chạy xong sẽ hỏi dữ liệu đầu vào trên terminal. Riêng `ECDSA.py` có dùng hàm `sha256` trong `SHA_256.py`, nên hai file phải nằm cùng một thư mục.

## Mô tả từng chương trình

### 1. AES-128 – `AES_128.py`

Mã hóa và giải mã **một khối 128 bit** (chế độ ECB, không đệm).

- Cài đặt đầy đủ: S-box, mở rộng khóa (KeyExpansion), SubBytes, ShiftRows, MixColumns, AddRoundKey và các phép biến đổi ngược để giải mã.
- **Đầu vào:** bản rõ dài đúng 16 ký tự, khóa 128 bit dạng 32 ký tự hex.
- Sau khi mã hóa, chương trình cho nhập lại bản mã và khóa để giải mã kiểm tra.

```text
Input plaintext (16 ky tu): Hello World 2026
Input key (128 bit hex, 32 ky tu): 000102030405060708090a0b0c0d0e0f
Plaintext (hex)  = 48656c6c6f20576f726c642032303236
Key (hex)        = 000102030405060708090a0b0c0d0e0f
Ciphertext (hex) = b720c8969e47f9632e2b80ceea8999d3

Input ciphertext (128 bit hex, 32 ky tu): b720c8969e47f9632e2b80ceea8999d3
Input key (128 bit hex, 32 ky tu): 000102030405060708090a0b0c0d0e0f
Plaintext (hex)  = 48656c6c6f20576f726c642032303236
Plaintext        = Hello World 2026
```

### 2. RSA – `RSA.py`

Cài đặt **textbook RSA**: sinh khóa, mã hóa và giải mã từng ký tự của chuỗi.

- Kiểm tra số nguyên tố bằng Miller–Rabin, tìm nghịch đảo modulo bằng thuật toán Euclid mở rộng, lũy thừa modulo bằng thuật toán bình phương và nhân.
- **Đầu vào:** hai số nguyên tố `p`, `q`, số mũ công khai `e` và chuỗi cần mã hóa.

```text
Input prime p: 61
Input prime q: 53
Input public exponent e: 17
n      = 3233
phi(n) = 3120
Public key  (e, n) = (17, 3233)
Private key (d, n) = (2753, 3233)
Input string: Hi
Ciphertext = [3000, 3179]
Decrypted  = Hi
```

### 3. SHA-256 – `SHA_256.py`

Tính giá trị băm SHA-256 của một chuỗi.

- Cài đặt đầy đủ: đệm thông điệp, chia khối 512 bit, mở rộng lịch thông điệp W[0..63] và hàm nén 64 vòng.
- Có thể chạy trực tiếp, hoặc `import` hàm `sha256()` để dùng trong file khác.

```text
Input string: abc
SHA-256 = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

### 4. ECDSA – `ECDSA.py`

Cài đặt **textbook ECDSA** trên một đường cong elliptic nhỏ để dễ quan sát từng bước:

- Đường cong `y² = x³ + 2x + 2 (mod 17)`, điểm sinh `G = (5, 1)`, bậc `n = 19`.
- Cài đặt phép cộng điểm, nhân vô hướng (double-and-add), sinh khóa, tạo chữ ký và xác thực chữ ký.
- Thông điệp được băm bằng hàm SHA-256 trong `SHA_256.py`.
- **Đầu vào:** khóa bí mật `d`, thông điệp cần ký, số ngẫu nhiên `k` và thông điệp cần xác thực.

```text
Input private key d (1..18): 7
Public key Q = d * G = (0, 6)
Input message to sign: hello
Input random k (1..18): 10
e = H(m) mod n = 6
R = k * G      = (7, 11)
Signature (r, s) = (7, 15)
Input message to verify: hello
Verify:
  e = 6 | w = 14 | u1 = 8 | u2 = 3 | X = (7, 11)
Valid
```

## Tài liệu tham khảo

- NIST, *FIPS 197: Advanced Encryption Standard (AES)*, 2001 (cập nhật 2023). https://doi.org/10.6028/NIST.FIPS.197-upd1
- NIST, *FIPS 180-4: Secure Hash Standard (SHS)*, 2015. https://doi.org/10.6028/NIST.FIPS.180-4
- NIST, *FIPS 186-5: Digital Signature Standard (DSS)*, 2023. https://doi.org/10.6028/NIST.FIPS.186-5
- NIST, *SP 800-186: Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters*, 2023. https://doi.org/10.6028/NIST.SP.800-186
