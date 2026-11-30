# Cai dat thuat toan ma hoa doi xung AES-128 theo tieu chuan NIST FIPS 197
# Ban giao khoa (textbook): ma hoa dung 1 khoi 128 bit, khong dem

# Buoc 0: Khoi tao hang so
# Bang thay the S-box (16 x 16): S[x] = phep bien doi affine cua nghich dao x trong GF(2^8)
S_BOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

# Bang thay the nguoc: INV_S_BOX[S_BOX[x]] = x
INV_S_BOX = [0] * 256
for i in range(256):
    INV_S_BOX[S_BOX[i]] = i

# Hang so vong Rcon dung trong mo rong khoa: 2^(i-1) trong GF(2^8)
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

NR = 10             # so vong cua AES-128
BLOCK_SIZE = 16     # kich thuoc khoi 128 bit = 16 byte


# Buoc 1: Phep nhan trong truong GF(2^8) voi da thuc toi gian x^8 + x^4 + x^3 + x + 1
def xtime(a):
    # Nhan a voi x (tuc 0x02)
    a <<= 1
    if a & 0x100:
        a ^= 0x11b
    return a


def gf_mul(a, b):
    result = 0
    while b > 0:
        if b & 1:
            result ^= a
        a = xtime(a)
        b >>= 1
    return result


# Buoc 2: Mo rong khoa 128 bit thanh 11 khoa vong (44 tu 32 bit)
def key_expansion(key):
    W = [list(key[i * 4:i * 4 + 4]) for i in range(4)]     # W[0..3] = khoa goc
    for i in range(4, 4 * (NR + 1)):
        temp = W[i - 1][:]
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]                      # RotWord: xoay vong 1 byte
            temp = [S_BOX[b] for b in temp]                 # SubWord: thay the qua S-box
            temp[0] ^= RCON[i // 4 - 1]                     # XOR voi Rcon
        W.append([W[i - 4][j] ^ temp[j] for j in range(4)])

    # Gom moi 4 tu thanh 1 khoa vong 16 byte
    return [sum(W[r * 4:r * 4 + 4], []) for r in range(NR + 1)]


# Buoc 3: Cac phep bien doi trong mot vong ma hoa
# Trang thai (state) la 16 byte, sap xep theo cot: state[r + 4c] la hang r, cot c
def add_round_key(state, round_key):
    return [s ^ k for s, k in zip(state, round_key)]


def sub_bytes(state):
    return [S_BOX[b] for b in state]


def shift_rows(state):
    # Hang r dich trai r vi tri
    return [state[(r + 4 * (c + r)) % 16] for c in range(4) for r in range(4)]


def mix_columns(state):
    # Moi cot nhan voi ma tran [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]] trong GF(2^8)
    result = []
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c:4 * c + 4]
        result += [
            gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3,
            a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3,
            a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3),
            gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2),
        ]
    return result


# Buoc 4: Cac phep bien doi nguoc dung cho giai ma
def inv_sub_bytes(state):
    return [INV_S_BOX[b] for b in state]


def inv_shift_rows(state):
    # Hang r dich phai r vi tri
    return [state[(r + 4 * (c - r)) % 16] for c in range(4) for r in range(4)]


def inv_mix_columns(state):
    # Ma tran nghich dao [[14,11,13,9],[9,14,11,13],[13,9,14,11],[11,13,9,14]]
    result = []
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c:4 * c + 4]
        result += [
            gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9),
            gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13),
            gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11),
            gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14),
        ]
    return result


# Buoc 5: Ma hoa / giai ma mot khoi 16 byte
def encrypt_block(block, round_keys):
    state = add_round_key(list(block), round_keys[0])          # vong khoi tao
    for r in range(1, NR):                                      # vong 1..9
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[r])
    state = sub_bytes(state)                                    # vong 10: khong co MixColumns
    state = shift_rows(state)
    state = add_round_key(state, round_keys[NR])
    return bytes(state)


def decrypt_block(block, round_keys):
    state = add_round_key(list(block), round_keys[NR])
    for r in range(NR - 1, 0, -1):
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, round_keys[r])
        state = inv_mix_columns(state)
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    state = add_round_key(state, round_keys[0])
    return bytes(state)


# Buoc 6: Doc khoi 16 byte do nguoi dung nhap
def text_to_block(text):
    # Ban ro: chuoi dung 16 ky tu
    data = text.encode("utf-8")
    if len(data) != BLOCK_SIZE:
        raise ValueError("Ban ro phai dai dung 16 byte (16 ky tu khong dau), hien tai: " + str(len(data)))
    return data


def hex_to_block(hex_text, name):
    # Khoa / ban ma: 128 bit viet duoi dang 32 ky tu hex (cho phep co dau cach)
    hex_text = hex_text.replace(" ", "")
    if len(hex_text) != 2 * BLOCK_SIZE:
        raise ValueError(name + " phai dai dung 128 bit (32 ky tu hex), hien tai: " + str(len(hex_text)) + " ky tu")
    try:
        return bytes.fromhex(hex_text)
    except ValueError:
        raise ValueError(name + " chi duoc chua ky tu hex 0-9, a-f")


# Chuong trinh chinh
# Phan 1: Ma hoa
plaintext = text_to_block(input("Input plaintext (16 ky tu): "))
key = hex_to_block(input("Input key (128 bit hex, 32 ky tu): "), "Khoa")
cipher = encrypt_block(plaintext, key_expansion(key))
print("Plaintext (hex)  =", plaintext.hex())
print("Key (hex)        =", key.hex())
print("Ciphertext (hex) =", cipher.hex())

# Phan 2: Giai ma de kiem tra
print()
cipher2 = hex_to_block(input("Input ciphertext (128 bit hex, 32 ky tu): "), "Ban ma")
key2 = hex_to_block(input("Input key (128 bit hex, 32 ky tu): "), "Khoa")
result = decrypt_block(cipher2, key_expansion(key2))
print("Plaintext (hex)  =", result.hex())
text = result.decode("utf-8", errors="replace")
if text.isprintable() and "�" not in text:
    print("Plaintext        =", text)
else:                                       # sai khoa -> ket qua la cac byte vo nghia
    print("Plaintext        = (khong doc duoc, co the sai khoa hoac sai ban ma)")
