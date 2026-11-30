# Cai dat thuat toan bam SHA-256 theo tieu chuan NIST FIPS 180-4

# ---------------------------------------------------------------- Buoc 0: Khoi tao hang so
# Gia tri bam khoi tao H(0): 32 bit dau phan thap phan can bac hai cua 8 so nguyen to dau tien
H0 = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

# Hang so vong K: 32 bit dau phan thap phan can bac ba cua 64 so nguyen to dau tien
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

MASK = 0xFFFFFFFF  # gioi han ket qua trong 32 bit (phep cong modulo 2^32)


# ---------------------------------------------------------------- Buoc 1: Cac ham logic
def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK


def shr(x, n):
    return x >> n


def ch(x, y, z):
    return ((x & y) ^ (~x & z)) & MASK


def maj(x, y, z):
    return (x & y) ^ (x & z) ^ (y & z)


def big_sigma0(x):
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)


def big_sigma1(x):
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)


def small_sigma0(x):
    return rotr(x, 7) ^ rotr(x, 18) ^ shr(x, 3)


def small_sigma1(x):
    return rotr(x, 17) ^ rotr(x, 19) ^ shr(x, 10)


# ---------------------------------------------------------------- Buoc 2: Dem thong diep (padding)
def pad(message):
    length = len(message) * 8
    data = bytearray(message)
    data.append(0x80)                       # them bit '1'
    while len(data) % 64 != 56:             # them bit '0' den khi do dai = 448 (mod 512)
        data.append(0x00)
    data += length.to_bytes(8, "big")       # 64 bit cuoi bieu dien do dai thong diep goc
    return data


# ---------------------------------------------------------------- Buoc 3: Phan tach thanh cac khoi 512 bit
def split_blocks(data):
    return [data[i:i + 64] for i in range(0, len(data), 64)]


# ---------------------------------------------------------------- Buoc 4: Mo rong lich thong diep W[0..63]
def expand(block):
    W = [int.from_bytes(block[t * 4:t * 4 + 4], "big") for t in range(16)]
    for t in range(16, 64):
        W.append((small_sigma1(W[t - 2]) + W[t - 7] + small_sigma0(W[t - 15]) + W[t - 16]) & MASK)
    return W


# ---------------------------------------------------------------- Buoc 5: Ham nen (64 vong)
def compress(block, H):
    W = expand(block)
    a, b, c, d, e, f, g, h = H

    for t in range(64):
        T1 = (h + big_sigma1(e) + ch(e, f, g) + K[t] + W[t]) & MASK
        T2 = (big_sigma0(a) + maj(a, b, c)) & MASK
        h = g
        g = f
        f = e
        e = (d + T1) & MASK
        d = c
        c = b
        b = a
        a = (T1 + T2) & MASK

    # ------------------------------------------------------------ Buoc 6: Cap nhat gia tri bam trung gian
    return [(x + y) & MASK for x, y in zip(H, [a, b, c, d, e, f, g, h])]


# ---------------------------------------------------------------- Buoc 7: Ham SHA-256 tong hop
def sha256(message):
    if isinstance(message, str):
        message = message.encode("utf-8")

    H = H0[:]
    for block in split_blocks(pad(message)):
        H = compress(block, H)

    return "".join(format(x, "08x") for x in H)  # ghep H0..H7 thanh gia tri bam 256 bit


# ---------------------------------------------------------------- Chuong trinh chinh
if __name__ == "__main__":     # chi chay khi chay truc tiep file nay, khong chay khi import
    text = input("Input string: ")
    print("SHA-256 =", sha256(text))
