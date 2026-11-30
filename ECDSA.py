# Cai dat thuat toan chu ky so ECDSA ban giao khoa (textbook ECDSA)
# Dung duong cong elliptic nho de de quan sat tung buoc tinh toan
from SHA_256 import sha256    # dung ham SHA-256 tu cai dat trong file SHA_256.py

# Buoc 0: Khoi tao tham so duong cong
# Duong cong E: y^2 = x^3 + a*x + b (mod p)
P = 17                  # so nguyen to dinh nghia truong huu han F_p
A = 2
B = 2
G = (5, 1)              # diem sinh (generator)
N = 19                  # bac cua G: N * G = O (diem vo cuc)
O = None                # diem vo cuc (phan tu don vi cua phep cong diem)


# Buoc 1: Cac ham so hoc
def mod_inverse(a, m):
    # Thuat toan Euclid mo rong: tim x sao cho a * x = 1 (mod m)
    old_r, r = a % m, m
    old_s, s = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ValueError("Khong ton tai nghich dao modulo")
    return old_s % m


def is_on_curve(point):
    if point is O:
        return True
    x, y = point
    return (y * y - (x * x * x + A * x + B)) % P == 0


# Buoc 2: Phep cong hai diem tren duong cong
def point_add(P1, P2):
    if P1 is O:
        return P2
    if P2 is O:
        return P1

    x1, y1 = P1
    x2, y2 = P2

    if x1 == x2 and (y1 + y2) % P == 0:     # P2 = -P1 -> tong la diem vo cuc
        return O

    if P1 == P2:                            # nhan doi diem: lambda = (3x^2 + a) / (2y)
        lam = (3 * x1 * x1 + A) * mod_inverse(2 * y1, P) % P
    else:                                   # cong hai diem khac nhau: lambda = (y2 - y1) / (x2 - x1)
        lam = (y2 - y1) * mod_inverse(x2 - x1, P) % P

    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


# Buoc 3: Phep nhan vo huong k * Q (nhan doi va cong - double-and-add)
def scalar_mult(k, Q):
    result = O
    addend = Q
    while k > 0:
        if k & 1:                           # bit hien tai = 1 -> cong
            result = point_add(result, addend)
        addend = point_add(addend, addend)  # nhan doi
        k >>= 1
    return result


# Buoc 4: Bam thong diep e = H(m) mod n
def hash_message(message):
    digest = sha256(message)                # chuoi hex 64 ky tu (256 bit)
    return int(digest, 16) % N


# Buoc 5: Sinh cap khoa tu khoa bi mat d do nguoi dung chon
def generate_keys(d):
    if not (1 <= d <= N - 1):
        raise ValueError("Khoa bi mat d phai thoa 1 <= d <= " + str(N - 1))
    Q = scalar_mult(d, G)                   # khoa cong khai Q = d * G
    return d, Q


# Buoc 6: Ky thong diep
def sign(message, d, k):
    if not (1 <= k <= N - 1):
        raise ValueError("So ngau nhien k phai thoa 1 <= k <= " + str(N - 1))

    e = hash_message(message)
    R = scalar_mult(k, G)                   # R = k * G
    r = R[0] % N                            # r = x_R mod n
    s = mod_inverse(k, N) * (e + d * r) % N # s = k^-1 * (e + d * r) mod n

    if r == 0 or s == 0:
        raise ValueError("r hoac s bang 0, hay chon k khac")
    return (r, s), e, R


# Buoc 7: Xac minh chu ky
def verify(message, signature, Q):
    r, s = signature
    if not (1 <= r <= N - 1 and 1 <= s <= N - 1):
        return False

    e = hash_message(message)
    w = mod_inverse(s, N)                   # w = s^-1 mod n
    u1 = e * w % N                          # u1 = e * w mod n
    u2 = r * w % N                          # u2 = r * w mod n
    X = point_add(scalar_mult(u1, G), scalar_mult(u2, Q))   # X = u1 * G + u2 * Q

    print("  e =", e, "| w =", w, "| u1 =", u1, "| u2 =", u2, "| X =", X)
    if X is O:
        return False
    return X[0] % N == r                    # hop le neu x_X mod n = r


# Chuong trinh chinh
print("Duong cong: y^2 = x^3 +", A, "x +", B, "(mod", str(P) + ")")
print("Diem sinh G =", G, "| bac n =", N)
print("Cac diem k * G:")
for i in range(1, N + 1):
    point = scalar_mult(i, G)
    print("  " + str(i) + "G =", "O (diem vo cuc)" if point is O else point)

d = int(input("Input private key d (1.." + str(N - 1) + "): "))
d, Q = generate_keys(d)
print("Public key Q = d * G =", Q)

text = input("Input message to sign: ")
k = int(input("Input random k (1.." + str(N - 1) + "): "))
signature, e, R = sign(text, d, k)
print("e = H(m) mod n =", e)
print("R = k * G      =", R)
print("Signature (r, s) =", signature)

text2 = input("Input message to verify: ")
print("Verify:")
print("Valid" if verify(text2, signature, Q) else "Invalid")
