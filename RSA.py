# Buoc 0: Khoi tao hang so
# Cac co so co dinh cho Miller-Rabin: kiem tra chinh xac (tat dinh) voi moi n < 3.3 * 10^24
MR_BASES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]


# Buoc 1: Cac ham so hoc
def gcd(a, b):
    while b != 0:
        a, b = b, a % b
    return a


def mod_inverse(a, m):
    # Thuat toan Euclid mo rong: tim d sao cho a * d = 1 (mod m)
    old_r, r = a, m
    old_s, s = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ValueError("Khong ton tai nghich dao modulo")
    return old_s % m


def mod_pow(base, exp, mod):
    # Binh phuong va nhan (square-and-multiply): tinh base^exp mod mod
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:                         # bit hien tai = 1 -> nhan
            result = (result * base) % mod
        base = (base * base) % mod          # binh phuong
        exp >>= 1
    return result


# Buoc 2: Kiem tra so nguyen to (Miller-Rabin)
def is_prime(n):
    if n < 2:
        return False
    for p in MR_BASES:                      # loai nhanh cac so chia het cho so nguyen to nho
        if n == p:
            return True
        if n % p == 0:
            return False

    # Viet n - 1 = 2^s * d voi d le
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for a in MR_BASES:
        x = mod_pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False                    # a la nhan chung -> n la hop so
    return True


# Buoc 3: Sinh cap khoa tu p, q, e do nguoi dung chon
def generate_keys(p, q, e):
    if not is_prime(p) or not is_prime(q):
        raise ValueError("p va q phai la so nguyen to")
    if p == q:
        raise ValueError("p va q phai khac nhau")

    n = p * q                               # modulo dung chung cho ca 2 khoa
    phi = (p - 1) * (q - 1)                 # ham Euler phi(n)

    if not (1 < e < phi) or gcd(e, phi) != 1:   # dieu kien: 1 < e < phi(n), gcd(e, phi(n)) = 1
        raise ValueError("e phai thoa 1 < e < phi(n) va gcd(e, phi(n)) = 1")

    d = mod_inverse(e, phi)                 # so mu bi mat: e * d = 1 (mod phi(n))

    public_key = (e, n)
    private_key = (d, n)
    return public_key, private_key, phi


#  Buoc 4: Ma hoa C = M^e mod n (tung ky tu)
def encrypt(message, public_key):
    e, n = public_key
    cipher = []
    for ch in message:
        m = ord(ch)                         # ma Unicode cua ky tu
        if m >= n:                          # dieu kien bat buoc: 0 <= M < n
            raise ValueError("n qua nho, can n > " + str(m) + " de ma hoa ky tu '" + ch + "'")
        cipher.append(mod_pow(m, e, n))
    return cipher


#  Buoc 5: Giai ma M = C^d mod n (tung ky tu)
def decrypt(cipher, private_key):
    d, n = private_key
    return "".join(chr(mod_pow(c, d, n)) for c in cipher)


# Chuong trinh chinh
p = int(input("Input prime p: "))
q = int(input("Input prime q: "))
e = int(input("Input public exponent e: "))

public_key, private_key, phi = generate_keys(p, q, e)
print("n      =", public_key[1])
print("phi(n) =", phi)
print("Public key  (e, n) =", public_key)
print("Private key (d, n) =", private_key)

text = input("Input string: ")
cipher = encrypt(text, public_key)
print("Ciphertext =", cipher)
print("Decrypted  =", decrypt(cipher, private_key))
