"""Pure-Python AES-128 (ECB) for the A04 demo only. Dummy data only.

Written for readability, not speed or side-channel safety. The lab has no
third-party crypto library on purpose. Verified against the FIPS-197 vector in
tests/test_vulns.py.
"""


def _gen_sbox():
    # multiplicative inverse in GF(2^8) followed by the AES affine transform
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)          # p *= 3
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09                                                   # q /= 3
        x = q ^ ((q << 1) | (q >> 7)) & 0xFF ^ ((q << 2) | (q >> 6)) & 0xFF \
            ^ ((q << 3) | (q >> 5)) & 0xFF ^ ((q << 4) | (q >> 4)) & 0xFF
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _gen_sbox()
INV = [0] * 256
for _i, _v in enumerate(SBOX):
    INV[_v] = _i


def _xt(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xt(a)
        b >>= 1
    return r


def _expand(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rc = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rc
            rc = _xt(rc)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]


def _add(s, k):
    return [a ^ b for a, b in zip(s, k)]


def _shift(s, inv=False):
    out = [0] * 16
    for c in range(4):
        for r in range(4):
            src = (c + (-r if inv else r)) % 4
            out[c * 4 + r] = s[src * 4 + r]
    return out


def _mix(s, inv=False):
    m = [14, 11, 13, 9] if inv else [2, 3, 1, 1]
    out = []
    for c in range(4):
        col = s[c * 4:c * 4 + 4]
        for r in range(4):
            out.append(_mul(col[0], m[(0 - r) % 4]) ^ _mul(col[1], m[(1 - r) % 4])
                       ^ _mul(col[2], m[(2 - r) % 4]) ^ _mul(col[3], m[(3 - r) % 4]))
    return out


def encrypt_block(block, key):
    ks = _expand(key)
    s = _add(list(block), ks[0])
    for rnd in range(1, 10):
        s = _add(_mix(_shift([SBOX[b] for b in s])), ks[rnd])
    return bytes(_add(_shift([SBOX[b] for b in s]), ks[10]))


def decrypt_block(block, key):
    ks = _expand(key)
    s = _add(list(block), ks[10])
    for rnd in range(9, 0, -1):
        s = _shift(s, True)
        s = [INV[b] for b in s]
        s = _mix(_add(s, ks[rnd]), True)
    s = [INV[b] for b in _shift(s, True)]
    return bytes(_add(s, ks[0]))


def pad(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def unpad(data):
    n = data[-1]
    if not 1 <= n <= 16:
        raise ValueError("bad padding")
    return data[:-n]


def ecb_encrypt(data, key):
    data = pad(data)
    return b"".join(encrypt_block(data[i:i + 16], key) for i in range(0, len(data), 16))


def ecb_decrypt(data, key):
    if len(data) % 16:
        raise ValueError("ciphertext length must be a multiple of 16")
    return unpad(b"".join(decrypt_block(data[i:i + 16], key) for i in range(0, len(data), 16)))
