# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
AES-128, GF(2^128), P-256 and SHA-256 in plain Python, written from the standards (FIPS 197, SP
800-38D, SEC 1, FIPS 180-4) for the simulated chip. Slow, not safe against side channels, and
only for tests. It shares nothing with the library. test_reference.py checks it.
"""

# ---- AES-128 (FIPS 197) -------------------------------------------------------------------


def _xtime(a):
    return (a << 1 ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _gmul(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _make_sbox():
    box = []
    for value in range(256):
        inverse = next((i for i in range(256) if _gmul(value, i) == 1), 0)
        result = 0x63
        for shift in range(5):
            result ^= (inverse << shift | inverse >> 8 - shift) & 0xFF
        box.append(result)
    return box


SBOX = _make_sbox()
INV_SBOX = [SBOX.index(i) for i in range(256)]


def _round_keys(key):
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        word = list(words[-1])
        if i % 4 == 0:
            word = [SBOX[b] for b in word[1:] + word[:1]]
            word[0] ^= rcon
            rcon = _xtime(rcon)
        words.append([a ^ b for a, b in zip(word, words[-4])])
    return [sum(words[i : i + 4], []) for i in range(0, 44, 4)]


def _mix(state, factors):
    result = []
    for column in range(0, 16, 4):
        for row in range(4):
            value = 0
            for i in range(4):
                value ^= _gmul(state[column + i], factors[(i - row) % 4])
            result.append(value)
    return result


def aes_encrypt(key, block):
    keys = _round_keys(key)
    state = [a ^ b for a, b in zip(block, keys[0])]
    for number in range(1, 11):
        state = [SBOX[state[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if number < 10:
            state = _mix(state, (2, 3, 1, 1))
        state = [a ^ b for a, b in zip(state, keys[number])]
    return bytes(state)


def aes_decrypt(key, block):
    keys = _round_keys(key)
    state = list(block)
    for number in range(10, 0, -1):
        state = [a ^ b for a, b in zip(state, keys[number])]
        if number < 10:
            state = _mix(state, (14, 11, 13, 9))
        state = [INV_SBOX[state[(i - 4 * (i % 4)) % 16]] for i in range(16)]
    return bytes(a ^ b for a, b in zip(state, keys[0]))


def gf128_multiply(x, y):
    """X times Y as in SP 800-38D, section 6.3."""
    x, v, z = int.from_bytes(x, "big"), int.from_bytes(y, "big"), 0
    for i in range(127, -1, -1):
        if x >> i & 1:
            z ^= v
        v = v >> 1 ^ (0xE1 << 120 if v & 1 else 0)
    return z.to_bytes(16, "big")


# ---- P-256 --------------------------------------------------------------------------------

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def add(a, b):
    """Adds two points. None is the point at infinity."""
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], P - 2, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def _double(point):
    """Doubles (X, Y, Z), which stands for the point (X / Z**2, Y / Z**3): no division."""
    x, y, z = point
    s = 4 * x * y * y % P
    m = 3 * (x - z * z) * (x + z * z) % P
    new_x = (m * m - 2 * s) % P
    return new_x, (m * (s - new_x) - 8 * pow(y, 4, P)) % P, 2 * y * z % P


def _add_mixed(point, other):
    """Adds (x, y) to (X, Y, Z)."""
    x, y, z = point
    h = (other[0] * z * z - x) % P
    r = (other[1] * z * z * z - y) % P
    if h == 0:
        return _double(point) if r == 0 else (1, 1, 0)
    new_x = (r * r - h * h * h - 2 * x * h * h) % P
    return new_x, (r * (x * h * h - new_x) - y * h * h * h) % P, z * h % P


def multiply(number, point):
    result = (1, 1, 0)
    for bit in bin(number)[2:]:
        result = _double(result)
        if bit == "1":
            result = _add_mixed(result, point) if result[2] else (*point, 1)
    if result[2] == 0:
        return None
    inverse = pow(result[2], P - 2, P)
    return result[0] * inverse**2 % P, result[1] * inverse**3 % P


def to_bytes(*numbers):
    return b"".join(n.to_bytes(32, "big") for n in numbers)


def to_numbers(data):
    return int.from_bytes(data[:32], "big"), int.from_bytes(data[32:64], "big")


def is_on_curve(public_key):
    x, y = to_numbers(public_key)
    return x < P and y < P and (y * y - x * x * x + 3 * x - B) % P == 0


def public_key(private_key):
    return to_bytes(*multiply(int.from_bytes(private_key, "big"), G))


def ecdh(private_key, other_public_key):
    return to_bytes(multiply(int.from_bytes(private_key, "big"), to_numbers(other_public_key))[0])


def ecdsa_sign(private_key, digest, k):
    """k: a number from 1 to N - 1 that is different every time"""
    r = multiply(k, G)[0] % N
    d, e = int.from_bytes(private_key, "big"), int.from_bytes(digest, "big")
    return to_bytes(r, pow(k, N - 2, N) * (e + r * d) % N)


def ecdsa_verify(public, digest, signature):
    r, s = to_numbers(signature)
    if not (0 < r < N and 0 < s < N and is_on_curve(public)):
        return False
    w = pow(s, N - 2, N)
    e = int.from_bytes(digest, "big")
    point = add(multiply(e * w % N, G), multiply(r * w % N, to_numbers(public)))
    return point is not None and point[0] % N == r


# ---- SHA-256 (FIPS 180-4), because hashlib can't save and restore its state ---------------


def _primes(count):
    found = []
    number = 2
    while len(found) < count:
        if all(number % p for p in found):
            found.append(number)
        number += 1
    return found


def _root_fraction(number, power):
    """The first 32 bits after the point of the square or cube root of a number."""
    target = number << 32 * power
    low, high = 0, 1 << 40
    while high - low > 1:
        middle = (low + high) // 2
        if middle**power <= target:
            low = middle
        else:
            high = middle
    return low & 0xFFFFFFFF


SHA_START = tuple(_root_fraction(p, 2) for p in _primes(8))
_SHA_K = tuple(_root_fraction(p, 3) for p in _primes(64))


def _rotate(value, count):
    return (value >> count | value << 32 - count) & 0xFFFFFFFF


def sha_block(state, block):
    """The state after one more block of 64 bytes."""
    w = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 64, 4)]
    for i in range(16, 64):
        s0 = _rotate(w[i - 15], 7) ^ _rotate(w[i - 15], 18) ^ w[i - 15] >> 3
        s1 = _rotate(w[i - 2], 17) ^ _rotate(w[i - 2], 19) ^ w[i - 2] >> 10
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
    v = list(state)
    for i in range(64):
        s1 = _rotate(v[4], 6) ^ _rotate(v[4], 11) ^ _rotate(v[4], 25)
        t1 = v[7] + s1 + (v[4] & v[5] ^ ~v[4] & v[6]) + _SHA_K[i] + w[i]
        s0 = _rotate(v[0], 2) ^ _rotate(v[0], 13) ^ _rotate(v[0], 22)
        t2 = s0 + (v[0] & v[1] ^ v[0] & v[2] ^ v[1] & v[2])
        v = [(t1 + t2) & 0xFFFFFFFF, *v[:3], (v[3] + t1) & 0xFFFFFFFF, *v[4:7]]
    return tuple((a + b) & 0xFFFFFFFF for a, b in zip(state, v))


def sha_finish(state, rest, length):
    """The digest, from the state, the bytes that did not fill a block, and the whole length."""
    rest += b"\x80" + bytes((55 - len(rest)) % 64) + (length * 8).to_bytes(8, "big")
    for i in range(0, len(rest), 64):
        state = sha_block(state, rest[i : i + 64])
    return b"".join(word.to_bytes(4, "big") for word in state)
