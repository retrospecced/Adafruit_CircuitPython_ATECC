# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
Tests the library with a REAL ATECC608A on a CircuitPython board, without changing anything in
the chip: nothing is locked, written, counted or stored in a slot. It works with new chips and
with chips that are set up.

To make sure of that, all packets go through `Guard`, which knows nothing of the library and only
lets commands through that read, or that calculate in the chip's RAM. At the end the script
compares the configuration zone with the one at the start.

Copy the folder adafruit_atecc to the ``lib`` folder of the board, and paste this file into the
REPL in paste mode (Ctrl-E, paste, Ctrl-D). Expected results: NIST, RFCs, and hashlib/OpenSSL on
a PC. "refused 0x0f" is normal for some commands as long as the configuration is not locked.
"""

import gc
from binascii import unhexlify

import board

from adafruit_atecc import adafruit_atecc_host as host
from adafruit_atecc.adafruit_atecc import TEMP_KEY, ATECCError, ATECCProtectionError
from adafruit_atecc.adafruit_atecc_aes import AES
from adafruit_atecc.adafruit_atecc_commands import ATECCFull

H = unhexlify


class Blocked(Exception):
    """The guard did not send a packet."""


# Only what is listed here gets through: opcode, and a check of mode, param2 and data. The chip
# ignores some bits of the mode (for SHA, all but the lowest three), so these checks look at the
# bits that select the operation.
HARMLESS = {
    0x02: lambda mode, param, data: True,  # Read
    0x16: lambda mode, param, data: True,  # Nonce
    0x1B: lambda mode, param, data: True,  # Random
    0x77: lambda mode, param, data: True,  # SelfTest
    0x30: lambda mode, param, data: mode < 3 or (mode == 4 and param == 0),  # Info; no latch set
    0x24: lambda mode, param, data: mode == 0,  # Counter: only read
    # SHA; HMAC only with TempKey, and no public key from a slot
    0x47: lambda mode, param, data: mode & 7 in {0, 1, 2, 6, 7}
    or (mode & 7 == 4 and param == 0xFFFF),
    0x51: lambda mode, param, data: param == 0xFFFF or mode == 3,  # AES with TempKey, GFM
    0x15: lambda mode, param, data: mode in {0, 1, 3, 4, 5},  # GenDig, not with a slot
    0x08: lambda mode, param, data: mode & 2 != 0,  # MAC with TempKey as the key
    0x28: lambda mode, param, data: mode & 2 != 0,  # CheckMac with TempKey as the key
    0x45: lambda mode, param, data: mode & 0x87 == 2,  # Verify: key from outside, and no MAC
    0x40: lambda mode, param, data: mode == 4 and param == 0xFFFF,  # GenKey into TempKey
    0x43: lambda mode, param, data: mode & 0x0F == 0x0D,  # ECDH with TempKey, clear output
    # KDF with TempKey, clear output; HKDF only with a message from outside
    0x56: lambda mode, param, data: mode & 0x1F == 0x10
    and (mode & 0x60 != 0x40 or data[0] & 3 == 2),
}


class Guard:
    """Sits between the library and the I2C bus."""

    def __init__(self, i2c):
        self.i2c = i2c
        self.sent = {}
        self.encrypts = True  # until the script knows that ChipOptions does not demand it

    def try_lock(self):
        return self.i2c.try_lock()

    def unlock(self):
        self.i2c.unlock()

    def readfrom_into(self, address, buffer, *, start=0, end=None):
        end = len(buffer) if end is None else end
        self.i2c.readfrom_into(address, buffer, start=start, end=end)

    def writeto(self, address, buffer, *, start=0, end=None):
        end = len(buffer) if end is None else end
        packet = bytes(buffer)[start:end]
        if address != 0 and packet not in {b"\x01", b"\x02"}:  # not wake, sleep or idle
            if len(packet) < 8 or packet[0] != 3:
                raise Blocked("unknown packet")
            opcode, mode, param = packet[2], packet[3], packet[4] | packet[5] << 8
            if opcode not in HARMLESS or not HARMLESS[opcode](mode, param, packet[6:-2]):
                raise Blocked(f"opcode 0x{opcode:02x}, mode 0x{mode:02x}, 0x{param:04x}")
            if self.encrypts and opcode in {0x43, 0x56}:
                raise Blocked("ECDH or KDF, and ChipOptions demands the IO protection key")
            self.sent[opcode] = self.sent.get(opcode, 0) + 1
        self.i2c.writeto(address, buffer, start=start, end=end)


counts = {"ok": 0, "WRONG": 0, "refused": 0, "blocked": 0}


def test(name, wanted, function, *args):
    """Calls a function and compares the result with the one that was expected."""
    gc.collect()
    try:
        got = function(*args)
    except ATECCError as error:
        counts["refused"] += 1
        print("refused", hex(error.code) if error.code is not None else error, name)
        return None
    except Blocked as error:
        counts["blocked"] += 1
        print("BLOCKED BY THE GUARD", name, error)
        return None
    if isinstance(got, bytearray):
        got = bytes(got)
    result = "ok" if got == wanted else "WRONG"
    counts[result] += 1
    print(result, name, "" if result == "ok" else got)
    return got


def stopped(wanted, name, function, *args):
    """The library itself has to stop this, before anything is sent."""
    sent = dict(guard.sent)
    try:
        function(*args)
    except wanted:
        if guard.sent == sent:
            counts["ok"] += 1
            print("ok not allowed:", name)
            return
    except (Blocked, ATECCError) as error:
        print(error)
    counts["WRONG"] += 1
    print("WRONG: the library did not stop", name)


def in_temp_key(wanted, prepare, *args):
    """Shows if TempKey has the right value, without reading it: with an HMAC."""
    prepare(*args)
    return atecc.hmac_sha256(TEMP_KEY, b"x") == host.hmac_sha256(wanted, b"x")


guard = Guard(board.I2C())
atecc = ATECCFull(guard, allow_writes=False)
before = atecc.read_config()
if before[6] != 0x60:  # an ATECC508A may take TempKey's number for slot 15
    raise RuntimeError("This test is only for an ATECC608")
guard.encrypts = before[91] & 0x05 != 0  # ChipOptions: ECDHProt and KDFProt
IS_NEW = before[87] == 0x55
print("configuration locked:", not IS_NEW, "- data locked:", before[86] != 0x55)

stopped(ATECCProtectionError, "lock 0", atecc.lock, 0)
stopped(ATECCProtectionError, "lock 1", atecc.lock, 1)
stopped(ATECCProtectionError, "lock_all_zones", atecc.lock_all_zones)
stopped(ATECCProtectionError, "lock_config", atecc.lock_config, before)
stopped(ATECCProtectionError, "lock_slot", atecc.lock_slot, 0)
stopped(ATECCProtectionError, "lock_data", atecc.lock_data, b"")
stopped(ATECCProtectionError, "update_extra", atecc.update_extra, 84, 1)
stopped(ATECCProtectionError, "write_config", atecc.write_config, before)
stopped(ATECCProtectionError, "write_slot", atecc.write_slot, 8, bytes(32))
stopped(ATECCProtectionError, "counter", atecc.counter, 0)
stopped(ATECCProtectionError, "gen_key", atecc.gen_key, bytearray(64), 0, True)

limited, atecc._limited = atecc._limited, 1 << 14  # as if slot 14 had LimitedUse
stopped(ATECCProtectionError, "HMAC with a key that counts", atecc.hmac_sha256, 14, b"x")
stopped(ATECCProtectionError, "MAC with a key that counts", atecc.mac, 0, 14, bytes(32))
stopped(ATECCProtectionError, "GenDig with a key that counts", atecc.gen_dig, 2, 14)
test("HMAC with a key from outside", 32, lambda: len(atecc.hmac_sha256(b"key", b"x")))
atecc._limited = 1 << 16  # as if the IO protection key had LimitedUse
stopped(ATECCProtectionError, "ECDH with the IO protection key", atecc.ecdh, 0, bytes(64), 0x0F)
stopped(ATECCProtectionError, "Verify with the IO protection key", atecc.execute, 0x45, 0x82, 4)
stopped(ATECCProtectionError, "KDF with the IO key", atecc.kdf_hkdf, b"x", TEMP_KEY, 0x14)
atecc._limited = 1 << 14
stopped(ATECCProtectionError, "HKDF of a message that counts", atecc.kdf, 0x50, 0, 14 << 8)
atecc._limited = limited

test("version", 0x60, lambda: atecc.version() >> 8)
test("self test", 0, atecc.self_test)
test("state", b"\x80", lambda: (atecc.set_temp_key(bytes(32)), bytes([atecc.state()[1]]))[1])
test("latch", False, atecc.latch)
test("counter 0", int, lambda: type(atecc.counter_value(0)))
if IS_NEW:
    test("random", b"\xff\xff\x00\x00" * 8, atecc.random_bytes, 32)


# ---- SHA-256: the documentation of hashlib, and OpenSSL ----


def sha(message, size):
    atecc.sha_start()
    for i in range(0, len(message), size):
        atecc.sha_update(message[i : i + size])
    return atecc.sha_digest()


TEXT = b"Nobody inspects the spammish repetition"
TEXT_SHA = H("031edd7d41651593c5fe5c006fa5752b37fddff7bc4e843aa6af0c950f4b9406")
A1000_SHA = H("41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3")
A64_STATE = "1cb85bdf26061ee894a845fb310fd44f16685eb2c199d4d6294990ab665e6300"
test("SHA-256", TEXT_SHA, sha, TEXT, 7)
test("SHA-256, 1000 bytes", A1000_SHA, sha, b"a" * 1000, 99)
atecc.sha_start()
test("SHA update with 5 bytes", b"\x00", atecc.execute, 0x47, 0x01, 5, TEXT[:5])
test("SHA digest after that", TEXT_SHA, atecc.execute, 0x47, 0x02, 34, TEXT[5:], 32)
atecc._is_508 = True  # the check for an ATECC508A: nothing is sent, and nothing is lost
atecc.sha_start()
atecc.sha_update(TEXT[:5])
stopped(ValueError, "SHA of a public key after 5 bytes (508)", atecc.sha_public_key, 12)
atecc._is_508 = False
test("SHA digest, nothing was lost", TEXT_SHA, atecc.sha_digest, TEXT[5:])
atecc.sha_start()
atecc.sha_update(b"a" * 64)
try:
    saved = atecc.sha_save()
    # the length, the state as in FIPS 180-4 (calculated with reference.py), and the rest
    test("SHA save", H("40000000" + A64_STATE), lambda: saved[1])
    atecc.sha_start()
    atecc.sha_restore(saved)
    test("SHA save and restore", A1000_SHA, atecc.sha_digest, b"a" * 936)
except ATECCError as error:
    print("SHA save:", error)

# ---- HMAC and PBKDF2: RFC 4231, OpenSSL, RFC 7914 ----

MAC = H("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
test("HMAC", MAC, atecc.hmac_sha256, b"\x0b" * 20, b"Hi There")
MAC = H("6a7d0ccf21ac966576a83d9bd62c36d08b97855247e622d9b8ee7847d9b67444")
test("HMAC, 200 bytes", MAC, atecc.hmac_sha256, b"\x0b" * 20, b"m" * 200)
KEY = H("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc")
test("PBKDF2", KEY, atecc.pbkdf2_hmac_sha256, b"passwd", b"salt", 1)
KEY = H("92df5c4cd7d900ab0b42336ea617caa1d3440cb93b8e8fb03fe3b31781c723cc")
test("PBKDF2, 3 rounds", KEY, atecc.pbkdf2_hmac_sha256, b"passwd", b"salt", 3)
stopped(ValueError, "PBKDF2 without rounds", atecc.pbkdf2_hmac_sha256, b"passwd", b"salt", 0)
for ROUNDS in (1.5, float("nan")):  # with NaN, a "for" loop of CircuitPython never runs
    stopped(TypeError, f"PBKDF2, {ROUNDS} rounds", atecc.pbkdf2_hmac_sha256, b"k", b"s", ROUNDS)

# ---- TempKey: adafruit_atecc_host, which was compared with CryptoAuthLib ----

SERIAL = atecc.serial_bytes
KEY = bytes(range(32))
NUM_IN = b"n" * 20


def random_temp_key():
    return host.nonce(atecc.nonce(NUM_IN), NUM_IN)


test("Nonce with 32 bytes", True, in_temp_key, KEY, atecc.set_temp_key, KEY)
test(
    "TempKey after reading the settings",
    True,
    in_temp_key,
    KEY,
    lambda: (atecc.set_temp_key(KEY), atecc.read_config()),
)
test("Nonce with random number", True, lambda: in_temp_key(random_temp_key(), int))
atecc.set_temp_key(KEY)
DERIVED = host.nonce(KEY, NUM_IN, 0, 0x8000)
test("Nonce, calculated", DERIVED, atecc.derive_nonce, NUM_IN)
COUNT = atecc.counter_value(1).to_bytes(4, "little")
SETTINGS = before[38:40] + before[114:116] + bytes((before[89] >> 1 & 1,))  # of slot 9
for zone, key_id, value, sent, extra in (
    (0, 1, before[32:64], b"", b""),
    (3, 5, KEY, KEY, b""),
    (3, 0x8005, KEY, KEY, b""),
    (4, 1, b"", b"", COUNT),
    (5, 9, b"", b"", SETTINGS),
):
    atecc.set_temp_key(DERIVED)
    wanted = host.gen_dig(SERIAL, DERIVED, value, zone, key_id, extra)
    test(f"GenDig zone {zone}", True, in_temp_key, wanted, atecc.gen_dig, zone, key_id, sent)
atecc.set_temp_key(KEY)
wanted = host.mac(SERIAL, 0x46, 0, KEY, DERIVED)
test("MAC with TempKey", wanted, atecc.mac, 0x46, 0, DERIVED)
atecc.set_temp_key(KEY)
wanted = host.check_mac(SERIAL, KEY, DERIVED, b"other data 13")
test("CheckMac", True, atecc.check_mac, 0x06, 0, wanted, DERIVED, b"other data 13")
atecc.set_temp_key(KEY)
test("CheckMac, wrong", False, atecc.check_mac, 0x06, 0, KEY, DERIVED, b"other data 13")

# ---- AES: FIPS 197, SP 800-38A, SP 800-38B and the GCM paper ----

PLAIN = H("00112233445566778899aabbccddeeff")
CIPHER = H("69c4e0d86a7b0430d8cdb78070b4c55a")
for block in range(4):
    atecc.set_temp_key(b"k" * 16 * block + bytes(range(16)) + b"k" * (48 - 16 * block))
    test("AES encrypt", CIPHER, atecc.aes_encrypt, PLAIN, TEMP_KEY, block)
    test("AES decrypt", PLAIN, atecc.aes_decrypt, CIPHER, TEMP_KEY, block)
aes = AES(atecc, H("2b7e151628aed2a6abf7158809cf4f3c"))
PLAIN = H("6bc1bee22e409f96e93d7e117393172a")
IV = bytes(range(16))
test("AES-CBC", H("7649abac8119b246cee98e9b12e9197d"), aes.cbc_encrypt, IV, PLAIN)
test("AES-CBC back", PLAIN, aes.cbc_decrypt, IV, H("7649abac8119b246cee98e9b12e9197d"))
IV = H("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
test("AES-CTR", H("874d6191b620e3261bef6864990db6ce"), aes.ctr, IV, PLAIN)
STREAM = H("54f47b323a997b8b6a63557c9e32966f22077d09ef50ea15fabcd3ac4b3bfeda")
IV = b"n" * 12 + b"\xff" * 4  # the counter goes on with 0
test("AES-CTR, 4 bytes count", STREAM, aes.ctr, IV, bytes(32), 4)
stopped(ValueError, "AES-CBC with a short IV", aes.cbc_encrypt, IV[1:], PLAIN)
stopped(ValueError, "AES-CBC back with a short IV", aes.cbc_decrypt, IV[1:], PLAIN)
stopped(ValueError, "AES-CTR with a short counter", aes.ctr, IV[:12], PLAIN)
stopped(ValueError, "AES-CTR that does not count", aes.ctr, IV, PLAIN, 0)
stopped(ValueError, "AES-CTR that is too long", aes.ctr, IV, bytes(4097), 1)
stopped(ValueError, "AES-GCM without an IV", aes.gcm_encrypt, b"", PLAIN)
test("AES-CMAC", H("070a16b46b4d4144f79bdd9dd04a287c"), aes.cmac, PLAIN)
test("AES-CMAC, 0 bytes", H("bb1d6929e95937287fa37d129b756746"), aes.cmac, b"")
aes = AES(atecc, H("feffe9928665731c6d6a8f9467308308"))
IV = H("cafebabefacedbaddecaf888")
AAD = H("feedfacedeadbeeffeedfacedeadbeefabaddad2")
PLAIN = H(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
)
CIPHER = H(
    "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
    "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
)
TAG = H("5bc94fbc3221a5db94fae95ae7121a47")
test("AES-GCM", (CIPHER, TAG), aes.gcm_encrypt, IV, PLAIN, AAD)
test("AES-GCM back", PLAIN, aes.gcm_decrypt, IV, CIPHER, TAG, AAD)

# ---- KDF: RFC 5869, the TLS 1.2 PRF, FIPS 197 ----

atecc.set_temp_key(bytes(range(13)) + bytes(19))
KEY = H("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
test("KDF: HKDF-Extract", KEY, atecc.kdf_hkdf, b"\x0b" * 22)
atecc.set_temp_key(KEY)
KEY = H("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
test("KDF: HKDF-Expand", KEY, atecc.kdf_hkdf, bytes(range(0xF0, 0xFA)) + b"\x01")
atecc.set_temp_key(H("9bbe436ba940f017b17652849a71db35") + bytes(16))
SEED = b"test label" + H("a0ba9f936cda311827a6f796ffd5198c")
KEY = H(
    "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a"
    "6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab"
)
test("KDF: PRF", KEY, atecc.kdf_prf, SEED, TEMP_KEY, 16, 64)
atecc.set_temp_key(bytes(range(16)) * 2)
CIPHER = H("69c4e0d86a7b0430d8cdb78070b4c55a") + bytes(16)
test("KDF: AES", CIPHER, atecc.kdf_aes, H("00112233445566778899aabbccddeeff"))

# ---- ECC: RFC 6979, NIST ----

PUBLIC = H(
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
)
SIGNATURE = H(
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
)
DIGEST = host.sha256(b"sample")
test("Verify", True, atecc.verify, DIGEST, SIGNATURE, PUBLIC)
test("Verify, wrong digest", False, atecc.verify, TEXT_SHA, SIGNATURE, PUBLIC)
atecc.nonce(DIGEST, 0x43)
test("Verify from the buffer", b"\x00", atecc.execute, 0x45, 0x22, 4, SIGNATURE + PUBLIC)
atecc.nonce(DIGEST, 0x43)
atecc.read_config()
test("The same after a Read", b"\x00", atecc.execute, 0x45, 0x22, 4, SIGNATURE + PUBLIC)
if IS_NEW:  # the private key is always FFFF0000... then
    KEY = H(
        "d5ee944c1e462136d9614cf10e758cc91919afb332e133a3b9c87ef9949fedc9"
        "3bd4df0c154bf1fa726430a608c9a2f25823c810747715caaed5bdb96145f422"
    )
    test("GenKey into TempKey", KEY, atecc.temp_private_key)
    SECRET = H("01f64a266b3cdc9c184dbee2f93453c998d22bbbcafa63a807440fbc33617b0a")
    test("ECDH with TempKey", SECRET, atecc.ecdh_temp_key, PUBLIC)
else:
    test("GenKey into TempKey", 64, lambda: len(atecc.temp_private_key()))
    test("ECDH with TempKey", 32, lambda: len(atecc.ecdh_temp_key(PUBLIC)))

after = atecc.read_config()
print("configuration unchanged:", after == before)
print("sent:", {hex(opcode): count for opcode, count in guard.sent.items()})
print(counts)
print("TEST FINISHED")
