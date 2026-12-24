# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
Compares adafruit_atecc_host with the results of Microchip's CryptoAuthLib for the same inputs.
"""

import unittest

import stand_ins  # noqa: F401  (must come before the library)
from host_vectors import RESULTS, fill

from adafruit_atecc import adafruit_atecc_host as host

SERIAL, OTP, KEY = fill(1, 9), fill(2, 64), fill(3, 32)
TEMP_KEY, CHALLENGE = fill(4, 64)[:32], fill(7, 32)


def names(start):
    """The results of one function, with mode and param2 as numbers"""
    for name, value in RESULTS.items():
        if name.startswith(start + "_") and name[len(start) + 1] in "0123456789abcdef":
            parts = name[len(start) + 1 :].split("_")
            yield int(parts[0], 16), int(parts[1], 16), parts[2:], bytes.fromhex(value)


class HostTest(unittest.TestCase):
    def check(self, start, function, count):
        """count: how many results there have to be, so that none is skipped unnoticed"""
        found = list(names(start))
        self.assertEqual(len(found), count)
        for mode, param_2, more, wanted in found:
            with self.subTest(start, mode=mode, param_2=param_2, more=more):
                self.assertEqual(function(mode, param_2, more), wanted)

    def test_nonce(self):
        self.check("nonce", lambda mode, p2, _: host.nonce(fill(6, 32), fill(5, 20), mode, p2), 2)

    def test_mac(self):
        def mac(mode, key_id, _):
            first = TEMP_KEY if mode & 2 else KEY
            second = TEMP_KEY if mode & 1 else CHALLENGE
            return host.mac(SERIAL, mode, key_id, first, second, OTP)

        self.check("mac", mac, 11)

    def test_check_mac(self):
        def check_mac(mode, _key_id, _):
            first = TEMP_KEY if mode & 2 else KEY
            second = TEMP_KEY if mode & 1 else CHALLENGE
            otp = OTP if mode & 0x20 else b""
            return host.check_mac(SERIAL, first, second, fill(8, 13), otp)

        self.check("check_mac", check_mac, 6)

    def test_hmac(self):
        self.check(
            "hmac",
            lambda mode, key_id, _: host.hmac_command(SERIAL, KEY, TEMP_KEY, mode, key_id, OTP),
            5,
        )

    def test_gen_dig(self):
        def gen_dig(zone, key_id, more):
            value = fill(9, 32) if zone == 3 else KEY
            extra = fill(9, 4) if more else b""
            if zone == 4:
                extra = (0x12345).to_bytes(4, "little")
            elif zone == 5:
                # Slot 9, "slot_locked = 1", which CryptoAuthLib puts into the message as it is
                extra = bytes.fromhex("208f013c01")
            return host.gen_dig(SERIAL, TEMP_KEY, value, zone, key_id, extra)

        self.check("gen_dig", gen_dig, 8)

    def test_derive_key(self):
        def derive_key(mode, slot, _):
            return host.derive_key(SERIAL, TEMP_KEY, KEY, mode, slot)

        self.check("derive_key", derive_key, 1)
        self.check(
            "derive_key_mac", lambda mode, slot, _: host.derive_key_mac(SERIAL, KEY, mode, slot), 1
        )

    def test_encrypted_writes(self):
        result = host.encrypt_write(SERIAL, TEMP_KEY, 0xC2, 0x0148, fill(10, 32))
        self.assertEqual(result[0].hex(), RESULTS["write_data"])
        self.assertEqual(result[1].hex(), RESULTS["write_mac"])
        result = host.encrypt_private_key(SERIAL, TEMP_KEY, 9, fill(10, 32))
        self.assertEqual(result[0].hex(), RESULTS["priv_write_data"])
        self.assertEqual(result[1].hex(), RESULTS["priv_write_mac"])

    def test_gen_key(self):
        def gen_key(mode, slot, _):
            other = fill(12, 3) if mode & 0x10 else b""
            return host.gen_key_digest(SERIAL, TEMP_KEY, fill(11, 64), mode, slot, other)

        self.check("gen_key", gen_key, 3)

    def test_sign_message(self):
        def sign_message(mode, slot, _):
            return host.sign_message(
                SERIAL,
                TEMP_KEY,
                mode & 0x40,
                slot,
                b"\x20\x8f",
                b"\x01\x3c",
                11 | 0x10 | 0x40,
                mode != 0x40,
                mode & 1,
            )

        self.check("sign_message", sign_message, 3)
        self.check("sign_other", lambda *args: host.verify_other_data(sign_message(*args)), 3)

    def test_verify_mac(self):
        def verify_mac(mode, key_id, _):
            digest, salt = TEMP_KEY, fill(14, 64)
            if mode & 0x20:
                digest, salt = salt[:32], salt[32:]
            return host.verify_mac(KEY, digest, salt[:32], fill(13, 64), mode, key_id)

        self.check("verify_mac", verify_mac, 2)

    def test_secure_boot(self):
        digest, signature = fill(15, 32), fill(13, 64)
        cipher, mac = host.secure_boot_mac(KEY, TEMP_KEY, digest, signature, 0x85)
        self.assertEqual(cipher.hex(), RESULTS["secure_boot_digest"])
        self.assertEqual(mac.hex(), RESULTS["secure_boot_mac_85"])
        mac = host.secure_boot_mac(KEY, TEMP_KEY, digest, b"", 0x86)[1]
        self.assertEqual(mac.hex(), RESULTS["secure_boot_mac_86_digest"])

    def test_io_decrypt(self):
        for length in (32, 64):
            answer = fill(16, 64)[:length] + fill(17, 32)
            self.assertEqual(host.io_decrypt(KEY, answer).hex(), RESULTS[f"io_decrypt_{length}"])


if __name__ == "__main__":
    unittest.main()
