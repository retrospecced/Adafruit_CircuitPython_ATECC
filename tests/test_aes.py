# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""The functions of adafruit_atecc_aes, on a simulated chip."""

import unittest

import vectors
from common import AES_KEYS, ChipTest

from adafruit_atecc.adafruit_atecc_aes import AES


class AesTest(ChipTest):
    def test_cbc(self):
        for key, iv, plain, cipher in vectors.AES_CBC:
            aes = AES(self.atecc, key)
            self.assertEqual(aes.cbc_encrypt(iv, plain), cipher)
            self.assertEqual(aes.cbc_decrypt(iv, cipher), plain)
        with self.assertRaises(ValueError):
            aes.cbc_encrypt(iv, b"15 bytes only..")

    def test_ctr(self):
        key, counter, plain, cipher = vectors.AES_CTR
        aes = AES(self.atecc, key)
        self.assertEqual(aes.ctr(counter, plain), cipher)
        self.assertEqual(aes.ctr(counter, cipher[:37]), plain[:37])
        # the counter starts again from 0 without changing the bytes before it
        two = aes.ctr(b"n" * 12 + b"\xff" * 4, bytes(32), 4)
        self.assertEqual(two[16:], aes.ctr(b"n" * 12 + bytes(4), bytes(16), 4))
        # all 256 values of one byte can be used, from any start
        stream = aes.ctr(bytes(15) + b"\x80", bytes(4096), 1)
        self.assertEqual(len({stream[i : i + 16] for i in range(0, 4096, 16)}), 256)

    def test_wrong_iv(self):
        """An IV that is too short would lose bytes, or count in the nonce."""
        aes = AES(self.atecc, bytes(16))
        self.sim.log.clear()
        for length in (0, 12, 15, 17, 32):
            for data in (b"", bytes(16), bytes(48)):
                for function in (aes.cbc_encrypt, aes.cbc_decrypt, aes.ctr):
                    with self.subTest(function=function.__name__, iv=length, data=len(data)):
                        with self.assertRaises(ValueError):
                            function(bytes(range(length)), data)
        with self.assertRaises(ValueError):
            aes.gcm_encrypt(b"", b"")  # the tag would be the secret key of GHASH
        self.assertEqual(self.sim.log, [])  # refused before anything went to the chip

    def test_repeated_counter(self):
        """Two blocks with the same counter would give away the XOR of the messages."""
        aes = AES(self.atecc, bytes(16))
        self.sim.log.clear()
        for counter_bytes, length in ((0, 32), (-1, 32), (17, 32), (1, 4097), (2, 1048577)):
            with self.subTest(counter_bytes=counter_bytes):
                with self.assertRaises(ValueError):
                    aes.ctr(bytes(16), bytes(length), counter_bytes)
        self.assertEqual(self.sim.log, [])

    def test_cmac(self):
        for key, message, mac in vectors.AES_CMAC:
            self.assertEqual(AES(self.atecc, key).cmac(message)[: len(mac)], mac)

    def test_gcm(self):
        for key, iv, aad, plain, cipher, tag in vectors.AES_GCM:
            aes = AES(self.atecc, key)
            self.assertEqual(aes.gcm_encrypt(iv, plain, aad), (cipher, tag))
            self.assertEqual(aes.gcm_decrypt(iv, cipher, tag, aad), plain)
            self.assertEqual(aes.gcm_decrypt(iv, cipher, tag[:12], aad), plain)
            for wrong in (
                (iv, cipher + b"x", tag, aad),
                (iv, cipher, tag[::-1], aad),
                (iv, cipher, tag, aad + b"x"),
                (iv, cipher, tag[:4], aad),
            ):
                with self.assertRaises(ValueError):
                    aes.gcm_decrypt(*wrong)

    def test_key_in_slot(self):
        for block in (0, 1):
            key = AES_KEYS[16 * block : 16 * block + 16]
            plain = b"a secret message"
            inside = AES(self.atecc, 9, block)
            outside = AES(self.atecc, key)
            self.assertEqual(inside.cmac(plain), outside.cmac(plain))
        with self.assertRaises(ValueError):
            AES(self.atecc, b"short")


if __name__ == "__main__":
    unittest.main()
