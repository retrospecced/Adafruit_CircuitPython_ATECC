# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""The functions of adafruit_atecc, on a simulated chip."""

import hashlib
import hmac
import unittest

import reference as ref
import vectors
from common import PRIVATE_KEY, PUBLIC_KEY, SHARED_KEY, ChipTest, NewChipTest, make_settings
from sim_chip import SimChip
from stand_ins import Clock

import adafruit_atecc.adafruit_atecc as base


class InfoTest(NewChipTest):
    def test_identity(self):
        self.assertEqual(self.atecc.version(), 0x6002)
        self.assertEqual(self.atecc.serial_number, "0123A1B2C3D4E5F6EE")
        self.assertEqual(self.atecc.info(0x00), bytes.fromhex("00006002"))
        self.assertFalse(self.atecc.locked)
        self.assertFalse(self.atecc.config_locked)
        self.assertFalse(self.atecc.data_locked)

    def test_wrong_chip(self):
        sim = SimChip()
        sim.config[6] = 0x20
        with self.assertRaises(RuntimeError):
            base.ATECC(sim)

    def test_no_chip(self):
        with self.assertRaises(base.ATECCError):
            base.ATECC(self.sim, address=0x35)

    def test_random_is_fixed_before_the_lock(self):
        self.assertEqual(self.atecc.random_bytes(6), b"\xff\xff\x00\x00\xff\xff")

    def test_config(self):
        self.assertEqual(self.atecc.read_config(), self.sim.config)
        settings = make_settings(self.sim)
        self.assertIn(20, self.atecc.config_differences(settings))
        self.atecc.write_config(settings)
        self.assertEqual(self.atecc.config_differences(settings), [])
        self.assertEqual(self.sim.config, settings)
        self.assertFalse(self.atecc.config_locked)
        with self.assertRaises(ValueError):
            self.atecc.write_config(settings + b"\0")

    def test_cfg_tls(self):
        """It used to have 219 bytes, with runs of 13 spaces in the middle."""
        self.assertEqual(len(base.CFG_TLS), 128)
        self.assertNotIn(b"\x20\x20", base.CFG_TLS)
        self.atecc.write_config(base.CFG_TLS)
        self.assertEqual(self.atecc.config_differences(base.CFG_TLS), [])
        # the slots 0 to 4 are P-256 private keys that may sign
        for slot in range(5):
            self.assertEqual(self.sim.key_config(slot) & 0x1D, 0x11)
            self.assertEqual(self.sim.slot_config(slot) & 0x81, 0x81)
        # nothing has moved: slots 8 to 14 are open, 15 is not, and both counters start at 0
        self.assertEqual(base.CFG_TLS[36:52], bytes(14) + b"\xaf\x8f")
        self.assertEqual(base.CFG_TLS[52:68], b"\xff\xff\xff\xff\0\0\0\0" * 2)
        self.assertEqual(base.CFG_TLS[68:92], b"\xff" * 16 + b"\0\0\x55\x55\xff\xff\0\0")

    def test_all_crcs(self):
        """The table must give the same as the bit by bit calculation in sim_chip."""
        for length in (1, 2, 7, 150):
            for seed in range(20):
                self.atecc.set_temp_key(hashlib.sha256(bytes([length, seed])).digest())
        self.assertEqual(len(self.sim.log), 80 + 3)  # it answers nothing if a CRC is wrong


class ErrorTest(ChipTest):
    def test_status(self):
        with self.assertRaises(base.ATECCError) as caught:
            self.atecc.sign(4)  # not a private key
        self.assertEqual(caught.exception.code, 0x0F)
        self.assertIsInstance(caught.exception, RuntimeError)

    def test_damaged_answer(self):
        self.sim.breaks = 1
        with self.assertRaisesRegex(RuntimeError, "CRC Mismatch"):
            self.atecc.random_bytes(32)
        self.assertEqual(len(self.atecc.random_bytes(32)), 32)

    def test_answers_are_fetched_at_once(self):
        start = Clock.now
        self.atecc.info(0)
        self.assertLess(Clock.now - start, 0.006)

    def test_watchdog(self):
        self.atecc.set_temp_key(b"k" * 32)
        with self.atecc.awake():
            Clock.sleep(1.4)
            with self.assertRaises(base.ATECCError) as caught:
                self.atecc.info(0)
        self.assertIsNone(caught.exception.code)
        self.assertEqual(self.atecc.info(0)[2], 0x60)  # it wakes up again

    def test_idle_keeps_temp_key(self):
        self.atecc.set_temp_key(b"k" * 32)
        Clock.sleep(5)
        self.assertTrue(self.atecc.state()[1] & 0x80)
        self.atecc.wakeup()
        self.atecc.sleep()
        self.assertFalse(self.atecc.state()[1] & 0x80)


class NumberTest(ChipTest):
    def test_random(self):
        numbers = [self.atecc.random(10, 20) for _ in range(200)]
        self.assertEqual(set(numbers), set(range(10, 20)))  # rnd_min was ignored before
        self.assertEqual(self.atecc.random(rnd_max=1), 0)
        self.assertEqual(self.atecc.random(7, 7), 7)
        self.assertGreater(max(self.atecc.random(0, 10**6) for _ in range(20)), 16 * 255)
        self.assertGreater(len(set(self.atecc.random_bytes(100))), 50)

    def test_counters(self):
        self.assertEqual(self.atecc.counter(1), bytes([1, 0, 0, 0]))
        self.assertEqual(self.atecc.counter(1), bytes([2, 0, 0, 0]))
        self.assertEqual(self.atecc.counter(0, False), bytes(4))
        self.assertEqual(self.sim.counters, [0, 2])  # always counted on counter 0 before

    def test_nonce(self):
        answer = self.atecc.nonce(b"n" * 20)
        wanted = hashlib.sha256(answer + b"n" * 20 + b"\x16\x00\x00").digest()
        self.assertEqual(self.sim.temp_key.value[:32], wanted)
        self.atecc.nonce(bytes(range(64)), 0x03)
        self.assertEqual(self.sim.temp_key.value, bytes(range(64)))
        self.atecc.nonce(b"b" * 64, 0x43)
        self.assertEqual(self.sim.digest_buffer, b"b" * 64)
        self.atecc.nonce(b"a" * 32, 0x83)
        self.assertEqual(self.sim.alt_key, b"a" * 32)
        with self.assertRaises(AssertionError):
            self.atecc.nonce(b"short", 0)
        with self.assertRaises(RuntimeError):
            self.atecc.nonce(b"n" * 20, 2)


class ShaTest(ChipTest):
    def test_vectors(self):
        for message, digest in vectors.SHA256:
            self.atecc.sha_start()
            self.atecc.sha_update(message)
            self.assertEqual(self.atecc.sha_digest(), digest)

    def test_pieces(self):
        """Pieces of any length; before, all but the last one had to have 64 bytes."""
        message = bytes(range(256)) * 2
        for size in (1, 15, 63, 64, 65, 200):
            self.atecc.sha_start()
            for i in range(0, len(message), size):
                self.atecc.sha_update(message[i : i + size])
            wanted = hashlib.sha256(message + b"end").digest()
            self.assertEqual(self.atecc.sha_digest(b"end"), wanted)

    def test_example(self):
        self.atecc.sha_start()
        self.atecc.sha_update(b"Nobody inspects")
        self.atecc.sha_update(b" the spammish repetition")
        wanted = "031edd7d41651593c5fe5c006fa5752b37fddff7bc4e843aa6af0c950f4b9406"  # hashlib docs
        self.assertEqual(self.atecc.sha_digest().hex(), wanted)

    def test_hmac(self):
        for key, message, wanted in vectors.HMAC_SHA256:
            self.assertEqual(self.atecc.hmac_sha256(key, message), wanted)
        for key, message, wanted in vectors.HMAC_LONG_KEYS:
            with self.assertRaises(ValueError):
                self.atecc.hmac_sha256(key, message)
            # HMAC itself replaces keys with more than 64 bytes by their digest
            key_digest = hashlib.sha256(key).digest()
            self.assertEqual(self.atecc.hmac_sha256(key_digest, message), wanted)

    def test_hmac_lengths(self):
        for length in (0, 1, 63, 64, 65, 128, 300):
            message = b"m" * length
            wanted = hmac.new(SHARED_KEY, message, "sha256").digest()
            self.assertEqual(self.atecc.hmac_sha256(4, message), wanted)
            self.assertEqual(self.atecc.hmac_sha256(SHARED_KEY, message), wanted)

    def test_pbkdf2(self):
        password, salt, rounds, wanted = vectors.PBKDF2
        self.assertEqual(self.atecc.pbkdf2_hmac_sha256(password, salt, rounds), wanted)
        wanted = hashlib.pbkdf2_hmac("sha256", SHARED_KEY, b"salt" * 20, 50)
        self.assertEqual(self.atecc.pbkdf2_hmac_sha256(4, b"salt" * 20, 50), wanted)
        self.sim.breaks = 2
        self.assertEqual(self.atecc.pbkdf2_hmac_sha256(4, b"salt" * 20, 50), wanted)
        self.sim.breaks = 3
        with self.assertRaises(base.ATECCError):
            self.atecc.pbkdf2_hmac_sha256(4, b"salt" * 20, 50)

    def test_pbkdf2_needs_a_round(self):
        """Without rounds, the result would be 32 zero bytes for every key and salt."""
        self.sim.log.clear()
        for rounds in (0, -1):
            with self.assertRaises(ValueError):
                self.atecc.pbkdf2_hmac_sha256(4, b"salt", rounds)
        # (only CircuitPython needs a check of its own for these, see on_chip.py)
        for rounds in (1.5, float("nan"), "5", None):
            with self.assertRaises(TypeError):
                self.atecc.pbkdf2_hmac_sha256(4, b"salt", rounds)
        self.assertEqual(self.sim.log, [])  # the chip was not asked

    def test_pbkdf2_does_not_repeat_what_is_forbidden(self):
        self.sim.log.clear()
        self.assert_refused(0x0F, self.atecc.pbkdf2_hmac_sha256, 13, b"salt", 1)
        self.assertEqual(len(self.sim.log), 1)


class EccTest(ChipTest):
    def test_gen_key(self):
        buffer = bytearray(64)
        self.assertIs(self.atecc.gen_key(buffer, 1), buffer)
        self.assertEqual(buffer, PUBLIC_KEY)
        old = self.atecc.gen_key(bytearray(64), 0)
        new = self.atecc.gen_key(bytearray(64), 0, True)
        self.assertNotEqual(old, new)
        self.assertEqual(self.atecc.gen_key(bytearray(64), 0), new)
        with self.assertRaises(ValueError):
            self.atecc.gen_key(bytearray(64), 16)

    def test_sign(self):
        digest = hashlib.sha256(b"message").digest()
        signature = self.atecc.ecdsa_sign(1, digest)
        self.assertTrue(ref.ecdsa_verify(PUBLIC_KEY, digest, signature))
        self.assertFalse(ref.ecdsa_verify(PUBLIC_KEY, digest[::-1], signature))

    def test_ecdh(self):
        other = b"\x11" * 32
        wanted = ref.ecdh(other, PUBLIC_KEY)
        self.assertEqual(self.atecc.ecdh(1, ref.public_key(other)), wanted)
        with self.assertRaises(AssertionError):
            self.atecc.ecdh(1, b"short")
        self.assert_refused(0x05, self.atecc.ecdh, 1, b"\x01" * 64)

    def test_ecdh_vectors(self):
        """Puts the private keys of the NIST vectors into slot 1, with encryption."""
        for public_key, private_key, secret in vectors.ECDH_P256:
            self.atecc.write_private_key(1, private_key, 4, SHARED_KEY)
            self.assertEqual(self.atecc.ecdh(1, public_key), secret)


class Old508Test(ChipTest):
    is_508 = True

    def test_commands(self):
        self.assertEqual(self.atecc.version(), 0x5000)
        self.atecc.sha_start()
        self.atecc.sha_update(b"x" * 100)
        self.assertEqual(self.atecc.sha_digest(b"yz"), hashlib.sha256(b"x" * 100 + b"yz").digest())
        for length in (0, 63, 64, 200):
            wanted = hmac.new(SHARED_KEY, b"m" * length, "sha256").digest()
            self.assertEqual(self.atecc.hmac_sha256(4, b"m" * length), wanted)
        other = b"\x11" * 32
        secret = self.atecc.ecdh(1, ref.public_key(other), 0x00)
        self.assertEqual(secret, ref.ecdh(other, PUBLIC_KEY))
        self.assertEqual(ref.public_key(PRIVATE_KEY), PUBLIC_KEY)


if __name__ == "__main__":
    unittest.main()
