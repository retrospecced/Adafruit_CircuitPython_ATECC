# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""The functions of adafruit_atecc_commands, on a simulated chip."""

import hashlib
import hmac
import unittest

import reference as ref
import vectors
from common import (
    AES_KEYS,
    IO_KEY,
    OTP,
    PRIVATE_KEY,
    PUBLIC_KEY,
    SHARED_KEY,
    ChipTest,
    NewChipTest,
    public_slot,
)
from sim_chip import SimChip

from adafruit_atecc import adafruit_atecc_commands as commands
from adafruit_atecc import adafruit_atecc_host as host
from adafruit_atecc.adafruit_atecc import ATECCError, slot_address

DIGEST = hashlib.sha256(b"message").digest()
TEMP = b"temporary key".ljust(32, b".")


class InfoTest(ChipTest):
    def test_info(self):
        self.assertTrue(self.atecc.key_valid(0))
        self.assertFalse(self.atecc.key_valid(11))
        self.assertEqual(self.atecc.state(), bytes([0x10, 0]))
        self.atecc.set_temp_key(TEMP)
        self.assertEqual(self.atecc.state(), bytes([0x10, 0x80]))
        self.assert_refused(0x03, self.atecc.gpio)

    def test_self_test(self):
        self.assertEqual(self.atecc.self_test(), 0)
        self.sim.failed_tests = 0x20
        self.assertEqual(self.atecc.self_test(), 0x20)
        self.assertEqual(self.atecc.self_test(0x10), 0)
        self.assertEqual(self.atecc.self_test(0), 0x20)

    def test_authorize_and_latch(self):
        self.assert_refused(0x0F, self.atecc.hmac_sha256, 10, b"x")
        self.assert_refused(0x0F, self.atecc.hmac_sha256, 15, b"x")
        self.assert_refused(0x0F, self.atecc.latch, True)
        self.assertFalse(self.atecc.authorize(4, SHARED_KEY[::-1]))
        self.assertFalse(self.atecc.latch())
        self.assertTrue(self.atecc.authorize(4, SHARED_KEY))
        wanted = hmac.new(b"ten" + bytes(29), b"x", "sha256").digest()
        self.assertEqual(self.atecc.hmac_sha256(10, b"x"), wanted)
        self.assertTrue(self.atecc.latch(True))
        self.atecc.wakeup()
        self.atecc.sleep()  # forgets the authorization, but not the latch
        self.assert_refused(0x0F, self.atecc.hmac_sha256, 10, b"x")
        wanted = hmac.new(b"fifteen" + bytes(25), b"x", "sha256").digest()
        self.assertEqual(self.atecc.hmac_sha256(15, b"x"), wanted)
        self.assertTrue(self.atecc.authorize(4, SHARED_KEY))
        self.assertFalse(self.atecc.latch(False))

    def test_counter(self):
        self.atecc.counter(1)
        self.assertEqual(self.atecc.counter_value(1), 1)
        self.sim.counters[0] = 0x12345
        self.assertEqual(self.atecc.counter_value(), 0x12345)
        self.atecc.hmac_sha256(14, b"x")  # limited use
        self.assertEqual(self.atecc.counter_value(), 0x12346)


class MemoryTest(ChipTest):
    def test_addresses(self):
        # from the table in the data sheet of the ATECC508A
        self.assertEqual(slot_address(7, 1), 0x0138)
        self.assertEqual(slot_address(8, 3), 0x0340)
        self.assertEqual(slot_address(15, 2), 0x0278)
        self.assertEqual(slot_address(9, 1, 5), 0x014D)
        for wrong in ((16,), (-1,), (0, 2), (8, 13), (9, 3), (9, 0, 8)):
            with self.assertRaises(ValueError):
                slot_address(*wrong)

    def test_plain(self):
        for block in range(13):
            self.atecc.write_slot(8, bytes([block]) * 32, block)
        self.atecc.write_slot(8, b"word", 1, 2)
        content = bytearray(b"".join(bytes([block]) * 32 for block in range(13)))
        content[40:44] = b"word"
        self.assertEqual(self.atecc.read_slot(8), content)
        self.assertEqual(self.atecc.read(2, slot_address(8, 1, 2)), b"word")
        self.assertEqual(self.atecc.read_slot(12), public_slot(PUBLIC_KEY))
        self.assert_refused(0x0F, self.atecc.read_slot, 4)
        self.assert_refused(0x0F, self.atecc.write_slot, 4, bytes(32))
        with self.assertRaises(ValueError):
            self.atecc.write_slot(8, b"abc")

    def test_short_last_block(self):
        """
        The last block of slots 0-7 and 9-15 has only 4 or 8 bytes. The data sheets allow 32
        bytes there: a read adds zeros, a write ignores the rest.
        """
        self.sim.config[32:34] = bytes(2)  # slot 6: anybody can read and write it
        for slot, length in ((6, 36), (12, 72)):
            content = bytes(range(1, length + 1))
            whole = length // 32 * 32
            for start in range(0, length, 32):
                part = content[start : start + 32]
                self.atecc.write_slot(slot, part + b"?" * (32 - len(part)), start // 32)
            self.assertEqual(self.atecc.read_slot(slot), content)
            last = self.atecc.read(2, slot_address(slot, length // 32), 32)
            self.assertEqual(last, content[whole:] + bytes(32 - length % 32))
        # secret slots refuse 4 bytes, so this is the only way to their last bytes
        self.atecc.write_encrypted(3, 1, b"last" + b"?" * 28, 4, SHARED_KEY)
        self.assertEqual(self.sim.slots[3][32:], b"last")
        self.assertEqual(self.atecc.read_encrypted(3, 1, 4, SHARED_KEY), b"last" + bytes(28))
        self.assert_refused(0x0F, self.atecc.read, 2, slot_address(3, 1))
        for address in (0x0200, 0x0360, 0x0D40):  # blocks that are not there at all
            self.assert_refused(0x03, self.atecc.read, 2, address, 32)

    def test_open_chip(self):
        """Before the lock, a real ATECC608B refuses all reads of slots with the same code."""
        atecc = commands.ATECCFull(SimChip())
        for address in (0x0100, 0x0160, 0x0200, 0x0260, 0x0360, 0x0D40):
            self.assert_refused(0x0F, atecc.read, 2, address, 32)

    def test_encrypted(self):
        new = hashlib.sha256(b"new").digest()
        self.assert_refused(0x0F, self.atecc.write_slot, 3, new)
        self.assert_refused(0x01, self.atecc.write_encrypted, 3, 0, new, 4, bytes(32))
        self.sim.log.clear()
        self.atecc.write_encrypted(3, 0, new, 4, SHARED_KEY)
        self.assertEqual(self.sim.slots[3][:32], new)
        self.assertEqual(self.atecc.read_encrypted(3, 0, 4, SHARED_KEY), new)
        self.assertNotEqual(self.atecc.read_encrypted(3, 0, 4, bytes(32)), new)
        for _opcode, _mode, _param, data in self.sim.log:
            self.assertNotIn(new, data)  # it never crossed the wires in the clear

    def test_encrypted_with_no_mac(self):
        """The key for the encryption may have NoMac set. GenDig needs 4 more bytes then."""
        self.sim.config[20 + 2 * 4] |= 0x10
        self.test_encrypted()
        self.test_private_key()

    def test_private_key(self):
        private = hashlib.sha256(b"private").digest()
        self.atecc.write_private_key(1, private, 4, SHARED_KEY)
        self.assertEqual(self.atecc.gen_key(bytearray(64), 1), ref.public_key(private))
        self.assert_refused(0x0F, self.atecc.write_private_key, 1, private)
        self.assert_refused(0x01, self.atecc.write_private_key, 1, private, 4, bytes(32))
        with self.assertRaises(ValueError):
            self.atecc.write_private_key(1, private[1:])

    def test_otp(self):
        self.assertEqual(self.atecc.read_otp(), OTP)
        self.assert_refused(0x0F, self.atecc.write_otp, 0, bytes(32))
        with self.assertRaises(ValueError):
            self.atecc.write_otp(2, bytes(32))


class SharedKeyTest(ChipTest):
    def temp_key(self):
        """Puts something random into TempKey and returns it."""
        answer = self.atecc.nonce(b"n" * 20)
        return host.nonce(answer, b"n" * 20)

    def test_derive_nonce(self):
        old = self.temp_key()
        new = self.atecc.derive_nonce(b"m" * 20)
        self.assertEqual(new, host.nonce(old, b"m" * 20, 0, 0x8000))
        self.assertEqual(self.sim.temp_key.value[:32], new)

    def test_mac(self):
        for mode in (0x00, 0x01, 0x02, 0x10, 0x20, 0x40, 0x41, 0x72):
            temp = self.temp_key()
            first = temp if mode & 2 else SHARED_KEY
            second, sent = (temp, b"") if mode & 1 else (DIGEST, DIGEST)
            with self.subTest(mode=mode):
                wanted = host.mac(self.serial, mode, 4, first, second, OTP)
                self.assertEqual(self.atecc.mac(mode, 4, sent), wanted)
        self.assert_refused(0x0F, self.atecc.mac, 0, 13, DIGEST)  # NoMac
        self.atecc.set_temp_key(TEMP)
        self.assert_refused(0x0F, self.atecc.mac, 1, 4)  # the source flag does not fit
        wanted = host.mac(self.serial, 0x05, 4, SHARED_KEY, TEMP)
        self.assertEqual(self.atecc.mac(0x05, 4), wanted)

    def test_check_mac(self):
        other = bytes(range(13))
        for mode in (0x00, 0x01, 0x02, 0x20, 0x21):
            temp = self.temp_key()
            first = temp if mode & 2 else SHARED_KEY
            second = temp if mode & 1 else DIGEST
            otp = OTP if mode & 0x20 else b""
            response = host.check_mac(self.serial, first, second, other, otp)
            with self.subTest(mode=mode):
                self.assertTrue(self.atecc.check_mac(mode, 4, response, DIGEST, other))
                self.temp_key()
                self.assertFalse(self.atecc.check_mac(mode, 4, response[::-1], DIGEST, other))
        with self.assertRaises(ValueError):
            self.atecc.check_mac(0, 4, b"short")

    def test_mac_fits_check_mac(self):
        """The usual way to prove something from one chip to another: MAC and CheckMac"""
        response = self.atecc.mac(0x00, 4, DIGEST)
        other = bytes((0x08, 0x00, 4, 0)) + bytes(9)
        self.assertTrue(self.atecc.check_mac(0x00, 4, response, DIGEST, other))

    def test_gen_dig(self):
        config = self.sim.config
        settings = config[20 + 8 : 22 + 8] + config[96 + 8 : 98 + 8] + b"\x01"
        self.sim.counters[1] = 0x12345
        for zone, key_id, value, sent, extra in (
            (0, 2, config[64:96], b"", b""),
            (1, 1, OTP[32:], b"", b""),
            (2, 4, SHARED_KEY, b"", b""),
            (2, 4, SHARED_KEY, b"abcd", b""),  # not NoMac: ignored
            (2, 13, b"thirteen" + bytes(24), b"abcd", b"abcd"),
            (3, 5, DIGEST, DIGEST, b""),
            (3, 0x8005, DIGEST, DIGEST, b""),
            (4, 1, b"", b"", (0x12345).to_bytes(4, "little")),
            (5, 4, b"", b"", settings),
        ):
            temp = self.temp_key()
            with self.subTest(zone=zone, key_id=key_id):
                self.atecc.gen_dig(zone, key_id, sent)
                wanted = host.gen_dig(self.serial, temp, value, zone, key_id, extra)
                self.assertEqual(self.sim.temp_key.value[:32], wanted)
                self.assertTrue(self.atecc.state()[0] & 0x20)

    def test_derive_key(self):
        temp = self.temp_key()
        self.atecc.derive_key(5, 0, SHARED_KEY)
        wanted = host.derive_key(self.serial, temp, SHARED_KEY, 0, 5)
        self.assertEqual(self.sim.slots[5][:32], wanted)
        message = b"with the new key"
        self.assertEqual(
            self.atecc.hmac_sha256(5, message), hmac.new(wanted, message, "sha256").digest()
        )
        self.temp_key()
        self.assert_refused(0x01, self.atecc.derive_key, 5, 0, bytes(32))
        self.assert_refused(0x03, self.atecc.derive_key, 5, 0)
        old = bytes(self.sim.slots[6][:32])
        self.atecc.set_temp_key(TEMP)
        self.atecc.derive_key(6, 0x04)
        self.assertEqual(self.sim.slots[6][:32], host.derive_key(self.serial, TEMP, old, 0x04, 6))
        self.temp_key()
        self.assert_refused(0x0F, self.atecc.derive_key, 4)

    def test_hmac_is_only_for_508(self):
        self.temp_key()
        self.assert_refused(0x03, self.atecc.hmac, 0, 4)


class HmacCommandTest(ChipTest):
    is_508 = True

    def test_hmac(self):
        for mode in (0x00, 0x10, 0x20, 0x40):
            temp = host.nonce(self.atecc.nonce(b"n" * 20), b"n" * 20)
            wanted = host.hmac_command(self.serial, SHARED_KEY, temp, mode, 4, OTP)
            self.assertEqual(self.atecc.hmac(mode, 4), wanted)

    def test_first_command(self):
        """
        In an ATECC508A, reading the serial number erases TempKey. So a new object must know it
        before the nonce of its first command.
        """
        new = hashlib.sha256(b"new").digest()
        commands.ATECCFull(self.sim).write_encrypted(3, 0, new, 4, SHARED_KEY)
        self.assertEqual(commands.ATECCFull(self.sim).read_encrypted(3, 0, 4, SHARED_KEY), new)
        commands.ATECCFull(self.sim).write_private_key(1, new, 4, SHARED_KEY)
        self.assertTrue(commands.ATECCFull(self.sim).authorize(4, SHARED_KEY))
        atecc = commands.ATECCFull(self.sim)
        atecc.nonce(b"n" * 20)
        atecc.derive_key(5, 0, SHARED_KEY)


class ShaTest(ChipTest):
    def test_save_and_restore(self):
        start = b"the same start" * 9
        self.atecc.sha_start()
        self.atecc.sha_update(start)
        saved = self.atecc.sha_save()
        # 117 bytes: one block is in the state, and the rest is kept by the library
        self.assertEqual(saved[0], start[64:])
        self.assertEqual(saved[1][:4], bytes((64, 0, 0, 0)))
        self.assertEqual(len(saved[1]), 36)
        for end in (b"one", b"two" * 50, b""):
            self.atecc.sha_restore(saved)
            self.assertEqual(self.atecc.sha_digest(end), hashlib.sha256(start + end).digest())
        self.atecc.execute(0x47, 0x04, 4)
        self.assert_refused(0x0F, self.atecc.sha_save)  # not for HMAC

    def test_targets(self):
        self.atecc.set_temp_key(TEMP)
        self.atecc.sha_start()
        self.atecc.sha_digest(b"x", 0xC2)
        self.assertEqual(self.sim.temp_key.value[:32], TEMP)
        self.atecc.sha_start()
        self.atecc.sha_digest(b"message", 0x42)
        self.assertEqual(self.sim.digest_buffer[:32], DIGEST)
        self.atecc.sha_start()
        self.atecc.sha_digest(b"message")
        self.assertTrue(ref.ecdsa_verify(PUBLIC_KEY, DIGEST, self.atecc.sign(1)))

    def test_public_key(self):
        self.atecc.sha_start()
        self.atecc.sha_update(b"before")
        self.atecc.sha_public_key(12)
        self.atecc.sha_update(b"after")
        wanted = hashlib.sha256(b"before" + PUBLIC_KEY + b"after").digest()
        self.assertEqual(self.atecc.sha_digest(), wanted)


class Sha508Test(ChipTest):
    is_508 = True

    def test_public_key(self):
        before = b"before".ljust(64, b".")
        self.atecc.sha_start()
        self.atecc.sha_update(before[:6])
        self.sim.log.clear()
        with self.assertRaises(ValueError):
            self.atecc.sha_public_key(12)
        self.assertEqual(self.sim.log, [])  # nothing was sent, so nothing is lost
        self.atecc.sha_update(before[6:])
        self.atecc.sha_public_key(12)
        self.atecc.sha_update(b"after")
        wanted = hashlib.sha256(before + PUBLIC_KEY + b"after").digest()
        self.assertEqual(self.atecc.sha_digest(), wanted)

    def test_refused(self):
        """An error ends the calculation, so that there is no digest of half a message."""
        self.atecc.sha_start()
        self.assert_refused(0x03, self.atecc.execute, 0x47, 0x01, 6, b"before")
        self.assert_refused(0x0F, self.atecc.sha_digest, b"after")


class SignatureTest(ChipTest):
    def test_verify_vectors(self):
        for message, public_key, signature, is_valid in vectors.ECDSA_P256:
            digest = hashlib.sha256(message).digest()
            self.assertEqual(self.atecc.verify(digest, signature, public_key), is_valid)

    def test_verify(self):
        message, _private, public_key, _k, signature = vectors.ECDSA_SIGN
        digest = hashlib.sha256(message).digest()
        for key in (public_key, 12):
            self.assertTrue(self.atecc.verify(digest, signature, key))
            self.assertFalse(self.atecc.verify(DIGEST, signature, key))
            self.assertTrue(self.atecc.verify_with_proof(digest, signature, key, IO_KEY))
            self.assertFalse(self.atecc.verify_with_proof(DIGEST, signature, key, IO_KEY))
            with self.assertRaisesRegex(ATECCError, "proof"):
                self.atecc.verify_with_proof(digest, signature, key, bytes(32))
        with self.assertRaises(ValueError):
            self.atecc.verify(digest, signature, b"short")
        self.assert_refused(0x05, self.atecc.verify, digest, signature, b"\x01" * 64)

    def test_sign_buffer(self):
        self.atecc.nonce(DIGEST, 0x43)
        self.assertTrue(ref.ecdsa_verify(PUBLIC_KEY, DIGEST, self.atecc.sign_buffer(1)))

    def test_sign_internal(self):
        for include_serial in (False, True):
            temp = host.nonce(self.atecc.nonce(b"n" * 20), b"n" * 20)
            public_key = self.atecc.gen_key_digest(0)
            temp = host.gen_key_digest(self.serial, temp, public_key, 0x08, 0)
            self.assertEqual(self.sim.temp_key.value[:32], temp)
            flags = self.atecc.state()[0]
            self.assertEqual(flags, 0x40)
            mode = 0x40 if include_serial else 0
            settings = self.sim.config[20:22], self.sim.config[96:98]
            message = host.sign_message(self.serial, temp, mode, 1, *settings, flags)
            signature = self.atecc.sign_internal(1, include_serial)
            digest = hashlib.sha256(message).digest()
            self.assertTrue(ref.ecdsa_verify(PUBLIC_KEY, digest, signature))

    def test_gen_key_digest(self):
        temp = host.nonce(self.atecc.nonce(b"n" * 20), b"n" * 20)
        old = self.atecc.gen_key(bytearray(64), 0)
        new = self.atecc.gen_key_digest(0, True)
        self.assertNotEqual(old, new)
        wanted = host.gen_key_digest(self.serial, temp, new, 0x0C, 0)
        self.assertEqual(self.sim.temp_key.value[:32], wanted)

    def test_validate_public_key(self):
        """The parent key 1 signs the public key in slot 11; slot 12 has the parent's."""
        key = ref.public_key(b"\x22" * 32)
        content = public_slot(key) + bytes(24)
        for block in range(3):
            self.atecc.write_slot(11, content[block * 32 : block * 32 + 32], block)
        self.assert_refused(0x0F, self.atecc.verify, DIGEST, bytes(64), 11)
        for invalidate in (False, True):
            signature, other = self.sign_public_key(invalidate)
            self.assertFalse(self.atecc.validate_public_key(11, signature[::-1], other, invalidate))
            signature, other = self.sign_public_key(invalidate)
            self.assertTrue(self.atecc.validate_public_key(11, signature, other, invalidate))
            self.assertEqual(self.atecc.key_valid(11), not invalidate)
            if not invalidate:
                signature = ref.ecdsa_sign(b"\x22" * 32, DIGEST, 1234567)
                self.assertTrue(self.atecc.verify(DIGEST, signature, 11))
                self.assert_refused(0x0F, self.atecc.write_slot, 11, bytes(32))

    def sign_public_key(self, invalidate):
        temp = host.nonce(self.atecc.nonce(b"n" * 20), b"n" * 20)
        self.atecc.public_key_digest(11, b"abc")
        public_key = ref.public_key(b"\x22" * 32)
        temp = host.gen_key_digest(self.serial, temp, public_key, 0x10, 11, b"abc")
        settings = self.sim.config[42:44], self.sim.config[118:120]
        message = host.sign_message(
            self.serial, temp, int(invalidate), 1, *settings, 0x4B, True, invalidate
        )
        digest = hashlib.sha256(message).digest()
        signature = ref.ecdsa_sign(PRIVATE_KEY, digest, 7654321)
        return signature, host.verify_other_data(message)

    def test_validate_certificate_key(self):
        key = ref.public_key(b"\x22" * 32)
        content = public_slot(key) + bytes(24)
        for block in range(3):
            self.atecc.write_slot(11, content[block * 32 : block * 32 + 32], block)
        self.atecc.sha_start()
        self.atecc.sha_update(b"certificate for ")
        self.atecc.sha_public_key(11)
        digest = self.atecc.sha_digest(b" end")
        self.assertEqual(digest, hashlib.sha256(b"certificate for " + key + b" end").digest())
        signature = ref.ecdsa_sign(PRIVATE_KEY, digest, 987654)
        self.assertTrue(self.atecc.validate_certificate_key(11, signature))
        self.assertTrue(self.atecc.key_valid(11))


class EcdhTest(ChipTest):
    other_private = b"\x33" * 32

    def setUp(self):
        super().setUp()
        self.other = ref.public_key(self.other_private)
        self.secret = ref.ecdh(self.other_private, PUBLIC_KEY)

    def test_temp_key(self):
        public_key = self.atecc.temp_private_key()
        wanted = ref.ecdh(self.other_private, public_key)
        self.assertEqual(self.atecc.ecdh_temp_key(self.other), wanted)
        self.assert_refused(0x0F, self.atecc.ecdh_temp_key, self.other)  # it is used up

    def test_encrypted(self):
        self.assertEqual(self.atecc.ecdh_encrypted(1, self.other, IO_KEY), self.secret)
        self.assertNotEqual(self.atecc.ecdh_encrypted(1, self.other, bytes(32)), self.secret)

    def test_targets(self):
        self.assertEqual(self.atecc.ecdh(1, self.other, 0x08), b"\x00")
        self.assertEqual(self.sim.temp_key.value[:32], self.secret)
        public_key = self.atecc.gen_key(bytearray(64), 2)
        self.assertEqual(self.atecc.ecdh(2, self.other, 0x00), b"\x00")
        self.assertEqual(self.sim.slots[3][:32], ref.ecdh(self.other_private, public_key))


class KdfTest(ChipTest):
    def test_hkdf_vectors(self):
        for salt, keying_material, info, pseudorandom_key, wanted in vectors.HKDF:
            self.atecc.set_temp_key(salt + bytes(32 - len(salt)))
            self.assertEqual(self.atecc.kdf_hkdf(keying_material), pseudorandom_key)
            self.atecc.set_temp_key(pseudorandom_key)
            self.assertEqual(self.atecc.kdf_hkdf(info + b"\x01"), wanted)

    def test_prf_vector(self):
        secret, seed, label, wanted = vectors.TLS12_PRF
        self.atecc.set_temp_key(secret + bytes(16))
        result = self.atecc.kdf_prf(label + seed, key_length=16, length=64)
        self.assertEqual(result, wanted)
        self.atecc.set_temp_key(secret + bytes(16))
        self.assertEqual(self.atecc.kdf_prf(label + seed, key_length=16), wanted[:32])
        with self.assertRaises(ValueError):
            self.atecc.kdf_prf(b"", length=48)

    def test_aes_vectors(self):
        for key, plain, cipher in vectors.AES_ECB:
            self.atecc.set_temp_key(b"k" * 16 + key)
            self.assertEqual(self.atecc.kdf_aes(plain, key_block=1), cipher + bytes(16))
        with self.assertRaises(ValueError):
            self.atecc.kdf_aes(b"short")

    def test_targets(self):
        wanted = hmac.new(SHARED_KEY, b"x", "sha256").digest()
        self.assertEqual(self.atecc.kdf_hkdf(b"x", 4), wanted)
        answer = self.atecc.kdf_hkdf(b"x", 4, commands.KDF_TO_ENCRYPTED_OUTPUT)
        self.assertEqual(host.io_decrypt(IO_KEY, answer), wanted)
        self.atecc.kdf_hkdf(b"x", 4, commands.KDF_TO_TEMP_KEY)
        self.assertEqual(self.sim.temp_key.value[:32], wanted)
        self.atecc.kdf_hkdf(b"y", 4, commands.KDF_TO_TEMP_KEY_UPPER)
        self.assertEqual(self.sim.temp_key.value[:32], wanted)
        upper = hmac.new(SHARED_KEY, b"y", "sha256").digest()
        self.assertEqual(self.sim.temp_key.value[32:], upper)
        self.atecc.kdf_hkdf(b"x", 4, commands.KDF_TO_ALT_KEY)
        self.assertEqual(self.sim.alt_key, wanted)
        self.atecc.kdf_hkdf(b"x", 4, commands.KDF_TO_SLOT, 6)
        self.assertEqual(self.sim.slots[6][:32], wanted)
        # the key in the upper half of TempKey, with the general method
        result = self.atecc.kdf(0x40 | 0x10 | 0x01, 0, 0x02 | 1 << 24, b"z")
        self.assertEqual(result, hmac.new(upper, b"z", "sha256").digest())

    def test_encrypted_64_bytes(self):
        secret, seed, label, wanted = vectors.TLS12_PRF
        self.atecc.set_temp_key(secret + bytes(16))
        answer = self.atecc.kdf_prf(
            label + seed, key_length=16, length=64, target=commands.KDF_TO_ENCRYPTED_OUTPUT
        )
        self.assertEqual(host.io_decrypt(IO_KEY, answer), wanted)

    def test_encryption_that_the_settings_demand(self):
        """ChipOptions can encrypt the answers of KDF and ECDH, whatever the command says."""
        secret, seed, label, wanted = vectors.TLS12_PRF
        clear = [self.atecc.kdf_hkdf(b"x", 4), self.atecc.ecdh(1, PUBLIC_KEY)]
        self.sim.config[91] = 0x75  # ECDHProt and KDFProt = 1
        encrypted = [self.atecc.kdf_hkdf(b"x", 4), self.atecc.ecdh(1, PUBLIC_KEY)]
        for length in (32, 64):
            self.atecc.set_temp_key(secret + bytes(16))
            clear.append(wanted[:length])
            encrypted.append(self.atecc.kdf_prf(label + seed, key_length=16, length=length))
        for one, other in zip(clear, encrypted):
            self.assertEqual(len(other), len(one) + 32)
            self.assertEqual(host.io_decrypt(IO_KEY, other), one)

    def test_prf_for_aead(self):
        """Two keys of 32 bytes, from bytes 32-95: one stays in the chip, the other comes out."""
        secret, seed, label, wanted = vectors.TLS12_PRF
        wanted += vectors.TLS12_PRF_MORE
        message = label + seed
        for options in (0x70, 0x75):  # never encrypted
            self.sim.config[91] = options
            self.atecc.set_temp_key(secret + bytes(16))
            answer = self.atecc.kdf(0x00, 0, 0x600 | len(message) << 24, message)
            self.assertEqual(answer, wanted[64:96])
            self.assertEqual(self.sim.temp_key.value[:32], wanted[32:64])


class SecureBootTest(ChipTest):
    signature = ref.ecdsa_sign(PRIVATE_KEY, DIGEST, 424242)

    def test_digest(self):
        atecc = self.atecc
        self.assertFalse(atecc.secure_boot(5, bytes(32), self.signature))
        self.assertTrue(atecc.secure_boot(5, DIGEST, self.signature))
        self.assertFalse(atecc.secure_boot(6, DIGEST))
        self.assertTrue(atecc.secure_boot(7, DIGEST, self.signature))
        self.assertTrue(atecc.secure_boot(6, DIGEST))
        self.assertEqual(self.sim.slots[8][:32], DIGEST)

    def test_proof(self):
        atecc = self.atecc
        self.assertTrue(atecc.secure_boot_with_proof(7, DIGEST, self.signature, IO_KEY))
        self.assertTrue(atecc.secure_boot_with_proof(5, DIGEST, self.signature, IO_KEY))
        self.assertTrue(atecc.secure_boot_with_proof(6, DIGEST, b"", IO_KEY, True))
        self.assertFalse(atecc.secure_boot_with_proof(6, bytes(32), b"", IO_KEY, True))

    def test_stored_signature(self):
        self.sim.config[70] = 0x02
        self.assertTrue(self.atecc.secure_boot(7, DIGEST, self.signature))
        self.assertEqual(self.sim.slots[8][:64], self.signature)
        self.assertTrue(self.atecc.secure_boot(6, DIGEST))
        self.assertTrue(self.atecc.secure_boot_with_proof(6, DIGEST, self.signature, IO_KEY, True))

    def test_latch(self):
        self.sim.config[70] = 0x0B  # SecureBootPersistentEnable
        self.assert_refused(0x0F, self.atecc.hmac_sha256, 15, b"x")
        self.assertTrue(self.atecc.secure_boot(5, DIGEST, self.signature))
        self.assertEqual(len(self.atecc.hmac_sha256(15, b"x")), 32)


class AesBlockTest(ChipTest):
    def test_blocks(self):
        for key, plain, cipher in vectors.AES_ECB:
            self.atecc.set_temp_key(b"k" * 32 + key + b"k" * 16)
            self.assertEqual(self.atecc.aes_encrypt(plain, key_block=2), cipher)
            self.assertEqual(self.atecc.aes_decrypt(cipher, key_block=2), plain)
        wanted = ref.aes_encrypt(AES_KEYS[16:], bytes(16))
        self.assertEqual(self.atecc.aes_encrypt(bytes(16), 9, 1), wanted)
        self.assert_refused(0x0F, self.atecc.aes_encrypt, bytes(16), 4)  # no AES key
        with self.assertRaises(ValueError):
            self.atecc.aes_encrypt(bytes(15))
        with self.assertRaises(ValueError):
            self.atecc.aes_gfm(bytes(15), bytes(16))


class UnlockedTest(NewChipTest):
    """What does not work before the configuration zone is locked"""

    def test_slots_are_refused(self):
        for function, *arguments in (
            (self.atecc.gen_key, bytearray(64), 0),
            (self.atecc.sign, 0),
            (self.atecc.hmac_sha256, 4, b"x"),
            (self.atecc.write_slot, 4, bytes(32)),
            (self.atecc.write_private_key, 0, bytes(32)),
            (self.atecc.derive_key, 4),
            (self.atecc.read_slot, 8),
            (self.atecc.read_otp,),
            (self.atecc.counter,),
        ):
            with self.subTest(function.__name__):
                self.assert_refused(0x0F, function, *arguments)

    def test_what_works(self):
        """The same as on the real chip, see on_chip.py"""
        self.assert_refused(0x0F, self.atecc.kdf_hkdf, b"x")
        self.atecc.set_temp_key(TEMP)
        self.assert_refused(0x0F, self.atecc.kdf_hkdf, b"x")
        self.assert_refused(0x0F, self.atecc.gen_dig, 0, 1)
        self.atecc.gen_dig(3, 5, DIGEST)
        wanted = host.gen_dig(self.serial, TEMP, DIGEST, 3, 5)
        self.assertEqual(self.sim.temp_key.value[:32], wanted)
        # there are no random numbers yet, so everybody knows this private key
        private_key = b"\xff\xff\x00\x00" * 8
        self.assertEqual(self.atecc.temp_private_key(), ref.public_key(private_key))
        self.assertEqual(self.atecc.ecdh_temp_key(PUBLIC_KEY), ref.ecdh(private_key, PUBLIC_KEY))

    def test_new_508(self):
        self.assertFalse(commands.ATECCFull(SimChip(True)).locked)


if __name__ == "__main__":
    unittest.main()
