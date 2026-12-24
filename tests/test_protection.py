# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
Nothing may be locked by accident. Every test here looks at what arrives at the (simulated)
chip, not only at what the library says.
"""

import unittest

import sim_chip
from common import SHARED_KEY, ChipTest, NewChipTest, make_settings

import adafruit_atecc.adafruit_atecc as base
from adafruit_atecc.adafruit_atecc_commands import ATECCFull

LOCK, UPDATE_EXTRA = 0x17, 0x20


class LockTest(NewChipTest):
    def forbidden(self):
        """Everything that makes something permanent, in every way that there is"""
        atecc = self.atecc
        settings = bytearray(make_settings(self.sim))
        yield atecc.lock_config, settings
        yield atecc.lock, 0
        yield atecc.lock, 1
        yield (atecc.lock_all_zones,)
        yield atecc.lock_slot, 8
        yield atecc.lock_data, bytes(100)
        yield atecc.update_extra, 84, 1
        yield atecc.execute, LOCK, 0x80, 0
        yield atecc.execute, UPDATE_EXTRA, 0, 1
        yield atecc._send_command, LOCK, 0x80
        yield atecc._send_command, LOCK | 0x100, 0x80
        settings[88] = 0xFE  # SlotLocked: slot 0 would be locked with the configuration
        yield atecc.write_config, settings
        yield atecc.write, 0, 22, bytes(4)
        yield atecc.write, 0, 16, bytes(32)
        yield atecc.write, 0x40, 22, bytes(4)

    def check(self, atecc):
        for function, *arguments in self.forbidden():
            with self.subTest(function.__name__, arguments=arguments):
                before = self.sim.config[84:90]
                with self.assertRaises(base.ATECCProtectionError):
                    function(*arguments)
                self.assertEqual(self.sim.config[84:90], before)
        sent = {entry[0] for entry in self.sim.log}
        self.assertFalse(sent & {LOCK, UPDATE_EXTRA})

    def test_default(self):
        self.assertIs(self.atecc.allow_locks, False)
        self.check(self.atecc)

    def test_slot_locked_bytes(self):
        """Every write that would clear any bit of SlotLocked, and only those"""
        for slot in range(16):
            value = (0xFFFF ^ 1 << slot).to_bytes(2, "little")
            self.assertTrue(base.locks_chip(0x12, 0x00, 22, value + b"\0\0"))
            self.assertTrue(base.locks_chip(0x12, 0x80, 16, b"\xff" * 24 + value + bytes(6)))
            self.assertTrue(base.locks_chip(0x12, 0x80, 22, b"\xff" * 24 + value + bytes(6)))
        self.assertFalse(base.locks_chip(0x12, 0x00, 22, b"\xff\xff\0\0"))
        for word in set(range(32)) - {22}:
            self.assertFalse(base.locks_chip(0x12, 0x00, word, bytes(4)))
        self.assertFalse(base.locks_chip(0x12, 0x82, 16, bytes(32)))  # a data slot

    def test_only_true_counts(self):
        for value in (None, 0, 1, "True", "no", [True], object()):
            self.atecc.allow_locks = value
            self.check(self.atecc)

    def test_locked_chip(self):
        """The same after the configuration zone is locked: that is when it is dangerous."""
        ATECCFull(self.sim, allow_locks=True).lock_config(self.sim.config)
        self.sim.log.clear()
        self.assertTrue(self.atecc.config_locked)
        self.check(self.atecc)
        self.assertFalse(self.atecc.data_locked)

    def test_allowed(self):
        self.atecc.allow_locks = True
        settings = make_settings(self.sim)
        self.atecc.write_config(settings)
        with self.assertRaisesRegex(base.ATECCError, "must be locked first"):
            self.atecc.lock(1)
        self.atecc.lock_config(settings)
        self.assertTrue(self.atecc.config_locked)
        self.atecc.lock(1)
        self.assertTrue(self.atecc.locked)
        with self.assertRaises(ValueError):
            self.atecc.lock(2)

    def test_wrong_settings_are_never_locked(self):
        self.atecc.allow_locks = True
        settings = make_settings(self.sim)
        self.atecc.write_config(settings)
        self.sim.config[100] ^= 1
        with self.assertRaisesRegex(base.ATECCError, "100"):
            self.atecc.lock_config(settings)
        self.assertFalse(self.atecc.config_locked)
        self.assertNotIn(LOCK, {entry[0] for entry in self.sim.log})

    def test_chip_checks_the_settings_too(self):
        """If the settings change after reading them, the checksum is wrong."""
        self.atecc.allow_locks = True
        read_config = self.atecc.read_config

        def read_and_change():
            config = read_config()
            self.sim.config[100] ^= 1
            return config

        self.atecc.read_config = read_and_change
        self.assert_refused(0x01, self.atecc.lock, 0)
        self.assertFalse(self.atecc.config_locked)

    def test_write_config_is_checked(self):
        settings = make_settings(self.sim)
        write_command = self.sim.COMMANDS[0x12]

        def broken_write(sim, zone, address, data):
            write_command(sim, zone, address, data)
            sim.config[50] = 0x12

        self.sim.COMMANDS = {**self.sim.COMMANDS, 0x12: broken_write}
        with self.assertRaisesRegex(base.ATECCError, r"\[50\]"):
            self.atecc.write_config(settings)


class LockSlotTest(ChipTest):
    def test_lock_slot(self):
        self.atecc.allow_locks = True
        self.atecc.lock_slot(8)
        self.assertEqual(self.sim.config[88:90], b"\xff\xfe")
        self.assert_refused(0x0F, self.atecc.write_slot, 8, bytes(32))
        self.assert_refused(0x0F, self.atecc.lock_slot, 4 + 4)  # it is locked already

    def test_update_extra(self):
        self.atecc.allow_locks = True
        self.atecc.update_extra(84, 7)
        self.assertEqual(self.atecc.read(0, 21)[0], 7)
        self.assert_refused(0x0F, self.atecc.update_extra, 84, 8)
        with self.assertRaises(ValueError):
            self.atecc.update_extra(86, 0)  # that is LockValue


class LockDataTest(NewChipTest):
    def test_lock_data(self):
        self.atecc.allow_locks = True
        settings = make_settings(self.sim)
        self.atecc.write_config(settings)
        self.atecc.lock_config(settings)
        contents = [bytes(b"\xff" * sim_chip.slot_size(slot)) for slot in range(16)]
        contents[4] = SHARED_KEY + b"\xff" * 4
        self.atecc.write_slot(4, SHARED_KEY)
        contents = b"".join(contents[3:]) + b"\xff" * 64  # 0, 1 and 2 are private keys
        self.assert_refused(0x01, self.atecc.lock_data, contents[1:])
        self.assertFalse(self.atecc.data_locked)
        self.atecc.lock_data(contents)
        self.assertTrue(self.atecc.data_locked)


class WriteTest(ChipTest):
    """allow_writes = False: nothing that is stored in the chip changes."""

    def test_every_command(self):
        """
        Sends every opcode with many modes to a chip, with and without the protection. Nothing
        that gets through may change the chip.
        """
        self.atecc.allow_writes = False
        before = self.stored()
        for opcode in range(256):
            for mode in range(256):
                for param_2 in (0, 3, 4, 8, 11, 0xFFFF):
                    if base.changes_chip(opcode, mode, param_2):
                        with self.assertRaises(base.ATECCProtectionError):
                            self.atecc._send_command(opcode, mode, param_2)
                    elif opcode in self.sim.COMMANDS:
                        self.try_command(opcode, mode, param_2)
        self.assertEqual(self.stored(), before)

    def stored(self):
        sim = self.sim
        return bytes(sim.config), [bytes(slot) for slot in sim.slots], bytes(sim.otp)

    def try_command(self, opcode, mode, param_2):
        """Runs the command in the chip, with all lengths of data that it could want."""
        for length in (0, 3, 20, 32, 64, 77, 83, 96, 128):
            self.sim.temp_key = sim_chip.TempKey(bytes(64), True)
            try:
                self.sim.COMMANDS[opcode](self.sim, mode, param_2, bytes(length))
            except sim_chip.Refused:
                pass

    def test_methods(self):
        self.atecc.allow_writes = False
        atecc = self.atecc
        for function, *arguments in (
            (atecc.write_slot, 8, bytes(32)),
            (atecc.write_config, bytes(128)[:88] + b"\xff\xff" + bytes(38)),
            (atecc.write_otp, 0, bytes(32)),
            (atecc.gen_key, bytearray(64), 0, True),
            (atecc.gen_key_digest, 0, True),
            (atecc.counter, 0),
            (atecc.write_private_key, 1, bytes(32)),
            (atecc.write_encrypted, 3, 0, bytes(32), 4, SHARED_KEY),
            (atecc.derive_key, 6),
            (atecc.secure_boot, 7, bytes(32), bytes(64)),
            (atecc.validate_public_key, 11, bytes(64), bytes(19)),
            (atecc.validate_certificate_key, 11, bytes(64)),
            (atecc.kdf_hkdf, b"x", 4, 0x08, 6),
            (atecc.ecdh, 2, bytes(64), 0x04),
        ):
            with self.subTest(function.__name__), self.assertRaises(base.ATECCProtectionError):
                function(*arguments)
        self.assertEqual(self.sim.counters, [0, 0])
        # reading and calculating still work
        self.assertEqual(atecc.counter(0, False), bytes(4))
        self.assertEqual(len(atecc.gen_key(bytearray(64), 0)), 64)
        self.assertEqual(len(atecc.temp_private_key()), 64)
        self.assertEqual(len(atecc.hmac_sha256(4, b"x")), 32)


if __name__ == "__main__":
    unittest.main()
