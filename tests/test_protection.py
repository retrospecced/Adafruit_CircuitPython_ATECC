# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
Nothing may be locked by accident. Every test here looks at what arrives at the (simulated)
chip, not only at what the library says.
"""

import hmac
import unittest

import sim_chip
from common import IO_KEY, PUBLIC_KEY, SHARED_KEY, ChipTest, NewChipTest, make_settings

import adafruit_atecc.adafruit_atecc as base
from adafruit_atecc import adafruit_atecc_host as host
from adafruit_atecc.adafruit_atecc_commands import ATECCFull

READ, LOCK, UPDATE_EXTRA, SHA = 0x02, 0x17, 0x20, 0x47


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

    def lock_while_changing(self, place, moment):
        """Calls lock_config; one byte of the settings changes right after one command."""
        self.setUp()
        self.atecc.allow_locks = True
        settings = make_settings(self.sim)
        self.atecc.write_config(settings)
        handle, last = self.sim._packet, len(self.sim.log) + moment

        def handle_and_change(packet):
            handle(packet)
            if len(self.sim.log) == last and not self.sim.config_locked:
                self.sim.config[place] ^= 1

        self.sim._packet = handle_and_change
        try:
            self.atecc.lock_config(settings)
        except base.ATECCError:
            self.assertFalse(self.sim.config_locked)
        else:
            self.assertEqual(self.sim.config[16:86], settings[16:86])
            self.assertEqual(self.sim.config[88:], settings[88:])

    def test_settings_change_while_locking(self):
        """Whenever a setting changes, wrong settings are never locked."""
        for place in (20, 40, 60, 70, 100):
            for moment in range(1, 11):
                with self.subTest(place=place, moment=moment):
                    self.lock_while_changing(place, moment)

    def test_counters_are_compared_before_the_lock(self):
        """Later they count by themselves, but a wrong start would be there forever."""
        self.atecc.allow_locks = True
        settings = make_settings(self.sim)
        self.atecc.write_config(settings)
        self.sim.config[60] ^= 1
        with self.assertRaisesRegex(base.ATECCError, r"\[60\]"):
            self.atecc.lock_config(settings)
        self.assertFalse(self.atecc.config_locked)
        self.sim.config[60] ^= 1
        self.atecc.lock_config(settings)
        self.sim.config[60] ^= 1
        self.assertEqual(self.atecc.config_differences(settings), [])

    def lock_and_use_a_key(self, lock):
        """
        Locks a new chip while allow_writes is on, then uses a key with allow_writes off. Returns
        the opcodes that the chip got for using the key.
        """
        self.setUp()
        atecc = ATECCFull(self.sim, allow_writes=False)
        self.assertIsNone(atecc._limited)  # the settings can still change
        atecc.allow_writes = atecc.allow_locks = True
        atecc.write_config(make_settings(self.sim))
        lock(atecc)
        atecc.write_slot(4, SHARED_KEY)
        atecc.lock(1)
        atecc.allow_writes = atecc.allow_locks = False
        self.sim.log.clear()
        mac = atecc.hmac_sha256(4, b"x")
        self.assertEqual(mac, hmac.new(SHARED_KEY, b"x", "sha256").digest())
        with self.assertRaises(base.ATECCProtectionError):
            atecc.hmac_sha256(14, b"x")
        self.assertEqual(atecc._limited, 1 << 14)
        self.assertEqual(self.sim.counters, [0, 0])
        return [entry[0] for entry in self.sim.log]

    def test_settings_are_read_after_the_lock(self):
        """
        Not in the middle of the next command: there, CircuitPython's stack for calls can be too
        short for it.
        """
        for lock in (
            lambda atecc: atecc.lock(0),
            lambda atecc: atecc.lock_config(self.sim.config),
            lambda atecc: atecc.execute(LOCK, 0x00, sim_chip.crc16(self.sim.config)),
            lambda atecc: atecc.execute(LOCK | 0x100, 0x80),
        ):
            self.assertEqual(self.lock_and_use_a_key(lock), [SHA, SHA])

    def test_temp_key_survives_the_lock(self):
        """Reading erases TempKey in an ATECC508A, so nothing is read there after the lock."""
        key, challenge = bytes(range(32)), b"c" * 32
        for is_508, sent in ((False, [LOCK] + [READ] * 4), (True, [LOCK])):
            with self.subTest(is_508=is_508):
                sim = sim_chip.SimChip(is_508)
                atecc = ATECCFull(sim, allow_locks=True)
                serial = atecc.serial_bytes
                atecc.set_temp_key(key)
                sim.log.clear()
                atecc.execute(LOCK, 0x80)
                self.assertTrue(sim.config_locked)
                self.assertEqual([entry[0] for entry in sim.log], sent)
                wanted = host.mac(serial, 0x06, 0, key, challenge)
                self.assertEqual(atecc.mac(0x06, 0, challenge), wanted)

    def test_reading_after_the_lock_fails(self):
        """The lock worked, so there is no error. The settings are read when a key is used."""

        def lock(atecc):
            read_command = self.sim.COMMANDS[READ]

            def no_read(*_):
                raise sim_chip.Refused(0x0F)

            self.sim.COMMANDS = {**self.sim.COMMANDS, READ: no_read}
            self.assertEqual(atecc.execute(LOCK, 0x80), b"\x00")
            self.sim.COMMANDS = {**self.sim.COMMANDS, READ: read_command}
            self.assertTrue(self.sim.config_locked)
            self.assertIsNone(atecc._limited)

        self.assertEqual(self.lock_and_use_a_key(lock), [READ] * 4 + [SHA, SHA])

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
        self.every_command()

    def test_every_command_limited_use(self):
        """The same if the chip counts the uses of every key (LimitedUse)."""
        for slot in range(16):
            self.sim.config[20 + 2 * slot] |= 0x20
        self.sim.config[90:92] = b"\x06\x75"  # the chip encrypts every answer of ECDH and KDF
        self.atecc = ATECCFull(self.sim, allow_writes=False)
        self.every_command()

    def every_command(self):
        self.atecc.allow_writes = False
        before = self.stored()
        for opcode in range(256):
            for mode in range(256):
                for param_2 in (0, 3, 4, 8, 11, 14, 0xFFFF):
                    try:
                        self.atecc._check_allowed(opcode, mode, param_2)
                    except base.ATECCProtectionError:
                        with self.assertRaises(base.ATECCProtectionError):
                            self.atecc._send_command(opcode, mode, param_2)
                        continue
                    self.assertFalse(base.changes_chip(opcode, mode, param_2))
                    if opcode in self.sim.COMMANDS:
                        self.try_command(opcode, mode, param_2)
        self.assertEqual(self.stored(), before)

    def stored(self):
        sim = self.sim
        slots = [bytes(slot) for slot in sim.slots]
        return bytes(sim.config), slots, bytes(sim.otp), list(sim.counters)

    def try_command(self, opcode, mode, param_2):
        """Runs the command in the chip, with all lengths of data that it could want."""
        for length in (0, 3, 20, 32, 64, 77, 83, 96, 128):
            self.sim.temp_key = sim_chip.TempKey(bytes(64), True)
            try:
                if opcode == 0x56:  # for KDF, the data decide too
                    self.atecc._check_allowed(opcode, mode, param_2, bytes(length))
                self.sim.COMMANDS[opcode](self.sim, mode, param_2, bytes(length))
            except (base.ATECCProtectionError, sim_chip.Refused):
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

    def test_limited_use(self):
        """Slot 14 has LimitedUse: the chip counts every use of its key on counter 0."""
        atecc = ATECCFull(self.sim, allow_writes=False)
        data = bytes(32)
        for function, *arguments in (
            (atecc.hmac_sha256, 14, b"x"),
            (atecc.hmac_sha256, 0x1E, b"x"),  # the chip only looks at 4 bits of the number
            (atecc.pbkdf2_hmac_sha256, 14, b"salt", 3),
            (atecc.mac, 0x00, 14, data),
            (atecc.check_mac, 0x00, 14, data),
            (atecc.authorize, 14, data),
            (atecc.gen_dig, 2, 14),
            (atecc.sign, 14),
            (atecc.verify, data, bytes(64), 14),
            (atecc.public_key_digest, 14),
            (atecc.sha_public_key, 14),
            (atecc.ecdh, 14, bytes(64)),
            (atecc.kdf_hkdf, b"x", 14),
            (atecc.aes_encrypt, bytes(16), 14),
            (atecc.hmac, 0x04, 14),
        ):
            with self.subTest(function.__name__), self.assertRaises(base.ATECCProtectionError):
                function(*arguments)
        self.assertEqual(self.sim.counters, [0, 0])
        # a slot number or a key in the RAM is not a use of the slot
        self.assertEqual(len(atecc.hmac_sha256(b"key", b"x")), 32)
        atecc.set_temp_key(data)
        self.assertEqual(len(atecc.mac(0x06, 14, data)), 32)
        self.assertEqual(self.sim.counters, [0, 0])
        atecc.allow_writes = True
        atecc.hmac_sha256(14, b"x")
        self.assertEqual(self.sim.counters, [1, 0])

    def test_limited_use_indirect(self):
        """The IO protection key (slot 7), and a message for HKDF that is in a slot"""
        self.sim.config[20 + 2 * 7] |= 0x20
        self.assertEqual(base.key_slots(0x47, 0x03, 0xFFFF), 1 << 15)  # only HMAC has TempKey
        for options, enabled in ((0x7006, True), (0x7506, True), (0x7504, False)):
            self.sim.config[90:92] = options.to_bytes(2, "little")
            atecc = ATECCFull(self.sim, allow_writes=False)
            key = bytes(32)
            public_key = atecc.temp_private_key()
            refused = [
                (atecc.verify_with_proof, key, bytes(64), PUBLIC_KEY, IO_KEY),
                (atecc.ecdh, 0, public_key, 0x0F),
                (atecc.ecdh_encrypted, 0, PUBLIC_KEY, IO_KEY),
                (atecc.kdf_hkdf, b"x", base.TEMP_KEY, 0x14),
                (atecc.kdf_hkdf, b"x", 4, 0x10),
                (atecc.ecdh_temp_key, public_key),
            ]
            if not enabled:
                refused = []
            refused.append((atecc.kdf, 0x50, 0, 14 << 8 | 32 << 24))
            for function, *arguments in refused:
                with self.subTest(function.__name__, options=hex(options)):
                    self.sim.log.clear()
                    with self.assertRaises(base.ATECCProtectionError):
                        function(*arguments)
                    self.assertFalse({entry[0] for entry in self.sim.log} & {0x43, 0x45, 0x56})
            if not enabled:
                atecc.temp_private_key()
                self.assertEqual(len(atecc.ecdh_temp_key(public_key)), 32)
                self.assertEqual(len(atecc.kdf_hkdf(b"x", 4)), 32)
            self.assertEqual(self.sim.counters, [0, 0])

    def test_use_lock(self):
        """CheckMac with the right key ends the transport lock in the configuration."""
        self.sim.config[68] = 0x4A  # active, with key 4
        atecc = ATECCFull(self.sim, allow_writes=False)
        with self.assertRaises(base.ATECCProtectionError):
            atecc.authorize(4, SHARED_KEY)
        self.assertEqual(self.sim.config[68], 0x4A)
        atecc.allow_writes = True
        self.assertTrue(atecc.authorize(4, SHARED_KEY))
        self.assertEqual(self.sim.config[68], 0x40)

    def test_limited_use_is_read_once(self):
        """The settings are read at the start and not between commands, if they are locked."""
        atecc = ATECCFull(self.sim, allow_writes=False)
        self.sim.log.clear()
        atecc.pbkdf2_hmac_sha256(4, b"salt", 5)
        self.assertEqual({entry[0] for entry in self.sim.log}, {0x47})
        self.assertEqual(len(self.sim.log), 10)


class Write508Test(ChipTest):
    is_508 = True
    every_command = WriteTest.every_command
    try_command = WriteTest.try_command
    stored = WriteTest.stored
    test_every_command = WriteTest.test_every_command_limited_use

    def test_no_temp_key(self):
        """An ATECC508A may take 0xFFFF for slot 15, whose key only works 128 times."""
        self.sim.config[20 + 2 * 15] |= 0x20
        atecc = ATECCFull(self.sim, allow_writes=False)
        self.sim.log.clear()
        for function, *arguments in (
            (atecc.hmac_sha256, b"key", b"x"),
            (atecc.pbkdf2_hmac_sha256, b"key", b"salt", 2),
            (atecc.temp_private_key,),  # this could replace the key in slot 15
        ):
            with self.subTest(function.__name__), self.assertRaises(base.ATECCProtectionError):
                function(*arguments)
        self.assertFalse({entry[0] for entry in self.sim.log} & {0x40, 0x47})


class ConfigChangeTest(NewChipTest):
    def test_limited_use_changes(self):
        """Settings that are not locked yet are not remembered."""
        atecc = ATECCFull(self.sim, allow_writes=False)
        self.assert_refused(0x0F, atecc.hmac_sha256, 14, b"x")
        other = ATECCFull(self.sim, allow_locks=True)
        settings = make_settings(self.sim)
        other.write_config(settings)
        other.lock_config(settings)
        with self.assertRaises(base.ATECCProtectionError):
            atecc.hmac_sha256(14, b"x")
        self.assertEqual(self.sim.counters, [0, 0])


if __name__ == "__main__":
    unittest.main()
