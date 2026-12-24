# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""Simulated chips with settings and keys for the tests."""

import copy
import unittest

import reference as ref
from sim_chip import SimChip
from stand_ins import Clock

import adafruit_atecc.adafruit_atecc as base
import adafruit_atecc.adafruit_atecc_base
from adafruit_atecc.adafruit_atecc_commands import ATECCFull

adafruit_atecc.adafruit_atecc_base.time = Clock

SHARED_KEY = bytes(range(0x40, 0x60))  # slot 4
IO_KEY = bytes(range(0x80, 0xA0))  # slot 7
AES_KEYS = bytes(range(0x10, 0x30))  # slot 9
PRIVATE_KEY = bytes.fromhex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
PUBLIC_KEY = ref.public_key(PRIVATE_KEY)
OTP = bytes(range(0xC0, 0x100))

# SlotConfig and KeyConfig of the test chip
SLOTS = (
    (0x2087, 0x0033),  # 0: private key; may sign, do ECDH and be made new
    (0x4487, 0x0033),  # 1: private key; may sign, do ECDH and be written with key 4
    (0x208F, 0x0033),  # 2: private key; the result of ECDH goes into slot 3
    (0x44C4, 0x003C),  # 3: secret; read and written with encryption with key 4
    (0x8080, 0x003C),  # 4: secret, the key that both sides know
    (0xB480, 0x003C),  # 5: secret; derived from key 4, which needs a MAC
    (0x2080, 0x003C),  # 6: secret; derived from itself
    (0x8080, 0x003C),  # 7: the IO protection key
    (0x0000, 0x003C),  # 8: data that anybody can read and write
    (0x8080, 0x0038),  # 9: AES keys
    (0x8080, 0x04BC),  # 10: secret that needs authorization with key 4
    (0x100C, 0x0032),  # 11: public key that must be validated with key 12
    (0x0000, 0x0030),  # 12: public key
    (0x8090, 0x003C),  # 13: secret that is not allowed for MACs
    (0x80A0, 0x003C),  # 14: secret whose use counts on counter 0
    (0x8080, 0x103C),  # 15: secret that needs the Persistent Latch
)


def public_slot(public_key):
    """The 72 bytes of a slot with a public key"""
    return bytes(4) + public_key[:32] + bytes(4) + public_key[32:]


def make_settings(sim):
    settings = bytearray(sim.config)
    for slot, (slot_config, key_config) in enumerate(SLOTS):
        settings[20 + 2 * slot : 22 + 2 * slot] = slot_config.to_bytes(2, "little")
        settings[96 + 2 * slot : 98 + 2 * slot] = key_config.to_bytes(2, "little")
    settings[69] = 0x84  # the latch needs authorization with key 4
    settings[70:72] = b"\x03\xc8"  # secure boot: digest in slot 8, public key in slot 12
    settings[90:92] = b"\x06\x70"  # IO protection with key 7, AES in KDF
    return settings


def _make_chip(is_508):
    """Sets up a chip with the library, like a real one."""
    sim = SimChip(is_508)
    atecc = ATECCFull(sim, allow_locks=True)
    settings = make_settings(sim)
    atecc.write_config(settings)
    atecc.lock_config(settings)
    atecc.write_private_key(1, PRIVATE_KEY)
    for slot, content in (
        (3, bytes(range(32))),
        (4, SHARED_KEY),
        (6, b"six" + bytes(29)),
        (7, IO_KEY),
        (9, AES_KEYS),
        (10, b"ten" + bytes(29)),
        (13, b"thirteen" + bytes(24)),
        (14, b"fourteen" + bytes(24)),
        (15, b"fifteen" + bytes(25)),
    ):
        atecc.write_slot(slot, content)
    for block in range(3):
        content = public_slot(PUBLIC_KEY) + bytes(24)
        atecc.write_slot(12, content[block * 32 : block * 32 + 32], block)
    atecc.write_otp(0, OTP[:32])
    atecc.write_otp(1, OTP[32:])
    atecc.gen_key(bytearray(64), 0, True)
    atecc.gen_key(bytearray(64), 2, True)
    atecc.lock(1)
    return sim


_CHIPS = {is_508: _make_chip(is_508) for is_508 in (False, True)}


class ChipTest(unittest.TestCase):
    """Every test gets a fresh copy of a chip that is set up and locked."""

    is_508 = False

    def setUp(self):
        self.sim = copy.deepcopy(_CHIPS[self.is_508])
        self.sim.log.clear()
        self.atecc = ATECCFull(self.sim)
        self.serial = self.atecc.serial_bytes

    def assert_refused(self, code, function, *args, **kwargs):
        with self.assertRaises(base.ATECCError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class NewChipTest(ChipTest):
    """Every test gets a chip as it comes from the factory: nothing is locked."""

    def setUp(self):
        self.sim = SimChip(self.is_508)
        self.atecc = ATECCFull(self.sim)
        self.serial = self.atecc.serial_bytes
