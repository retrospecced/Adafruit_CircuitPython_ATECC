# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
Runs on_chip.py, the test for a real chip, with the simulated chip, and tests its guard: the guard
has to keep a real chip safe even if the library makes a mistake.
"""

import contextlib
import copy
import io
import os
import sys
import types
import unittest
from unittest import mock

import stand_ins
from common import _CHIPS
from sim_chip import SimChip

from adafruit_atecc import adafruit_atecc_base as base
from adafruit_atecc.adafruit_atecc_commands import ATECCFull

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "on_chip.py")


class Bus:
    """The simulated chip with the methods of a real I2C bus."""

    def __init__(self, sim):
        self.sim = sim

    def writeto(self, address, buffer, *, start=0, end=None):
        self.sim.write(address, bytes(buffer)[start:end])

    def readfrom_into(self, address, buffer, *, start=0, end=None):
        end = len(buffer) if end is None else end
        buffer[start:end] = self.sim.read(address, end - start)


class BusDevice(stand_ins.I2CDevice):
    """Like the one of adafruit_bus_device, for a bus with these methods."""

    def write(self, buffer):
        self.i2c.writeto(self.address, buffer)

    def readinto(self, buffer):
        self.i2c.readfrom_into(self.address, buffer)


def stored(sim):
    """Everything that stays in the chip without power."""
    return bytes(sim.config), [bytes(slot) for slot in sim.slots], bytes(sim.otp), sim.counters[:]


@mock.patch.object(base, "I2CDevice", BusDevice)
class OnChipTest(unittest.TestCase):
    def run_script(self, sim):
        """Runs on_chip.py, and returns its global names."""
        names = {"__name__": "on_chip"}
        board = types.SimpleNamespace(I2C=lambda: Bus(sim))
        with open(SCRIPT, encoding="utf-8") as file:
            code = compile(file.read(), SCRIPT, "exec")
        before = stored(sim)
        with mock.patch.dict(sys.modules, board=board):
            with contextlib.redirect_stdout(io.StringIO()):
                try:
                    exec(code, names)
                finally:
                    self.assertEqual(stored(sim), before)
        return names

    def test_results(self):
        """KDF and GenDig with the configuration zone are refused before the lock."""
        for sim, refused in ((SimChip(), 5), (copy.deepcopy(_CHIPS[False]), 0)):
            counts = self.run_script(sim)["counts"]
            self.assertEqual((counts["WRONG"], counts["blocked"]), (0, 0))
            self.assertEqual(counts["refused"], refused)
            self.assertGreater(counts["ok"], 75)

    def test_guard_knows_every_mode(self):
        """
        What it lets through must not change the chip, and must not use a key or message in a slot
        or the IO protection key. The library's own rules say what does that.
        """
        harmless = self.run_script(SimChip())["HARMLESS"]
        passed = set()
        for opcode, rule in harmless.items():
            for mode in range(256):
                for param in (0, 4, 14, 0xFFFF):
                    for data in (b"\x00\x0e\x00\x00", b"\x01\x00\x00\x00", b"\x02\x00\x00\x00"):
                        if not rule(mode, param, data):
                            continue
                        passed.add(opcode)
                        used = base.key_slots(opcode, mode, param, data)
                        if opcode in {0x43, 0x56}:  # ECDH and KDF: see test_forced_encryption
                            used &= 0xFFFF
                            self.assertFalse(mode & (0x02 if opcode == 0x43 else 0x04))
                        with self.subTest(opcode=hex(opcode), mode=hex(mode), param=hex(param)):
                            self.assertFalse(base.changes_chip(opcode, mode, param))
                            self.assertFalse(used)
        self.assertEqual(passed, set(harmless))

    def test_guard_without_the_library(self):
        """With writes allowed, only the guard is left between a command and the chip."""
        sim = copy.deepcopy(_CHIPS[False])
        names = self.run_script(sim)
        atecc = ATECCFull(names["guard"])
        for mode in range(0x04, 0x100, 8):  # HMAC start; the key in slot 14 counts
            with self.assertRaises(names["Blocked"]):
                atecc.execute(0x47, mode, 14)
        self.assertEqual(sim.counters[0], 0)
        self.assertEqual(ATECCFull(Bus(sim)).execute(0x47, 0x44, 14), b"\x00")
        self.assertEqual(sim.counters[0], 1)  # that is what the guard prevented

    def test_forced_encryption(self):
        """If ChipOptions demands it, ECDH and KDF use the IO protection key in any mode."""
        sim = copy.deepcopy(_CHIPS[False])
        for options in (0x71, 0x74, 0x75):
            sim.config[91] = options
            self.assertEqual(self.run_script(sim)["counts"]["blocked"], 5)

    def test_not_for_an_atecc508(self):
        with self.assertRaisesRegex(RuntimeError, "ATECC608"):
            self.run_script(copy.deepcopy(_CHIPS[True]))
