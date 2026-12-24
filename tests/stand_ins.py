# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
Lets the library run in normal Python: stand-ins for ``micropython`` and
``adafruit_bus_device``, and a clock that the simulated chip shares. Import this first.
"""

import os
import sys
import types


class Clock:
    """A clock that only moves when somebody sleeps, so that the tests are fast."""

    now = 0.0

    @classmethod
    def sleep(cls, seconds):
        cls.now += seconds


class I2CDevice:
    """The parts of adafruit_bus_device that the library uses."""

    def __init__(self, i2c, device_address, probe=True):
        self.i2c = i2c
        self.address = device_address
        assert not probe, "the chip does not answer before it is woken up"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def write(self, buffer):
        self.i2c.write(self.address, bytes(buffer))

    def readinto(self, buffer):
        buffer[:] = self.i2c.read(self.address, len(buffer))


def _module(name, **contents):
    module = types.ModuleType(name)
    module.__dict__.update(contents)
    sys.modules[name] = module
    return module


_module("micropython", const=lambda value: value)
_module("adafruit_bus_device").i2c_device = _module(
    "adafruit_bus_device.i2c_device", I2CDevice=I2CDevice
)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
