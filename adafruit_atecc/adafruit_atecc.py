# SPDX-FileCopyrightText: 2018 Arduino SA
# SPDX-FileCopyrightText: 2019 Brent Rubell for Adafruit Industries
#
# SPDX-License-Identifier: MIT

# Copyright (c) 2018 Arduino SA. All rights reserved.
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public
# License along with this library; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA

"""
`adafruit_atecc`
================================================================================

CircuitPython module for the Microchip ATECCx08A Cryptographic Co-Processor


* Author(s): Brent Rubell

Implementation Notes
--------------------

**Software and Dependencies:**

* Adafruit CircuitPython firmware for the supported boards:
  https://github.com/adafruit/circuitpython/releases

* Adafruit Bus Device library:
  https://github.com/adafruit/Adafruit_CircuitPython_BusDevice

* Adafruit binascii library:
  https://github.com/adafruit/Adafruit_CircuitPython_binascii

"""

import time
from array import array
from struct import pack

# Since the board may or may not have access to the typing library we need
# to have this in a try/except to enable type  hinting for the IDEs while
# not breaking the runtime on the controller.
try:
    from typing import Any, Optional, Sized

    from busio import I2C
except ImportError:
    pass

try:  # most boards have this built in, which saves RAM
    from binascii import hexlify, unhexlify
except ImportError:
    from adafruit_binascii import hexlify, unhexlify

from adafruit_bus_device.i2c_device import I2CDevice
from micropython import const

__version__ = "0.0.0+auto.0"
__repo__ = "https://github.com/adafruit/Adafruit_CircuitPython_ATECC.git"

# Device Address
_REG_ATECC_DEVICE_ADDR = const(0x60)

# Version Registers
_ATECC_508_VER = const(0x50)
_ATECC_608_VER = const(0x60)

# Command Opcodes (9-1-3)
OP_COUNTER = const(0x24)
OP_INFO = const(0x30)
OP_NONCE = const(0x16)
OP_RANDOM = const(0x1B)
OP_READ = const(0x02)
OP_SHA = const(0x47)
OP_LOCK = const(0x17)
OP_GEN_KEY = const(0x40)
OP_SIGN = const(0x41)
OP_WRITE = const(0x12)
OP_ECDH = const(0x43)
# More opcodes that `changes_chip` and `locks_chip` have to know. (The compiler puts in the
# numbers for names like _X = const(...), so these need no RAM.)
_OP_AES = const(0x51)
_OP_CHECK_MAC = const(0x28)
_OP_GEN_DIG = const(0x15)
_OP_HMAC = const(0x11)
_OP_KDF = const(0x56)
_OP_MAC = const(0x08)
_OP_SECURE_BOOT = const(0x80)
_OP_SELF_TEST = const(0x77)
_OP_UPDATE_EXTRA = const(0x20)
_OP_VERIFY = const(0x45)

TEMP_KEY = const(0xFFFF)
"""Use this instead of a slot number for the key that is in the chip's RAM (TempKey)."""

# Commands that never change anything stored in the chip, whatever their parameters are
_NEVER_STORE = (
    OP_READ,
    _OP_MAC,
    _OP_HMAC,
    _OP_GEN_DIG,
    OP_NONCE,
    OP_RANDOM,
    _OP_CHECK_MAC,
    OP_INFO,
    OP_SIGN,
    OP_SHA,
    _OP_AES,
    _OP_SELF_TEST,
)

"""
Configuration Zone Bytes

Serial Number (Bytes 0-3 and 8-12), Revision Number (Bytes 4-7)
AES Enable (Byte 13), I2C Enable (Byte 14), Reserved (Byte 15)
I2C Address (Byte 16), Reserved (Byte 17); Count Match (Byte 18)
Chip Mode (Byte 19), Slot Config (Bytes 20-51)
Counter 0 (Bytes 52-59), Counter 1 (Bytes 60-67)
Use Lock (Byte 68), Volatile Key Permission (Byte 69)
Secure Boot (Bytes 70-71), KDF (Bytes 72-74)
Reserved (Bytes 75-83), User Extra (Bytes 84-85)
Lock Data and OTP (Byte 86), Lock Config (Byte 87)
Slot Locked (Bytes 88-89), Chip Options (Bytes 90-91)
X509 (Bytes 92-95), Key Config (Bytes 96-127)

I2C Config

+------+-------+---------+-------------+---------------------------------------------------------------+
| HEX          | DEC     | BIN         | Description                                                   |
+======+=======+=========+=============+===============================================================+
| Byte 14: C0  |   192   |  1100 0000  |                                                               |
|              |         |   ^xxx xxxx |  Bit 0 (MSB): 0:Single Wire, 1:I2C; Bit 1-7: Set by Microchip |
+--------------+---------+-------------+---------------------------------------------------------------+
| Byte 16: C0  |  192    | 1100 0000   | Default 7 bit I2C Address: 0xC0>>1: 0x60 ATECC608A-MAHDA      |
+--------------+---------+-------------+---------------------------------------------------------------+
| Byte 16: 6A  |  106    | 0110 1010   | Default 7 bit I2C Address: 0x6A>>1: 0x35 ATECC608A-TNGTLS     |
+--------------+---------+-------------+---------------------------------------------------------------+
| Byte 16: 20  |    32   |  0010 0000  | Default 7 bit I2C Address: 0x20>>1: 0x10 ATECC608A-UNKNOWN    |
+--------------+---------+-------------+---------------------------------------------------------------+

"""

# The same 128 bytes as ECCX08_DEFAULT_TLS_CONFIG in the ArduinoECCX08 library
CFG_TLS = unhexlify(
    "01230000000050000000000000c07100"  # serial number, revision (the chip has its own)
    "c0005500832087208720872f872f8f8f"  # byte 16: I2C address, 20: SlotConfig
    "9f8faf8f000000000000000000000000"
    "00000000af8fffffffff00000000ffff"  # byte 52: counters
    "ffff00000000ffffffffffffffffffff"
    "ffffffff00005555ffff000000000000"  # byte 84: UserExtra, 86: locks, 88: SlotLocked
    "330033003300330033001c001c001c00"  # KeyConfig
    "3c003c003c003c003c003c003c001c00"
)


def _make_crc_table():
    """CRC-16 (polynomial 0x8005, lowest bit first) of every byte value, for _at_crc."""
    table = array("H", bytes(512))
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = crc >> 1 ^ 0xA001 if crc & 1 else crc >> 1
        table[i] = crc
    return table


_CRC_TABLE = _make_crc_table()


def check_slot(slot: int):
    """Raises ValueError if this is not the number of a data slot."""
    if not 0 <= slot <= 15:
        raise ValueError("The slot must be 0 to 15")


def slot_address(slot: int, block: int = 0, word: int = 0) -> int:
    """
    The address of a place in a data slot, for `ATECC.read` and `ATECC.write` with zone 2.

    :param int slot: 0 to 15. Slots 0-7 hold 36 bytes, slot 8 416 bytes, slots 9-15 72 bytes.
    :param int block: Which block of 32 bytes
    :param int word: Which word of 4 bytes in the block, if only 4 bytes are used
    """
    check_slot(slot)
    blocks = 2 if slot < 8 else 13 if slot == 8 else 3
    if not (0 <= block < blocks and 0 <= word <= 7):
        raise ValueError("The slot is not that long")
    return block << 8 | slot << 3 | word


class ATECCError(RuntimeError):
    """
    The chip refused a command or did not answer.

    ``code`` is the answer of the chip, or None if there was no usable answer: 0x01 wrong
    MAC or signature, 0x03 bad parameter, 0x05 ECC fault (trying again usually helps), 0x07
    a self test failed, 0x0F not possible in the present state (for example a zone that is
    not locked, or a slot whose settings forbid it), 0xEE the watchdog is about to expire,
    0xFF communication error.
    """

    def __init__(self, message: str, code: Optional[int] = None):
        super().__init__(message)
        self.code = code


class ATECCProtectionError(RuntimeError):
    """The library did not send a command because ``allow_locks`` or ``allow_writes`` is off."""


class _Awake:
    """Keeps the chip awake in a ``with`` block. Blocks can be nested."""

    def __init__(self, atecc):
        self._atecc = atecc

    def __enter__(self):
        if self._atecc.awake_blocks == 0:
            self._atecc.wakeup()
        self._atecc.awake_blocks += 1

    def __exit__(self, *exc):
        self._atecc.awake_blocks -= 1
        if self._atecc.awake_blocks == 0:
            try:
                self._atecc.idle()
            except OSError:  # it is asleep already, or not there
                pass


def changes_chip(opcode: int, param_1: int, param_2: int) -> bool:
    """
    True if a command can change something that is stored in the chip. Commands that are not
    known count as changing it. (Not included: using a key with LimitedUse in its SlotConfig
    also counts one step on counter 0.)
    """
    if opcode in _NEVER_STORE:
        return False
    if opcode == OP_COUNTER:
        return param_1 != 0
    if opcode == OP_GEN_KEY:  # only a new private key, unless it goes into TempKey
        return (param_1 & 0x14) == 0x04 and param_2 != TEMP_KEY
    if opcode == OP_ECDH:  # 0x00: SlotConfig decides if the result goes into the next slot
        return (param_1 & 0x0C) in {0x00, 0x04}
    if opcode == _OP_KDF:
        return (param_1 & 0x1C) == 0x08
    if opcode == _OP_VERIFY:  # (in)validating a public key marks it in its slot
        return (param_1 & 0x01) != 0
    if opcode == _OP_SECURE_BOOT:
        return (param_1 & 0x07) == 0x07
    return True


def locks_chip(opcode: int, param_1: int, param_2: int, data: bytes = b"") -> bool:
    """
    True if a command makes something PERMANENT: Lock, UpdateExtra (writes a byte that can
    never be changed again), and writes that clear bits in SlotLocked, which are bytes 88 and
    89 of the configuration zone.
    """
    if opcode in {OP_LOCK, _OP_UPDATE_EXTRA}:
        return True
    if opcode != OP_WRITE or (param_1 & 0x03) != 0:
        return False
    first = (param_2 & 0x1F) * 4
    if param_1 & 0x80:  # 32 bytes, always from the start of a block
        first = first // 32 * 32
    return any(first <= i < first + len(data) and data[i - first] != 0xFF for i in (88, 89))


class ATECC:
    """
    CircuitPython interface for ATECCx08A Crypto Co-Processor Devices.

    **Protection against accidents:** locking can never be undone. Therefore every packet
    passes a check in one place, just before it is sent, and commands that lock something are
    refused with `ATECCProtectionError` until the program sets ``allow_locks`` to ``True``.
    With ``allow_writes`` set to ``False`` the same goes for every command that can change
    something in the chip: writes, new keys, counter steps and so on.
    """

    def __init__(
        self,
        i2c_bus: I2C,
        address: int = _REG_ATECC_DEVICE_ADDR,
        debug: bool = False,
        allow_writes: bool = True,
        allow_locks: bool = False,
    ):
        """
        Initializes an ATECC device.

        :param busio i2c_bus: I2C Bus object.
        :param int address: Device address, defaults to _ATECC_DEVICE_ADDR.
        :param bool debug: Library debugging enabled. This prints every packet, with any
                           keys in it.
        :param bool allow_writes: False = refuse everything that can change the chip
        :param bool allow_locks: True = commands that lock something PERMANENTLY are sent
        """
        self._debug = debug
        self.allow_writes = allow_writes
        self.allow_locks = allow_locks
        self.awake_blocks = 0  # how many `awake` blocks are active
        self._sha_rest = b""  # message bytes that do not fill a block of 64 yet
        self._i2cbuf = bytearray(1)
        # don't probe, the device will NACK until woken up
        self._wake_device = I2CDevice(i2c_bus, 0x00, probe=False)
        self._i2c_device = I2CDevice(i2c_bus, address, probe=False)
        chip = self.version() >> 8
        if chip not in {_ATECC_508_VER, _ATECC_608_VER}:
            raise RuntimeError("Failed to find 608 or 508 chip. Please check your wiring.")
        self._is_508 = chip == _ATECC_508_VER

    # ---- power and commands ---------------------------------------------------------------

    def wakeup(self):
        """Wakes up THE ATECC608A from sleep or idle modes."""
        # This is a hack to generate the ATECC Wake condition, which is SDA
        # held low for t > 60us (twlo). For an I2C clock freq of 100kHz, 8
        # clock cycles will be 80us. This signal is generated by trying to
        # address something at 0x00. It will fail, but the pattern should
        # wake up the ATECC.
        try:
            with self._wake_device as i2c:
                i2c.write(bytes([0x00]))
        except Exception:
            pass
        time.sleep(0.0015)

    def idle(self):
        """Puts the chip into idle mode
        until wakeup is called. This keeps the contents of the chip's RAM.
        """
        self._i2cbuf[0] = 0x2
        with self._i2c_device as i2c:
            i2c.write(self._i2cbuf)
        time.sleep(0.001)

    def sleep(self):
        """Puts the chip into low-power
        sleep mode until wakeup is called. This erases the chip's RAM.
        """
        self._i2cbuf[0] = 0x1
        with self._i2c_device as i2c:
            i2c.write(self._i2cbuf)
        time.sleep(0.001)

    def awake(self):
        """
        Keeps the chip awake between commands, for commands that belong together::

            with atecc.awake():
                ...

        This must take less than 0.7 seconds, or the chip's watchdog puts it to sleep.
        """
        return _Awake(self)

    def execute(
        self,
        opcode: int,
        param_1: int = 0x00,
        param_2: int = 0x0000,
        data: bytes = b"",
        size: Any = 1,
        timeout: int = 1500,
    ) -> bytearray:
        """
        Sends one command and returns the chip's answer as soon as it is ready. All other
        methods use this one.

        :param int opcode: The command opcode
        :param int param_1: The first parameter, one byte
        :param int param_2: The second parameter, two bytes
        :param bytes data: Optional input data
        :param size: The number of bytes expected (1 = only a status byte), or several
                     numbers if the length of the answer can differ
        :param int timeout: How many milliseconds to wait, at least
        :return: bytearray with the answer. Refused commands raise `ATECCError`.
        """
        with self.awake():
            self._send_command(opcode, param_1, param_2, data)
            sizes = {size} if isinstance(size, int) else size
            response = bytearray(max(sizes) + 3)  # count, answer, 2 bytes CRC
            with self._i2c_device as i2c:
                for _ in range(timeout):
                    time.sleep(0.001)
                    try:
                        i2c.readinto(response)
                        break
                    except OSError:  # the chip does not answer while it is busy
                        pass
                else:
                    raise ATECCError("The ATECC did not answer")
        if self._debug:
            print("\tReceived: ", [hex(i) for i in response])
        count = response[0]
        if not 4 <= count <= max(len(response), 4):
            raise ATECCError("The ATECC sent a bad answer")
        if self._at_crc(response[: count - 2]) != response[count - 2] | response[count - 1] << 8:
            raise ATECCError("CRC Mismatch")
        if count == 4 and response[1]:
            raise ATECCError(f"The ATECC refused: error 0x{response[1]:02x}", response[1])
        if count - 3 not in sizes:
            raise ATECCError(f"The ATECC sent {count - 3} bytes, which was not expected")
        return response[1 : count - 2]

    def _check_allowed(self, opcode: int, param_1: int, param_2: int, data: bytes = b""):
        """The protection: raises ATECCProtectionError unless this command may be sent."""
        # "is not True": no other value switches the protection off by accident
        if self.allow_locks is not True and locks_chip(opcode, param_1, param_2, data):
            raise ATECCProtectionError("This is PERMANENT. Set allow_locks = True to do it.")
        if self.allow_writes is not True and changes_chip(opcode, param_1, param_2):
            raise ATECCProtectionError("This changes the chip, but allow_writes is off.")

    def _send_command(self, opcode: int, param_1: int, param_2: int = 0x00, data: bytes = b""):
        """
        Sends a security command packet over i2c.

        :param byte opcode: The command Opcode
        :param byte param_1: The first parameter
        :param byte param_2: The second parameter, can be two bytes.
        :param byte param_3 data: Optional remaining input data.
        """
        # exactly what will be sent gets checked
        opcode &= 0xFF
        param_1 &= 0xFF
        param_2 &= 0xFFFF
        self._check_allowed(opcode, param_1, param_2, data)
        # assembling command packet
        command_packet = bytearray(8 + len(data))
        # word address
        command_packet[0] = 0x03
        # i/o group: count
        command_packet[1] = len(command_packet) - 1  # count
        # security command packets
        command_packet[2] = opcode
        command_packet[3] = param_1
        command_packet[4] = param_2 & 0xFF
        command_packet[5] = param_2 >> 8
        for i, cmd in enumerate(data):
            command_packet[6 + i] = cmd
        # Checksum, CRC16 verification
        crc = self._at_crc(memoryview(command_packet)[1:-2])
        command_packet[-1] = crc >> 8
        command_packet[-2] = crc & 0xFF
        if self._debug:
            print("Command Packet Sz: ", len(command_packet))
            print("\tSending:", [hex(i) for i in command_packet])
        try:
            with self._i2c_device as i2c:
                i2c.write(command_packet)
        except OSError:
            raise ATECCError("The ATECC did not answer") from None
        finally:
            for i in range(len(command_packet)):  # it may hold a key
                command_packet[i] = 0

    @staticmethod
    def _at_crc(data: Sized) -> int:
        # One table lookup per byte instead of 8 steps per byte
        crc = 0
        for b in data:
            crc = crc >> 8 ^ _CRC_TABLE[(crc ^ b) & 0xFF]
        # The chip wants the 16 bits in the opposite order.
        result = 0
        for _ in range(16):
            result = result << 1 | crc & 1
            crc >>= 1
        return result

    # ---- information and settings -----------------------------------------------------------

    @property
    def config_locked(self) -> bool:
        """True if the configuration zone is locked."""
        return self.read(0, 0x15)[3] != 0x55

    @property
    def data_locked(self) -> bool:
        """True if the data and OTP zones are locked."""
        return self.read(0, 0x15)[2] != 0x55

    @property
    def locked(self):
        """Returns if the ATECC is locked."""
        config = self.read(0, 0x15)
        return config[2] == 0x0 and config[3] == 0x00

    @property
    def serial_bytes(self) -> bytes:
        """The 9 bytes of the serial number, SN[0:8]."""
        config = self.read(0, 0, 32)
        return bytes(config[0:4] + config[8:13])

    @property
    def serial_number(self):
        """Returns the ATECC serial number."""
        # neaten up the serial for printing
        return str(hexlify(self.serial_bytes), "utf-8").upper()

    def version(self):
        """Returns the ATECC608As revision number"""
        vers = self.info(0x00)
        return (vers[2] << 8) | vers[3]

    def info(self, mode: int, param: Optional[Any] = None) -> bytearray:
        """
        Returns device state information

        :param int mode: Mode encoding, see Table 9-26.
        :param param: Optional parameter
        :return: bytearray containing the response
        """
        return self.execute(OP_INFO, mode, param or 0, size=4)

    def read(self, zone: int, address: int, size: int = 4) -> bytearray:
        """
        Reads 4 or 32 bytes.

        :param int zone: 0 = configuration, 1 = OTP, 2 = data
        :param int address: Number of the first word (4 bytes); see `slot_address` for slots
        :param int size: 4 or 32
        """
        if size not in {4, 32}:
            raise ValueError("Only 4 and 32 byte reads supported")
        return self.execute(OP_READ, zone | (0x80 if size == 32 else 0), address, size=size)

    def write(self, zone: int, address: int, data: bytes, mac: bytes = b""):
        """
        Writes 4 or 32 bytes.

        :param int zone: 0 = configuration, 1 = OTP, 2 = data; add 0x40 for encrypted data
        :param int address: Number of the first word (4 bytes); see `slot_address` for slots
        :param bytes data: 4 or 32 bytes
        :param bytes mac: The 32 bytes that prove the right to do an encrypted write
        """
        if len(data) not in {4, 32}:
            raise ValueError("Only 4 or 32-byte writes supported.")
        zone |= 0x80 if len(data) == 32 else 0
        self.execute(OP_WRITE, zone, address, bytes(data) + bytes(mac))

    def read_config(self) -> bytearray:
        """The 128 bytes of the configuration zone. This is always possible."""
        config = bytearray()
        for address in range(0, 32, 8):
            config += self.read(0, address, 32)
        return config

    def config_differences(self, expected: bytes) -> list:
        """
        Compares the configuration zone with 128 bytes. Returns the numbers of the bytes that
        differ, without those that are different in every chip or change by themselves: the
        first 16, the counters (52-67) and the lock bytes (84-87).
        """
        if len(expected) != 128:
            raise ValueError("The configuration must have 128 bytes")
        config = self.read_config()
        return [
            i
            for i in range(16, 128)
            if not (52 <= i <= 67 or 84 <= i <= 87) and config[i] != expected[i]
        ]

    def write_config(self, data: bytearray):
        """
        Writes configuration data to the device's EEPROM, and checks it. This locks nothing,
        but zeros in bytes 88 and 89 (SlotLocked) need ``allow_locks``.

        :param bytearray data: Configuration data to-write, 128 bytes
        """
        if len(data) != 128:
            raise ValueError("The configuration must have 128 bytes")
        # Would it lock slots? Better stop now than in the middle.
        self._check_allowed(OP_WRITE, 0, 22, data[88:92])
        # First 16 bytes of data are skipped, not writable
        for i in range(16, 128, 4):
            if i == 84:
                # can't write
                continue
            self.write(0, i // 4, data[i : i + 4])
        wrong = self.config_differences(data)
        if wrong:
            raise ATECCError(f"These bytes are not right after writing: {wrong}")

    # ---- locking: PERMANENT ---------------------------------------------------------------

    def lock_config(self, expected: bytes):
        """
        Locks the configuration zone PERMANENTLY, but only if it holds the expected settings.
        They are compared first, and the chip checks a checksum of them once more.

        :param bytes expected: The 128 bytes that should be in the configuration zone
        """
        self._check_allowed(OP_LOCK, 0, 0)
        wrong = self.config_differences(expected)
        if wrong:
            raise ATECCError(f"Not locked: these configuration bytes differ: {wrong}")
        self.lock(0)

    def lock(self, zone: int):
        """
        Locks specific ATECC zones PERMANENTLY. ``allow_locks`` must be ``True``. Better use
        `lock_config` for the configuration zone.

        :param int zone: ATECC zone to lock: 0 = configuration, 1 = data and OTP
        """
        self._check_allowed(OP_LOCK, 0, 0)
        if zone == 0:
            # with the checksum of what was read: the chip refuses if anything is different
            self.execute(OP_LOCK, 0x00, self._at_crc(self.read_config()))
            is_locked = self.config_locked
        elif zone == 1:
            if not self.config_locked:
                raise ATECCError("The configuration zone must be locked first")
            self.execute(OP_LOCK, 0x81)
            is_locked = self.data_locked
        else:
            raise ValueError("The zone must be 0 or 1")
        if not is_locked:
            raise ATECCError("Failed locking ATECC!")

    def lock_all_zones(self):
        """Locks Config, Data and OTP Zones PERMANENTLY. ``allow_locks`` must be ``True``."""
        self.lock(0)
        self.lock(1)

    def lock_slot(self, slot: int):
        """
        Locks one data slot PERMANENTLY: nobody can write to it any more. ``allow_locks``
        must be ``True``, and the slot must be Lockable in its KeyConfig.
        """
        check_slot(slot)
        self.execute(OP_LOCK, 0x02 | slot << 2)

    # ---- random numbers and counters ------------------------------------------------------

    def nonce(self, data: bytearray, mode: int = 0, zero: int = 0x0000) -> bytearray:
        """
        Generates a nonce by combining internally generated random number
        with an input value.

        :param bytearray data: Input value from system or external.
        :param int mode: Controls the internal RNG and seed mechanism. 0x03 = pass-through:
                         the 32 or 64 bytes of data go into TempKey, with 0x43 into the
                         Message Digest Buffer, with 0x83 into the Alternate Key Buffer.
        :param int zero: Param2, see Table 9-35.
        :return: bytearray containing the calculated nonce
        """
        if mode in {0x00, 0x01}:
            assert len(data) == 20, "Data value must be 20 bytes long."
            return self.execute(OP_NONCE, mode, zero, data, 32)
        if (mode & 0x1F) == 0x03:
            assert len(data) in {32, 64}, "Data value must be 32 or 64 bytes long."
            return self.execute(OP_NONCE, mode | (0x20 if len(data) == 64 else 0), zero, data)
        raise RuntimeError("Invalid mode specified!")

    def set_temp_key(self, key: bytes):
        """
        Loads a key of 32 or 64 bytes into the chip's RAM (TempKey) for the next command. It
        survives `idle` but not `sleep`, and most commands erase it after use. The key
        crosses the I2C wires unencrypted.
        """
        self.nonce(key, 0x03)

    def counter(self, counter: int = 0, increment_counter: bool = True) -> bytearray:
        """
        Reads the binary count value from one of the two monotonic
        counters located on the device within the configuration zone.
        The maximum value that the counter may have is 2,097,151.

        :param int counter: Device's counter to increment, 0 or 1.
        :param bool increment_counter: Increments the value of the counter specified. This
                                       can't be undone.
        :return: bytearray with the count
        """
        return self.execute(OP_COUNTER, 0x01 if increment_counter else 0x00, counter, size=4)

    def random(self, rnd_min: int = 0, rnd_max: int = 0) -> int:
        """
        Generates a random number for use by the system.

        :param int rnd_min: Minimum Random value to generate.
        :param int rnd_max: Maximum random value to generate (not included).
        :return: Random integer
        """
        if rnd_min >= rnd_max:
            return rnd_min
        return rnd_min + int.from_bytes(self.random_bytes(16), "big") % (rnd_max - rnd_min)

    def random_bytes(self, count: int) -> bytearray:
        """
        Random bytes from the chip. They are NOT random until the configuration zone is
        locked: before that, the chip always sends FF FF 00 00.
        """
        result = bytearray()
        while len(result) < count:
            result += self.execute(OP_RANDOM, size=32)
        return result[:count]

    # ---- SHA-256 Commands -----------------------------------------------------------------

    def sha_start(self) -> bytearray:
        """
        Initializes the SHA-256 calculation engine
        and the SHA context in memory.
        This method MUST be called before sha_update or sha_digest
        """
        self._sha_rest = b""
        return self.execute(OP_SHA, 0x00)

    def sha_update(self, message: bytes) -> bytearray:
        """
        Appends bytes to the message. Can be repeatedly called.

        :param bytes message: Any number of bytes. The chip only takes blocks of 64 here;
                              the rest is kept until there is more, or for sha_digest.
        :return: bytearray containing the status
        """
        message = self._sha_rest + bytes(message)
        whole = len(message) // 64 * 64
        for i in range(0, whole, 64):
            self.execute(OP_SHA, 0x01, 64, message[i : i + 64])
        self._sha_rest = message[whole:]
        return bytearray(1)

    def sha_digest(self, message: bytearray = None, mode: int = 0x02) -> bytearray:
        """
        Returns the digest of the data passed to the
        sha_update method so far.

        :param bytearray message: More data to be included into the hash operation.
        :param int mode: Where an ATECC608 puts the digest too: 0x02 = into TempKey, ready
                         for `sign`, 0x42 = Message Digest Buffer, 0xC2 = nowhere else
        :return: bytearray containing the digest
        """
        if isinstance(message, int):
            message = pack("B", message)
        if message:
            self.sha_update(message)
        rest, self._sha_rest = self._sha_rest, b""
        return self.execute(OP_SHA, mode, len(rest), rest, 32)

    def hmac_sha256(self, key: Any, message: bytes) -> bytearray:
        """
        HMAC-SHA256 calculated by the chip.

        :param key: the number of the slot holding the key (0-15), or a key of up to 32
                    bytes, which goes through the chip's RAM (TempKey) and over the I2C
                    wires, or TEMP_KEY after set_temp_key(). An ATECC508 only takes slots.
        :param bytes message: any number of bytes
        :return: bytearray of 32 bytes
        """
        whole = len(message) // 64 * 64
        rest = message[whole:]
        # 0xC2 = finish, answer on the bus only (0x02 would also put it in TempKey)
        finish = 0x05 if self._is_508 else 0xC2
        with self.awake():
            if not isinstance(key, int):
                if len(key) > 32:
                    raise ValueError("The key can have at most 32 bytes")
                # HMAC itself fills up a short key with zeros
                self.set_temp_key(bytes(key) + bytes(32 - len(key)))
                key = TEMP_KEY
            self.execute(OP_SHA, 0x04, key)  # HMAC start
            if not whole:
                return self.execute(OP_SHA, finish, len(rest), rest, 32)
        # A long message: the pauses between the commands restart the chip's watchdog
        for i in range(0, whole, 64):
            self.execute(OP_SHA, 0x01, 64, message[i : i + 64])
        return self.execute(OP_SHA, finish, len(rest), rest, 32)

    def pbkdf2_hmac_sha256(self, key: Any, salt: bytes, rounds: int) -> bytes:
        """
        PBKDF2-HMAC-SHA256 (RFC 8018), 32 bytes, with every HMAC done by the chip. It starts
        again, up to two times, if the chip does not answer as it should.

        :param key: the PBKDF2 "password": the number of the slot holding it (0-15), or up
                    to 32 bytes, which are loaded into TempKey again for every round
        """
        for attempt in range(3):
            try:
                message = bytes(salt) + b"\x00\x00\x00\x01"
                total = 0
                for _ in range(rounds):
                    message = self.hmac_sha256(key, message)
                    total ^= int.from_bytes(message, "big")
                return total.to_bytes(32, "big")
            except ATECCError as error:
                if attempt == 2 or error.code == 0x0F:  # 0x0F: trying again won't help
                    raise
        return None

    # ---- slots and ECC keys ---------------------------------------------------------------

    def write_slot(self, slot: int, data: bytes, block: int = 0, word: int = 0):
        """
        Writes 32 bytes (one block) or 4 bytes (one word) into data slot 0-15, unencrypted.
        This locks nothing. The chip refuses it until its configuration zone is locked, and
        after the data zone is locked it depends on SlotConfig.
        """
        self.write(2, slot_address(slot, block, word), data)

    def ecdh(self, slot_num: int, public_key: bytearray, mode: int = 0x0C) -> bytearray:
        """
        Performs ECDH key agreement operation.
        :param int slot_num: ECC slot containing private key.
        :param bytearray public_key: 64-byte public key (X||Y).
        :param int mode: Mode parameter, defaults to 0x0C. An ATECC508 needs 0x00.
        :return: bytearray containing the shared secret
        """
        assert len(public_key) == 64, "Public key must be 64 bytes (X||Y)"
        return self.execute(OP_ECDH, mode, slot_num, public_key, {1, 32, 64})

    def gen_key(self, key: bytearray, slot_num: int, private_key: bool = False) -> bytearray:
        """
        Generates a private or public key.

        :param key: Buffer to put the key into
        :param int slot_num: ECC slot.
        :param bool private_key: Generates a private key if true. The key that was in the
                                 slot is lost.
        :return: The public key
        """
        check_slot(slot_num)
        key[:] = self.execute(OP_GEN_KEY, 0x04 if private_key else 0x00, slot_num, size=64)
        return key

    def ecdsa_sign(self, slot: int, message: bytearray) -> bytearray:
        """
        Generates and returns a signature using the ECDSA algorithm.

        :param int slot: Which ECC slot to use.
        :param bytearray message: Message to be signed: a digest of 32 bytes.
        :return: bytearray containing the signature
        """
        # Load the message digest into TempKey using Nonce (9.1.8)
        self.nonce(message, 0x03)
        # Generate and return a signature
        return self.sign(slot)

    def sign(self, slot_id: int) -> bytearray:
        """
        Performs ECDSA signature calculation with key in provided slot, of the digest that is
        in TempKey.

        :param int slot_id: ECC slot containing key for use with signature.
        :return: bytearray containing the signature
        """
        return self.execute(OP_SIGN, 0x80, slot_id, size=64)
