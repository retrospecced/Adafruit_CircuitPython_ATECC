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

from struct import pack

# Since the board may or may not have access to the typing library we need
# to have this in a try/except to enable type  hinting for the IDEs while
# not breaking the runtime on the controller.
try:
    from typing import Any, Optional
except ImportError:
    pass

try:  # most boards have this built in, which saves RAM
    from binascii import hexlify, unhexlify
except ImportError:
    from adafruit_binascii import hexlify, unhexlify

from micropython import const

# (ATECCProtectionError and the functions are here for programs that import them)
from adafruit_atecc.adafruit_atecc_base import (  # noqa: F401
    TEMP_KEY,
    ATECCBase,
    ATECCError,
    ATECCProtectionError,
    changes_chip,
    key_slots,
    locks_chip,
)

__version__ = "0.0.0+auto.0"
__repo__ = "https://github.com/adafruit/Adafruit_CircuitPython_ATECC.git"

# Command Opcodes (9-1-3), for `ATECC.execute`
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
    "0000af8fffffffff00000000ffffffff"  # byte 52: counters
    "00000000ffffffffffffffffffffffff"
    "ffffffff00005555ffff000000000000"  # byte 84: UserExtra, 86: locks, 88: SlotLocked
    "330033003300330033001c001c001c00"  # KeyConfig
    "3c003c003c003c003c003c003c001c00"
)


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


class ATECC(ATECCBase):
    """
    CircuitPython interface for ATECCx08A Crypto Co-Processor Devices. The arguments, and the
    protection against accidental locking, are described at
    `adafruit_atecc.adafruit_atecc_base.ATECCBase`.
    """

    # ---- information and settings -----------------------------------------------------------

    @property
    def locked(self):
        """Returns if the ATECC is locked."""
        config = self.read(0, 0x15)
        return config[2] == 0x0 and config[3] == 0x00

    @property
    def serial_number(self):
        """Returns the ATECC serial number."""
        # neaten up the serial for printing
        return str(hexlify(self.serial_bytes), "utf-8").upper()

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

    def config_differences(self, expected: bytes, config: Optional[bytes] = None) -> list:
        """
        Compares the configuration zone with 128 bytes. Returns the numbers of the bytes that
        differ, without those that are different in every chip or change by themselves: the
        first 16, the lock bytes (84-87) and, once the zone is locked, the counters (52-67).

        :param bytes config: What `read_config` returned; without it, the zone is read now
        """
        if len(expected) != 128:
            raise ValueError("The configuration must have 128 bytes")
        if config is None:
            config = self.read_config()
        is_locked = config[87] != 0x55
        return [
            i
            for i in range(16, 128)
            if not (84 <= i <= 87 or (is_locked and 52 <= i <= 67)) and config[i] != expected[i]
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
        They are compared first. Then the chip gets the checksum of exactly the bytes that were
        compared, and refuses to lock if its settings have changed since.

        :param bytes expected: The 128 bytes that should be in the configuration zone
        """
        self._check_allowed(OP_LOCK, 0, 0)
        config = self.read_config()
        wrong = self.config_differences(expected, config)
        if wrong:
            raise ATECCError(f"Not locked: these configuration bytes differ: {wrong}")
        self._lock_config(config)

    def _lock_config(self, config: bytes):
        self.execute(OP_LOCK, 0x00, self._at_crc(config))
        if not self.config_locked:
            raise ATECCError("Failed locking ATECC!")

    def lock(self, zone: int):
        """
        Locks specific ATECC zones PERMANENTLY, whatever is in them at that moment.
        ``allow_locks`` must be ``True``. Better use `lock_config` for the configuration zone.

        :param int zone: ATECC zone to lock: 0 = configuration, 1 = data and OTP
        """
        self._check_allowed(OP_LOCK, 0, 0)
        if zone == 0:
            # with the checksum of what was read: the chip refuses if anything is different
            self._lock_config(self.read_config())
        elif zone == 1:
            if not self.config_locked:
                raise ATECCError("The configuration zone must be locked first")
            self.execute(OP_LOCK, 0x81)
            if not self.data_locked:
                raise ATECCError("Failed locking ATECC!")
        else:
            raise ValueError("The zone must be 0 or 1")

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
        :return: bytearray containing the shared secret, 32 bytes. If there are 64, ChipOptions
                 demands encryption; see `adafruit_atecc_host.io_decrypt`.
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
