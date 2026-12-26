# SPDX-FileCopyrightText: 2018 Arduino SA
# SPDX-FileCopyrightText: 2019 Brent Rubell for Adafruit Industries
# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
`adafruit_atecc_base`
================================================================================

The part of the library that all other files are built on: it sends the commands, protects the chip
against accidental locking, reads its settings, and calculates HMAC-SHA256 and PBKDF2.

Programs that need nothing else can use `ATECCBase` from this file instead of
`adafruit_atecc.adafruit_atecc.ATECC`, which saves about half of the RAM.

* Author(s): Brent Rubell, retrospecced
"""

import time
from array import array

try:
    from typing import Any, Optional, Sized

    from busio import I2C
except ImportError:
    pass

from adafruit_bus_device.i2c_device import I2CDevice
from micropython import const

__version__ = "0.0.0+auto.0"
__repo__ = "https://github.com/adafruit/Adafruit_CircuitPython_ATECC.git"

_REG_ATECC_DEVICE_ADDR = const(0x60)
_ATECC_508_VER = const(0x50)
_ATECC_608_VER = const(0x60)

# Opcodes. (The compiler puts in the numbers for names like _X = const(...), so they need no RAM.)
_OP_AES = const(0x51)
_OP_CHECK_MAC = const(0x28)
_OP_COUNTER = const(0x24)
_OP_ECDH = const(0x43)
_OP_GEN_DIG = const(0x15)
_OP_GEN_KEY = const(0x40)
_OP_HMAC = const(0x11)
_OP_INFO = const(0x30)
_OP_KDF = const(0x56)
_OP_LOCK = const(0x17)
_OP_MAC = const(0x08)
_OP_NONCE = const(0x16)
_OP_RANDOM = const(0x1B)
_OP_READ = const(0x02)
_OP_SECURE_BOOT = const(0x80)
_OP_SELF_TEST = const(0x77)
_OP_SHA = const(0x47)
_OP_SIGN = const(0x41)
_OP_UPDATE_EXTRA = const(0x20)
_OP_VERIFY = const(0x45)
_OP_WRITE = const(0x12)

TEMP_KEY = const(0xFFFF)
"""Use this instead of a slot number for the key that is in the chip's RAM (TempKey)."""

_IO_KEY = const(0x10000)  # a bit for the IO protection key, next to those of the 16 slots

# Commands that never change anything stored in the chip, whatever their parameters are
_NEVER_STORE = (
    _OP_READ,
    _OP_MAC,
    _OP_HMAC,
    _OP_GEN_DIG,
    _OP_NONCE,
    _OP_RANDOM,
    _OP_CHECK_MAC,
    _OP_INFO,
    _OP_SIGN,
    _OP_SHA,
    _OP_AES,
    _OP_SELF_TEST,
)


def _make_crc_table():
    """CRC-16 (polynomial 0x8005, lowest bit first) of every byte value, for crc16."""
    table = array("H", bytes(512))
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = crc >> 1 ^ 0xA001 if crc & 1 else crc >> 1
        table[i] = crc
    return table


_CRC_TABLE = _make_crc_table()


def crc16(data: Sized) -> int:
    """The checksum that the chip uses, for packets and for locking the configuration."""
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
    known count as changing it. (Not included: the chip counts the uses of keys that have
    LimitedUse in their SlotConfig; see `key_slots`.)
    """
    if opcode in _NEVER_STORE:
        return False
    if opcode == _OP_COUNTER:
        return param_1 != 0
    if opcode == _OP_GEN_KEY:  # only a new private key, unless it goes into TempKey
        return (param_1 & 0x14) == 0x04 and param_2 != TEMP_KEY
    if opcode == _OP_ECDH:  # 0x00: SlotConfig decides if the result goes into the next slot
        return (param_1 & 0x0C) in {0x00, 0x04}
    if opcode == _OP_KDF:
        return (param_1 & 0x1C) == 0x08
    if opcode == _OP_VERIFY:  # (in)validating a public key marks it in its slot
        return (param_1 & 0x01) != 0
    if opcode == _OP_SECURE_BOOT:
        return (param_1 & 0x07) == 0x07
    return True


def key_slots(opcode: int, param_1: int, param_2: int, data: bytes = b"") -> int:
    """
    The slots whose keys a command can use, one bit for each slot, and bit 16 for the IO
    protection key, whose slot is in ChipOptions. This is only meant for the commands that
    `changes_chip` lets through.
    """
    if opcode == _OP_SECURE_BOOT:
        return 0x1FFFF  # the numbers of the slots are in the configuration zone
    kind = param_1 & 0x07
    more = 0
    if opcode in {_OP_MAC, _OP_CHECK_MAC, _OP_AES}:
        used = not kind & 0x02
    elif opcode == _OP_ECDH:
        used = not kind & 0x01
        if param_1 & 0x0C == 0x0C:  # ChipOptions can encrypt the answer, whatever the mode is
            more = _IO_KEY
    elif opcode == _OP_KDF:
        used = kind & 0x03 == 0x02
        if param_1 & 0x10:  # the same
            more = _IO_KEY
        if param_1 & 0x60 == 0x40 and len(data) > 1 and not data[0] & 0x03:
            more |= 1 << (data[1] & 0x0F)  # HKDF of a message that is in a slot
    elif opcode == _OP_GEN_DIG:
        used = kind == 0x02
    elif opcode == _OP_SHA:  # HMAC start, and the public key in a slot
        used = kind == 0x03 or (kind == 0x04 and param_2 != TEMP_KEY)
    elif opcode == _OP_VERIFY:
        used = kind != 0x02
        if param_1 & 0x80:  # the answer comes with a MAC
            more = _IO_KEY
    elif opcode == _OP_GEN_KEY:  # the digest of the public key in a slot
        used = param_1 & 0x10
    else:
        used = opcode in {_OP_HMAC, _OP_SIGN}
    if not used or (param_2 == TEMP_KEY and opcode == _OP_AES):
        return more
    return more | 1 << (param_2 & 0x0F)  # the chip ignores the other bits


def locks_chip(opcode: int, param_1: int, param_2: int, data: bytes = b"") -> bool:
    """
    True if a command makes something PERMANENT: Lock, UpdateExtra (writes a byte that can
    never be changed again), and writes that clear bits in SlotLocked, which are bytes 88 and
    89 of the configuration zone.
    """
    if opcode in {_OP_LOCK, _OP_UPDATE_EXTRA}:
        return True
    if opcode != _OP_WRITE or (param_1 & 0x03) != 0:
        return False
    first = (param_2 & 0x1F) * 4
    if param_1 & 0x80:  # 32 bytes, always from the start of a block
        first = first // 32 * 32
    return any(first <= i < first + len(data) and data[i - first] != 0xFF for i in (88, 89))


class ATECCBase:
    """
    What every program needs: packets, the protection, information, and HMAC-SHA256.

    **Protection against accidents:** locking can never be undone. Therefore every packet
    passes a check in one place, just before it is sent, and commands that lock something are
    refused with `ATECCProtectionError` until the program sets ``allow_locks`` to ``True``.
    With ``allow_writes`` set to ``False`` the same goes for every command that can change
    something in the chip: writes, new keys, counter steps and so on, and also for using a key
    that has LimitedUse in its SlotConfig, because the chip counts that.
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
        :param bool allow_writes: False = refuse everything that can change the chip. Better
                                  do this here than later: SlotConfig is read right now, not
                                  between two commands that belong together.
        :param bool allow_locks: True = commands that lock something PERMANENTLY are sent
        """
        self._debug = debug
        self.allow_writes = allow_writes
        self.allow_locks = allow_locks
        self.awake_blocks = 0  # how many `awake` blocks are active
        self._is_508 = False  # not known yet
        self._limited = None  # what _limited_slots returns, once it can't change any more
        self._sha_rest = b""  # message bytes that do not fill a block of 64 yet
        self._i2cbuf = bytearray(1)
        # don't probe, the device will NACK until woken up
        self._wake_device = I2CDevice(i2c_bus, 0x00, probe=False)
        self._i2c_device = I2CDevice(i2c_bus, address, probe=False)
        chip = self.version() >> 8
        if chip not in {_ATECC_508_VER, _ATECC_608_VER}:
            raise RuntimeError("Failed to find 608 or 508 chip. Please check your wiring.")
        self._is_508 = chip == _ATECC_508_VER
        if allow_writes is not True:
            # Not later: in an ATECC508A, reading it erases TempKey and the SHA state, which the
            # next command may need
            self._limited_slots()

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
        if opcode & 0xFF == _OP_LOCK and param_1 & 0x03 == 0 and not self._is_508:
            # The configuration zone is locked, so SlotConfig is final. Read it now, as in __init__,
            # not in the middle of the next command that uses a key: with so many calls inside each
            # other, CircuitPython's small stack for them can run out ("pystack exhausted").
            # Not in an ATECC508A: reading erases TempKey, which the next command may need
            try:
                self._limited_slots()
            except ATECCError:  # but the lock worked; the next use of a key tries it again
                pass
        return response[1 : count - 2]

    def _check_allowed(self, opcode: int, param_1: int, param_2: int, data: bytes = b""):
        """The protection: raises ATECCProtectionError unless this command may be sent."""
        # "is not True": no other value switches the protection off by accident
        if self.allow_locks is not True and locks_chip(opcode, param_1, param_2, data):
            raise ATECCProtectionError("This is PERMANENT. Set allow_locks = True to do it.")
        if self.allow_writes is True:
            return
        if self._is_508:  # 0xFFFF is not TempKey there; the chip may take it for slot 15
            param_2 &= 0x7FFF
        if changes_chip(opcode, param_1, param_2):
            raise ATECCProtectionError("This changes the chip, but allow_writes is off.")
        if self._limited != 0:  # 0 = no such keys, and that is locked
            used = key_slots(opcode, param_1, param_2, data)
            if used and used & self._limited_slots():
                raise ATECCProtectionError("Using this key changes the chip: allow_writes is off.")

    def _limited_slots(self) -> int:
        """
        One bit for every slot whose key changes the chip when it is used, and bit 16 if it is
        the IO protection key. With LimitedUse in SlotConfig, every use counts on counter 0, or
        for slot 15 of an ATECC508 clears a bit in LastKeyUse. The key of UseLock ends that lock.
        """
        if self._limited is not None:
            return self._limited
        config = bytearray()
        for address in range(0, 32, 8):  # not read_config: this can be deep inside other calls
            config += self.execute(_OP_READ, 0x80, address, size=32)  # (this uses no key)
        limited = 0
        for slot in range(16):
            if config[20 + 2 * slot] & 0x20:
                limited |= 1 << slot
        if not self._is_508 and config[68] & 0x0F == 0x0A:  # UseLock is active
            limited |= 1 << (config[68] >> 4)
        if config[90] & 0x02 and limited >> (config[91] >> 4) & 1:  # ChipOptions
            limited |= _IO_KEY
        if config[87] != 0x55:  # locked: SlotConfig stays like this forever
            self._limited = limited
        return limited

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

    _at_crc = staticmethod(crc16)

    # ---- information -----------------------------------------------------------------------

    @property
    def config_locked(self) -> bool:
        """True if the configuration zone is locked."""
        return self.read(0, 0x15)[3] != 0x55

    @property
    def data_locked(self) -> bool:
        """True if the data and OTP zones are locked."""
        return self.read(0, 0x15)[2] != 0x55

    @property
    def serial_bytes(self) -> bytes:
        """The 9 bytes of the serial number, SN[0:8]."""
        config = self.read(0, 0, 32)
        return bytes(config[0:4] + config[8:13])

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
        return self.execute(_OP_INFO, mode, param or 0, size=4)

    def read(self, zone: int, address: int, size: int = 4) -> bytearray:
        """
        Reads 4 or 32 bytes.

        :param int zone: 0 = configuration, 1 = OTP, 2 = data
        :param int address: Number of the first word (4 bytes); see `slot_address` for slots
        :param int size: 4 or 32
        """
        if size not in {4, 32}:
            raise ValueError("Only 4 and 32 byte reads supported")
        return self.execute(_OP_READ, zone | (0x80 if size == 32 else 0), address, size=size)

    def read_config(self) -> bytearray:
        """The 128 bytes of the configuration zone. This is always possible."""
        config = bytearray()
        for address in range(0, 32, 8):
            config += self.read(0, address, 32)
        return config

    # ---- keys in the chip's RAM, and HMAC --------------------------------------------------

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
            return self.execute(_OP_NONCE, mode, zero, data, 32)
        if (mode & 0x1F) == 0x03:
            assert len(data) in {32, 64}, "Data value must be 32 or 64 bytes long."
            return self.execute(_OP_NONCE, mode | (0x20 if len(data) == 64 else 0), zero, data)
        raise RuntimeError("Invalid mode specified!")

    def set_temp_key(self, key: bytes):
        """
        Loads a key of 32 or 64 bytes into the chip's RAM (TempKey) for the next command. It
        survives `idle` but not `sleep`, and most commands erase it after use. The key
        crosses the I2C wires unencrypted.
        """
        self.nonce(key, 0x03)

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
            self.execute(_OP_SHA, 0x04, key)  # HMAC start
            if not whole:
                return self.execute(_OP_SHA, finish, len(rest), rest, 32)
        # A long message: the pauses between the commands restart the chip's watchdog
        for i in range(0, whole, 64):
            self.execute(_OP_SHA, 0x01, 64, message[i : i + 64])
        return self.execute(_OP_SHA, finish, len(rest), rest, 32)

    def pbkdf2_hmac_sha256(self, key: Any, salt: bytes, rounds: int) -> bytes:
        """
        PBKDF2-HMAC-SHA256 (RFC 8018), 32 bytes, with every HMAC done by the chip. It starts
        again, up to two times, if the chip does not answer as it should.

        :param key: the PBKDF2 "password": the number of the slot holding it (0-15), or up
                    to 32 bytes, which are loaded into TempKey again for every round
        :param int rounds: the number of iterations, at least 1
        """
        if rounds < 1:  # the loop would return 32 zero bytes
            raise ValueError("The rounds must be at least 1")
        # Not in the loop: there, CircuitPython takes 1.5 for 2 and NaN for 0, without an error
        steps = range(rounds)
        for attempt in range(3):
            try:
                message = bytes(salt) + b"\x00\x00\x00\x01"
                total = 0
                for _ in steps:
                    message = self.hmac_sha256(key, message)
                    total ^= int.from_bytes(message, "big")
                return total.to_bytes(32, "big")
            except ATECCError as error:
                if attempt == 2 or error.code == 0x0F:  # 0x0F: trying again won't help
                    raise
        return None
