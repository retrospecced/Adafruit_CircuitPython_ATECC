# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
A simulated ATECC608A or ATECC508A on a simulated I2C bus.

It was written from the data sheets and from what a real, unlocked ATECC608 answers, not from
the library: it has its own cryptography (reference.py) and puts together all messages itself.
It has the locks, the access rules in SlotConfig and KeyConfig, the state of TempKey, the
watchdog, and the time every command takes. What it does not do: SHA(Public) with an unusual
X509format, counters in the configuration zone, GPIO, B-283 and K-283 curves, volatile power.
"""

import hashlib
import hmac

import reference as ref
from stand_ins import Clock

MISMATCH, PARSE, ECC_FAULT, EXECUTION, CRC = 0x01, 0x03, 0x05, 0x0F, 0xFF

# How long commands take, in milliseconds
TIMES = {0x30: 1, 0x02: 1, 0x12: 26, 0x40: 100, 0x41: 60, 0x43: 60, 0x45: 70, 0x77: 200, 0x56: 90}


class Refused(Exception):
    """The chip answers with a status code."""


def need(condition, code=EXECUTION):
    if not condition:
        raise Refused(code)


def sha256(*parts):
    return hashlib.sha256(b"".join(bytes(p) for p in parts)).digest()


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def crc16(data):
    """Bit by bit, as in the data sheet."""
    crc = 0
    for byte in data:
        for shift in range(8):
            bit = byte >> shift & 1 ^ crc >> 15
            crc = crc << 1 & 0xFFFF
            if bit:
                crc ^= 0x8005
    return crc


def slot_size(slot):
    return 36 if slot < 8 else 416 if slot == 8 else 72


class TempKey:
    """TempKey and the flags that belong to it."""

    def __init__(self, value=bytes(64), valid=False, is_input=True):
        self.value = bytes(value) + bytes(64 - len(value))
        self.valid = valid
        self.is_input = is_input  # SourceFlag: not random
        self.gen_dig = self.gen_key = self.no_mac = self.is_private = False
        self.key_id = 0
        self.public_slot = None  # it is the digest of a certificate with this public key

    @property
    def flags(self):
        return (
            self.key_id
            | self.is_input << 4
            | self.gen_dig << 5
            | self.gen_key << 6
            | self.no_mac << 7
        )


class SimChip:
    def __init__(self, is_508=False):
        self.is_508 = is_508
        self.config = bytearray(b"\xff" * 128)
        self.config[0:16] = bytes.fromhex("0123a1b200006002c3d4e5f6ee610100")
        if is_508:
            self.config[4:8] = bytes.fromhex("00005000")
        self.config[16:20] = bytes.fromhex("c0000000")
        self.config[20:52] = bytes.fromhex("8320" * 16)
        self.config[68:96] = bytes(16) + b"\0\0\x55\x55\xff\xff" + bytes(6)
        self.config[96:128] = bytes.fromhex("3300" * 16)
        self.slots = [bytearray(b"\xff" * slot_size(i)) for i in range(16)]
        self.otp = bytearray(b"\xff" * 64)
        self.counters = [0, 0]
        self.failed_tests = 0
        self.latch = False
        self.random_count = 0
        self.log = []  # every command: opcode, param1, param2, data
        self.breaks = 0  # so many of the next answers are damaged
        self.power = "asleep"
        self.woken = self.busy_until = 0.0
        self.output = b""
        self._forget()

    def _forget(self):
        """What the chip loses when it goes to sleep"""
        self.temp_key = TempKey()
        self.digest_buffer = None
        self.alt_key = None
        self.sha = None
        self.auth_slot = None

    @property
    def config_locked(self):
        return self.config[87] != 0x55

    @property
    def data_locked(self):
        return self.config[86] != 0x55

    # ---- the bus ----

    def _check_power(self):
        if self.power == "awake" and Clock.now - self.woken > 1.3:
            self.power = "asleep"  # the watchdog
            self._forget()

    def write(self, address, data):
        self._check_power()
        if address == 0:
            if self.power != "awake":
                self.power = "awake"
                self.woken = Clock.now
            raise OSError("nobody has address 0")
        if address != 0x60 or self.power != "awake" or Clock.now < self.busy_until:
            raise OSError("no answer")
        if data[0] == 1:
            self.power = "asleep"
            self._forget()
        elif data[0] == 2:
            self.power = "idle"
        elif data[0] == 3:
            self._packet(data[1:])

    def read(self, address, length):
        self._check_power()
        if address != 0x60 or self.power != "awake" or Clock.now < self.busy_until:
            raise OSError("no answer")
        return (self.output + b"\xff" * length)[:length]

    def _packet(self, packet):
        try:
            need(packet[0] == len(packet), PARSE)
            need(crc16(packet[:-2]) == int.from_bytes(packet[-2:], "little"), CRC)
            opcode, param_1 = packet[1:3]
            param_2 = int.from_bytes(packet[3:5], "little")
            data = packet[5:-2]
            self.log.append((opcode, param_1, param_2, data))
            self.busy_until = Clock.now + TIMES.get(opcode, 10) / 1000
            need(opcode in self.COMMANDS, PARSE)
            need(opcode != 0x11 or self.is_508, PARSE)
            need(opcode not in {0x51, 0x56, 0x77, 0x80} or not self.is_508, PARSE)
            answer = self.COMMANDS[opcode](self, param_1, param_2, data)
            if self.is_508:  # sections 2.5.1 and 9.17 of the ATECC508A sheet
                if opcode in {0x02, 0x1B, 0x24}:  # Read, Random, Counter
                    self.temp_key.valid = False
                if opcode != 0x47:
                    self.sha = None
        except Refused as refusal:
            if self.is_508:  # section 9.17: any error ends the SHA calculation
                self.sha = None
            answer = bytes(refusal.args)
        if answer is None:
            answer = b"\x00"
        self.output = bytes([len(answer) + 3]) + bytes(answer)
        self.output += crc16(self.output).to_bytes(2, "little")
        if self.breaks:
            self.breaks -= 1
            self.output = self.output[:-1] + bytes([self.output[-1] ^ 0x10])

    # ---- settings ----

    def slot_config(self, slot):
        return int.from_bytes(self.config[20 + 2 * slot : 22 + 2 * slot], "little")

    def key_config(self, slot):
        return int.from_bytes(self.config[96 + 2 * slot : 98 + 2 * slot], "little")

    def slot_unlocked(self, slot):
        return int.from_bytes(self.config[88:90], "little") >> slot & 1

    @property
    def options(self):
        return int.from_bytes(self.config[90:92], "little")

    @property
    def io_key(self):
        """No data sheet says if this counts for LimitedUse. The careful answer is yes."""
        need(self.options & 0x02)
        return self.use_key(self.options >> 12)

    def must_encrypt(self, shift):
        """ECDHProt (shift 8) and KDFProt (10) in ChipOptions: no answer without encryption"""
        need(not self.options & 0x02 or self.options >> shift & 3 != 2)
        return self.options & 0x02 and self.options >> shift & 3 == 1

    def serial(self, *places):
        sn = self.config[0:4] + self.config[8:13]
        return bytes(sn[i] for i in places)

    def use_key(self, slot, is_mac=True):
        """Checks the settings of a slot before its key is used."""
        need(slot <= 15, PARSE)
        need(self.config_locked)
        slot_config, key_config = self.slot_config(slot), self.key_config(slot)
        need(not (is_mac and slot_config & 0x10))  # NoMac
        if key_config & 0x40:  # ReqRandom
            need(self.temp_key.valid and not self.temp_key.is_input)
        if key_config & 0x80:  # ReqAuth
            need(self.auth_slot == key_config >> 8 & 15)
        need(not key_config & 0x1000 or self.latch)  # PersistentDisable
        if slot_config & 0x20:  # LimitedUse
            need(self.counters[0] < 2097151)
            self.counters[0] += 1
        return bytes(self.slots[slot][:32])

    def private_key(self, slot, permission):
        """permission: the bit in ReadKey that is needed"""
        self.use_key(slot, False)
        need(self.key_config(slot) & 0x1D == 0x11)  # Private, P-256
        need(self.slot_config(slot) & permission)
        return bytes(self.slots[slot][4:36])

    def public_key(self, slot, must_be_valid=True):
        self.use_key(slot, False)
        need(slot >= 8 and self.key_config(slot) & 0x1D == 0x10)
        stored = self.slots[slot]
        if must_be_valid and self.key_config(slot) & 0x02:
            need(stored[0] >> 4 == 5)
        return bytes(stored[4:36] + stored[40:72])

    def temp(self):
        need(self.temp_key.valid)
        return self.temp_key.value[:32]

    def random_bytes(self, count=32):
        if not self.config_locked:
            return (b"\xff\xff\x00\x00" * 8)[:count]
        self.random_count += 1
        return sha256(b"simulated", self.random_count.to_bytes(8, "big"))[:count]

    # ---- commands ----

    def info(self, mode, param, data):
        need(not data, PARSE)
        if mode == 0:
            return self.config[4:8]
        if mode == 1:
            need(param <= 15, PARSE)
            stored = self.slots[param]
            if self.key_config(param) & 1:
                return bytes([any(stored[4:36]), 0, 0, 0])
            return bytes([stored[0] >> 4 == 5, 0, 0, 0])
        if mode == 2:
            auth = 0 if self.auth_slot is None else 0x04 | self.auth_slot << 3
            return bytes([self.temp_key.flags, auth | self.temp_key.valid << 7, 0, 0])
        need(mode == 4 and not self.is_508, PARSE)
        if param & 2:
            permit = self.config[69]
            need(not permit & 0x80 or self.auth_slot == permit & 15)
            self.latch = bool(param & 1)
        return bytes([self.latch, 0, 0, 0])

    def nonce(self, mode, param, data):
        if mode & 0x03 == 3:
            need(mode & 0x1C == 0 and len(data) == (64 if mode & 0x20 else 32), PARSE)
            target = mode >> 6
            need(target == 0 or not self.is_508, PARSE)
            if target == 0:
                self.temp_key = TempKey(data, True)
            elif target == 1:
                self.digest_buffer = data + bytes(64 - len(data))
            else:
                need(target == 2 and len(data) == 32, PARSE)
                self.alt_key = data
            return None
        need(mode in {0, 1} and len(data) == 20, PARSE)
        is_input = False
        if param & 0x8000:
            source, is_input = self.temp(), self.temp_key.is_input
        else:
            source = self.random_bytes()
        value = sha256(source, data, [0x16, mode, param & 0xFF])
        self.temp_key = TempKey(value, True, is_input)
        return value if param & 0x8000 else source

    def random(self, mode, param, data):
        need(mode in {0, 1} and param == 0 and not data, PARSE)
        return self.random_bytes()

    def self_test(self, mode, param, data):
        need(mode & 0xC0 == 0 and param == 0 and not data, PARSE)
        return bytes([self.failed_tests & (mode or 0x3F)])

    def counter(self, mode, number, data):
        need(mode in {0, 1} and number in {0, 1} and not data, PARSE)
        if mode:
            need(self.config_locked and self.counters[number] < 2097151)
            self.counters[number] += 1
        return self.counters[number].to_bytes(4, "little")

    def _place(self, zone, address, length):
        """The memory of a zone and the position in it."""
        need(zone & 0x3C == 0 and zone & 3 != 3, PARSE)
        if length == 32:
            address &= ~7
        if zone & 3 < 2:
            memory = self.config if zone & 3 == 0 else self.otp
            need(address * 4 < len(memory), PARSE)
            return memory, address * 4, None
        slot = address >> 3 & 15
        start = (address >> 8) * 32 + (address & 7) * 4
        need(start < slot_size(slot) and address & 0x80 == 0, PARSE)
        return self.slots[slot], start, slot

    def read_command(self, zone, address, data):
        need(not data and zone & 0x40 == 0, PARSE)
        length = 32 if zone & 0x80 else 4
        if zone & 3 == 2:
            need(self.data_locked)  # a real ATECC608B checks this before the address
        memory, start, slot = self._place(zone, address, length)
        content = bytes(memory[start : start + length])
        # Zeros after the end of a short last block: section 9.1.4 of the ATECC508A sheet
        content += bytes(length - len(content))
        if zone & 3 == 0:
            return content
        need(self.data_locked)
        if slot is None:
            return content
        config = self.slot_config(slot)
        need(not self.key_config(slot) & 1)
        if config & 0x80:  # IsSecret
            need(length == 32 and config & 0x40)  # EncryptRead
            need(self.temp_key.gen_dig and self.temp_key.key_id == config & 15)
            need(not self.temp_key.is_input)
            content = xor(content, self.temp())
            self.temp_key.valid = False
        return content

    def write_command(self, zone, address, data):
        length = 32 if zone & 0x80 else 4
        need(len(data) in {length, 64 if length == 32 else 4}, PARSE)
        memory, start, slot = self._place(zone & ~0x40, address, length)
        places = range(start, min(start + length, len(memory)))
        if zone & 3 == 0:
            need(not self.config_locked and not zone & 0x40)
            need(not any(i < 16 or 84 <= i <= 87 for i in places))
        else:
            need(self.config_locked)
            must_encrypt = zone & 0x40
            if slot is None:
                need(not self.data_locked and length == 32)
            else:
                must_encrypt = self._check_slot_write(slot, length, must_encrypt)
            if must_encrypt:
                need(len(data) == 64, PARSE)
                plain = xor(data[:32], self.temp())
                head = [0x12, zone, address & 0xFF, address >> 8]
                rest = self.serial(8, 0, 1) + bytes(25)
                need(data[32:] == sha256(self.temp(), head, rest, plain), MISMATCH)
                data = plain
                self.temp_key.valid = False
        memory[start : places.stop] = data[: len(places)]
        if slot is not None and slot >= 8 and self.key_config(slot) & 0x03 == 2:
            memory[0] = memory[0] & 0x0F | 0xA0  # a public key that has to be validated

    def _check_slot_write(self, slot, length, must_encrypt):
        need(self.slot_unlocked(slot) and not self.key_config(slot) & 1)
        if not self.data_locked:
            need(length == 32)
            return must_encrypt
        config = self.slot_config(slot)
        rule = config >> 12
        if rule & 4:  # Encrypt
            need(self.temp_key.valid and self.temp_key.gen_dig)
            need(self.temp_key.key_id == config >> 8 & 15)
            return True
        need(rule in {0, 1})  # Always, PubInvalid
        need(rule == 0 or self.slots[slot][0] >> 4 != 5)
        need(length == 32 or not config & 0x80)
        return False

    def lock(self, mode, summary, data):
        need(not data, PARSE)
        if mode & 0x3F == 0:
            need(not self.config_locked)
            need(mode & 0x80 or summary == crc16(self.config), MISMATCH)
            self.config[87] = 0
        elif mode & 0x3F == 1:
            need(self.config_locked and not self.data_locked)
            if not mode & 0x80:
                slots = [s for i, s in enumerate(self.slots) if not self.key_config(i) & 1]
                need(summary == crc16(b"".join(bytes(s) for s in slots) + self.otp), MISMATCH)
            self.config[86] = 0
        else:
            need(mode & 3 == 2 and mode < 0x40, PARSE)
            slot = mode >> 2
            need(self.config_locked and self.key_config(slot) & 0x20 and self.slot_unlocked(slot))
            self.config[88 + slot // 8] &= ~(1 << slot % 8) & 0xFF

    def update_extra(self, mode, value, data):
        need(mode in {0, 1} and value < 256 and not data, PARSE)
        need(self.config_locked and self.config[84 + mode] == 0)
        self.config[84 + mode] = value

    def gen_dig(self, zone, key_id, data):
        need(self.config_locked or zone >= 3)
        old = self.temp_key
        head = bytes([0x15, zone, key_id & 0xFF, key_id >> 8])
        middle = self.serial(8, 0, 1) + bytes(25)
        value = bytes(32)
        no_mac = False
        if zone == 0:
            need(key_id < 4 and not data, PARSE)
            value = self.config[key_id * 32 : key_id * 32 + 32]
        elif zone == 1:
            need(key_id < 2 and not data, PARSE)
            value = self.otp[key_id * 32 : key_id * 32 + 32]
        elif zone == 2:
            value = self.use_key(key_id, False)
            no_mac = bool(self.slot_config(key_id) & 0x10)
            need(len(data) == 4 or not (data or no_mac), PARSE)
            head = data if no_mac else head  # without NoMac, the 4 bytes are ignored
        else:
            need(not self.is_508, PARSE)
            head = bytes([0x15, zone, key_id & 0xFF, 0]) if zone == 3 else head
            if zone == 3:
                need(len(data) == 32, PARSE)
                value = data
            elif zone == 4:
                need(key_id < 2 and not data, PARSE)
                count = self.counters[key_id].to_bytes(4, "little")
                middle = self.serial(8, 0, 1) + b"\0" + count + bytes(20)
            else:
                need(zone == 5 and key_id < 16 and not data, PARSE)
                settings = self.config[20 + 2 * key_id : 22 + 2 * key_id]
                settings += self.config[96 + 2 * key_id : 98 + 2 * key_id]
                settings += bytes([self.slot_unlocked(key_id)])
                middle = self.serial(8, 0, 1) + b"\0" + settings + bytes(19)
        if zone == 3 and key_id & 0x8000:
            digest = sha256(self.temp(), head, middle, value)
        else:
            digest = sha256(value, head, middle, self.temp())
        self.temp_key = TempKey(digest, True, old.is_input)
        self.temp_key.gen_dig = True
        self.temp_key.no_mac = no_mac
        self.temp_key.key_id = key_id & 15 if zone == 2 else 0

    def _otp_part(self, mode, length):
        """The 11 bytes of the OTP zone or zeros in the messages of MAC and HMAC"""
        if mode & 0x10:
            return self.otp[:11]
        return self.otp[:8] + bytes(3) if mode & 0x20 else bytes(length)

    def _serial_part(self, mode):
        if mode & 0x40:
            return self.serial(8, 4, 5, 6, 7, 0, 1, 2, 3)
        return self.serial(8) + bytes(4) + self.serial(0, 1) + bytes(2)

    def mac(self, mode, key_id, data):
        need(mode & 0x88 == 0 and len(data) == (0 if mode & 1 else 32), PARSE)
        if mode & 3:
            self.temp()
            need(self.temp_key.is_input == bool(mode & 4))
        first = self.temp() if mode & 2 else self.use_key(key_id & 15)
        second = self.temp() if mode & 1 else data
        head = [0x08, mode, key_id & 0xFF, key_id >> 8]
        return sha256(first, second, head, self._otp_part(mode, 11), self._serial_part(mode))

    def check_mac(self, mode, key_id, data):
        need(mode & 0xD8 == 0 and len(data) == 77, PARSE)
        challenge, response, other = data[:32], data[32:64], data[64:]
        if mode & 3:
            self.temp()
            need(self.temp_key.is_input == bool(mode & 4))
        first = self.temp() if mode & 2 else self.use_key(key_id, False)
        second = self.temp() if mode & 1 else challenge
        digest = sha256(
            first,
            second,
            other[0:4],
            self.otp[:8] if mode & 0x20 else bytes(8),
            other[4:7],
            self.serial(8),
            other[7:11],
            self.serial(0, 1),
            other[11:13],
        )
        self.auth_slot = None
        self.temp_key.valid = False
        need(digest == response, MISMATCH)
        if not mode & 2:
            self.auth_slot = key_id
            if not self.is_508 and self.config[68] == (key_id & 15) << 4 | 0x0A:
                self.config[68] &= 0xF0  # this ends UseLock (its other effects are not simulated)

    def hmac_command(self, mode, key_id, data):
        need(mode & 0x8B == 0 and not data, PARSE)
        need(self.temp_key.is_input == bool(mode & 4))
        head = bytes([0x11, mode, key_id & 0xFF, key_id >> 8])
        message = bytes(32) + self.temp() + head + self._otp_part(mode, 11)
        key = self.use_key(key_id & 15)
        return hmac.new(key, message + self._serial_part(mode), "sha256").digest()

    def derive_key(self, mode, slot, data):
        need(mode & ~4 == 0 and slot <= 15 and len(data) in {0, 32}, PARSE)
        need(self.config_locked and self.slot_unlocked(slot))
        config = self.slot_config(slot)
        need(config & 0x2000 and self.temp_key.is_input == bool(mode & 4))
        parent = config >> 8 & 15 if config & 0x1000 else slot
        source = self.use_key(parent, False)
        head = [0x1C, mode, slot, 0]
        if config & 0x8000:
            need(len(data) == 32, PARSE)
            need(data == sha256(source, head, self.serial(8, 0, 1)), MISMATCH)
        digest = sha256(source, head, self.serial(8, 0, 1), bytes(25), self.temp())
        self.slots[slot][:32] = digest
        self.temp_key.valid = False

    def gen_key(self, mode, key_id, data):
        if key_id == 0xFFFF:
            need(mode == 4 and not self.is_508 and not data, PARSE)
            private = self.random_bytes()
            self.temp_key = TempKey(private, True, False)
            self.temp_key.is_private = True
            return ref.public_key(private)
        need(key_id <= 15 and mode & ~0x1C == 0, PARSE)
        need(self.config_locked)
        if mode & 0x10:
            need(mode == 0x10 and len(data) == 3, PARSE)
            public, head = self.public_key(key_id, False), b"\x40" + data
        else:
            need(not data, PARSE)
            need(self.key_config(key_id) & 1)
            if mode & 4:
                need(self.slot_unlocked(key_id))
                need(not self.data_locked or self.slot_config(key_id) & 0x2000)
                self.slots[key_id][:] = bytes(4) + self.random_bytes()
            public = ref.public_key(self.slots[key_id][4:36])
            head = bytes([0x40, mode, key_id, 0])
        if mode & 0x18:
            digest = sha256(self.temp(), head, self.serial(8, 0, 1), bytes(25), public)
            self.temp_key = TempKey(digest, True, self.temp_key.is_input)
            self.temp_key.gen_key = True
            self.temp_key.key_id = key_id
        return None if mode & 0x10 else public

    def priv_write(self, zone, slot, data):
        need(zone in {0, 0x40} and slot <= 15 and len(data) in {36, 68}, PARSE)
        need(self.config_locked and self.key_config(slot) & 1 and self.slot_unlocked(slot))
        plain = data[:36]
        if self.data_locked:
            config = self.slot_config(slot)
            need(zone and config & 0x4000 and self.temp_key.gen_dig)
            need(self.temp_key.key_id == config >> 8 & 15)
        if zone:
            need(len(data) == 68, PARSE)
            plain = xor(plain, self.temp() + sha256(self.temp()))
            head = [0x46, zone, slot, 0]
            check = sha256(self.temp(), head, self.serial(8, 0, 1), bytes(21), plain)
            need(data[36:] == check, MISMATCH)
        self.slots[slot][:] = plain
        self.temp_key.valid = False

    def _message(self, from_buffer):
        if from_buffer:
            need(not self.is_508 and self.digest_buffer)
            return self.digest_buffer[:32]
        return self.temp()

    def sign(self, mode, slot, data):
        need(mode & 0x1E == 0 and not data and slot <= 15, PARSE)
        if mode & 0x80:
            digest = self._message(mode & 0x20)
            private = self.private_key(slot, 0x01)
        else:
            temp = self.temp_key
            need(self.data_locked and temp.valid and (temp.gen_dig or temp.gen_key))
            key = temp.key_id
            valid = self.key_config(key) & 3 == 2 and self.slots[key][0] >> 4 == 5
            digest = sha256(
                self.temp(),
                [0x41, mode, slot, 0],
                self.config[20 + 2 * key : 22 + 2 * key],
                self.config[96 + 2 * key : 98 + 2 * key],
                [temp.flags, 0, 0],
                self._serial_part(mode),
                [self.slot_unlocked(key), valid, 0],
            )
            private = self.private_key(slot, 0x02)
        self.temp_key.valid = False
        k = int.from_bytes(sha256(b"k", self.random_bytes(), digest), "big") % (ref.N - 1) + 1
        return ref.ecdsa_sign(private, digest, k)

    def verify(self, mode, key_id, data):
        kind = mode & 7
        need(kind in {0, 1, 2, 3, 7} and mode & 0x58 == 0, PARSE)
        need(not mode & 0xA0 or (not self.is_508 and kind in {0, 2}), PARSE)
        need(len(data) == {2: 128, 3: 83, 7: 83}.get(kind, 64), PARSE)
        signature, rest = data[:64], data[64:]
        digest = self._message(mode & 0x20)
        if kind == 2:
            need(key_id == 4, PARSE)
            need(ref.is_on_curve(rest), ECC_FAULT)
            public = rest
        elif kind == 0:
            need(key_id <= 15, PARSE)
            public = self.public_key(key_id)
        else:
            return self._validate(kind, key_id, signature, rest)
        message, salt = digest, (self.digest_buffer or bytes(64))
        salt = salt[32:] if mode & 0x20 else salt[:32]
        self.temp_key.valid = False
        need(ref.ecdsa_verify(public, digest, signature), MISMATCH)
        if kind == 0:
            self.auth_slot = key_id
        if mode & 0x80:
            head = [0x45, mode, key_id & 0xFF, key_id >> 8]
            return sha256(self.io_key, message, salt, signature, head)
        return None

    def _validate(self, kind, slot, signature, other):
        need(8 <= slot <= 15, PARSE)
        need(self.config_locked and self.key_config(slot) & 3 == 2)
        parent = self.public_key(self.slot_config(slot) & 15)
        is_valid = self.slots[slot][0] >> 4 == 5
        if kind == 1:
            need(self.temp_key.public_slot == slot)
            digest = self.temp()
        else:
            need(self.temp_key.gen_key and self.temp_key.key_id == slot)
            need(other[17] & 1 == is_valid == (kind == 7))
            digest = sha256(
                self.temp(),
                [0x41],
                other[0:10],
                self.serial(8),
                other[10:14],
                self.serial(0, 1),
                other[14:19],
            )
        self.temp_key.valid = False
        need(ref.ecdsa_verify(parent, digest, signature), MISMATCH)
        self.slots[slot][0] = self.slots[slot][0] & 0x0F | (0xA0 if kind == 7 else 0x50)

    def ecdh(self, mode, slot, data):
        need(mode & 0xF0 == 0 and len(data) == 64, PARSE)
        need(not self.is_508 or mode == 0, PARSE)
        need(ref.is_on_curve(data), ECC_FAULT)
        if mode & 1:
            need(self.temp_key.valid and self.temp_key.is_private)
            private = self.temp_key.value[:32]
        else:
            private = self.private_key(slot, 0x04)
        secret = ref.ecdh(private, data)
        self.temp_key.valid = False
        target = mode & 0x0C
        if target == 0:
            target = 0x04 if self.slot_config(slot) & 0x08 else 0x0C
        if target == 0x04:
            self.slots[slot | 1][:32] = secret
            return None
        if target == 0x08:
            self.temp_key = TempKey(secret, True)
            return None
        return self._protect(secret) if mode & 2 or self.must_encrypt(8) else secret

    def _protect(self, result):
        """Encrypts an answer with the IO protection key."""
        salt, io_key = self.random_bytes(), self.io_key
        key = sha256(io_key, salt[:16]) + sha256(io_key, salt[16:])
        return xor(result, key) + salt

    def kdf(self, mode, key_id, data):
        need(self.config_locked)
        need(mode & 0x80 == 0 and len(data) >= 4, PARSE)
        details, message = int.from_bytes(data[:4], "little"), data[4:]
        source, target, algorithm = mode & 3, mode & 0x1C, mode & 0x60
        if source == 2:
            key = bytes(self.slots[key_id & 15])
            self.use_key(key_id & 15)
        elif source == 3:
            need(self.alt_key)
            key = self.alt_key
        else:
            self.temp()
            key = self.temp_key.value[32 * source :]
        if algorithm == 0x20:
            need(len(message) == 16 and details & ~3 == 0, PARSE)
            need(self.options & 0x04)
            part = key[16 * details : 16 * details + 16]
            result = ref.aes_encrypt(part, message) + bytes(16)
        elif algorithm == 0:
            need(details >> 24 == len(message), PARSE)
            key = key[: 16 * ((details & 3) + 1)]
            aead, length = details >> 9 & 3, 64 if details & 0x100 else 32
            need(aead != 1, PARSE)
            result, a = b"", message
            while len(result) < (96 if aead else length):
                a = hmac.new(key, a, "sha256").digest()
                result += hmac.new(key, a + message, "sha256").digest()
            if aead:  # the first 32 bytes, the MAC keys, are not needed
                result = result[32:]
            if aead == 3:  # one half goes to the target, the other out, never encrypted
                need(target not in {0x10, 0x14}, PARSE)
                self._store_kdf(target, key_id >> 8, result[:32])
                return result[32:]
            result = result[:length]
        else:
            need(algorithm == 0x40, PARSE)
            need(details >> 24 == len(message) or not details & 3, PARSE)
            if details & 7 == 0:  # the message is in a slot
                message = self.use_key(details >> 8 & 15)[: details >> 24]
            else:
                need(details & 7 == 2, PARSE)  # not simulated: in TempKey, and for an IV
            result = hmac.new(key[:32], message, "sha256").digest()
        return self._store_kdf(target, key_id >> 8, result)

    def _store_kdf(self, target, slot, result):
        if target == 0x10 and not self.must_encrypt(10):
            return result
        if target in {0x10, 0x14}:
            return self._protect(result)
        if target == 0x08:
            need(slot <= 15 and self.slot_unlocked(slot))
            self.slots[slot][: len(result)] = result[: slot_size(slot)]
        elif target == 0x0C:
            self.alt_key = result[:32]
        elif target == 0x04:
            self.temp_key.value = self.temp_key.value[:32] + result[:32]
        else:
            need(target == 0, PARSE)
            self.temp_key = TempKey(result, True)
        return None

    def aes(self, mode, key_id, data):
        need(self.config[13] & 1)
        if mode & 0x3F == 3:
            need(len(data) == 32, PARSE)
            return ref.gf128_multiply(data[:16], data[16:])
        need(mode & 0x3E == 0 and len(data) == 16, PARSE)
        if key_id == 0xFFFF:
            self.temp()
            key = self.temp_key.value
        else:
            self.use_key(key_id)
            need(self.key_config(key_id) & 0x1C == 0x18)  # KeyType AES
            key = bytes(self.slots[key_id])
        key = key[16 * (mode >> 6) :][:16]
        return (ref.aes_decrypt if mode & 1 else ref.aes_encrypt)(key, data)

    def secure_boot(self, mode, param, data):
        kind, settings = mode & 7, int.from_bytes(self.config[70:72], "little")
        need(kind in {5, 6, 7} and mode & 0x38 == 0 and param == 0, PARSE)
        need(self.config_locked and settings & 3 and len(data) in {32, 96})
        digest, signature = data[:32], data[32:]
        stored = self.slots[settings >> 8 & 15]
        proof_signature = signature
        if mode & 0x80:
            need(not settings & 0x10 or not self.temp_key.is_input)
            key = sha256(self.io_key, self.temp())
            digest = xor(digest, key)
        self.temp_key.valid = False
        if kind == 6 and settings & 3 == 3:
            need(bytes(stored[:32]) == digest, MISMATCH)
        else:
            if kind == 6:
                proof_signature = signature = bytes(stored[:64])
            need(len(signature) == 64, PARSE)
            public = self.public_key(settings >> 12)
            need(ref.ecdsa_verify(public, digest, signature), MISMATCH)
            if kind == 7:
                new = digest if settings & 3 == 3 else signature
                stored[: len(new)] = new
        if settings & 0x08:
            self.latch = True
        if mode & 0x80:
            return sha256(key, digest, proof_signature, [0x80, mode, 0, 0])
        return None

    def sha_command(self, mode, param, data):
        kind = mode & 7
        need(not self.is_508 or mode & 0x38 == 0, PARSE)  # a real ATECC608B ignores these bits
        need(kind <= (5 if self.is_508 else 7) and (kind != 5 or self.is_508), PARSE)
        if kind == 0:
            need(not data, PARSE)
            self.sha = [ref.SHA_START, b"", 0, None]
        elif kind == 4:
            need(not data, PARSE)
            key = self.temp() if param == 0xFFFF and not self.is_508 else self.use_key(param)
            block = xor(key + bytes(32), b"\x36" * 64)
            self.sha = [ref.sha_block(ref.SHA_START, block), b"", 64, key]
        elif kind == 7:
            need(len(data) == param and 36 <= len(data) <= 99, PARSE)
            length = int.from_bytes(data[:4], "little")
            state = tuple(int.from_bytes(data[i : i + 4], "little") for i in range(4, 36, 4))
            self.sha = [state, data[36:], length, None]
        else:
            need(self.sha)
            return self._sha_go_on(kind, mode, param, data)
        self.sha_slot = None
        return None

    def _sha_go_on(self, kind, mode, param, data):
        state, rest, length, key = self.sha
        if kind == 6:
            need(key is None)
            words = b"".join(word.to_bytes(4, "little") for word in state)
            return length.to_bytes(4, "little") + words + rest
        if kind == 3:
            data = self.public_key(param, False)
            self.sha_slot = param
        else:
            need(len(data) == param and len(data) <= 64, PARSE)
            need(kind != 1 or not self.is_508 or len(data) == 64, PARSE)
        rest, length = rest + data, length + len(data)
        while len(rest) >= 64:
            state, rest = ref.sha_block(state, rest[:64]), rest[64:]
        self.sha = [state, rest, length, key]
        if kind in {1, 3}:
            return None
        need(kind == (5 if key and self.is_508 else 2), PARSE)
        digest = ref.sha_finish(state, rest, length)
        if key:
            digest = sha256(xor(key + bytes(32), b"\x5c" * 64), digest)
        self.sha = None
        if mode >> 6 == 0:
            self.temp_key = TempKey(digest, True)
            self.temp_key.public_slot = self.sha_slot
        elif mode >> 6 == 1:
            self.digest_buffer = digest + bytes(32)
        return digest

    COMMANDS = {
        0x02: read_command,
        0x08: mac,
        0x11: hmac_command,
        0x12: write_command,
        0x15: gen_dig,
        0x16: nonce,
        0x17: lock,
        0x1B: random,
        0x1C: derive_key,
        0x20: update_extra,
        0x24: counter,
        0x28: check_mac,
        0x30: info,
        0x40: gen_key,
        0x41: sign,
        0x43: ecdh,
        0x45: verify,
        0x46: priv_write,
        0x47: sha_command,
        0x51: aes,
        0x56: kdf,
        0x77: self_test,
        0x80: secure_boot,
    }
