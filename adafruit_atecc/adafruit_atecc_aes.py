# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
`adafruit_atecc_aes`
================================================================================

AES-128 for messages of any length, calculated by an ATECC608A: CBC, CTR, CMAC and GCM.

The chip encrypts single blocks of 16 bytes. Every block takes two trips over the I2C bus, so
this is slow: it is meant for short messages with a key that never leaves the chip. The
messages themselves cross the I2C wires unencrypted.

* Author(s): retrospecced
"""

try:
    from typing import Any, Tuple
except ImportError:
    pass

from adafruit_atecc.adafruit_atecc import TEMP_KEY
from adafruit_atecc.adafruit_atecc_commands import ATECCFull
from adafruit_atecc.adafruit_atecc_host import same, xor


class AES:
    """
    :param ATECCFull atecc: The chip. AES must be enabled in it: bit 0 of configuration byte
                            13, which is set by Microchip.
    :param key: the 16 bytes of the key, which go through the chip's RAM (TempKey) and over
                the I2C wires, or the number of the slot holding the key
    :param int key_block: Which 16 bytes of the slot to use, 0 to 3
    """

    def __init__(self, atecc: ATECCFull, key: Any, key_block: int = 0):
        self._atecc = atecc
        self._slot = key if isinstance(key, int) else TEMP_KEY
        self._key = None if isinstance(key, int) else bytes(key)
        self._key_block = key_block
        if self._key is not None and (len(self._key) != 16 or key_block):
            raise ValueError("The key must have 16 bytes, and then key_block must be 0")

    def _start(self, iv: bytes = bytes(16)):
        if len(iv) != 16:  # checked here because xor() stops at the end of the shorter one
            raise ValueError("The IV or counter must have 16 bytes")
        # Other commands may have erased it since the last time
        if self._key is not None:
            self._atecc.set_temp_key(self._key + bytes(16))

    def _encrypt(self, block: bytes) -> bytes:
        return bytes(self._atecc.aes_encrypt(block, self._slot, self._key_block))

    def cbc_encrypt(self, iv: bytes, data: bytes) -> bytes:
        """
        CBC without padding.

        :param bytes iv: 16 random bytes, new for every message
        :param bytes data: The length must be a multiple of 16
        """
        if len(data) % 16:
            raise ValueError("The length must be a multiple of 16")
        self._start(iv)
        result = b""
        for i in range(0, len(data), 16):
            iv = self._encrypt(xor(data[i : i + 16], iv))
            result += iv
        return result

    def cbc_decrypt(self, iv: bytes, data: bytes) -> bytes:
        """The opposite of `cbc_encrypt`."""
        if len(data) % 16:
            raise ValueError("The length must be a multiple of 16")
        self._start(iv)
        result = b""
        for i in range(0, len(data), 16):
            block = data[i : i + 16]
            result += xor(self._atecc.aes_decrypt(block, self._slot, self._key_block), iv)
            iv = block
        return result

    def ctr(self, counter: bytes, data: bytes, counter_bytes: int = 16) -> bytes:
        """
        CTR, which is the same for encryption and decryption.

        :param bytes counter: The first counter block, 16 bytes. Never use one twice with the
                              same key.
        :param int counter_bytes: How many bytes at the end of the block count, 1 to 16. After
                                  their highest value they go on with 0.
        """
        if not 1 <= counter_bytes <= 16:
            raise ValueError("counter_bytes must be 1 to 16")
        if len(data) > 16 << 8 * counter_bytes:
            raise ValueError("The data is too long: the counter would repeat")
        self._start(counter)
        fixed = bytes(counter[: 16 - counter_bytes])
        count = int.from_bytes(counter[16 - counter_bytes :], "big")
        result = b""
        for i in range(0, len(data), 16):
            block = fixed + count.to_bytes(counter_bytes, "big")
            result += xor(data[i : i + 16], self._encrypt(block))
            count = (count + 1) % (1 << 8 * counter_bytes)
        return result

    def cmac(self, data: bytes) -> bytes:
        """The CMAC of a message (NIST SP 800-38B), 16 bytes."""
        self._start()
        subkey = _double(self._encrypt(bytes(16)))
        blocks = max(1, (len(data) + 15) // 16)
        last = bytes(data[blocks * 16 - 16 :])
        if len(last) < 16:
            subkey = _double(subkey)
            last += b"\x80" + bytes(15 - len(last))
        result = bytes(16)
        for i in range(0, blocks * 16 - 16, 16):
            result = self._encrypt(xor(data[i : i + 16], result))
        return self._encrypt(xor(xor(last, subkey), result))

    def _gcm(self, iv: bytes, data: bytes, aad: bytes, is_decryption: bool):
        if not iv:  # the tag of an empty message would be the secret key of GHASH
            raise ValueError("The IV must not be empty")
        self._start()
        h = self._encrypt(bytes(16))
        if len(iv) == 12:
            first = bytes(iv) + b"\x00\x00\x00\x01"
        else:
            first = self._ghash(h, b"", iv)
        count = (int.from_bytes(first[12:], "big") + 1) % (1 << 32)
        result = self.ctr(first[:12] + count.to_bytes(4, "big"), data, 4)
        tag = self._ghash(h, aad, data if is_decryption else result)
        return result, xor(tag, self._encrypt(first))

    def _ghash(self, h: bytes, aad: bytes, data: bytes) -> bytes:
        message = b""
        for part in (aad, data):
            message += bytes(part) + bytes(-len(part) % 16)
        message += (len(aad) * 8).to_bytes(8, "big") + (len(data) * 8).to_bytes(8, "big")
        result = bytes(16)
        for i in range(0, len(message), 16):
            result = bytes(self._atecc.aes_gfm(h, xor(message[i : i + 16], result)))
        return result

    def gcm_encrypt(self, iv: bytes, data: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        """
        GCM (NIST SP 800-38D): encrypts a message and protects it against changes.

        :param bytes iv: Usually 12 bytes. NEVER use one twice with the same key.
        :param bytes aad: Additional data that is protected but not encrypted
        :return: the encrypted message and the tag of 16 bytes
        """
        return self._gcm(iv, data, aad, False)

    def gcm_decrypt(self, iv: bytes, data: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        """The opposite of `gcm_encrypt`. Raises ValueError if anything was changed."""
        if len(tag) < 12:
            raise ValueError("The tag must have at least 12 bytes")
        result, wanted = self._gcm(iv, data, aad, True)
        if not same(tag, wanted[: len(tag)]):
            raise ValueError("The tag is wrong: the message was changed")
        return result


def _double(block: bytes) -> bytes:
    """Multiplies by x in the field of CMAC."""
    value = int.from_bytes(block, "big") << 1
    if value >> 128:
        value ^= 1 << 128 | 0x87
    return value.to_bytes(16, "big")
