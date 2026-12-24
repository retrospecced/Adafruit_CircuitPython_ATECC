# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
`adafruit_atecc_host`
================================================================================

The calculations that the microcontroller ("host") has to do itself for the commands of the
ATECCx08A that use a shared secret: encrypted reads and writes, MACs, GenDig, secure boot and
so on. Nothing in this file talks to the chip.

In all functions ``serial`` is the 9 bytes of `ATECC.serial_bytes`, and ``temp_key`` is what
the chip has in TempKey at that moment, 32 bytes.

* Author(s): retrospecced

Implementation Notes
--------------------

The layouts of the messages come from Microchip's public ATECC508A data sheet and, for what
is new in the ATECC608, from the behaviour of Microchip's CryptoAuthLib.

**Software and Dependencies:**

* A CircuitPython build with ``hashlib``, or the Adafruit hashlib library:
  https://github.com/adafruit/Adafruit_CircuitPython_hashlib
"""

try:
    import hashlib
except ImportError:
    import adafruit_hashlib as hashlib

try:
    from typing import Tuple
except ImportError:
    pass


def sha256(data: bytes) -> bytes:
    """The SHA-256 digest of some bytes."""
    return hashlib.new("sha256", data).digest()


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """HMAC-SHA256 (RFC 2104) with a key of up to 64 bytes."""
    key = bytes(key) + bytes(64 - len(key))
    inner = sha256(bytes(b ^ 0x36 for b in key) + message)
    return sha256(bytes(b ^ 0x5C for b in key) + inner)


def xor(data: bytes, key: bytes) -> bytes:
    """Every byte of data XOR the byte of key at the same place."""
    return bytes(a ^ b for a, b in zip(data, key))


def same(left: bytes, right: bytes) -> bool:
    """Compares two MACs, always in the same time."""
    different = len(left) ^ len(right)
    for a, b in zip(left, right):
        different |= a ^ b
    return different == 0


def _command(serial: bytes, opcode: int, mode: int, param_2: int, zeros: int) -> bytes:
    """The middle part that many messages share: the command, SN[8], SN[0:1] and zeros."""
    command = bytes((opcode, mode, param_2 & 0xFF, param_2 >> 8))
    return command + serial[8:9] + serial[0:2] + bytes(zeros)


def nonce(rand_out: bytes, num_in: bytes, mode: int = 0, param_2: int = 0) -> bytes:
    """
    What is in TempKey after a Nonce command with a random number.

    :param bytes rand_out: The 32 bytes that the chip returned
    :param bytes num_in: The 20 bytes that were sent
    """
    return sha256(bytes(rand_out) + bytes(num_in) + bytes((0x16, mode, param_2 & 0xFF)))


def gen_dig(
    serial: bytes, temp_key: bytes, value: bytes, zone: int, key_id: int, extra: bytes = b""
) -> bytes:
    """
    What is in TempKey after a GenDig command.

    :param bytes value: The 32 bytes that GenDig used: the contents of the slot or block, or
                        the bytes that were sent for zone 3 (shared nonce)
    :param int zone: The zone sent to the chip: 0 = configuration, 1 = OTP, 2 = data slot,
                     3 = shared nonce, 4 = counter, 5 = settings of a slot
    :param int key_id: The slot or block number sent to the chip
    :param bytes extra: Zone 2, if the slot has NoMac set: the 4 other bytes that were sent.
                        Zone 4: the 4 bytes that `ATECC.counter` returns. Zone 5: SlotConfig,
                        KeyConfig and 1 if the slot is not locked or 0 if it is (5 bytes).
    """
    temp_key = bytes(temp_key[:32])
    command = _command(serial, 0x15, zone, key_id, 25)
    if zone == 3:
        # the chip uses 0 for the high byte of the key number here
        command = _command(serial, 0x15, zone, key_id & 0xFF, 25)
        if key_id & 0x8000:
            return sha256(temp_key + command + bytes(value))
    elif zone >= 4:
        value = bytes(32)
        command = command[:8] + bytes(extra) + bytes(24 - len(extra))
    elif extra:
        command = bytes(extra) + command[4:]
    return sha256(bytes(value) + command + temp_key)


def mac(
    serial: bytes,
    mode: int,
    key_id: int,
    first: bytes,
    second: bytes,
    otp: bytes = bytes(11),
) -> bytes:
    """
    The answer of the MAC command.

    :param int mode: The mode sent to the chip
    :param int key_id: The key number sent to the chip
    :param bytes first: 32 bytes: the key, or TempKey if bit 1 of the mode is set
    :param bytes second: 32 bytes: the challenge, or TempKey if bit 0 of the mode is set
    :param bytes otp: The first 11 bytes of the OTP zone, for modes with bit 4 or 5
    """
    otp_length = 11 if mode & 0x10 else 8 if mode & 0x20 else 0
    message = bytes(first) + bytes(second) + bytes((0x08, mode, key_id & 0xFF, key_id >> 8))
    message += bytes(otp[:otp_length]) + bytes(11 - otp_length)
    message += _serial_in_message(serial, bool(mode & 0x40))
    return sha256(message)


def _serial_in_message(serial: bytes, whole: bool) -> bytes:
    """SN[8], SN[4:7], SN[0:1], SN[2:3], with zeros for the parts that differ per chip."""
    return (
        serial[8:9]
        + (serial[4:8] if whole else bytes(4))
        + serial[0:2]
        + (serial[2:4] if whole else bytes(2))
    )


def check_mac(
    serial: bytes, first: bytes, second: bytes, other_data: bytes = bytes(13), otp: bytes = b""
) -> bytes:
    """
    The response that the CheckMac command wants to see.

    :param bytes first: 32 bytes: the key, or TempKey if bit 1 of the mode is set
    :param bytes second: 32 bytes: the challenge, or TempKey if bit 0 of the mode is set
    :param bytes other_data: The 13 other bytes that go to the chip
    :param bytes otp: The first 8 bytes of the OTP zone if bit 5 of the mode is set
    """
    other = bytes(other_data)
    message = bytes(first) + bytes(second) + other[0:4] + (bytes(otp[:8]) or bytes(8))
    message += other[4:7] + serial[8:9] + other[7:11] + serial[0:2] + other[11:13]
    return sha256(message)


def hmac_command(
    serial: bytes, key: bytes, temp_key: bytes, mode: int, key_id: int, otp: bytes = bytes(11)
) -> bytes:
    """The answer of the HMAC command, which only the ATECC508A has."""
    otp_length = 11 if mode & 0x10 else 8 if mode & 0x20 else 0
    message = bytes(32) + bytes(temp_key) + bytes((0x11, mode, key_id & 0xFF, key_id >> 8))
    message += bytes(otp[:otp_length]) + bytes(11 - otp_length)
    message += _serial_in_message(serial, bool(mode & 0x40))
    return hmac_sha256(key, message)


def derive_key(serial: bytes, temp_key: bytes, source_key: bytes, mode: int, slot: int) -> bytes:
    """
    The new key that the DeriveKey command stores in a slot.

    :param bytes source_key: The parent key, or the old key of the slot if it is set to Roll
    """
    command = _command(serial, 0x1C, mode, slot, 25)
    return sha256(bytes(source_key) + command + bytes(temp_key))


def derive_key_mac(serial: bytes, parent_key: bytes, mode: int, slot: int) -> bytes:
    """The proof that DeriveKey wants if bit 15 of SlotConfig is set."""
    return sha256(bytes(parent_key) + _command(serial, 0x1C, mode, slot, 0))


def encrypt_write(
    serial: bytes, temp_key: bytes, zone: int, address: int, data: bytes
) -> Tuple[bytes, bytes]:
    """
    Encrypts 32 bytes for the Write command.

    :param int zone: The zone byte as it is sent, usually 0xC2
    :return: the encrypted bytes and the MAC
    """
    command = _command(serial, 0x12, zone, address, 25)
    return xor(data, temp_key), sha256(bytes(temp_key) + command + bytes(data))


def encrypt_private_key(
    serial: bytes, temp_key: bytes, slot: int, private_key: bytes
) -> Tuple[bytes, bytes]:
    """
    Encrypts a private key of 32 bytes for the PrivWrite command.

    :return: the 36 encrypted bytes and the MAC
    """
    plain = bytes(4) + bytes(private_key)
    command = _command(serial, 0x46, 0x40, slot, 21)
    key_stream = bytes(temp_key) + sha256(bytes(temp_key))[:4]
    return xor(plain, key_stream), sha256(bytes(temp_key) + command + plain)


def io_decrypt(io_key: bytes, answer: bytes) -> bytes:
    """
    Decrypts an answer that ECDH or KDF protected with the IO protection key.

    :param bytes answer: The whole answer: 32 or 64 encrypted bytes, then a nonce of 32 bytes
    """
    data, salt = answer[:-32], answer[-32:]
    key_stream = sha256(bytes(io_key) + bytes(salt[:16]))
    if len(data) > 32:
        key_stream += sha256(bytes(io_key) + bytes(salt[16:]))
    return xor(data, key_stream)


def gen_key_digest(
    serial: bytes, temp_key: bytes, public_key: bytes, mode: int, slot: int, other: bytes = b""
) -> bytes:
    """
    What is in TempKey after a GenKey command that makes a digest of the public key.

    :param int mode: The mode sent to the chip
    :param bytes other: With mode 0x10, the 3 bytes that were sent
    """
    command = _command(serial, 0x40, mode, slot, 25)
    if mode & 0x10:
        command = command[:1] + bytes(other) + command[4:]
    return sha256(bytes(temp_key) + command + bytes(public_key))


def sign_message(
    serial: bytes,
    temp_key: bytes,
    mode: int,
    slot: int,
    slot_config: bytes,
    key_config: bytes,
    flags: int,
    slot_unlocked: bool = True,
    key_is_valid: bool = False,
) -> bytes:
    """
    The 55 bytes whose SHA-256 digest is signed by `ATECCFull.sign_internal`.

    :param int mode: The mode sent to the chip
    :param int slot: The slot of the private key that signs
    :param bytes slot_config: The 2 SlotConfig bytes of the slot that GenKey or GenDig used
    :param bytes key_config: The 2 KeyConfig bytes of that slot
    :param int flags: The state of TempKey: number of that slot, plus 0x10 if TempKey started
                      with a nonce that was not random, 0x20 for GenDig, 0x40 for GenKey, 0x80
                      if the slot has NoMac set. The first byte of `ATECCFull.state` is this.
    :param bool slot_unlocked: False if that slot is locked individually
    :param bool key_is_valid: True if that slot holds a public key that is marked as valid
    """
    return (
        bytes(temp_key)
        + bytes((0x41, mode, slot & 0xFF, slot >> 8))
        + bytes(slot_config)
        + bytes(key_config)
        + bytes((flags, 0, 0))
        + _serial_in_message(serial, bool(mode & 0x40))
        + bytes((slot_unlocked, key_is_valid, 0))
    )


def verify_other_data(message: bytes) -> bytes:
    """The 19 bytes for `ATECCFull.validate_public_key` from the 55 bytes of `sign_message`."""
    return bytes(message[33:43] + message[44:48] + message[50:55])


def verify_mac(
    io_key: bytes, digest: bytes, salt: bytes, signature: bytes, mode: int, key_id: int
) -> bytes:
    """The proof that the chip sends if a Verify command with a MAC was successful."""
    command = bytes((0x45, mode, key_id & 0xFF, key_id >> 8))
    return sha256(bytes(io_key) + bytes(digest) + bytes(salt) + bytes(signature) + command)


def secure_boot_mac(
    io_key: bytes, salt: bytes, digest: bytes, signature: bytes, mode: int, param_2: int = 0
) -> Tuple[bytes, bytes]:
    """
    Encrypts the digest for a SecureBoot command with a MAC.

    :param bytes salt: What is in TempKey, 32 bytes
    :param bytes signature: 64 bytes, or empty if the chip compares a stored digest
    :return: the encrypted digest, and the proof that the chip sends if all is well
    """
    key = sha256(bytes(io_key) + bytes(salt))
    command = bytes((0x80, mode, param_2 & 0xFF, param_2 >> 8))
    return xor(digest, key), sha256(key + bytes(digest) + bytes(signature) + command)
