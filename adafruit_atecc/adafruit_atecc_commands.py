# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
`adafruit_atecc_commands`
================================================================================

All the commands of the ATECC608A and ATECC508A that are not in `adafruit_atecc`.

`ATECCFull` can do everything that `ATECC` can, and the rest. It is in a file of its own
because it needs a lot of RAM: programs that only need random numbers, SHA-256, HMAC, ECDSA
signatures or ECDH should use `ATECC`.

What the chip allows depends on its settings and on its locks. Before the configuration zone
is locked, commands that use a slot are refused (`ATECCError` with code 0x0F), and so is KDF.

* Author(s): retrospecced

Implementation Notes
--------------------

Numbers that are called "mode" are explained in the public data sheet of the ATECC508A and in
the summary data sheet of the ATECC608A.

**Software and Dependencies:**

* A CircuitPython build with ``hashlib``, or the Adafruit hashlib library:
  https://github.com/adafruit/Adafruit_CircuitPython_hashlib
"""

import os

try:
    from typing import Any, Optional, Tuple
except ImportError:
    pass

from micropython import const

import adafruit_atecc.adafruit_atecc_host as host
from adafruit_atecc.adafruit_atecc import (
    ATECC,
    OP_COUNTER,
    OP_ECDH,
    OP_GEN_KEY,
    OP_INFO,
    OP_LOCK,
    OP_NONCE,
    OP_SHA,
    OP_SIGN,
    TEMP_KEY,
    ATECCError,
    check_slot,
    slot_address,
)

_OP_AES = const(0x51)
_OP_CHECK_MAC = const(0x28)
_OP_DERIVE_KEY = const(0x1C)
_OP_GEN_DIG = const(0x15)
_OP_HMAC = const(0x11)
_OP_KDF = const(0x56)
_OP_MAC = const(0x08)
_OP_PRIV_WRITE = const(0x46)
_OP_SECURE_BOOT = const(0x80)
_OP_SELF_TEST = const(0x77)
_OP_UPDATE_EXTRA = const(0x20)
_OP_VERIFY = const(0x45)

# Where KDF puts its result
KDF_TO_TEMP_KEY = const(0x00)
KDF_TO_TEMP_KEY_UPPER = const(0x04)  # bytes 32 to 63 of TempKey
KDF_TO_SLOT = const(0x08)
KDF_TO_ALT_KEY = const(0x0C)  # the Alternate Key Buffer
KDF_TO_OUTPUT = const(0x10)
KDF_TO_ENCRYPTED_OUTPUT = const(0x14)  # see `adafruit_atecc_host.io_decrypt`

_MISMATCH = const(0x01)


class ATECCFull(ATECC):
    """
    CircuitPython interface for ATECCx08A Crypto Co-Processor Devices, with all commands.
    The parameters are the same as for `ATECC`, and so is the protection against accidents.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Not later: in an ATECC508A, reading it erases TempKey
        self._sn = self.serial_bytes

    def _matches(self, opcode: int, param_1: int, param_2: int, data: bytes, size: int = 1):
        """The answer of a command that checks something, or None if it did not match."""
        try:
            return self.execute(opcode, param_1, param_2, data, size)
        except ATECCError as error:
            if error.code != _MISMATCH:
                raise
            return None

    # ---- information ----------------------------------------------------------------------

    def state(self) -> bytearray:
        """
        The state of TempKey, 2 bytes. Byte 0: the slot number that was used last (bits 0-3)
        and SourceFlag, GenDigData, GenKeyData and NoMacFlag (bits 4-7). Byte 1: AuthValid
        (bit 2), AuthKey (bits 3-6) and TempKey.Valid (bit 7).
        """
        return self.info(0x02)[:2]

    def key_valid(self, slot: int) -> bool:
        """True if the ECC key in a slot is valid."""
        check_slot(slot)
        return bool(self.info(0x01, slot)[0])

    def gpio(self) -> bool:
        """The state of the GPIO pin. Chips with I2C have none and refuse this."""
        return bool(self.info(0x03)[0])

    def latch(self, value: Optional[bool] = None) -> bool:
        """
        Reads or sets the Persistent Latch of an ATECC608, which can enable keys until the
        power goes off. Depending on the settings, `authorize` has to come first.

        :param value: True or False to set it, None to only read it
        """
        if value is not None:
            self.execute(OP_INFO, 0x04, 0x02 | bool(value), size={1, 4})
        return bool(self.info(0x04)[0] & 1)

    def self_test(self, tests: int = 0x3B) -> int:
        """
        Lets an ATECC608 test itself.

        :param int tests: 0x01 = random numbers, 0x02 = ECDSA verify, 0x04 = ECDSA sign,
                          0x08 = ECDH, 0x10 = AES, 0x20 = SHA; 0 = only return the failures
                          that are stored since the chip woke up
        :return: 0 if all is well, otherwise the sum of the tests that failed
        """
        try:
            self.execute(_OP_SELF_TEST, tests, timeout=3000)
        except ATECCError as error:
            if error.code is None or error.code & ~0x3F:
                raise
            return error.code
        return 0

    # ---- memory ---------------------------------------------------------------------------

    def read_slot(self, slot: int) -> bytearray:
        """Reads a whole slot, if its settings allow reading without encryption."""
        check_slot(slot)
        length = 36 if slot < 8 else 416 if slot == 8 else 72
        data = bytearray()
        # The last block can be shorter: the chip allows 32 bytes there too, and adds zeros
        for block in range((length + 31) // 32):
            data += self.read(2, slot_address(slot, block), 32)
        return data[:length]

    def read_otp(self) -> bytearray:
        """Reads the 64 bytes of the OTP zone. Possible after the data zone is locked."""
        return self.read(1, 0, 32) + self.read(1, 8, 32)

    def write_otp(self, block: int, data: bytes):
        """Writes one half (block 0 or 1, 32 bytes) of the OTP zone, before it is locked."""
        if block not in {0, 1} or len(data) != 32:
            raise ValueError("The OTP zone has 2 blocks of 32 bytes")
        self.write(1, block * 8, data)

    def _session(self, key_slot: int, key: bytes) -> bytes:
        """
        Prepares TempKey for encryption: a random nonce, mixed with a key that both sides
        know. Returns what is in TempKey now.
        """
        num_in = os.urandom(20)
        temp_key = host.nonce(self.nonce(num_in), num_in)
        # A key with NoMac needs these 4 bytes; for others the chip ignores them. They are the
        # start of the command, which it uses in the message otherwise, so the result is the same.
        self.gen_dig(2, key_slot, bytes((_OP_GEN_DIG, 2, key_slot, 0)))
        return host.gen_dig(self._sn, temp_key, key, 2, key_slot)

    def read_encrypted(self, slot: int, block: int, key_slot: int, key: bytes) -> bytes:
        """
        Reads 32 bytes from a slot that has EncryptRead set. They cross the I2C wires
        encrypted.

        :param int key_slot: The slot of the key for this: ReadKey in SlotConfig
        :param bytes key: The 32 bytes of that key
        """
        address = slot_address(slot, block)
        temp_key = self._session(key_slot, key)
        return host.xor(self.read(2, address, 32), temp_key)

    def write_encrypted(self, slot: int, block: int, data: bytes, key_slot: int, key: bytes):
        """
        Writes 32 bytes into a slot, encrypted on the I2C wires.

        :param int key_slot: The slot of the key for this: WriteKey in SlotConfig
        :param bytes key: The 32 bytes of that key
        """
        if len(data) != 32:
            raise ValueError("Encrypted writes always have 32 bytes")
        address = slot_address(slot, block)
        temp_key = self._session(key_slot, key)
        self.write(0x42, address, *host.encrypt_write(self._sn, temp_key, 0xC2, address, data))

    def write_private_key(
        self,
        slot: int,
        private_key: bytes,
        key_slot: Optional[int] = None,
        key: Optional[bytes] = None,
    ):
        """
        Stores an ECC private key (32 bytes) that was made somewhere else. The key that was
        in the slot is lost. Without the last two parameters it crosses the wires
        unencrypted, which the chip only allows before the data zone is locked.

        :param int key_slot: The slot of the key for the encryption: WriteKey in SlotConfig
        :param bytes key: The 32 bytes of that key
        """
        check_slot(slot)
        if len(private_key) != 32:
            raise ValueError("The private key must have 32 bytes")
        if key_slot is None:
            self.execute(_OP_PRIV_WRITE, 0x00, slot, bytes(4) + bytes(private_key))
            return
        temp_key = self._session(key_slot, key)
        cipher, mac = host.encrypt_private_key(self._sn, temp_key, slot, private_key)
        self.execute(_OP_PRIV_WRITE, 0x40, slot, cipher + mac)

    def counter_value(self, counter: int = 0) -> int:
        """Reads counter 0 or 1 without changing it."""
        return int.from_bytes(self.execute(OP_COUNTER, 0x00, counter, size=4), "little")

    def update_extra(self, address: int, value: int):
        """
        Writes configuration byte 84 or 85 after the configuration zone is locked. This is
        possible once and PERMANENT, so ``allow_locks`` must be ``True``.
        """
        if address not in {84, 85} or not 0 <= value <= 255:
            raise ValueError("Only one byte at address 84 or 85 is possible")
        self.execute(_OP_UPDATE_EXTRA, address - 84, value)

    def lock_data(self, contents: bytes):
        """
        Locks the data and OTP zones PERMANENTLY, but only if they hold what is expected: the
        chip compares a checksum. ``allow_locks`` must be ``True``.

        :param bytes contents: All slots from 0 to 15 in full length without those that hold
                               ECC private keys, then the 64 bytes of the OTP zone
        """
        self._check_allowed(OP_LOCK, 0x01, 0)
        if not self.config_locked:
            raise ATECCError("The configuration zone must be locked first")
        self.execute(OP_LOCK, 0x01, self._at_crc(contents))
        if not self.data_locked:
            raise ATECCError("Failed locking ATECC!")

    # ---- keys that both sides know --------------------------------------------------------

    def derive_nonce(self, num_in: bytes) -> bytearray:
        """
        Mixes TempKey, 20 bytes and the command into a new TempKey, and returns it. It
        counts as random if TempKey did.
        """
        return self.execute(OP_NONCE, 0x00, 0x8000, num_in, 32)

    def gen_dig(self, zone: int, key_id: int, data: bytes = b""):
        """
        Mixes something that is stored in the chip into TempKey. `adafruit_atecc_host.gen_dig`
        calculates the same.

        :param int zone: 0 = configuration, 1 = OTP, 2 = data slot, 3 = shared nonce,
                         4 = counter, 5 = settings of a slot (3 to 5: only ATECC608)
        :param int key_id: The number of the block, slot or counter. For zone 3: 0x8000 puts
                           TempKey first and the data last.
        :param bytes data: 32 bytes for zone 3; 4 bytes for a slot that has NoMac set
        """
        self.execute(_OP_GEN_DIG, zone, key_id, data)

    def mac(self, mode: int, key_id: int, challenge: bytes = b"") -> bytearray:
        """
        SHA-256 of a key, a challenge and more. `adafruit_atecc_host.mac` calculates the same.

        :param int mode: bit 0: TempKey instead of the challenge; bit 1: TempKey instead of
                         the key; bit 2: must be 1 if TempKey did not start with a random
                         nonce; bits 4 and 5: include 88 or 64 bits of the OTP zone; bit 6:
                         include the serial number
        :param int key_id: The slot of the key
        :param bytes challenge: 32 bytes, or nothing if bit 0 of the mode is set
        """
        return self.execute(_OP_MAC, mode, key_id, challenge, 32)

    def check_mac(
        self,
        mode: int,
        key_id: int,
        response: bytes,
        challenge: bytes = bytes(32),
        other_data: bytes = bytes(13),
    ) -> bool:
        """
        Lets the chip check a MAC. `adafruit_atecc_host.check_mac` calculates the response.

        :param int mode: bits 0, 1, 2 and 5 as for `mac`
        :param int key_id: The slot of the key
        :param bytes response: The 32 bytes to check
        :param bytes challenge: 32 bytes, ignored if bit 0 of the mode is set
        :param bytes other_data: 13 bytes that are part of the message
        """
        if not len(challenge) == len(response) == 32 or len(other_data) != 13:
            raise ValueError("The challenge and response have 32 bytes, other_data has 13")
        data = bytes(challenge) + bytes(response) + bytes(other_data)
        return self._matches(_OP_CHECK_MAC, mode, key_id, data) is not None

    def authorize(self, slot: int, key: bytes) -> bool:
        """
        Proves to the chip that we know the key in a slot, without sending it. This permits
        the use of the slots that have ReqAuth set and this one as AuthKey, until the chip
        goes to sleep or somebody tries a wrong key.

        :param bytes key: The 32 bytes of the key in the slot
        :return: False if the key was wrong
        """
        num_in = os.urandom(20)  # both sides add random bytes: no proof works twice
        temp_key = host.nonce(self.nonce(num_in), num_in)
        return self.check_mac(0x01, slot, host.check_mac(self._sn, key, temp_key))

    def derive_key(self, slot: int, mode: int = 0x00, parent_key: Optional[bytes] = None):
        """
        Replaces the key in a slot by a new one, made of the old key (Roll) or of a parent
        key (Create) and TempKey; SlotConfig decides which. `adafruit_atecc_host.derive_key`
        calculates the same.

        :param int mode: 0x04 if TempKey did not start with a random nonce
        :param bytes parent_key: The 32 bytes of the parent key, if the slot wants proof that
                                 we know it (bit 15 of SlotConfig)
        """
        check_slot(slot)
        proof = host.derive_key_mac(self._sn, parent_key, mode, slot) if parent_key else b""
        self.execute(_OP_DERIVE_KEY, mode, slot, proof)

    def hmac(self, mode: int, slot: int) -> bytearray:
        """
        The HMAC command, which only an ATECC508 has: HMAC-SHA256 with a key in a slot, of
        TempKey and more. See `adafruit_atecc_host.hmac_command`. For other messages, and for
        an ATECC608, use `hmac_sha256`.
        """
        return self.execute(_OP_HMAC, mode, slot, size=32)

    # ---- SHA-256 --------------------------------------------------------------------------

    def sha_public_key(self, slot: int):
        """
        Appends the 64 bytes of the public key in a slot to the message of `sha_update`. This
        is for certificates; see `validate_certificate_key`. An ATECC508 only takes whole
        blocks: there, the message before the key must have a multiple of 64 bytes.
        """
        check_slot(slot)
        if self._sha_rest and self._is_508:
            raise ValueError("An ATECC508 needs a multiple of 64 bytes before the public key")
        rest, self._sha_rest = self._sha_rest, b""
        if rest:
            self.execute(OP_SHA, 0x01, len(rest), rest)
        self.execute(OP_SHA, 0x03, slot)

    def sha_save(self) -> Tuple[bytes, bytes]:
        """
        Reads out the state of a SHA-256 calculation that is not finished, to go on later or
        several times with `sha_restore`. Not possible for HMAC. (ATECC608)
        """
        return self._sha_rest, bytes(self.execute(OP_SHA, 0x06, size=range(36, 100)))

    def sha_restore(self, saved: Tuple[bytes, bytes]):
        """Goes back to the state that `sha_save` returned."""
        self.execute(OP_SHA, 0x07, len(saved[1]), saved[1])
        self._sha_rest = saved[0]

    # ---- ECC ------------------------------------------------------------------------------

    def temp_private_key(self) -> bytearray:
        """
        Makes a new ECC private key in TempKey (ATECC608), for `ecdh_temp_key`. It is gone
        when the chip goes to sleep. Before the configuration zone is locked, this is always
        the same key, which everybody knows.

        :return: the public key, 64 bytes
        """
        return self.execute(OP_GEN_KEY, 0x04, TEMP_KEY, size=64)

    def gen_key_digest(self, slot: int, new_key: bool = False) -> bytearray:
        """
        Calculates the public key for the private key in a slot, and mixes it into TempKey
        for `sign_internal`. See `adafruit_atecc_host.gen_key_digest`.

        :param bool new_key: True = make a new private key first. The old one is lost.
        :return: the public key, 64 bytes
        """
        check_slot(slot)
        return self.execute(OP_GEN_KEY, 0x0C if new_key else 0x08, slot, size=64)

    def public_key_digest(self, slot: int, other_data: bytes = bytes(3)):
        """Mixes the public key that is stored in a slot into TempKey."""
        check_slot(slot)
        self.execute(OP_GEN_KEY, 0x10, slot, other_data)

    def sign_buffer(self, slot: int) -> bytearray:
        """Signs the digest in the Message Digest Buffer: ``nonce(digest, 0x43)`` puts it
        there. (ATECC608)"""
        return self.execute(OP_SIGN, 0xA0, slot, size=64)

    def sign_internal(
        self, slot: int, include_serial: bool = False, invalidate: bool = False
    ) -> bytearray:
        """
        Signs what GenKey or GenDig put into TempKey, together with settings of the chip. See
        `adafruit_atecc_host.sign_message`.

        :param bool include_serial: Include the whole serial number
        :param bool invalidate: Must be True if the signature is for making a key invalid
        """
        mode = (0x40 if include_serial else 0) | bool(invalidate)
        return self.execute(OP_SIGN, mode, slot, size=64)

    def _verify_mode(self, key: Any) -> Tuple[int, int, bytes]:
        if isinstance(key, int):
            check_slot(key)
            return 0x00, key, b""
        if len(key) != 64:
            raise ValueError("The public key must have 64 bytes (X||Y)")
        return 0x02, 0x0004, bytes(key)  # 4 = P-256

    def verify(self, digest: bytes, signature: bytes, key: Any) -> bool:
        """
        Checks an ECDSA signature.

        :param bytes digest: The SHA-256 digest of the message
        :param bytes signature: 64 bytes (R||S)
        :param key: the public key, 64 bytes (X||Y), or the number of the slot holding it
        """
        mode, key_id, public_key = self._verify_mode(key)
        self.nonce(digest, 0x03)
        data = bytes(signature) + public_key
        return self._matches(_OP_VERIFY, mode, key_id, data) is not None

    def verify_with_proof(self, digest: bytes, signature: bytes, key: Any, io_key: bytes) -> bool:
        """
        Like `verify`, but the chip has to prove its answer, so that nobody can fake it on
        the I2C wires. (ATECC608)

        :param bytes io_key: The IO protection key, 32 bytes; its slot is in ChipOptions
        """
        mode, key_id, public_key = self._verify_mode(key)
        mode |= 0x80
        salt = os.urandom(32)
        self.nonce(salt, 0x43)
        self.nonce(digest, 0x03)
        data = bytes(signature) + public_key
        proof = self._matches(_OP_VERIFY, mode, key_id, data, 32)
        if proof is None:
            return False
        if not host.same(proof, host.verify_mac(io_key, digest, salt, signature, mode, key_id)):
            raise ATECCError("The proof of the ATECC is wrong")
        return True

    def validate_public_key(
        self, slot: int, signature: bytes, other_data: bytes, invalidate: bool = False
    ) -> bool:
        """
        Marks the public key in a slot as valid, if a parent key has signed it. Before this,
        `public_key_digest` has to put it into TempKey.

        :param int slot: 8 to 15
        :param bytes signature: Made with `sign_internal` by the chip with the parent key
        :param bytes other_data: See `adafruit_atecc_host.verify_other_data`
        :param bool invalidate: True = mark the key as not valid
        """
        mode = 0x07 if invalidate else 0x03
        data = bytes(signature) + bytes(other_data)
        return self._matches(_OP_VERIFY, mode, slot, data) is not None

    def validate_certificate_key(self, slot: int, signature: bytes) -> bool:
        """
        Marks the public key in a slot as valid, if a parent key has signed a certificate
        with it. The digest of the certificate must come from `sha_start`, `sha_update`,
        `sha_public_key` and `sha_digest`.
        """
        return self._matches(_OP_VERIFY, 0x01, slot, bytes(signature)) is not None

    def ecdh_temp_key(self, public_key: bytes) -> bytearray:
        """ECDH with the private key of `temp_private_key`. (ATECC608)"""
        return self.ecdh(0, public_key, 0x0D)

    def ecdh_encrypted(self, slot: int, public_key: bytes, io_key: bytes) -> bytes:
        """
        ECDH with an answer that is encrypted on the I2C wires. (ATECC608)

        :param bytes io_key: The IO protection key, 32 bytes; its slot is in ChipOptions
        """
        return host.io_decrypt(io_key, self.ecdh(slot, public_key, 0x0E))

    # ---- KDF (ATECC608) -------------------------------------------------------------------

    def kdf(self, mode: int, key_id: int, details: int, message: bytes = b"") -> bytearray:
        """
        The KDF command with all its options. The methods below are easier to use.

        :param int mode: bits 0-1: the key is in 0 = TempKey, 1 = bytes 32-63 of it, 2 = a
                         slot, 3 = the Alternate Key Buffer; bits 2-4: one of the KDF_TO...
                         numbers; bits 5-6: 0x00 = PRF, 0x20 = AES, 0x40 = HKDF
        :param int key_id: The slot of the key, plus 256 times the slot for the result
        :param int details: 4 bytes of details that depend on the algorithm
        :param bytes message: Up to 128 bytes
        :return: the result (32 or 64 bytes) if it goes to the output, or one byte. If
                 ChipOptions demands it, KDF_TO_OUTPUT is encrypted too: then the answer has
                 32 bytes more, and `adafruit_atecc_host.io_decrypt` decrypts it.
        """
        data = details.to_bytes(4, "little") + bytes(message)
        size = {1, 32}  # 32: PRF for AEAD can store one half of its result and send the other
        if (mode & 0x1C) == KDF_TO_OUTPUT:
            size = {32, 64, 96}
        elif (mode & 0x1C) == KDF_TO_ENCRYPTED_OUTPUT:
            size = {64, 96}
        return self.execute(_OP_KDF, mode, key_id, data, size)

    def _kdf(self, algorithm: int, details: int, message: bytes, key: int, target: int, slot: int):
        if key == TEMP_KEY:
            return self.kdf(algorithm | target, slot << 8, details, message)
        check_slot(key)
        return self.kdf(algorithm | target | 0x02, slot << 8 | key, details, message)

    def kdf_prf(
        self,
        label_and_seed: bytes,
        key: int = TEMP_KEY,
        key_length: int = 32,
        length: int = 32,
        target: int = KDF_TO_OUTPUT,
        target_slot: int = 0,
    ) -> bytearray:
        """
        The pseudorandom function of TLS 1.2 with SHA-256 (RFC 5246).

        :param bytes label_and_seed: The label and the seed, one after the other
        :param int key: The slot of the key (the "secret"), or TEMP_KEY
        :param int key_length: 16, 32, 48 or 64
        :param int length: How many bytes to make: 32 or 64. If the answer has 32 more, it is
                           encrypted; see `kdf`.
        :param int target: One of the KDF_TO... numbers
        :param int target_slot: The slot for the result with KDF_TO_SLOT
        """
        if key_length not in {16, 32, 48, 64} or length not in {32, 64}:
            raise ValueError("The chip can't make this length")
        details = key_length // 16 - 1 | (0x100 if length == 64 else 0) | len(label_and_seed) << 24
        return self._kdf(0x00, details, label_and_seed, key, target, target_slot)

    def kdf_hkdf(
        self,
        message: bytes,
        key: int = TEMP_KEY,
        target: int = KDF_TO_OUTPUT,
        target_slot: int = 0,
    ) -> bytearray:
        """
        One step of HKDF (RFC 5869): HMAC-SHA256 of the message.

        HKDF-Extract: the key is the salt, and the message the input keying material.
        HKDF-Expand: the key is the pseudorandom key, and the message is the block before
        (nothing for the first), the info, and one byte that counts from 1.

        For the parameters see `kdf_prf`.
        """
        details = 0x02 | len(message) << 24  # 2 = the message is in the input
        return self._kdf(0x40, details, message, key, target, target_slot)

    def kdf_aes(
        self,
        message: bytes,
        key: int = TEMP_KEY,
        key_block: int = 0,
        target: int = KDF_TO_OUTPUT,
        target_slot: int = 0,
    ) -> bytearray:
        """
        Encrypts 16 bytes with AES-128 and adds 16 zeros.

        :param int key_block: Which 16 bytes of the key to use, 0 to 3

        For the other parameters see `kdf_prf`.
        """
        if len(message) != 16:
            raise ValueError("The message must have 16 bytes")
        return self._kdf(0x20, key_block, message, key, target, target_slot)

    # ---- AES (ATECC608) -------------------------------------------------------------------

    def aes_encrypt(self, block: bytes, key: int = TEMP_KEY, key_block: int = 0) -> bytearray:
        """
        Encrypts one block of 16 bytes with AES-128. For longer messages see
        `adafruit_atecc_aes`.

        :param int key: The slot of the key, or TEMP_KEY
        :param int key_block: Which 16 bytes of it to use, 0 to 3
        """
        return self._aes(0x00, block, key, key_block)

    def aes_decrypt(self, block: bytes, key: int = TEMP_KEY, key_block: int = 0) -> bytearray:
        """Decrypts one block of 16 bytes; see `aes_encrypt`."""
        return self._aes(0x01, block, key, key_block)

    def _aes(self, mode: int, block: bytes, key: int, key_block: int) -> bytearray:
        if len(block) != 16 or not 0 <= key_block <= 3:
            raise ValueError("The block must have 16 bytes, and key_block must be 0 to 3")
        return self.execute(_OP_AES, mode | key_block << 6, key, block, 16)

    def aes_gfm(self, h: bytes, block: bytes) -> bytearray:
        """Multiplies two blocks of 16 bytes in the Galois field of AES-GCM."""
        if not len(h) == len(block) == 16:
            raise ValueError("Both blocks must have 16 bytes")
        return self.execute(_OP_AES, 0x03, 0, bytes(h) + bytes(block), 16)

    # ---- secure boot (ATECC608) -----------------------------------------------------------

    def secure_boot(self, mode: int, digest: bytes, signature: bytes = b"") -> bool:
        """
        Checks the digest of a program, with the settings in the SecureBoot bytes.

        :param int mode: 0x05 = check the signature, 0x06 = compare with the digest or
                         signature that is stored in the chip, 0x07 = check the signature and
                         store it or the digest; plus 0x40 = after a failure, no other try
                         until the power has been off
        :param bytes digest: The SHA-256 digest of the program
        :param bytes signature: 64 bytes, for modes 5 and 7
        """
        data = bytes(digest) + bytes(signature)
        return self._matches(_OP_SECURE_BOOT, mode, 0, data) is not None

    def secure_boot_with_proof(
        self, mode: int, digest: bytes, signature: bytes, io_key: bytes, compare: bool = False
    ) -> bool:
        """
        Like `secure_boot`, but the digest is encrypted and the chip has to prove its answer.

        :param bytes signature: Also needed for mode 0x06 if the chip has a signature stored:
                                it is part of the proof
        :param bytes io_key: The IO protection key, 32 bytes; its slot is in ChipOptions
        :param bool compare: True for mode 0x06: do not send the signature
        """
        mode |= 0x80
        num_in = os.urandom(20)
        salt = host.nonce(self.nonce(num_in), num_in)
        cipher, wanted = host.secure_boot_mac(io_key, salt, digest, signature, mode)
        data = cipher if compare else cipher + bytes(signature)
        proof = self._matches(_OP_SECURE_BOOT, mode, 0, data, 32)
        if proof is None:
            return False
        if not host.same(proof, wanted):
            raise ATECCError("The proof of the ATECC is wrong")
        return True
