# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""HMAC-SHA256 and PBKDF2, calculated by the chip. This works before anything is locked."""

from binascii import hexlify

import board

from adafruit_atecc.adafruit_atecc import ATECC

# With allow_writes=False, the library refuses everything that would change the chip. Locking
# is always refused, unless there is allow_locks=True.
atecc = ATECC(board.I2C(), allow_writes=False)

# The key is loaded into the RAM of the chip here. After the chip is set up and locked, use the
# number of a slot (0 to 15) instead. Then the key never leaves the chip.
KEY = b"Jefe"

print("HMAC:", hexlify(atecc.hmac_sha256(KEY, b"what do ya want for nothing?")).decode())
# This is test case 2 of RFC 4231, so the result should be:
# 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843

print("PBKDF2:", hexlify(atecc.pbkdf2_hmac_sha256(b"passwd", b"salt", 1)).decode())
# This is from RFC 7914, so the result should be:
# 55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc
