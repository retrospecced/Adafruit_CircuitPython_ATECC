# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""Encrypts a message with AES-GCM, calculated by an ATECC608."""

import os

import board

from adafruit_atecc.adafruit_atecc_aes import AES
from adafruit_atecc.adafruit_atecc_commands import ATECCFull

atecc = ATECCFull(board.I2C(), allow_writes=False)

# A key of 16 bytes, or the number of a slot that is set up for AES
aes = AES(atecc, os.urandom(16))

# Use these 12 bytes only once with the same key. They are not secret.
iv = os.urandom(12)
secret, tag = aes.gcm_encrypt(iv, b"Hello, world!", b"not secret, but protected")
print("Encrypted:", secret, "tag:", tag)

print("Decrypted:", aes.gcm_decrypt(iv, secret, tag, b"not secret, but protected"))

try:
    aes.gcm_decrypt(iv, secret, tag, b"somebody changed this")
except ValueError as error:
    print("Error:", error)
