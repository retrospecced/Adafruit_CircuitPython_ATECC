# SPDX-FileCopyrightText: 2021 ladyada for Adafruit Industries
# SPDX-License-Identifier: MIT

import board
import busio

from adafruit_atecc.adafruit_atecc import ATECC

# Use 100kHz frequency for wake condition
WAKE_CLK_FREQ = 100000

# Initialize the i2c bus
i2c = busio.I2C(board.SCL, board.SDA, frequency=WAKE_CLK_FREQ)

# Initialize a new atecc object
atecc = ATECC(i2c)

print("ATECC Serial: ", atecc.serial_number)

# Generate a random number below 1024. It is always the same until the configuration of the
# chip is locked.
print("Random Value: ", atecc.random(rnd_max=1024))

# Print out the value from one of the ATECC's counters
# With increment_counter=True it would increase every time the code.py runs. There is no way to
# count down again, and the counter ends at 2,097,151.
print("ATECC Counter #1 Value: ", atecc.counter(1, increment_counter=False))

# Initialize the SHA256 calculation engine
atecc.sha_start()

# Append bytes to the SHA digest
print("Appending to the digest...")
atecc.sha_update(b"Nobody inspects")
print("Appending to the digest...")
atecc.sha_update(b" the spammish repetition")

# Return the digest of the data passed to sha_update
message = atecc.sha_digest()
print("SHA Digest: ", message)
