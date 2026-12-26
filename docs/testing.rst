.. SPDX-FileCopyrightText: 2026 retrospecced
..
.. SPDX-License-Identifier: MIT

Tests and open questions
========================

How to run the tests
--------------------

The tests in the folder ``tests`` need nothing but Python 3 on a PC, and take about a minute:

.. code-block:: shell

    cd tests
    python3 -m unittest

They use a simulated chip (``sim_chip.py``) with its own cryptography (``reference.py``). The
expected results come from somewhere else:

* published test vectors of NIST and of RFC 4231, 5869, 6979 and 7914 (``vectors.py``)
* Microchip's CryptoAuthLib, for the messages of the commands with a shared secret
  (``host_vectors.py``)
* OpenSSL, if it is installed (``test_openssl.py``; two of the tests need version 3.0), and Python's
  ``hashlib`` and ``hmac``

``on_chip.py`` runs on a CircuitPython board with a real chip. It changes nothing in the chip: a
guard of its own only lets commands through that read, or that calculate in RAM.
``test_on_chip.py`` runs the same script with the simulated chip, and tests the guard.

What was tested on a real chip
------------------------------

An ATECC608B (revision 0x6003) **with nothing locked** gave the expected results for:

* Read (configuration), Info, SelfTest, Counter (only reading), Random (the fixed pattern that
  the chip sends before it is locked)
* SHA with pieces of any length, saving and restoring of the state, HMAC and PBKDF2 with a key
  in TempKey
* TempKey, the SHA state and the Message Digest Buffer stay as they are when the configuration zone
  is read. (An ATECC508A erases the first two, according to its data sheet.)
* Nonce in all variants, GenDig zones 3, 4 and 5, MAC and CheckMac with TempKey as the key
* AES with all four parts of TempKey, GFM, CBC, CTR, CMAC and GCM
* Verify with a public key from outside, from TempKey and from the Message Digest Buffer
* GenKey into TempKey, and ECDH with that key. Before the lock this is always the same key.

Refused with 0x0F before the lock: KDF, GenDig with the configuration zone, and everything that
uses a slot.

An ATECC608B with **everything locked** (the same revision) gave the expected results for all of
that, and also for:

* KDF with a key in TempKey: HKDF and PRF
* GenDig with the configuration zone
* HMAC and PBKDF2 with keys in slots
* Random, GenKey into TempKey, and ECDH with that key: now they are different every time
* what the chip has to refuse, with 0x0F: reading secret slots, and MAC, HMAC, CheckMac, GenDig, KDF
  and AES with slots that need the Persistent Latch while it is not set

It refused KDF with AES with 0x03. Its ChipOptions do not switch that on, which is probably the
reason.

While it was set up, these commands worked on it, sent with ``execute``: writing the configuration,
locking it with its checksum, writing slots, locking the data zone without a checksum, CheckMac with
a key in a slot, and setting the Persistent Latch.

Outstanding
-----------

These work with the simulated chip, but **no real chip has run them yet**, because they need a
locked configuration zone, change the chip, or need an ATECC508A:

* reading and writing OTP; reading and writing slots with encryption; PrivWrite; DeriveKey
* GenKey, Sign, ECDH, MAC and AES with keys in slots; ``authorize``
* KDF with AES, SecureBoot, Verify with stored keys, (in)validating keys
* answers that are protected with the IO protection key
* the methods that write or lock something. (The commands of ``write_config``, ``lock_config``,
  ``lock`` and ``write_slot`` were tested with ``execute``, see above.)
* locking single slots, UpdateExtra, and counting, also the counting of keys with LimitedUse
* everything on an ATECC508A, including its HMAC command

Not sure:

* Reading 32 bytes where a slot has only 4 or 8 left: the data sheet of the ATECC508A allows it
  (section 9.1.4), and CryptoAuthLib does it too. A chip that is not locked refuses every read of
  a slot with 0x0F, so it can't confirm this.
* The data sheets do not say which status a chip sends for a wrong MAC in an encrypted write, in
  PrivWrite and in DeriveKey. The simulated chip sends 0x01.
* ``lock_data`` leaves out the slots with private keys for the checksum. If that is wrong, the
  chip refuses to lock, and nothing is lost.
* GenDig zone 5 with a slot that is locked individually. With a slot that is not locked, the
  formula fits the real chip.
* Whether the chip also counts when it uses the IO protection key, or a message for HKDF that is
  stored in a slot, and that slot has LimitedUse. The library assumes that it does, and refuses this
  with ``allow_writes=False``. The same goes for key number 0xFFFF on an ATECC508A, which has no
  TempKey for these commands: the chip could take it for slot 15.
* SelfTest reports failed tests in the same byte as errors. The answers 0x03 and 0x0F could be
  either.

"pystack exhausted":

* CircuitPython has a separate, small stack for calls of Python functions: 1536 or 2048 bytes, if
  ``CIRCUITPY_PYSTACK_SIZE`` in ``settings.toml`` does not change it. The tests on a PC do not notice
  when it is full. With ``allow_writes=False``, using a key needs most of it if the library has to
  read the settings first. After the configuration zone is locked it does that only once: in the
  constructor, or right after the lock. (Not after the lock of an ATECC508A, where reading erases
  TempKey: there it is when a key is used for the first time.) So give ``allow_writes=False`` to the
  constructor, instead of setting it in the middle of a program.

Not included:

* KDF with a message or an IV that is stored in the chip has no method of its own. Use ``kdf``.
* CheckMac can copy a key into TempKey if ReadKey is 0. The simulated chip does not do that.
* The curves B-283 and K-283, which only an ATECC508A has, and the GPIO pin, which chips with
  I2C do not have
* Pause and Delete, which exist only in other chips of the family
