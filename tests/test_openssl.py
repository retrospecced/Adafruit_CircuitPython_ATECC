# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
Compares the simulated chip and the library with OpenSSL, a program that has nothing to do with
them, for messages of many lengths. Skipped if there is no openssl on the computer. The tests that
need the commands ``kdf`` and ``mac`` are skipped if openssl does not have them (OpenSSL before 3.0,
LibreSSL).
"""

import base64
import os
import random
import re
import shutil
import subprocess
import tempfile
import unittest

import reference as ref
import vectors
from common import PRIVATE_KEY, PUBLIC_KEY, ChipTest

from adafruit_atecc.adafruit_atecc_aes import AES
from adafruit_atecc.adafruit_atecc_cert_util import CSR

OPENSSL = shutil.which("openssl")
P256_PRIVATE = bytes.fromhex("30770201010420")
P256_REST = bytes.fromhex("a00a06082a8648ce3d030107a144034200" + "04")
P256_PUBLIC = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200" + "04")


def openssl(*arguments, data=b""):
    return subprocess.run([OPENSSL, *arguments], input=data, capture_output=True, check=True).stdout


def der_signature(signature):
    result = b""
    for number in ref.to_numbers(signature):
        length = number.bit_length() // 8 + 1
        result += bytes([2, length]) + number.to_bytes(length, "big")
    return bytes([0x30, len(result)]) + result


@unittest.skipUnless(OPENSSL, "needs openssl")
class OpensslTest(ChipTest):
    def setUp(self):
        super().setUp()
        self.random = random.Random(2026)
        self.folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.folder.cleanup)

    def needs(self, command):
        """Skips a test only if openssl says that it doesn't know the command. Everything else that
        goes wrong with it still fails."""
        answer = subprocess.run([OPENSSL, command, "-help"], capture_output=True, check=False)
        if b"invalid command" in answer.stderr.lower():
            self.skipTest(f"needs 'openssl {command}' (OpenSSL 3.0 or newer)")

    def bytes(self, length):
        return bytes(self.random.getrandbits(8) for _ in range(length))

    def file(self, name, content):
        path = os.path.join(self.folder.name, name)
        with open(path, "wb") as file:
            file.write(content)
        return path

    def test_hashes(self):
        for length in (0, 1, 55, 56, 64, 100, 500):
            message, key = self.bytes(length), self.bytes(self.random.randrange(1, 33))
            self.atecc.sha_start()
            wanted = openssl("dgst", "-sha256", "-binary", data=message)
            self.assertEqual(self.atecc.sha_digest(message), wanted)
            options = "-mac", "HMAC", "-macopt", "hexkey:" + key.hex()
            wanted = openssl("dgst", "-sha256", *options, "-binary", data=message)
            self.assertEqual(self.atecc.hmac_sha256(key, message), wanted)

    def kdf(self, name, length, **options):
        parts = [part for key, value in options.items() for part in ("-kdfopt", f"{key}:{value}")]
        return openssl("kdf", "-binary", "-keylen", str(length), *parts, name)

    def test_kdf(self):
        self.needs("kdf")
        for rounds in (1, 2, 20):
            password, salt = self.bytes(32), self.bytes(40)
            wanted = self.kdf(
                "PBKDF2",
                32,
                digest="SHA256",
                hexpass=password.hex(),
                hexsalt=salt.hex(),
                iter=rounds,
                pkcs5=1,
            )
            self.assertEqual(self.atecc.pbkdf2_hmac_sha256(password, salt, rounds), wanted)
        for key_length in (16, 32, 48, 64):
            secret, seed = self.bytes(key_length), self.bytes(40)
            self.atecc.set_temp_key(secret + bytes(64 - key_length))
            result = self.atecc.kdf_prf(seed, key_length=key_length, length=64)
            options = {"digest": "SHA256", "hexsecret": secret.hex(), "hexseed": seed.hex()}
            self.assertEqual(result, self.kdf("TLS1-PRF", 64, **options))
        salt, material, info = self.bytes(32), self.bytes(32), self.bytes(20)
        self.atecc.set_temp_key(salt)
        self.atecc.set_temp_key(self.atecc.kdf_hkdf(material))
        result = self.atecc.kdf_hkdf(info + b"\x01")
        options = {"hexkey": material.hex(), "hexsalt": salt.hex(), "hexinfo": info.hex()}
        self.assertEqual(result, self.kdf("HKDF", 32, digest="SHA256", **options))
        # the published value that has no RFC
        secret, seed, label, wanted = vectors.TLS12_PRF
        options = {"hexsecret": secret.hex(), "hexseed": (label + seed).hex()}
        self.assertEqual(self.kdf("TLS1-PRF", 64, digest="SHA256", **options), wanted)

    def test_aes(self):
        for length in (16, 48):
            key, iv, message = self.bytes(16), self.bytes(16), self.bytes(length)
            aes = AES(self.atecc, key)
            options = "-K", key.hex(), "-iv", iv.hex(), "-nopad"
            wanted = openssl("enc", "-aes-128-cbc", *options, data=message)
            self.assertEqual(aes.cbc_encrypt(iv, message), wanted)
            message = message[:-5]
            wanted = openssl("enc", "-aes-128-ctr", *options, data=message)
            self.assertEqual(aes.ctr(iv, message), wanted)

    def test_cmac(self):
        self.needs("mac")
        for length in (11, 43):
            key, message = self.bytes(16), self.bytes(length)
            options = "-cipher", "AES-128-CBC", "-macopt", "hexkey:" + key.hex(), "-binary"
            path = self.file("message", message)
            wanted = openssl("mac", *options, "-in", path, "CMAC")
            self.assertEqual(AES(self.atecc, key).cmac(message), wanted)

    def test_ecc(self):
        private = self.file("a.der", P256_PRIVATE + PRIVATE_KEY + P256_REST + PUBLIC_KEY)
        public = self.file("a.pub", P256_PUBLIC + PUBLIC_KEY)
        message = self.file("message", b"message")
        der = "-keyform", "DER"  # before OpenSSL 3.0 the default is PEM
        # OpenSSL checks a signature of the chip
        self.atecc.sha_start()
        digest = self.atecc.sha_digest(b"message")
        signature = self.file("sig", der_signature(self.atecc.sign(1)))
        options = "-verify", public, "-signature", signature
        answer = openssl("dgst", "-sha256", *der, *options, message)
        self.assertIn(b"Verified OK", answer)
        # the chip checks a signature of OpenSSL
        signature = openssl("dgst", "-sha256", *der, "-sign", private, message)
        numbers = openssl("asn1parse", "-inform", "DER", data=signature)
        r, s = (int(n, 16) for n in re.findall(rb"INTEGER\s*:([0-9A-F]+)", numbers))
        self.assertTrue(self.atecc.verify(digest, ref.to_bytes(r, s), PUBLIC_KEY))
        # both calculate the same shared secret
        self.atecc.gen_key(bytearray(64), 0, True)
        own = self.file("chip.pub", P256_PUBLIC + self.atecc.gen_key(bytearray(64), 0))
        options = "-inkey", private, "-peerform", "DER", "-peerkey", own
        secret = openssl("pkeyutl", "-derive", *der, *options)
        self.assertEqual(self.atecc.ecdh(0, PUBLIC_KEY), secret)

    def test_csr(self):
        """Requests of every length, so that also a multiple of 64 bytes is among them"""
        for length in range(1, 65, 3):
            csr = CSR(self.atecc, 1, False, "US", "New York", "New York", "A" * length, "Crypto")
            self.check_csr(csr.generate_csr())

    def test_csr_with_short_numbers(self):
        """Signatures with zeros at the start of R or S were not encoded correctly."""
        for k in SHORT_R:
            self.atecc.sign = lambda slot, k=k: ref.ecdsa_sign(
                PRIVATE_KEY, bytes(self.sim.temp_key.value[:32]), k
            )
            csr = CSR(self.atecc, 1, False, "US", "New York", "New York", "Test", "Crypto")
            self.check_csr(csr.generate_csr())

    def check_csr(self, csr):
        path = self.file("csr", base64.b64decode(csr))
        done = subprocess.run(
            [OPENSSL, "req", "-inform", "DER", "-in", path, "-verify", "-noout", "-subject"],
            capture_output=True,
            check=True,
        )
        self.assertIn(b"verify OK", done.stdout + done.stderr)
        self.assertIn(b"0123A1B2C3D4E5F6EE", done.stdout)


def _find_short_r():
    """Some values of k for which R starts with one zero byte, with and without a high bit"""
    found = {}
    point = ref.G
    k = 1
    while len(found) < 2:
        r = point[0] % ref.N
        if r >> 248 == 0:
            found.setdefault(r >> 247 & 1, k)
        k += 1
        point = ref.add(point, ref.G)
    return tuple(found.values())


SHORT_R = _find_short_r() if OPENSSL else ()


if __name__ == "__main__":
    unittest.main()
