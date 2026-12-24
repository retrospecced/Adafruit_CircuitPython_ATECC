# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""Checks reference.py, the cryptography of the simulated chip, with published test vectors."""

import hashlib
import unittest

import reference as ref
import vectors


class ReferenceTest(unittest.TestCase):
    def test_aes(self):
        for key, plain, cipher in vectors.AES_ECB:
            self.assertEqual(ref.aes_encrypt(key, plain), cipher)
            self.assertEqual(ref.aes_decrypt(key, cipher), plain)

    def test_sha256(self):
        for message, digest in vectors.SHA256:
            state = ref.SHA_START
            whole = len(message) // 64 * 64
            for i in range(0, whole, 64):
                state = ref.sha_block(state, message[i : i + 64])
            self.assertEqual(ref.sha_finish(state, message[whole:], len(message)), digest)

    def test_ecdsa(self):
        for message, public_key, signature, is_valid in vectors.ECDSA_P256:
            digest = hashlib.sha256(message).digest()
            self.assertEqual(ref.ecdsa_verify(public_key, digest, signature), is_valid)

    def test_ecdsa_sign(self):
        message, private_key, public_key, k, signature = vectors.ECDSA_SIGN
        digest = hashlib.sha256(message).digest()
        self.assertEqual(ref.public_key(private_key), public_key)
        k = int.from_bytes(k, "big")
        self.assertEqual(ref.ecdsa_sign(private_key, digest, k), signature)

    def test_points(self):
        point = None
        for number in range(1, 40):
            point = ref.add(point, ref.G)
            self.assertEqual(ref.multiply(number, ref.G), point)
        self.assertIsNone(ref.multiply(ref.N, ref.G))
        self.assertEqual(ref.multiply(ref.N - 1, ref.G), (ref.G[0], ref.P - ref.G[1]))

    def test_ecdh(self):
        for public_key, private_key, secret in vectors.ECDH_P256:
            self.assertEqual(ref.ecdh(private_key, public_key), secret)


if __name__ == "__main__":
    unittest.main()
