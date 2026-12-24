# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""
What Microchip's own code calculates for the "host" side of the commands.

A small C program (not included) called the ``atcah_...`` functions of CryptoAuthLib with the
inputs that `fill` makes, and printed the results. The names are: function, mode or zone, and
param2. test_host.py shows which inputs belong to which value.
"""


def fill(seed, length):
    """The same bytes as in the C program"""
    return bytes((seed * 37 + i * 101 + i * i // 3) & 0xFF for i in range(length))


RESULTS = {
    "nonce_00_0000": "ba0890a6ed6f72f0525301fa2e9e546e0b32b828c8ff2e0362d0a9b77c9d8802",
    "nonce_01_0000": "6ce33fe1b96f1f5f23a31ddb91ae65ca3c824e4711e538fd923a41b85c05ca0d",
    "mac_00_0009": "a5193ccf785e53eac23792c2cc1867adb7d6a2f0fe49fe2690be3b98d0e12c0f",
    "mac_01_0009": "5c769526aab1aa570453518d4c26f51b623dfa381ac6e3c0c0d6d7e6847c18e0",
    "mac_02_0009": "4596507889b818460b10683218fb26d2e3720bbc1089558318bc009fd8c40ed7",
    "mac_05_0009": "016554960879f784f924ec2129966fc0a0a5dc98a235945a69c2e42af489e0df",
    "mac_06_0009": "8c58c57a8cda5fb08ac6e6e433ab574742dcea4f565bf957042c31b03e5a6ea3",
    "mac_07_0009": "f0270811c2f96eed9b5d062220a4208ae6216e80b8982e188bf45c3f6d3d0aa8",
    "mac_10_0009": "4ceebcf241d999ed564a81b4171a7593872a6172665daf6f018f29113bf6ec9b",
    "mac_20_0009": "553ddb5700b510d3f5ca102c70fde8f479d5eef88240b01e3bca7ed2352cad6e",
    "mac_40_0009": "7042987c758399229d08f5fd87b0f56c9dbafe0bd23d22370d3a5819bf888378",
    "mac_41_0009": "0d5be2d4d317dee35085d222f74c512ec9aa67b780d95f3c56d7f8ac3d022a4a",
    "mac_72_0009": "f95632ffccd774434e6fad372043921d6bfdb8f4a93961ae91ff1fb79dfa99f9",
    "check_mac_00_0009": "0e227807cae6e6c2718a11bcc6c40afadcbab3c7db3af9d1f37cfd8f41864bf0",
    "check_mac_01_0009": "d812afec3edd79e379e4055b9a57d43873a615b3161fdf7e70e93807c6a4d2f4",
    "check_mac_02_0009": "74b601c47d965e670f1169ffcaa4a189dacf28a1a75845d9a00f5e1ff49d953d",
    "check_mac_05_0009": "d812afec3edd79e379e4055b9a57d43873a615b3161fdf7e70e93807c6a4d2f4",
    "check_mac_20_0009": "5a38f559acabe75fd6467b5f6639f8551d35f290bb5fc278627fc27993a1e4c1",
    "check_mac_27_0009": "2b286b83d0915c9a54ccd500b6e576c1582fb1e4c1a53f14e8054d505f5119cd",
    "hmac_00_0009": "021f0389a989d43a9fe04ce5bf88a768c2d1dc8725a1f16d31533cd5438ab064",
    "hmac_04_0009": "a8a525603f53c19e042ab66b07a4ce308983bba71c6d7351f58e94b2f8ff2710",
    "hmac_14_0009": "0ce143a645751cb1f055a015f92d9bf8470504ca573e11df416d2909c39f57ce",
    "hmac_20_0009": "66a02183dd0a4be15d26c0b65f4a914e762725b6f6140b93a8eb80f6435fe640",
    "hmac_40_0009": "05c08268b20716c3c684f51c977daaa36724bbaa38fdbdc429b6161d50708405",
    "gen_dig_00_0002": "e054af5f643189fc9ddd93e5ff20093e76e08ebd70e3be9d6b4e78a1efaded36",
    "gen_dig_01_0001": "db2b6a8e58ec216a79f126e067da70d824c0659da640bc12a0990da3cf2285fc",
    "gen_dig_02_0009": "2d571b3b0b7af25a51ea1473b5e2b01639b59794e1dee52914036aee1745b6fe",
    "gen_dig_02_0009_nomac": "6447097be0d1303f96e8f308eb50b7ccc69f1892edd2e1e6721c83a9e4ac42f9",
    "gen_dig_03_0005": "68cddea3f68d6c21c695dbc6d312978b92b38162664c3c936a00b46d52b42fd3",
    "gen_dig_03_8005": "752045cea4c3474f82790566fbcbc79751aa54376143cfa7f79309120d16a9fd",
    "gen_dig_04_0001": "9a91f75dd13784fe34611226dfe589143a7bf3b6a8ea6d10ec7ed1af688e399e",
    "gen_dig_05_0009": "3650257cdfb08f80373abb1499e37fa8a8bc5cc7ebd350b4ae465c7f7b1cfa05",
    "write_data": "e62e626226e622227e2622e2de2662622e2ee2e2263e2262665e222226e6e2e2",
    "write_mac": "d329d2764291fe45321cbec12fc0ff1b9b1e8a062fef7f2e7c13f94c27acf0eb",
    "priv_write_data": (
        "94f95fc65f42c3c3da4f7b562ff7de3b67622323eaf71b3e170f761b0f020303ad328598"
    ),
    "priv_write_mac": "a09c959e504f003070b16b89ba2adb3b3350e40bbe2d0e0c4e29dc37af646161",
    "derive_key_04_0009": "6befa6db40c4beed41a36ba82747eaa8aeff808fd8ea17669a4eb37819c22110",
    "derive_key_mac_04_0009": "effdddab009aa0b277ef1b48a70e25674de4900bbff8ed18b141e0da51883205",
    "gen_key_08_0009": "567141b4e29ecec6777b34569946c5261c5abd9a35937333cf6700253cac7946",
    "gen_key_0c_0009": "03e5a7d652256442ed9a40de51c3185721bfdff20dd695cd5b914e7aa4a9ea84",
    "gen_key_10_0009": "3a2ba77763cb7d07e3f44b6c6a5c8db9e7c07ba5f4a6bc20eb54f68d41293dfe",
    "sign_message_00_0002": (
        "94f95fc62d95fe67d13ca71380ed5bca39a91a8bfd70e357cc41b72ea51d960f41000200208f013c"
        "5b00006200000000258a0000010000"
    ),
    "sign_other_00_0002": "000200208f013c5b0000000000000000010000",
    "sign_message_40_0002": (
        "94f95fc62d95fe67d13ca71380ed5bca39a91a8bfd70e357cc41b72ea51d960f41400200208f013c"
        "5b000062be268ff8258af057000000"
    ),
    "sign_other_40_0002": "400200208f013c5b0000be268ff8f057000000",
    "sign_message_41_0002": (
        "94f95fc62d95fe67d13ca71380ed5bca39a91a8bfd70e357cc41b72ea51d960f41400200208f013c"
        "5b000062be268ff8258af057010100"
    ),
    "sign_other_41_0002": "400200208f013c5b0000be268ff8f057010100",
    "verify_mac_82_0004": "fa536480147d81e576b505f3716c629eeb8bf9484eef78cb0fea940c4d97e4fd",
    "verify_mac_a0_0009": "38a55523a32a59ad87206e0837ba021ad0eae7d8cccb9b785834071f1d51873d",
    "secure_boot_digest": "31990b5d18855ff8e551e55acc7b58a2f737db4d9040a96b0665355053494a6f",
    "secure_boot_mac_85": "db1369fb508ed7cb797da25e6a617238e060a953e598d22b5010f114bf3490f7",
    "secure_boot_mac_86_digest": "b288734e4ef4639878f617bf9bda7b4833679efc67e4dbd06d4b18a0afb6728a",
    "io_decrypt_32": "360010ba266992e7fa47fae18d2e07d5a85972cffd7140993afbd324b1fa43c0",
    "io_decrypt_64": (
        "360010ba266992e7fa47fae18d2e07d5a85972cffd7140993afbd324b1fa43c025322c3089f49aac"
        "af0cc11bc29a521e3c07ab0201c44be18df47b16a14a5ec9"
    ),
}
