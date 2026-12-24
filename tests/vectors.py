# SPDX-FileCopyrightText: 2026 retrospecced
#
# SPDX-License-Identifier: MIT

"""Published test vectors. The comments say where they come from."""

H = bytes.fromhex

# NIST CAVP, SHA256ShortMsg.rsp and SHA256LongMsg.rsp: message, digest
SHA256 = (
    (
        H(""),
        H("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ),
    (
        H("d3"),
        H("28969cdfa74a12c82f3bad960b0b000aca2ac329deea5c2328ebc6f2ba9802c1"),
    ),
    (
        H(
            "3ebfb06db8c38d5ba037f1363e118550aad94606e26835a01af05078533cc25f2f39573c04b632f6"
            "2f68c294ab31f2a3e2a1a0d8c2be51"
        ),
        H("6595a2ef537a69ba8583dfbf7f5bec0ab1f93ce4c8ee1916eff44a93af5749c4"),
    ),
    (
        H(
            "2d52447d1244d2ebc28650e7b05654bad35b3a68eedc7f8515306b496d75f3e73385dd1b00262502"
            "4b81a02f2fd6dffb6e6d561cb7d0bd7a"
        ),
        H("cfb88d6faf2de3a69d36195acec2e255e2af2b7d933997f348e09f6ce5758360"),
    ),
    (
        H(
            "e2f76e97606a872e317439f1a03fcd92e632e5bd4e7cbc4e97f1afc19a16fde92d77cbe546416b51"
            "640cddb92af996534dfd81edb17c4424cf1ac4d75aceeb"
        ),
        H("18041bd4665083001fba8c5411d2d748e8abbfdcdfd9218cb02b68a78e7d4c23"),
    ),
    (
        H(
            "5a86b737eaea8ee976a0a24da63e7ed7eefad18a101c1211e2b3650c5187c2a8a650547208251f6d"
            "4237e661c7bf4c77f335390394c37fa1a9f9be836ac28509"
        ),
        H("42e61e174fbb3897d6dd6cef3dd2802fe67b331953b06114a65c772859dfc1aa"),
    ),
    (
        H(
            "451101250ec6f26652249d59dc974b7361d571a8101cdfd36aba3b5854d3ae086b5fdd4597721b66"
            "e3c0dc5d8c606d9657d0e323283a5217d1f53f2f284f57b85c8a61ac8924711f895c5ed90ef17745"
            "ed2d728abd22a5f7a13479a462d71b56c19a74a40b655c58edfe0a188ad2cf46cbf30524f65d423c"
            "837dd1ff2bf462ac4198007345bb44dbb7b1c861298cdf61982a833afc728fae1eda2f87aa2c9480"
            "858bec"
        ),
        H("3c593aa539fdcdae516cdf2f15000f6634185c88f505b39775fb9ab137a10aa2"),
    ),
    (
        H(
            "6b918fb1a5ad1f9c5e5dbdf10a93a9c8f6bca89f37e79c9fe12a57227941b173ac79d8d440cde8c6"
            "4c4ebc84a4c803d198a296f3de060900cc427f58ca6ec373084f95dd6c7c427ecfbf781f68be572a"
            "88dbcbb188581ab200bfb99a3a816407e7dd6dd21003554d4f7a99c93ebfce5c302ff0e11f26f83f"
            "e669acefb0c1bbb8b1e909bd14aa48ba3445c88b0e1190eef765ad898ab8ca2fe507015f1578f10d"
            "ce3c11a55fb9434ee6e9ad6cc0fdc4684447a9b3b156b908646360f24fec2d8fa69e2c93db78708f"
            "cd2eef743dcb9353819b8d667c48ed54cd436fb1476598c4a1d7028e6f2ff50751db36ab6bc32435"
            "152a00abd3d58d9a8770d9a3e52d5a3628ae3c9e0325"
        ),
        H("46500b6ae1ab40bde097ef168b0f3199049b55545a1588792d39d594f493dca7"),
    ),
)

# NIST CAVP, HMAC.rsp, [L=32]: key, message, MAC
HMAC_LONG_KEYS = (
    (
        H(
            "c09e29071c405d5e820d345a46dbbf1e0f8202e92de3ed3e2d298e43aa4f846866e3b748990946d4"
            "88c2c1ae5a6e99d32790d47d53d205481a497c936bf9ba29fa9c2821919f"
        ),
        H(
            "ea7240529980076d3b028a083ebc4e24efdaa06c9c84d76bf5b2d9fdb842e1038e487f5b30a5e010"
            "cddb4fcdb01ffc981eb0fcbc7d689207bc90ad36eef9b1ae38487a6dee929f3ff929f3357cb55253"
            "b7869a892b28f7e5fe386406a2776ed4b21d3b6e1c70cc6485947f27e9a5d8bd820380b9eced8e6b"
            "865206541be39fdc"
        ),
        H("49ae1c4a7a570fde47f7517ab18898b1b991d03cfcf8c45bb3615b5f755da682"),
    ),
    (
        H(
            "4b7ab133efe99e02fc89a28409ee187d579e774f4cba6fc223e13504e3511bef8d4f638b9aca55d4"
            "a43b8fbd64cf9d74dcc8c9e8d52034898c70264ea911a3fd70813fa73b083371289b"
        ),
        H(
            "138efc832c64513d11b9873c6fd4d8a65dbf367092a826ddd587d141b401580b798c69025ad510cf"
            "f05fcfbceb6cf0bb03201aaa32e423d5200925bddfadd418d8e30e18050eb4f0618eb9959d9f78c1"
            "157d4b3e02cd5961f138afd57459939917d9144c95d8e6a94c8f6d4eef3418c17b1ef0b46c2a7188"
            "305d9811dccb3d99"
        ),
        H("4f1ee7cb36c58803a8721d4ac8c4cf8cae5d8832392eed2a96dc59694252801b"),
    ),
)

# NIST CAVP, CBCMMT128.rsp: key, IV, plaintext, ciphertext
AES_CBC = (
    (
        H("1f8e4973953f3fb0bd6b16662e9a3c17"),
        H("2fe2b333ceda8f98f4a99b40d2cd34a8"),
        H("45cf12964fc824ab76616ae2f4bf0822"),
        H("0f61c4d44c5147c03c195ad7e2cc12b2"),
    ),
    (
        H("3348aa51e9a45c2dbe33ccc47f96e8de"),
        H("19153c673160df2b1d38c28060e59b96"),
        H(
            "9b7cee827a26575afdbb7c7a329f887238052e3601a7917456ba61251c214763d5e1847a6ad5d541"
            "27a399ab07ee3599"
        ),
        H(
            "d5aed6c9622ec451a15db12819952b6752501cf05cdbf8cda34a457726ded97818e1f127a28d72db"
            "5652749f0c6afee5"
        ),
    ),
    (
        H("2c14413751c31e2730570ba3361c786b"),
        H("1dbbeb2f19abb448af849796244a19d7"),
        H(
            "40d930f9a05334d9816fe204999c3f82a03f6a0457a8c475c94553d1d116693adc618049f0a769a2"
            "eed6a6cb14c0143ec5cccdbc8dec4ce560cfd206225709326d4de7948e54d603d01b12d7fed752fb"
            "23f1aa4494fbb00130e9ded4e77e37c079042d828040c325b1a5efd15fc842e44014ca4374bf38f3"
            "c3fc3ee327733b0c8aee1abcd055772f18dc04603f7b2c1ea69ff662361f2be0a171bbdcea1e5d3f"
        ),
        H(
            "6be8a12800455a320538853e0cba31bd2d80ea0c85164a4c5c261ae485417d93effe2ebc0d0a0b51"
            "d6ea18633d210cf63c0c4ddbc27607f2e81ed9113191ef86d56f3b99be6c415a4150299fb846ce71"
            "60b40b63baf1179d19275a2e83698376d28b92548c68e06e6d994e2c1501ed297014e702cdefee2f"
            "656447706009614d801de1caaf73f8b7fa56cf1ba94b631933bbe577624380850f117435a0355b2b"
        ),
    ),
)

# NIST CAVP, CMACGenAES128.rsp: key, message, MAC
AES_CMAC = (
    (
        H("553421ad3f584d9f4cce5a6d3f184e57"),
        H(""),
        H("995a02bdca8a07002ce58cd7505faa"),
    ),
    (
        H("6708c9887b847084f123d3dd9c3a8136"),
        H("a8de55170c6dc0d80de32f508bf49b70"),
        H("cfef9b7839841fdbccbb6c2cf238f7"),
    ),
    (
        H("534c6f8f88bc353faee52664995d5457"),
        H("4981c51fcc0935f619ec6bf862683b0025cc48724839bc1e67aa3c686d321ba6"),
        H("6377c6cfe8dd605ef0a62a845ab3f7"),
    ),
    (
        H("a0c334ff3501c99a9d5f2660f4a2cc5f"),
        H("b4693a2aa11cf9a5442f08dfa718590feff8d38fdf15f8ee9d8ac541b93dd9b96b"),
        H("6d4bf50d3a13a26d9dc7566dee1223"),
    ),
    (
        H("6990db6a5cd8dc1494cd63922151920c"),
        H("8ceddebd38f00406743a6756565ce762d3464435d50bd61b8de57fbe0b79df8f0c5cc66713"),
        H("e52cd4fa3cf72b2f06eece112242e6"),
    ),
)

# NIST CAVP, SigVer.rsp, [P-256,SHA-256]: message, public key, signature, is it valid
ECDSA_P256 = (
    (
        H(
            "e1130af6a38ccb412a9c8d13e15dbfc9e69a16385af3c3f1e5da954fd5e7c45fd75e2b8c36699228"
            "e92840c0562fbf3772f07e17f1add56588dd45f7450e1217ad239922dd9c32695dc71ff2424ca0de"
            "c1321aa47064a044b7fe3c2b97d03ce470a592304c5ef21eed9f93da56bb232d1eeb0035f9bf0dfa"
            "fdcc4606272b20a3"
        ),
        H(
            "e424dc61d4bb3cb7ef4344a7f8957a0c5134e16f7a67c074f82e6e12f49abf3c970eed7aa2bc4865"
            "1545949de1dddaf0127e5965ac85d1243d6f60e7dfaee927"
        ),
        H(
            "bf96b99aa49c705c910be33142017c642ff540c76349b9dab72f981fd9347f4f17c55095819089c2"
            "e03b9cd415abdf12444e323075d98f31920b9e0f57ec871c"
        ),
        True,
    ),
    (
        H(
            "73c5f6a67456ae48209b5f85d1e7de7758bf235300c6ae2bdceb1dcb27a7730fb68c950b7fcada0e"
            "cc4661d3578230f225a875e69aaa17f1e71c6be5c831f22663bac63d0c7a9635edb0043ff8c6f264"
            "70f02a7bc56556f1437f06dfa27b487a6c4290d8bad38d4879b334e341ba092dde4e4ae694a9c093"
            "02e2dbf443581c08"
        ),
        H(
            "e0fc6a6f50e1c57475673ee54e3a57f9a49f3328e743bf52f335e3eeaa3d28647f59d689c91e4636"
            "07d9194d99faf316e25432870816dde63f5d4b373f12f22a"
        ),
        H(
            "1d75830cd36f4c9aa181b2c4221e87f176b7f05b7c87824e82e396c88315c407cb2acb01dac96efc"
            "53a32d4a0d85d0c2e48955214783ecf50a4f0414a319c05a"
        ),
        True,
    ),
    (
        H(
            "76f987ec5448dd72219bd30bf6b66b0775c80b394851a43ff1f537f140a6e7229ef8cd72ad58b1d2"
            "d20298539d6347dd5598812bc65323aceaf05228f738b5ad3e8d9fe4100fd767c2f098c77cb99c29"
            "92843ba3eed91d32444f3b6db6cd212dd4e5609548f4bb62812a920f6e2bf1581be1ebeebdd06ec4"
            "e971862cc42055ca"
        ),
        H(
            "09308ea5bfad6e5adf408634b3d5ce9240d35442f7fe116452aaec0d25be8c24f40c93e023ef494b"
            "1c3079b2d10ef67f3170740495ce2cc57f8ee4b0618b8ee5"
        ),
        H(
            "5cc8aa7c35743ec0c23dde88dabd5e4fcd0192d2116f6926fef788cddb754e739c9c045ebaa1b828"
            "c32f82ace0d18daebf5e156eb7cbfdc1eff4399a8a900ae7"
        ),
        False,
    ),
    (
        H(
            "983a71b9994d95e876d84d28946a041f8f0a3f544cfcc055496580f1dfd4e312a2ad418fe69dbc61"
            "db230cc0c0ed97e360abab7d6ff4b81ee970a7e97466acfd9644f828ffec538abc383d0e92326d1c"
            "88c55e1f46a668a039beaa1be631a89129938c00a81a3ae46d4aecbf9707f764dbaccea3ef7665e4"
            "c4307fa0b0a3075c"
        ),
        H(
            "224a4d65b958f6d6afb2904863efd2a734b31798884801fcab5a590f4d6da9de178d51fddada6280"
            "6f097aa615d33b8f2404e6b1479f5fd4859d595734d6d2b9"
        ),
        H(
            "87b93ee2fecfda54deb8dff8e426f3c72c8864991f8ec2b3205bb3b416de93d24044a24df85be0cc"
            "76f21a4430b75b8e77b932a87f51e4eccbc45c263ebf8f66"
        ),
        False,
    ),
    (
        H(
            "4a8c071ac4fd0d52faa407b0fe5dab759f7394a5832127f2a3498f34aac287339e043b4ffa79528f"
            "af199dc917f7b066ad65505dab0e11e6948515052ce20cfdb892ffb8aa9bf3f1aa5be30a5bbe8582"
            "3bddf70b39fd7ebd4a93a2f75472c1d4f606247a9821f1a8c45a6cb80545de2e0c6c0174e2392088"
            "c754e9c8443eb5af"
        ),
        H(
            "43691c7795a57ead8c5c68536fe934538d46f12889680a9cb6d055a066228369f8790110b3c3b281"
            "aa1eae037d4f1234aff587d903d93ba3af225c27ddc9ccac"
        ),
        H(
            "8acd62e8c262fa50dd9840480969f4ef70f218ebf8ef9584f199031132c6b1cecfca7ed3d4347fb2"
            "a29e526b43c348ae1ce6c60d44f3191b6d8ea3a2d9c92154"
        ),
        False,
    ),
    (
        H(
            "785d07a3c54f63dca11f5d1a5f496ee2c2f9288e55007e666c78b007d95cc28581dce51f490b30fa"
            "73dc9e2d45d075d7e3a95fb8a9e1465ad191904124160b7c60fa720ef4ef1c5d2998f40570ae2a87"
            "0ef3e894c2bc617d8a1dc85c3c55774928c38789b4e661349d3f84d2441a3b856a76949b9f1f80bc"
            "161648a1cad5588e"
        ),
        H(
            "072b10c081a4c1713a294f248aef850e297991aca47fa96a7470abe3b8acfdda9581145cca04a0fb"
            "94cedce752c8f0370861916d2a94e7c647c5373ce6a4c8f5"
        ),
        H(
            "09f5483eccec80f9d104815a1be9cc1a8e5b12b6eb482a65c6907b7480cf4f19a4f90e560c5e4eb8"
            "696cb276e5165b6a9d486345dedfb094a76e8442d026378d"
        ),
        False,
    ),
)

# NIST CAVP, KAS_ECC_CDH_PrimitiveTest.txt, [P-256]: public key of the other side, private key,
# shared secret
ECDH_P256 = (
    (
        H(
            "700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287db71e509e3fd9b06"
            "0ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac"
        ),
        H("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534"),
        H("46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b"),
    ),
    (
        H(
            "809f04289c64348c01515eb03d5ce7ac1a8cb9498f5caa50197e58d43a86a7aeb29d84e811197f25"
            "eba8f5194092cb6ff440e26d4421011372461f579271cda3"
        ),
        H("38f65d6dce47676044d58ce5139582d568f64bb16098d179dbab07741dd5caf5"),
        H("057d636096cb80b67a8c038c890e887d1adfa4195e9b3ce241c8a778c59cda67"),
    ),
    (
        H(
            "a2339c12d4a03c33546de533268b4ad667debf458b464d77443636440ee7fec3ef48a3ab26e20220"
            "bcda2c1851076839dae88eae962869a497bf73cb66faf536"
        ),
        H("1accfaf1b97712b85a6f54b148985a1bdc4c9bec0bd258cad4b3d603f49f32c8"),
        H("2d457b78b4614132477618a5b077965ec90730a8c81a1c75d6d4ec68005d67ec"),
    ),
    (
        H(
            "df3989b9fa55495719b3cf46dccd28b5153f7808191dd518eff0c3cff2b705ed422294ff46003429"
            "d739a33206c8752552c8ba54a270defc06e221e0feaf6ac4"
        ),
        H("207c43a79bfee03db6f4b944f53d2fb76cc49ef1c9c4d34d51b6c65c4db6932d"),
        H("96441259534b80f6aee3d287a6bb17b5094dd4277d9e294f8fe73e48bf2a0024"),
    ),
)

# RFC 4231, test cases 1 to 4: key, message, MAC
HMAC_SHA256 = (
    (
        b"\x0b" * 20,
        b"Hi There",
        H("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    ),
    (
        b"Jefe",
        b"what do ya want for nothing?",
        H("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    ),
    (
        b"\xaa" * 20,
        b"\xdd" * 50,
        H("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    ),
    (
        bytes(range(1, 26)),
        b"\xcd" * 50,
        H("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
    ),
)

# RFC 7914, section 11: password, salt, rounds, the first 32 bytes of the key
PBKDF2 = (
    b"passwd",
    b"salt",
    1,
    H("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"),
)

# RFC 5869, test cases 1 and 3: salt, input keying material, info, pseudorandom key, and the
# first 32 bytes of the output keying material
HKDF = (
    (
        bytes(range(13)),
        b"\x0b" * 22,
        bytes(range(0xF0, 0xFA)),
        H("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"),
        H("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"),
    ),
    (
        b"",
        b"\x0b" * 22,
        b"",
        H("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"),
        H("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"),
    ),
)

# TLS 1.2 PRF with SHA-256, from the mailing list of the IETF TLS working group
# (https://mailarchive.ietf.org/arch/msg/tls/fzVCzk-z3FShgGJ6DOXqM1ydxms/): secret, seed,
# label, the first 64 bytes of the output
TLS12_PRF = (
    H("9bbe436ba940f017b17652849a71db35"),
    H("a0ba9f936cda311827a6f796ffd5198c"),
    b"test label",
    H(
        "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a"
        "6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab"
    ),
)
# Bytes 64 to 95 of the same, from OpenSSL
TLS12_PRF_MORE = H("4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701")

# FIPS 197, appendix C.1, and NIST SP 800-38A, F.1.1: key, plaintext, ciphertext
AES_ECB = (
    (
        bytes(range(16)),
        H("00112233445566778899aabbccddeeff"),
        H("69c4e0d86a7b0430d8cdb78070b4c55a"),
    ),
    (
        H("2b7e151628aed2a6abf7158809cf4f3c"),
        H("6bc1bee22e409f96e93d7e117393172a"),
        H("3ad77bb40d7a3660a89ecaf32466ef97"),
    ),
)

# NIST SP 800-38A, F.5.1: key, first counter block, plaintext, ciphertext
AES_CTR = (
    H("2b7e151628aed2a6abf7158809cf4f3c"),
    H("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
    H(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
    ),
    H(
        "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
        "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee"
    ),
)

# McGrew and Viega, "The Galois/Counter Mode of Operation (GCM)", appendix B, test cases 1 to
# 5: key, IV, additional data, plaintext, ciphertext, tag
_GCM_KEY = H("feffe9928665731c6d6a8f9467308308")
_GCM_PLAIN = H(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
)
_GCM_CIPHER = H(
    "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
    "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
)
_GCM_AAD = H("feedfacedeadbeeffeedfacedeadbeefabaddad2")
AES_GCM = (
    (bytes(16), bytes(12), b"", b"", b"", H("58e2fccefa7e3061367f1d57a4e7455a")),
    (
        bytes(16),
        bytes(12),
        b"",
        bytes(16),
        H("0388dace60b6a392f328c2b971b2fe78"),
        H("ab6e47d42cec13bdf53a67b21257bddf"),
    ),
    (
        _GCM_KEY,
        H("cafebabefacedbaddecaf888"),
        b"",
        _GCM_PLAIN,
        _GCM_CIPHER,
        H("4d5c2af327cd64a62cf35abd2ba6fab4"),
    ),
    (
        _GCM_KEY,
        H("cafebabefacedbaddecaf888"),
        _GCM_AAD,
        _GCM_PLAIN[:60],
        _GCM_CIPHER[:60],
        H("5bc94fbc3221a5db94fae95ae7121a47"),
    ),
    (
        _GCM_KEY,
        H("cafebabefacedbad"),
        _GCM_AAD,
        _GCM_PLAIN[:60],
        H(
            "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423"
            "73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598"
        ),
        H("3612d2e79e3b0785561be14aaca2fccb"),
    ),
)

# RFC 6979, A.2.5, P-256 with SHA-256, message "sample": private key, public key, k, signature
ECDSA_SIGN = (
    b"sample",
    H("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"),
    H(
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
    ),
    H("a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60"),
    H(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    ),
)
