"""Официальные векторы AES-CMAC из NIST SP 800-38B (AES-128, примеры 1-4)."""
import pytest

from cryptocore.mac.cmac import AES_CMAC

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
MSG2 = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
MSG3 = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411")
MSG4 = MSG3 + bytes.fromhex(
    "e5fbc1191a0a52eff69f2445df4f9b17"
    "ad2b417be66c3710")

NIST_CMAC_VECTORS = [
    ("empty", b"", "bb1d6929e95937287fa37d129b756746"),
    ("16-bytes", MSG2, "070a16b46b4d4144f79bdd9dd04a287c"),
    ("40-bytes", MSG3, "dfa66747de9ae63030ca32611497c827"),
    ("64-bytes", MSG4, "51f0bebf7e3b9d92fc49741779363cfe"),
]


@pytest.mark.parametrize("name, data, expected", NIST_CMAC_VECTORS,
                         ids=[v[0] for v in NIST_CMAC_VECTORS])
def test_nist_sp800_38b_vectors(name, data, expected):
    assert AES_CMAC(KEY).compute(data) == expected
