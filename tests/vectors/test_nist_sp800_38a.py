"""Официальные векторы NIST SP 800-38A (KAT) для AES-128: ECB, CBC, CFB, OFB, CTR.

Разделы F.1.1 (ECB), F.2.1 (CBC), F.3.1 (CFB128), F.4.1 (OFB), F.5.1 (CTR).
Значения ECB дополнительно сверены с pycryptodome и openssl.
"""
import pytest

from cryptocore.modes import cbc, cfb, ctr, ecb, ofb

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
CTR_IV = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710")

ECB_EXPECTED = (
    "3ad77bb40d7a3660a89ecaf32466ef97"
    "f5d3d58503b9699de785895a96fdbaaf"
    "43b1cd7f598ece23881b00e3ed030688"
    "7b0c785e27e8ad3f8223207104725dd4")

CBC_EXPECTED = (
    "7649abac8119b246cee98e9b12e9197d"
    "5086cb9b507219ee95db113a917678b2"
    "73bed6b8e3c1743b7116e69e22229516"
    "3ff1caa1681fac09120eca307586e1a7")

CFB_EXPECTED = (
    "3b3fd92eb72dad20333449f8e83cfb4a"
    "c8a64537a0b3a93fcde3cdad9f1ce58b"
    "26751f67a3cbb140b1808cf187a4f4df"
    "c04b05357c5d1c0eeac4c66f9ff7f2e6")

OFB_EXPECTED = (
    "3b3fd92eb72dad20333449f8e83cfb4a"
    "7789508d16918f03f53c52dac54ed825"
    "9740051e9c5fecf64344f7a82260edcc"
    "304c6528f659c77866a510d9c1d6ae5e")

CTR_EXPECTED = (
    "874d6191b620e3261bef6864990db6ce"
    "9806f66b7970fdff8617187bb9fffdff"
    "5ae4df3edbd5d35e5b4f09020db03eab"
    "1e031dda2fbe03d1792170a0f3009cee")


def test_ecb_sp800_38a():
    """F.1.1: ECB с паддингом PKCS#7 — первые 4 блока совпадают с вектором."""
    ct = ecb.encrypt(KEY, PLAINTEXT)
    assert ct[:64] == bytes.fromhex(ECB_EXPECTED)
    assert ecb.decrypt(KEY, ct) == PLAINTEXT


def test_cbc_sp800_38a():
    """F.2.1: CBC с паддингом PKCS#7 — первые 4 блока совпадают с вектором."""
    ct = cbc.encrypt(KEY, IV, PLAINTEXT)
    assert ct[:64] == bytes.fromhex(CBC_EXPECTED)
    assert cbc.decrypt(KEY, IV, ct) == PLAINTEXT


def test_cfb_sp800_38a():
    """F.3.1: CFB128 без паддинга — точное совпадение."""
    ct = cfb.encrypt(KEY, IV, PLAINTEXT)
    assert ct == bytes.fromhex(CFB_EXPECTED)
    assert cfb.decrypt(KEY, IV, ct) == PLAINTEXT


def test_ofb_sp800_38a():
    """F.4.1: OFB без паддинга — точное совпадение."""
    ct = ofb.encrypt(KEY, IV, PLAINTEXT)
    assert ct == bytes.fromhex(OFB_EXPECTED)
    assert ofb.decrypt(KEY, IV, ct) == PLAINTEXT


def test_ctr_sp800_38a():
    """F.5.1: CTR без паддинга — точное совпадение."""
    ct = ctr.encrypt(KEY, CTR_IV, PLAINTEXT)
    assert ct == bytes.fromhex(CTR_EXPECTED)
    assert ctr.decrypt(KEY, CTR_IV, ct) == PLAINTEXT
