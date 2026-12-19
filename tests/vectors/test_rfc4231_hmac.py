"""Официальные векторы HMAC-SHA-256 из RFC 4231 (test cases 1-7)."""
import pytest

from cryptocore.mac.hmac import HMAC

RFC_4231_VECTORS = [
    ("case1", bytes.fromhex("0b" * 20), b"Hi There",
     "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    ("case2", b"Jefe", b"what do ya want for nothing?",
     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    ("case3", bytes.fromhex("aa" * 20), bytes.fromhex("dd" * 50),
     "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    ("case4", bytes(range(1, 26)), bytes.fromhex("cd" * 50),
     "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
    ("case5", bytes.fromhex("aa" * 131),
     b"Test Using Larger Than Block-Size Key - Hash Key First",
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
    ("case6", bytes.fromhex("aa" * 131),
     b"This is a test using a larger than block-size key and a larger "
     b"than block-size data. The key needs to be hashed before being "
     b"used by the HMAC algorithm.",
     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
    ("case7", bytes.fromhex("aa" * 131),
     b"This is a test using a larger than block-size key and a larger "
     b"than block-size data.",
     "81b49808b4159b7d0da7b9be4df14061792ae65ae81d2fbc8b87d3090f19cd39"),
]


@pytest.mark.parametrize("name, key, data, expected", RFC_4231_VECTORS,
                         ids=[v[0] for v in RFC_4231_VECTORS])
def test_rfc4231_vectors(name, key, data, expected):
    assert HMAC(key, "sha256").compute(data) == expected
