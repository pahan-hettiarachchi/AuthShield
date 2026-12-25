import base64

import pytest

import totp


def b32(text):
    return base64.b32encode(text.encode()).decode()


KEYS = {
    "SHA1": b32("12345678901234567890"),
    "SHA256": b32("12345678901234567890123456789012"),
    "SHA512": b32("1234567890" * 6 + "1234"),
}


# Official test vectors from RFC 6238, Appendix B
@pytest.mark.parametrize("at,sha1,sha256,sha512", [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
])
def test_rfc6238_vectors(at, sha1, sha256, sha512):
    for name, expected in zip(KEYS, (sha1, sha256, sha512)):
        assert totp.totp(KEYS[name], at=at, digits=8, algorithm=name) == expected


def test_verify_allows_one_step_of_drift_only():
    code = totp.totp(KEYS["SHA1"], at=1000)
    assert totp.verify(KEYS["SHA1"], code, at=1030)
    assert not totp.verify(KEYS["SHA1"], code, at=1090)


def test_secret_formatting_is_forgiving():
    assert totp.decode_secret("jbsw y3dp ehpk 3pxp") == totp.decode_secret("JBSWY3DPEHPK3PXP")


@pytest.mark.parametrize("bad", ["", "not base32!", "01890189"])
def test_bad_secret_rejected(bad):
    with pytest.raises(ValueError):
        totp.decode_secret(bad)


def test_otpauth_link():
    result = totp.parse_otpauth(
        "otpauth://totp/Demo:alice%40example.com?secret=JBSWY3DPEHPK3PXP&digits=8")
    assert result["name"] == "Demo:alice@example.com"
    assert result["digits"] == 8
    assert result["period"] == 30
