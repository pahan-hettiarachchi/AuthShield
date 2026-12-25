"""TOTP (RFC 6238) built on HOTP (RFC 4226), using only the standard library."""
import base64
import binascii
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import parse_qs, unquote, urlparse

ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


def generate_secret(num_bytes=20):
    """Return a new random Base32 secret (20 bytes = 160 bits)."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode().rstrip("=")


def decode_secret(secret):
    """Turn a Base32 string (spaces and lower case allowed) into bytes."""
    cleaned = secret.replace(" ", "").replace("-", "").upper().rstrip("=")
    if not cleaned:
        raise ValueError("Secret is empty")
    try:
        return base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
    except binascii.Error:
        raise ValueError("Secret is not valid Base32 (use A-Z and 2-7)") from None


def hotp(key, counter, digits=6, algorithm="SHA1"):
    mac = hmac.new(key, struct.pack(">Q", counter), ALGORITHMS[algorithm]).digest()
    offset = mac[-1] & 0x0F  # dynamic truncation
    number = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** digits).zfill(digits)


def totp(secret, at=None, period=30, digits=6, algorithm="SHA1"):
    at = time.time() if at is None else at
    return hotp(decode_secret(secret), int(at // period), digits, algorithm)


def verify(secret, code, at=None, window=1, period=30, digits=6, algorithm="SHA1"):
    """Accept the current code, plus `window` steps either side for clock drift."""
    at = time.time() if at is None else at
    matches = [
        hmac.compare_digest(
            totp(secret, at + step * period, period, digits, algorithm).encode(),
            code.encode(),
        )
        for step in range(-window, window + 1)
        if at + step * period >= 0
    ]
    return any(matches)


def parse_otpauth(uri):
    """Read an otpauth://totp/... link (the text inside a 2FA QR code)."""
    parsed = urlparse(uri.strip())
    if parsed.scheme != "otpauth" or parsed.netloc != "totp":
        raise ValueError("Only otpauth://totp/ links are supported")
    query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    return {
        "name": unquote(parsed.path.lstrip("/")),
        "secret": query.get("secret", ""),
        "digits": int(query.get("digits", 6)),
        "period": int(query.get("period", 30)),
        "algorithm": query.get("algorithm", "SHA1").upper(),
    }
