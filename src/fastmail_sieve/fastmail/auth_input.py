import re

import pyotp
from pyotp.exceptions import InsecureSecretWarning

TOKEN_PREFIX = "fma1-"
BEARER = re.compile(r"[Aa]uthorization:\s*Bearer\s+([^\s'\"\\]+)")
COOKIE_HEADER = re.compile(r"""(?:-H|--header)\s+\$?(['"])\s*[Cc]ookie:\s*(.*?)\1""")
COOKIE_FLAG = re.compile(r"""(?:-b|--cookie)\s+\$?(['"])(.*?)\1""")


def clean_token(raw):
    return (
        raw.strip()
        .removeprefix("Authorization:")
        .strip()
        .removeprefix("Bearer ")
        .strip()
    )


def validate_token(raw):
    token = clean_token(raw)
    if not token.startswith(TOKEN_PREFIX):
        raise RuntimeError(
            f"That does not look like a session token: it should start with {TOKEN_PREFIX}"
        )
    return token


def parse_curl(text):
    """The bearer token and cookie from a 'Copy as cURL' command (never echoed back)."""
    text = text.replace("\\\n", " ")
    bearer = BEARER.search(text)
    if not bearer:
        raise RuntimeError(
            "No `Authorization: Bearer …` header found in the pasted command"
        )
    cookie = COOKIE_HEADER.search(text) or COOKIE_FLAG.search(text)
    if not cookie:
        raise RuntimeError(
            "No Cookie header (or -b/--cookie option) found in the pasted command"
        )
    return clean_token(bearer.group(1)), cookie.group(2).strip()


def parse_totp(raw: str) -> pyotp.TOTP:
    """Parse a six-digit authenticator without exposing the seed in errors."""
    value = raw.strip()
    try:
        generator = (
            pyotp.parse_uri(value)
            if value.startswith("otpauth://")
            else pyotp.TOTP("".join(value.split()))
        )
        if not isinstance(generator, pyotp.TOTP) or generator.digits != 6:
            raise ValueError
        return generator
    except InsecureSecretWarning:
        raise RuntimeError("The TOTP secret is shorter than 128 bits.") from None
    except (ValueError, TypeError, OverflowError):
        raise RuntimeError(
            "Enter a Base32 TOTP secret or a six-digit otpauth://totp/ URI."
        ) from None
