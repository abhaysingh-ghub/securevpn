import hashlib
import hmac
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import (
    VerificationError,
    VerifyMismatchError,
)
from argon2.low_level import Type


PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


_DUMMY_PASSWORD_HASH = PASSWORD_HASHER.hash(
    "ZerohackVPN-dummy-authentication-value"
)


def hash_password(password: str) -> str:
    return PASSWORD_HASHER.hash(password)


def verify_password(
    password_hash: str,
    password: str,
) -> bool:

    try:
        return PASSWORD_HASHER.verify(
            password_hash,
            password,
        )

    except (
        VerifyMismatchError,
        VerificationError,
    ):
        return False


def verify_dummy_password(
    password: str,
) -> None:

    try:
        PASSWORD_HASHER.verify(
            _DUMMY_PASSWORD_HASH,
            password,
        )

    except Exception:
        pass


def password_needs_rehash(
    password_hash: str,
) -> bool:

    try:
        return PASSWORD_HASHER.check_needs_rehash(
            password_hash
        )

    except Exception:
        return False


def generate_token(
    bytes_length: int = 32,
) -> str:

    return secrets.token_urlsafe(
        bytes_length
    )


def token_hash(
    value: str,
) -> bytes:

    return hashlib.sha256(
        value.encode("utf-8")
    ).digest()


def secure_equal(
    first: str,
    second: str,
) -> bool:

    return hmac.compare_digest(
        first,
        second,
    )
