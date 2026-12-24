"""Where the release signing key comes from: the UESH_SIGNING_KEY secret, or the key file."""

from __future__ import annotations

import base64
import binascii

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from uesh_core.signing import load_private_key, load_private_key_pem, public_key_b64

from ..config import Settings


def _pem_from_env(value: str) -> bytes:
    text = value.strip().strip("'\"")
    if "BEGIN" in text:
        return text.replace("\\n", "\n").encode()  # dashboards often keep a PEM on one line with literal \n
    try:
        return base64.b64decode(text, validate=True)
    except binascii.Error as exc:
        raise ValueError("UESH_SIGNING_KEY must be a PEM private key or its base64 encoding") from exc


def from_environment(settings: Settings) -> bool:
    return settings.signing_key is not None and bool(settings.signing_key.get_secret_value().strip())


def load(settings: Settings) -> Ed25519PrivateKey | None:
    """The private key, or None if neither the secret nor the key file exists."""
    if from_environment(settings):
        return load_private_key_pem(_pem_from_env(settings.signing_key.get_secret_value()))
    if settings.signing_key_path.exists():
        return load_private_key(settings.signing_key_path)
    return None


def public_key(settings: Settings) -> str | None:
    """The release public key (what projects pin). The API never needs to open a key file for this."""
    if from_environment(settings):
        return public_key_b64(load(settings))
    if settings.public_key_file.exists():
        return settings.public_key_file.read_text(encoding="utf-8").strip()
    return None
