import base64
import binascii
import logging
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app


logger = logging.getLogger(__name__)

CIPHERTEXT_PREFIX = "enc:v1:"
NONCE_BYTES = 12
KEY_BYTES = 32


class VaultCryptoError(Exception):
    pass


def _decode_key(raw_key: str) -> bytes:
    cleaned = raw_key.strip()
    padded = cleaned + "=" * (-len(cleaned) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            key = decoder(padded.encode("ascii"))
            if len(key) == KEY_BYTES:
                return key
        except (ValueError, binascii.Error):
            continue
    raise VaultCryptoError(
        "VAULT_ENCRYPTION_KEY must be a base64-encoded 32-byte (256-bit) key."
    )


def _get_or_create_dev_key() -> bytes:
    instance_dir = Path(current_app.instance_path)
    instance_dir.mkdir(parents=True, exist_ok=True)
    key_path = instance_dir / ".dev_vault.key"
    if key_path.exists():
        return _decode_key(key_path.read_text(encoding="utf-8"))

    raw_bytes = os.urandom(KEY_BYTES)
    encoded = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
    key_path.write_text(encoded, encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    logger.warning(
        "VAULT_ENCRYPTION_KEY not set; generated local development key at %s.",
        key_path,
    )
    return raw_bytes


def _get_aesgcm() -> AESGCM:
    configured = current_app.config.get("VAULT_ENCRYPTION_KEY", "")
    if configured:
        return AESGCM(_decode_key(configured))
    if current_app.config.get("ALLOW_DEV_VAULT_KEY", False):
        return AESGCM(_get_or_create_dev_key())
    raise VaultCryptoError("VAULT_ENCRYPTION_KEY is required in production.")


def _build_aad(owner_id: int) -> bytes:
    return f"securevault:note:owner:{owner_id}".encode("utf-8")


def encrypt_note_body(plaintext: str, owner_id: int) -> str:
    aesgcm = _get_aesgcm()
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode("utf-8"),
        _build_aad(owner_id),
    )
    payload = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{CIPHERTEXT_PREFIX}{payload}"


def decrypt_note_body(stored_value: str, owner_id: int) -> tuple[str, bool]:
    if not stored_value or not stored_value.startswith(CIPHERTEXT_PREFIX):
        return "", False

    encoded = stored_value[len(CIPHERTEXT_PREFIX) :]
    try:
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
        if len(raw) <= NONCE_BYTES:
            return "", False
        nonce = raw[:NONCE_BYTES]
        ciphertext = raw[NONCE_BYTES:]
        aesgcm = _get_aesgcm()
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, _build_aad(owner_id))
        return plaintext_bytes.decode("utf-8"), True
    except (InvalidTag, ValueError, binascii.Error, VaultCryptoError, UnicodeDecodeError):
        logger.warning("Failed to decrypt note payload for owner_id=%s.", owner_id)
        return "", False
