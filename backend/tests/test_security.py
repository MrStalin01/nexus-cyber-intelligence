from nexus.core.secrets_store import SecretCipher, mask_hint
from nexus.core.security import hash_password, validate_password_policy, verify_password
from cryptography.fernet import Fernet


def test_argon2_roundtrip():
    h = hash_password("Correcta-Horse-9")
    assert h.startswith("$argon2id$")
    assert verify_password(h, "Correcta-Horse-9")
    assert not verify_password(h, "otra")
    assert not verify_password("no-es-un-hash", "x")


def test_password_policy():
    assert validate_password_policy("corta")
    assert validate_password_policy("todominusculas1234")
    assert validate_password_policy("Admin-Password-1", "admin")
    assert not validate_password_policy("Sup3r-Secreta-2026", "admin")


def test_cipher_and_hint():
    c = SecretCipher(Fernet.generate_key())
    token = c.encrypt("mi-clave-secreta-1234")
    assert "mi-clave" not in token and c.decrypt(token) == "mi-clave-secreta-1234"
    assert mask_hint("abcdefgh1234") == "1234" and mask_hint("abc") == ""
