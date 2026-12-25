"""Криптографическое ядро: шифрование Fernet, ЭЦП HMAC-SHA256, обезличивание."""
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken

from config import Config

# Fernet = AES-128-CBC + HMAC-SHA256 (аутентифицированное шифрование)
_fernet = Fernet(Config.ENCRYPTION_KEY.encode())
_INTEGRITY_KEY = Config.HMAC_INTEGRITY_KEY.encode()

DECRYPT_ERROR = "[данные недоступны]"


def encrypt_data(value) -> str | None:
    """Шифрует строку; None остаётся None, пустая строка шифруется."""
    if value is None:
        return None
    return _fernet.encrypt(str(value).encode("utf-8")).decode("ascii")


def decrypt_data(token) -> str:
    """Расшифровывает токен Fernet. При подмене или чужом ключе — заглушка."""
    if token is None:
        return ""
    try:
        return _fernet.decrypt(str(token).encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return DECRYPT_ERROR


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sign_payload(payload: str) -> str:
    """Электронная подпись (имитовставка) HMAC-SHA256 в hex."""
    return hmac.new(_INTEGRITY_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hmac_signature(payload: str, signature: str | None) -> bool:
    """Сравнение подписи за постоянное время (защита от timing-атак)."""
    if not signature:
        return False
    return hmac.compare_digest(sign_payload(payload), signature)


def mask_full_name(full_name: str) -> str:
    """«Иванов Пётр Сергеевич» -> «И. П.» — для публичных страниц."""
    parts = [p for p in (full_name or "").split() if p]
    if not parts:
        return "—"
    if len(parts) == 1:
        return f"{parts[0][0]}."
    return f"{parts[0][0]}. {parts[1][0]}."
