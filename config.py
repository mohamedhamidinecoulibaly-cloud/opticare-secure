"""Конфигурация защищённой ИС «Офтальмологический центр» (OptiCare Center).

Секреты читаются из переменных окружения (или из файла .env). Значения по
умолчанию предназначены ТОЛЬКО для учебного запуска: в боевой среде их
необходимо заменить и не хранить в репозитории.
"""
import os
from datetime import timedelta

try:  # python-dotenv необязателен
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _database_uri() -> str:
    """PostgreSQL, если задан DATABASE_URL, иначе файл SQLite (резервный режим)."""
    url = os.getenv("DATABASE_URL", "").strip()
    if url:
        if url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql://", 1)
        return url
    os.makedirs(os.path.join(BASE_DIR, "instance"), exist_ok=True)
    return "sqlite:///" + os.path.join(BASE_DIR, "instance", "opticare.db").replace("\\", "/")


class Config:
    SECRET_KEY = os.getenv(
        "SECRET_KEY",
        "4c8ec47fa791001c263628f09c576d97b4921c49e8b11003667e03801999a15e",
    )
    # Ключ Fernet (32 байта в url-safe base64) для шифрования ПДн и мед. данных.
    ENCRYPTION_KEY = os.getenv(
        "ENCRYPTION_KEY", "QlbDa6ArAUQeiIXBjMKuZ2_0B91x3BsQcRFWzF7LgL0="
    )
    # Отдельный ключ для ЭЦП (HMAC-SHA256) протоколов осмотра и цепочки аудита.
    HMAC_INTEGRITY_KEY = os.getenv(
        "HMAC_INTEGRITY_KEY",
        "49fc181445c6257ed4b7c972a1c0d08eabe6fa202120dd92f8d008e11a3d1858",
    )

    SQLALCHEMY_DATABASE_URI = _database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Cookie сессии
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    # Токен сессии: 5 минут для всех ролей, кроме главного врача (owner)
    SESSION_TOKEN_TTL_SECONDS = int(os.getenv("SESSION_TOKEN_TTL_SECONDS", "300"))

    # Защита от подбора пароля
    MAX_FAILED_LOGINS = 5
    LOCKOUT_SECONDS = 300

    # Ограничение частоты отправки форм (секунды)
    RATE_LIMIT_SECONDS = int(os.getenv("RATE_LIMIT_SECONDS", "5"))

    WTF_CSRF_TIME_LIMIT = 3600
    MAX_CONTENT_LENGTH = 64 * 1024
