"""Механизмы защиты: RBAC, IDOR, очистка HTML, ограничение частоты запросов."""
import html
import re
import time
from functools import wraps

import bleach
from flask import abort, current_app, flash, request, session
from flask_login import current_user

from models import AuditLog

# ─────────────────────────────────────────────── матрица прав (RBAC)
# True — разрешено, False — запрещено, "limited" — с ограничениями (см. примечание).
ROLES = ("guest", "client", "worker", "admin", "owner")

PERMISSIONS = {
    # operation: (guest, client, worker, admin, owner)
    "view_catalog": (True, True, True, True, True),
    "view_queue_board": (True, True, True, True, True),
    "write_review": (False, True, False, False, False),
    "manage_own_patients": (False, True, False, False, False),
    "take_ticket": (False, True, False, False, False),
    "cancel_ticket": (False, "limited", "limited", True, True),
    "view_any_patient": (False, False, True, False, True),
    "create_exam": (False, False, True, False, True),
    "create_surgery_request": (False, "limited", True, False, True),
    "update_surgery_status": (False, "limited", True, "limited", True),
    "view_admin_panel": (False, False, False, True, True),
    "verify_signatures": (False, False, False, True, True),
    "verify_audit": (False, False, False, True, True),
    "revoke_sessions": (False, False, False, True, True),
    "moderate_reviews": (False, False, False, True, True),
    "manage_users": (False, False, False, "limited", True),
    "delete_users": (False, False, False, "limited", True),
}

PERMISSION_LABELS = {
    "view_catalog": "Просмотр каталога врачей и отзывов",
    "view_queue_board": "Просмотр обезличенного табло очереди",
    "write_review": "Публикация отзыва о враче",
    "manage_own_patients": "Ведение собственных карт пациентов",
    "take_ticket": "Получение талона электронной очереди",
    "cancel_ticket": "Отмена талона",
    "view_any_patient": "Просмотр медицинских карт любых пациентов",
    "create_exam": "Внесение подписанного протокола осмотра",
    "create_surgery_request": "Заявка на операцию / лазерную процедуру",
    "update_surgery_status": "Изменение статуса заявки на операцию",
    "view_admin_panel": "Доступ к панели администратора",
    "verify_signatures": "Проверка ЭЦП протоколов осмотра",
    "verify_audit": "Проверка цепочки журнала аудита",
    "revoke_sessions": "Принудительное завершение сессий",
    "moderate_reviews": "Модерация отзывов",
    "manage_users": "Смена паролей учётных записей",
    "delete_users": "Удаление учётных записей",
}


def role_has(role: str, permission: str) -> bool:
    """Разрешена ли операция роли (в том числе с ограничением)."""
    idx = ROLES.index(role if role in ROLES else "guest")
    return bool(PERMISSIONS[permission][idx])


def client_ip() -> str:
    return (request.remote_addr or "")[:64]


def client_ua() -> str:
    return (request.headers.get("User-Agent") or "")[:256]


def permission_required(permission: str):
    """Декоратор: проверка права на уровне маршрута (глубокая защита)."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            role = current_user.role if current_user.is_authenticated else "guest"
            if not role_has(role, permission):
                if current_user.is_authenticated:
                    AuditLog.log_event(
                        current_user.id,
                        "ACCESS_DENIED",
                        f"{request.method} {request.path} (нужно право {permission})",
                        client_ip(),
                    )
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def verify_patient_access(patient) -> bool:
    """Защита от IDOR: карта доступна владельцу, врачу и главному врачу."""
    user = current_user
    if user.role == "client" and patient.owner_id == user.id:
        return True
    if user.role in ("worker", "owner"):
        return True
    AuditLog.log_event(
        user.id,
        "IDOR_ATTEMPT",
        f"Попытка доступа к карте пациента #{patient.id} ({user.role})",
        client_ip(),
    )
    abort(403)


# ───────────────────────────────────────── защита от XSS (серверный контур)
_WS = re.compile(r"[ \t\r\f\v]+")
_ACTIVE_BLOCK = re.compile(r"<\s*(script|style)\b.*?<\s*/\s*\1\s*>", re.I | re.S)


def clean_text(value, max_len: int = 1000) -> str:
    """Удаляет любые HTML-теги и скрипты (bleach), нормализует пробелы.

    bleach экранирует служебные символы (&amp;), поэтому результат возвращается
    к обычному тексту: окончательное экранирование выполняет Jinja2.
    """
    if value is None:
        return ""
    # содержимое <script> и <style> удаляется целиком, а не только теги
    raw = _ACTIVE_BLOCK.sub("", str(value))
    cleaned = bleach.clean(raw, tags=[], attributes={}, protocols=[], strip=True)
    cleaned = html.unescape(cleaned)
    # после unescape могли «проявиться» угловые скобки: убираем и их разметку повторно
    cleaned = bleach.clean(cleaned, tags=[], attributes={}, strip=True)
    cleaned = html.unescape(cleaned)
    cleaned = "\n".join(_WS.sub(" ", line).strip() for line in cleaned.splitlines())
    return cleaned.strip()[:max_len]


# ───────────────────────────────────────── защита от флуда (Rate Limiting)
def check_rate_limit(action_key: str, min_interval_sec: float | None = None) -> bool:
    """False, если действие повторено чаще допустимого интервала."""
    interval = (
        current_app.config["RATE_LIMIT_SECONDS"] if min_interval_sec is None else min_interval_sec
    )
    now_ts = time.time()
    key = f"rl_{action_key}"
    last_ts = session.get(key, 0)
    if now_ts - last_ts < interval:
        return False
    session[key] = now_ts
    return True


def flash_form_errors(form) -> None:
    for errors in form.errors.values():
        for error in errors:
            flash(str(error), "danger")
