"""Точка входа: фабрика приложения, хуки безопасности, обработчики ошибок."""
import click
from flask import Flask, flash, g, redirect, render_template, request, session, url_for
from flask_login import current_user, logout_user
from flask_wtf.csrf import CSRFError

from config import Config
from encryption import sha256_hex
from extensions import csrf, db, login_manager
from models import AuditLog, User, UserSession, utcnow
from security import client_ip, role_has

SYSTEM_ACCOUNTS = (
    ("owner@opticare.ru", "owner", "Орлов Сергей Викторович", "Owner#2026pass"),
    ("admin@opticare.ru", "admin", "Лебедева Ирина Павловна", "Admin#2026pass"),
    ("doctor1@opticare.ru", "worker", "Соколов Андрей Николаевич", "Doctor#2026pass"),
    ("patient1@opticare.ru", "client", "Морозова Елена Игоревна", "Patient#2026pass"),
)


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)

    from routes import bp

    app.register_blueprint(bp)

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    # ─────────────────────── контроль серверных токенов сессии (5 минут)
    @app.before_request
    def enforce_session_token():
        if request.endpoint in (None, "static") or not current_user.is_authenticated:
            return None
        token = session.get("sid")
        sess = (
            UserSession.query.filter_by(token_hash=sha256_hex(token)).first() if token else None
        )
        now = utcnow()
        reason = None
        if not sess or sess.user_id != current_user.id or not sess.is_active:
            reason = "Сессия завершена. Войдите снова."
        elif current_user.role != "owner" and sess.expires_at <= now:
            reason = "Время сессии (5 минут) истекло. Войдите снова."
        if reason:
            if sess and sess.is_active:
                sess.is_active = False
                db.session.commit()
            AuditLog.log_event(current_user.id, "SESSION_EXPIRED", reason, client_ip())
            logout_user()
            session.clear()
            flash(reason, "warning")
            return redirect(url_for("main.login"))
        g_seconds = int((sess.expires_at - now).total_seconds())
        g.session_left = None if current_user.role == "owner" else max(g_seconds, 0)
        return None

    @app.context_processor
    def inject_globals():
        return {
            "can": lambda perm: role_has(current_user.role if current_user.is_authenticated else "guest", perm),
            "session_left": g.get("session_left"),
        }

    # ─────────────────────────────────── заголовки безопасности HTTP
    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; object-src 'none'; "
            "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store" if current_user.is_authenticated else resp.headers.get("Cache-Control", "no-cache")
        return resp

    # ───────────────────────────────────────────────── обработка ошибок
    def _error(code, title, text):
        return render_template("error.html", code=code, title=title, text=text), code

    @app.errorhandler(403)
    def e403(_):
        return _error(403, "Доступ запрещён", "У вашей роли нет прав на это действие. Попытка записана в журнал аудита.")

    @app.errorhandler(404)
    def e404(_):
        return _error(404, "Страница не найдена", "Запрошенный ресурс не существует.")

    @app.errorhandler(413)
    def e413(_):
        return _error(413, "Слишком большой запрос", "Размер запроса превышает допустимый.")

    @app.errorhandler(400)
    def e400(_):
        return _error(400, "Некорректный запрос", "Запрос отклонён сервером.")

    @app.errorhandler(CSRFError)
    def ecsrf(err):
        uid = current_user.id if current_user.is_authenticated else None
        AuditLog.log_event(uid, "CSRF_BLOCKED", f"{request.method} {request.path}: {err.description}", client_ip())
        return _error(400, "CSRF-токен недействителен", "Форма устарела или подделана. Обновите страницу и повторите.")

    # ───────────────────────────────────────────────── команды CLI
    @app.cli.command("init-db")
    def init_db_cmd():
        """Создаёт таблицы и системные учётные записи."""
        with app.app_context():
            init_database()
        click.echo("База данных инициализирована.")

    with app.app_context():
        init_database()
    return app


def init_database() -> None:
    db.create_all()
    for email, role, name, password in SYSTEM_ACCOUNTS:
        if not User.query.filter_by(email=email).first():
            user = User(email=email, role=role, full_name=name, phone="+7 900 000-00-00")
            user.set_password(password)
            db.session.add(user)
    db.session.commit()
    from models import DoctorProfile

    doc = User.query.filter_by(email="doctor1@opticare.ru").first()
    if doc and not doc.doctor_profile:
        db.session.add(
            DoctorProfile(
                user_id=doc.id, specialty="Офтальмолог (приём)", cabinet="Каб. 101",
                experience_years=12, performs_surgery=False,
                bio="Диагностика и лечение заболеваний переднего отрезка глаза, подбор коррекции.",
            )
        )
        db.session.commit()


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
