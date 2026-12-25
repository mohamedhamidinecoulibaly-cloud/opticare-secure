"""Модели реляционной БД (3NF) и механизмы информационной безопасности.

Девять таблиц: users, doctor_profiles, patient_profiles, queue_tickets,
examination_records, surgery_requests, doctor_reviews, user_sessions, audit_logs.
Пятнадцать полей с персональными и медицинскими данными хранятся в зашифрованном
виде (Fernet) и доступны в коде через свойства с «прозрачным» шифрованием.
"""
import threading
from datetime import date, datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from encryption import (
    decrypt_data,
    encrypt_data,
    sha256_hex,
    sign_payload,
    verify_hmac_signature,
)
from extensions import db

VALID_ROLES = ("guest", "client", "worker", "admin", "owner")
ROLE_LABELS = {
    "guest": "Гость",
    "client": "Пациент",
    "worker": "Врач-офтальмолог",
    "admin": "Администратор",
    "owner": "Главный врач",
}
GENESIS_HASH = "0" * 64

PASSWORD_METHOD = "pbkdf2:sha256"


def utcnow() -> datetime:
    """Текущее время UTC без tzinfo (единый формат для БД и хеш-цепочки)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def encrypted_property(column_attr: str) -> property:
    """Свойство с прозрачным шифрованием: запись шифрует, чтение расшифровывает."""

    def getter(self):
        return decrypt_data(getattr(self, column_attr))

    def setter(self, value):
        setattr(self, column_attr, encrypt_data(value))

    return property(getter, setter)


# ───────────────────────────────────────────────────────────── users
class User(UserMixin, db.Model):
    """Учётная запись. ФИО, телефон и паспортные данные шифруются Fernet."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(16), nullable=False, default="client", index=True)
    _full_name = db.Column("full_name", db.Text, nullable=False)
    _phone = db.Column("phone", db.Text)
    _passport_data = db.Column("passport_data", db.Text)
    is_blocked = db.Column(db.Boolean, nullable=False, default=False)
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    full_name = encrypted_property("_full_name")
    phone = encrypted_property("_phone")
    passport_data = encrypted_property("_passport_data")

    @property
    def is_active(self):  # используется Flask-Login
        return not self.is_blocked

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password, method=PASSWORD_METHOD)

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)

    @property
    def role_label(self) -> str:
        return ROLE_LABELS.get(self.role, self.role)

    def is_locked(self, now=None) -> bool:
        now = now or utcnow()
        return bool(self.locked_until and self.locked_until > now)

    def can_manage_user(self, target: "User") -> bool:
        """owner управляет всеми; admin — только пациентами и врачами (не собой)."""
        if self.role == "owner":
            return True
        if self.role == "admin":
            return target.id != self.id and target.role in ("client", "worker")
        return False

    def can_delete_user(self, target: "User") -> bool:
        if target.id == self.id:
            return False
        if target.role == "owner":
            return False
        return self.can_manage_user(target)


# ───────────────────────────────────────────────────────── doctor_profiles
class DoctorProfile(db.Model):
    """Публичный профиль врача (не содержит конфиденциальных данных)."""

    __tablename__ = "doctor_profiles"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    specialty = db.Column(db.String(80), nullable=False, index=True)
    cabinet = db.Column(db.String(40), nullable=False)
    experience_years = db.Column(db.Integer, nullable=False, default=0)
    performs_surgery = db.Column(db.Boolean, nullable=False, default=False)
    bio = db.Column(db.String(300))

    user = db.relationship("User", backref=db.backref("doctor_profile", uselist=False))


# ──────────────────────────────────────────────────────── patient_profiles
class PatientProfile(db.Model):
    """Офтальмологическая карта пациента (владелец — учётная запись пациента)."""

    __tablename__ = "patient_profiles"

    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    _full_name = db.Column("full_name", db.Text, nullable=False)
    _birth_date = db.Column("birth_date", db.Text, nullable=False)
    _oms_policy = db.Column("oms_policy", db.Text)
    _address = db.Column("address", db.Text)
    _eye_history = db.Column("eye_history", db.Text)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    owner = db.relationship("User", backref=db.backref("patients", lazy="dynamic"))

    full_name = encrypted_property("_full_name")
    oms_policy = encrypted_property("_oms_policy")
    address = encrypted_property("_address")
    eye_history = encrypted_property("_eye_history")

    @property
    def birth_date(self) -> str:
        return decrypt_data(self._birth_date)

    @birth_date.setter
    def birth_date(self, value) -> None:
        if isinstance(value, (date, datetime)):
            value = value.strftime("%Y-%m-%d")
        self._birth_date = encrypt_data(value)

    @property
    def age(self):
        try:
            born = datetime.strptime(self.birth_date, "%Y-%m-%d").date()
        except ValueError:
            return None
        today = date.today()
        return today.year - born.year - ((today.month, today.day) < (born.month, born.day))


# ───────────────────────────────────────────────────────── queue_tickets
class QueueTicket(db.Model):
    """Талон электронной очереди. Публично показывается только обезличенный код."""

    __tablename__ = "queue_tickets"
    __table_args__ = (db.UniqueConstraint("ticket_date", "code", name="uq_ticket_date_code"),)

    CATEGORIES = {"К": "Консультация", "Д": "Диагностика", "Л": "Лазер/процедура"}
    STATUSES = {
        "waiting": "Ожидает",
        "called": "Приглашён",
        "in_progress": "На приёме",
        "done": "Завершён",
        "cancelled": "Отменён",
    }
    # Диаграмма состояний жизненного цикла талона
    TRANSITIONS = {
        "waiting": ("called", "cancelled"),
        "called": ("in_progress", "cancelled"),
        "in_progress": ("done",),
        "done": (),
        "cancelled": (),
    }

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(12), nullable=False)
    category = db.Column(db.String(2), nullable=False)
    ticket_date = db.Column(db.Date, nullable=False, index=True)
    doctor_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    patient_id = db.Column(
        db.Integer, db.ForeignKey("patient_profiles.id", ondelete="CASCADE"), nullable=False
    )
    status = db.Column(db.String(16), nullable=False, default="waiting", index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    doctor = db.relationship("User", foreign_keys=[doctor_id])
    patient = db.relationship("PatientProfile")

    @property
    def status_label(self):
        return self.STATUSES.get(self.status, self.status)

    @property
    def category_label(self):
        return self.CATEGORIES.get(self.category, self.category)


# ───────────────────────────────────────────────── examination_records
class ExaminationRecord(db.Model):
    """Протокол офтальмологического осмотра с ЭЦП HMAC-SHA256."""

    __tablename__ = "examination_records"

    id = db.Column(db.Integer, primary_key=True)
    patient_id = db.Column(
        db.Integer,
        db.ForeignKey("patient_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    doctor_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    exam_date = db.Column(db.Date, nullable=False, index=True)
    visus_od = db.Column(db.Float, nullable=False)  # острота зрения, правый глаз
    visus_os = db.Column(db.Float, nullable=False)  # острота зрения, левый глаз
    iop_od = db.Column(db.Integer, nullable=False)  # ВГД, мм рт. ст.
    iop_os = db.Column(db.Integer, nullable=False)
    _complaints = db.Column("complaints", db.Text)
    _diagnosis = db.Column("diagnosis", db.Text, nullable=False)
    _conclusion = db.Column("conclusion", db.Text)
    _treatment_plan = db.Column("treatment_plan", db.Text)
    signature = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    patient = db.relationship("PatientProfile", backref=db.backref("exams", lazy="dynamic"))
    doctor = db.relationship("User", foreign_keys=[doctor_id])

    complaints = encrypted_property("_complaints")
    diagnosis = encrypted_property("_diagnosis")
    conclusion = encrypted_property("_conclusion")
    treatment_plan = encrypted_property("_treatment_plan")

    def build_signature_payload(self) -> str:
        """Каноническая строка, по которой считается ЭЦП (диагноз — через SHA-256)."""
        return "|".join(
            [
                str(self.patient_id),
                str(self.doctor_id),
                self.exam_date.isoformat(),
                f"{float(self.visus_od):.2f}",
                f"{float(self.visus_os):.2f}",
                str(int(self.iop_od)),
                str(int(self.iop_os)),
                sha256_hex(self.diagnosis),
            ]
        )

    def sign_record(self) -> None:
        self.signature = sign_payload(self.build_signature_payload())

    def verify_signature(self) -> bool:
        return verify_hmac_signature(self.build_signature_payload(), self.signature)


# ──────────────────────────────────────────────────── surgery_requests
class SurgeryRequest(db.Model):
    """Заявка на операцию или лазерную процедуру."""

    __tablename__ = "surgery_requests"

    PROCEDURES = (
        "Факоэмульсификация катаракты",
        "Лазерная коррекция зрения (ЛАСИК)",
        "Лазерная коагуляция сетчатки",
        "Интравитреальная инъекция",
        "Витрэктомия",
        "Хирургическое лечение глаукомы",
    )
    URGENCY = {"planned": "Плановая", "urgent": "Срочная"}
    STATUSES = {
        "new": "Новая",
        "confirmed": "Подтверждена",
        "scheduled": "Назначена",
        "completed": "Выполнена",
        "cancelled": "Отменена",
    }
    TRANSITIONS = {
        "new": ("confirmed", "cancelled"),
        "confirmed": ("scheduled", "cancelled"),
        "scheduled": ("completed", "cancelled"),
        "completed": (),
        "cancelled": (),
    }

    id = db.Column(db.Integer, primary_key=True)
    patient_id = db.Column(
        db.Integer,
        db.ForeignKey("patient_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    requested_by = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    procedure = db.Column(db.String(80), nullable=False)
    urgency = db.Column(db.String(10), nullable=False, default="planned")
    desired_date = db.Column(db.Date, nullable=False)
    _indication = db.Column("indication", db.Text, nullable=False)
    _contact_phone = db.Column("contact_phone", db.Text)
    _comment = db.Column("comment", db.Text)
    status = db.Column(db.String(16), nullable=False, default="new", index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    patient = db.relationship("PatientProfile")
    author = db.relationship("User", foreign_keys=[requested_by])

    indication = encrypted_property("_indication")
    contact_phone = encrypted_property("_contact_phone")
    comment = encrypted_property("_comment")

    @property
    def status_label(self):
        return self.STATUSES.get(self.status, self.status)

    @property
    def urgency_label(self):
        return self.URGENCY.get(self.urgency, self.urgency)


# ───────────────────────────────────────────────────── doctor_reviews
class DoctorReview(db.Model):
    """Отзыв пациента о враче (текст проходит серверную очистку bleach)."""

    __tablename__ = "doctor_reviews"

    id = db.Column(db.Integer, primary_key=True)
    doctor_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    rating = db.Column(db.Integer, nullable=False)
    text = db.Column(db.String(1000), nullable=False)
    is_visible = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    doctor = db.relationship("User", foreign_keys=[doctor_id])
    author = db.relationship("User", foreign_keys=[author_id])


# ───────────────────────────────────────────────────── user_sessions
class UserSession(db.Model):
    """Серверный реестр токенов сессий (хранится SHA-256 токена, не сам токен)."""

    __tablename__ = "user_sessions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    ip_address = db.Column(db.String(64))
    user_agent = db.Column(db.String(256))

    user = db.relationship("User", backref=db.backref("sessions", lazy="dynamic"))


# ─────────────────────────────────────────────────────── audit_logs
_audit_lock = threading.Lock()


class AuditLog(db.Model):
    """Неизменяемый журнал аудита: записи связаны цепочкой ключевых хешей HMAC-SHA256."""

    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)
    action = db.Column(db.String(40), nullable=False, index=True)
    details = db.Column(db.String(400))
    ip_address = db.Column(db.String(64))
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    prev_hash = db.Column(db.String(64), nullable=False)
    curr_hash = db.Column(db.String(64), nullable=False)

    user = db.relationship("User", backref=db.backref("audit_entries", lazy="dynamic"))

    @staticmethod
    def compute_hash(prev_hash, user_id, action, details, ip, created_at) -> str:
        data = "|".join(
            [prev_hash, str(user_id or ""), action, details or "", ip or "", created_at.isoformat()]
        )
        return sign_payload(data)  # ключевой HMAC: цепочку нельзя пересчитать без ключа

    @classmethod
    def log_event(cls, user_id, action, details="", ip=None) -> "AuditLog":
        """Потокобезопасно дописывает запись в цепочку и фиксирует транзакцию."""
        with _audit_lock:
            last = cls.query.order_by(cls.id.desc()).first()
            prev = last.curr_hash if last else GENESIS_HASH
            now = utcnow()
            details = (details or "")[:400]
            entry = cls(
                user_id=user_id,
                action=action,
                details=details,
                ip_address=ip,
                created_at=now,
                prev_hash=prev,
                curr_hash=cls.compute_hash(prev, user_id, action, details, ip, now),
            )
            db.session.add(entry)
            db.session.commit()
            return entry

    @classmethod
    def verify_chain(cls) -> list[int]:
        """Возвращает id записей, у которых нарушена цепочка или хеш."""
        broken, prev = [], GENESIS_HASH
        for e in cls.query.order_by(cls.id.asc()).yield_per(500):
            expected = cls.compute_hash(
                prev, e.user_id, e.action, e.details, e.ip_address, e.created_at
            )
            if e.prev_hash != prev or e.curr_hash != expected:
                broken.append(e.id)
            prev = e.curr_hash
        return broken
