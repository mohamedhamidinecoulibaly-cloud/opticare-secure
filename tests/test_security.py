"""Тесты механизмов информационной безопасности ИС «OptiCare»."""
import re
import threading
from datetime import date, timedelta

import pytest
from sqlalchemy import text

from encryption import DECRYPT_ERROR, decrypt_data, encrypt_data, sha256_hex
from extensions import db
from models import (
    AuditLog, ExaminationRecord, PatientProfile, QueueTicket, SurgeryRequest, User, UserSession, utcnow,
)
from security import PERMISSIONS, ROLES, clean_text, role_has
from tests.conftest import login, make_patient, make_user


def audit_actions(app):
    with app.app_context():
        return [a.action for a in AuditLog.query.order_by(AuditLog.id)]


def add_exam(app, patient_id, doctor_id, diagnosis="H52.1 Миопия", visus=(0.5, 0.6)):
    with app.app_context():
        e = ExaminationRecord(patient_id=patient_id, doctor_id=doctor_id, exam_date=date.today(),
                              visus_od=visus[0], visus_os=visus[1], iop_od=15, iop_os=16,
                              complaints="жалоб нет", diagnosis=diagnosis, conclusion="норма",
                              treatment_plan="наблюдение", signature="")
        e.sign_record()
        db.session.add(e)
        db.session.commit()
        return e.id


# ═══════════════════════════ шифрование и хранение
def test_fernet_roundtrip_and_tamper():
    token = encrypt_data("Иванов Иван")
    assert token != "Иванов Иван" and decrypt_data(token) == "Иванов Иван"
    assert decrypt_data(token[:-4] + "AAAA") == DECRYPT_ERROR     # подмена токена
    assert decrypt_data(None) == ""


def test_sensitive_fields_stored_encrypted(app):
    uid = make_user(app, "p@example.ru")
    pid = make_patient(app, uid)
    with app.app_context():
        rows = db.session.execute(text("SELECT full_name, birth_date, oms_policy, address, eye_history "
                                       "FROM patient_profiles WHERE id=:i"), {"i": pid}).one()
        for value in rows:
            assert value.startswith("gAAAA")            # формат токена Fernet
        assert "Пациентов" not in " ".join(rows) and "1234567890123456" not in " ".join(rows)
        user_row = db.session.execute(text("SELECT full_name, phone, password_hash FROM users WHERE email='p@example.ru'")).one()
        assert user_row[0].startswith("gAAAA") and user_row[1].startswith("gAAAA")
        assert user_row[2].startswith("pbkdf2:sha256:")       # пароль хранится как PBKDF2-хеш
        assert "Passw0rd" not in user_row[2]


def test_all_fifteen_encrypted_columns_present(app):
    from sqlalchemy import inspect
    encrypted = {"users": 3, "patient_profiles": 5, "examination_records": 4, "surgery_requests": 3}
    mapper_cols = {t: sum(1 for c in db.metadata.tables[t].columns if c.name in cols)
                   for t, cols in {
                       "users": {"full_name", "phone", "passport_data"},
                       "patient_profiles": {"full_name", "birth_date", "oms_policy", "address", "eye_history"},
                       "examination_records": {"complaints", "diagnosis", "conclusion", "treatment_plan"},
                       "surgery_requests": {"indication", "contact_phone", "comment"}}.items()}
    assert mapper_cols == encrypted and sum(encrypted.values()) == 15


# ═══════════════════════════ аутентификация и сессии
def test_login_ok_and_wrong_password(app, client):
    make_user(app, "a@example.ru")
    assert "Сессия" in login(client, "a@example.ru").get_data(as_text=True)
    c2 = app.test_client()
    r = login(c2, "a@example.ru", "wrong-pass1")
    assert "Неверный email или пароль" in r.get_data(as_text=True)


def test_lockout_after_five_failures(app, client):
    make_user(app, "b@example.ru")
    for _ in range(5):
        login(client, "b@example.ru", "badpass123")
    r = login(client, "b@example.ru")          # верный пароль, но запись заблокирована
    assert "временно заблокирована" in r.get_data(as_text=True)
    assert "LOGIN_LOCKED" in audit_actions(app)


def test_open_redirect_is_blocked(app, client):
    make_user(app, "c@example.ru")
    r = client.post("/login?next=https://evil.example/", data={"email": "c@example.ru", "password": "Passw0rd!x"})
    assert r.status_code == 302 and "evil.example" not in r.headers["Location"]


def test_register_ignores_role_field(app, client):
    client.post("/register", data={"full_name": "Новый Пациент Иванович", "email": "n@example.ru",
                                   "phone": "+7 900 123-45-67", "password": "Secret123", "password2": "Secret123",
                                   "role": "owner"})
    with app.app_context():
        assert User.query.filter_by(email="n@example.ru").one().role == "client"


def test_session_expires_after_five_minutes(app, client):
    make_user(app, "d@example.ru")
    login(client, "d@example.ru")
    assert client.get("/profile").status_code == 200
    with app.app_context():
        s = UserSession.query.one()
        assert (s.expires_at - s.created_at).total_seconds() == 300
        s.expires_at = utcnow() - timedelta(seconds=1)
        db.session.commit()
    r = client.get("/profile", follow_redirects=True)
    assert "истекло" in r.get_data(as_text=True) and "Войти" in r.get_data(as_text=True)
    assert "SESSION_EXPIRED" in audit_actions(app)


def test_owner_session_is_not_limited_to_five_minutes(app, client):
    make_user(app, "o@example.ru", role="owner")
    login(client, "o@example.ru")
    with app.app_context():
        s = UserSession.query.one()
        assert (s.expires_at - s.created_at).total_seconds() > 3600
        s.expires_at = utcnow() - timedelta(minutes=30)
        db.session.commit()
    assert client.get("/profile").status_code == 200


def test_admin_can_revoke_session(app):
    make_user(app, "adm@example.ru", role="admin")
    make_user(app, "u@example.ru")
    user_c, admin_c = app.test_client(), app.test_client()
    login(user_c, "u@example.ru"); login(admin_c, "adm@example.ru")
    with app.app_context():
        sid = UserSession.query.join(User).filter(User.email == "u@example.ru").one().id
    assert admin_c.post(f"/admin/sessions/{sid}/revoke").status_code == 302
    assert user_c.get("/profile").status_code == 302         # токен аннулирован


def test_logout_invalidates_token(app, client):
    make_user(app, "e@example.ru")
    login(client, "e@example.ru")
    client.post("/logout")
    with app.app_context():
        assert UserSession.query.one().is_active is False


# ═══════════════════════════ RBAC и IDOR
def test_rbac_matrix_consistency():
    assert set(ROLES) == {"guest", "client", "worker", "admin", "owner"}
    for perm, row in PERMISSIONS.items():
        assert len(row) == 5
        if perm not in ("write_review", "manage_own_patients", "take_ticket"):   # операции «от лица пациента»
            assert row[4] is True              # главный врач имеет все служебные права
    assert not role_has("guest", "create_exam") and role_has("worker", "create_exam")
    assert not role_has("admin", "view_any_patient")       # админ не видит медицинские данные


def test_guest_and_client_cannot_open_admin(app, client):
    assert client.get("/admin").status_code == 302         # на страницу входа
    make_user(app, "f@example.ru")
    login(client, "f@example.ru")
    assert client.get("/admin").status_code == 403
    assert "ACCESS_DENIED" in audit_actions(app)


def test_idor_patient_card_blocked_and_logged(app):
    a, b = make_user(app, "a1@example.ru"), make_user(app, "b1@example.ru")
    pa, pb = make_patient(app, a), make_patient(app, b, "Чужой Пациент Иванович")
    c = app.test_client(); login(c, "a1@example.ru")
    assert c.get(f"/patients/{pa}").status_code == 200
    r = c.get(f"/patients/{pb}")
    assert r.status_code == 403 and "Чужой" not in r.get_data(as_text=True)
    assert "IDOR_ATTEMPT" in audit_actions(app)


def test_idor_take_ticket_for_foreign_patient(app):
    a, b = make_user(app, "a2@example.ru"), make_user(app, "b2@example.ru")
    doc = make_user(app, "doc@example.ru", role="worker")
    pb = make_patient(app, b)
    c = app.test_client(); login(c, "a2@example.ru")
    make_patient(app, a)                                    # чтобы выбор не был пуст
    r = c.post("/queue/take", data={"patient_id": pb, "doctor_id": doc, "category": "К"})
    assert r.status_code in (302, 403)
    with app.app_context():
        assert QueueTicket.query.count() == 0


def test_admin_has_no_access_to_medical_card(app):
    uid = make_user(app, "p3@example.ru"); pid = make_patient(app, uid)
    make_user(app, "adm3@example.ru", role="admin")
    c = app.test_client(); login(c, "adm3@example.ru")
    assert c.get(f"/patients/{pid}").status_code == 403


def test_worker_cannot_change_foreign_ticket(app):
    uid = make_user(app, "p4@example.ru"); pid = make_patient(app, uid)
    d1 = make_user(app, "d1@example.ru", role="worker"); d2 = make_user(app, "d2@example.ru", role="worker")
    with app.app_context():
        t = QueueTicket(code="К-0001", category="К", ticket_date=date.today(), doctor_id=d1, patient_id=pid)
        db.session.add(t); db.session.commit(); tid = t.id
    c = app.test_client(); login(c, "d2@example.ru")
    assert c.post(f"/doctor/tickets/{tid}/status", data={"new_status": "called"}).status_code == 403


# ═══════════════════════════ XSS, SQLi, CSRF
XSS = ['<script>alert(1)</script>Спасибо', '<img src=x onerror=alert(1)>Отлично', '<a href="javascript:alert(1)">клик</a> ок',
       '<svg/onload=alert(1)>Хороший врач']


@pytest.mark.parametrize("payload", XSS)
def test_clean_text_strips_markup(payload):
    out = clean_text(payload)
    assert "<" not in out and "onerror" not in out.split()[0:1] and "javascript:" not in out


def test_stored_xss_in_review_is_neutralized(app):
    make_user(app, "r@example.ru"); doc = make_user(app, "rd@example.ru", role="worker")
    c = app.test_client(); login(c, "r@example.ru")
    c.post(f"/doctors/{doc}", data={"rating": 5, "text": "<script>alert('xss')</script>Отличный врач, спасибо"})
    html = c.get(f"/doctors/{doc}").get_data(as_text=True)
    assert "<script>alert" not in html and "Отличный врач" in html


def test_template_escapes_even_if_db_is_poisoned(app):
    """Второй контур: даже при обходе bleach (прямая запись в БД) Jinja2 экранирует вывод."""
    from models import DoctorReview
    make_user(app, "r2@example.ru"); doc = make_user(app, "rd2@example.ru", role="worker")
    with app.app_context():
        db.session.add(DoctorReview(doctor_id=doc, author_id=1, rating=5, text="<script>alert(9)</script>"))
        db.session.commit()
    html = app.test_client().get(f"/doctors/{doc}").get_data(as_text=True)
    assert "<script>alert(9)" not in html and "&lt;script&gt;" in html


@pytest.mark.parametrize("q", ["' OR '1'='1", "'; DROP TABLE users; --", "%' UNION SELECT password_hash FROM users --"])
def test_sql_injection_in_search_and_login(app, client, q):
    make_user(app, "s@example.ru"); make_user(app, "sd@example.ru", role="worker")
    with app.app_context():
        before = User.query.count()
    r = client.get("/doctors", query_string={"q": q})
    assert r.status_code == 200 and "pbkdf2" not in r.get_data(as_text=True)
    r = client.post("/login", data={"email": f"s@example.ru{q}", "password": q})
    assert "Неверный" in r.get_data(as_text=True) or "email" in r.get_data(as_text=True).lower()
    with app.app_context():
        assert User.query.count() == before                  # таблица users цела


def test_csrf_token_required(tmp_path):
    from app import create_app
    uri = "sqlite:///" + str(tmp_path / "csrf.db").replace("\\", "/")
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": True, "SQLALCHEMY_DATABASE_URI": uri})
    c = app.test_client()
    r = c.post("/login", data={"email": "owner@opticare.ru", "password": "Owner#2026pass"})
    assert r.status_code == 400 and "CSRF" in r.get_data(as_text=True)
    page = c.get("/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page).group(1)
    r = c.post("/login", data={"email": "owner@opticare.ru", "password": "Owner#2026pass", "csrf_token": token})
    assert r.status_code == 302
    with app.app_context():
        assert "CSRF_BLOCKED" in [a.action for a in AuditLog.query]


def test_security_headers(client):
    h = client.get("/").headers
    assert "default-src 'self'" in h["Content-Security-Policy"] and h["X-Frame-Options"] == "DENY"
    assert h["X-Content-Type-Options"] == "nosniff"


# ═══════════════════════════ ЭЦП и журнал аудита
def test_signature_detects_tampering(app):
    uid = make_user(app, "p5@example.ru"); pid = make_patient(app, uid)
    doc = make_user(app, "d5@example.ru", role="worker")
    eid = add_exam(app, pid, doc)
    with app.app_context():
        assert db.session.get(ExaminationRecord, eid).verify_signature()
        db.session.execute(text("UPDATE examination_records SET visus_od=1.0 WHERE id=:i"), {"i": eid})   # правка «в обход»
        db.session.commit(); db.session.expire_all()
        assert not db.session.get(ExaminationRecord, eid).verify_signature()


def test_signature_covers_diagnosis(app):
    uid = make_user(app, "p6@example.ru"); pid = make_patient(app, uid)
    doc = make_user(app, "d6@example.ru", role="worker")
    eid = add_exam(app, pid, doc)
    with app.app_context():
        e = db.session.get(ExaminationRecord, eid)
        e.diagnosis = "Z01.0 Профилактический осмотр"      # другой валидный шифротекст
        db.session.commit()
        assert not db.session.get(ExaminationRecord, eid).verify_signature()


def test_admin_signature_check_flags_forgery(app):
    uid = make_user(app, "p7@example.ru"); pid = make_patient(app, uid)
    doc = make_user(app, "d7@example.ru", role="worker"); make_user(app, "adm7@example.ru", role="admin")
    eid = add_exam(app, pid, doc)
    with app.app_context():
        db.session.execute(text("UPDATE examination_records SET iop_od=40 WHERE id=:i"), {"i": eid}); db.session.commit()
    c = app.test_client(); login(c, "adm7@example.ru")
    html = c.post("/admin/verify-signatures", follow_redirects=True).get_data(as_text=True)
    assert "нарушенной ЭЦП" in html or "нарушена" in html.lower() or "нарушенной" in html
    assert "SIGNATURE_INVALID" in audit_actions(app)


def test_audit_chain_ok_then_modified_then_deleted(app):
    with app.app_context():
        for i in range(6):
            AuditLog.log_event(None, "TEST", f"запись {i}", "127.0.0.1")
        assert AuditLog.verify_chain() == []
        db.session.execute(text("UPDATE audit_logs SET details='подделка' WHERE id=3")); db.session.commit()
        assert AuditLog.verify_chain() == [3]
        db.session.execute(text("UPDATE audit_logs SET details='запись 2' WHERE id=3"))
        db.session.execute(text("DELETE FROM audit_logs WHERE id=4")); db.session.commit()
        assert AuditLog.verify_chain() == [5]               # после удаления рвётся связь prev_hash


def test_audit_chain_cannot_be_recomputed_without_key(app):
    """Злоумышленник с доступом к БД, но без ключа, не может пересчитать запись."""
    with app.app_context():
        AuditLog.log_event(None, "A", "1"); AuditLog.log_event(None, "B", "2")
        e = db.session.get(AuditLog, 1)
        e.details = "подделано"
        e.curr_hash = sha256_hex("|".join([e.prev_hash, "", e.action, e.details, e.ip_address or "", e.created_at.isoformat()]))
        db.session.commit()
        assert 1 in AuditLog.verify_chain()


# ═══════════════════════════ очередь, гонки, флуд
def test_ticket_state_machine(app):
    uid = make_user(app, "p8@example.ru"); pid = make_patient(app, uid)
    doc = make_user(app, "d8@example.ru", role="worker")
    with app.app_context():
        t = QueueTicket(code="К-0001", category="К", ticket_date=date.today(), doctor_id=doc, patient_id=pid)
        db.session.add(t); db.session.commit(); tid = t.id
    c = app.test_client(); login(c, "d8@example.ru")
    c.post(f"/doctor/tickets/{tid}/status", data={"new_status": "done"})          # нельзя перескочить
    with app.app_context():
        assert db.session.get(QueueTicket, tid).status == "waiting"
    for st in ("called", "in_progress", "done"):
        c.post(f"/doctor/tickets/{tid}/status", data={"new_status": st})
    with app.app_context():
        assert db.session.get(QueueTicket, tid).status == "done"


def test_public_board_has_no_personal_data(app):
    uid = make_user(app, "p9@example.ru"); pid = make_patient(app, uid, "Секретнов Секрет Секретович")
    doc = make_user(app, "d9@example.ru", role="worker")
    with app.app_context():
        db.session.add(QueueTicket(code="К-0001", category="К", ticket_date=date.today(), doctor_id=doc, patient_id=pid))
        db.session.commit()
    html = app.test_client().get("/queue").get_data(as_text=True)
    assert "К-0001" in html and "Секретнов" not in html and "Пациентов" not in html


def test_concurrent_tickets_have_unique_sequential_codes(app):
    doc = make_user(app, "dc@example.ru", role="worker")
    users = [make_user(app, f"u{i}@example.ru") for i in range(12)]
    for i, u in enumerate(users):
        make_patient(app, u, f"Параллельный Пациент {i}")
    barrier, errors = threading.Barrier(12), []

    def worker(i):
        try:
            c = app.test_client(); login(c, f"u{i}@example.ru")
            with app.app_context():
                pid = PatientProfile.query.filter_by(owner_id=users[i]).one().id
            barrier.wait(timeout=20)
            c.post("/queue/take", data={"patient_id": pid, "doctor_id": doc, "category": "К"})
        except Exception as exc:       # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    [t.start() for t in threads]; [t.join(60) for t in threads]
    assert not errors
    with app.app_context():
        codes = sorted(t.code for t in QueueTicket.query)
    assert codes == [f"К-{n:04d}" for n in range(1, 13)]


def test_rate_limit_blocks_flood(tmp_path):
    from app import create_app
    uri = "sqlite:///" + str(tmp_path / "rl.db").replace("\\", "/")
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "SQLALCHEMY_DATABASE_URI": uri, "RATE_LIMIT_SECONDS": 5})
    u = make_user(app, "rl@example.ru"); doc = make_user(app, "rld@example.ru", role="worker")
    p1, p2 = make_patient(app, u), make_patient(app, u, "Второй Пациент Иванович")
    c = app.test_client(); login(c, "rl@example.ru")
    c.post("/queue/take", data={"patient_id": p1, "doctor_id": doc, "category": "К"})
    r = c.post("/queue/take", data={"patient_id": p2, "doctor_id": doc, "category": "К"}, follow_redirects=True)
    assert "Слишком частые" in r.get_data(as_text=True)
    with app.app_context():
        assert QueueTicket.query.count() == 1 and "RATE_LIMIT" in [a.action for a in AuditLog.query]


# ═══════════════════════════ заявки, роли, генератор данных
def test_surgery_workflow_and_privileges(app):
    uid = make_user(app, "sp@example.ru"); pid = make_patient(app, uid)
    make_user(app, "sd1@example.ru", role="worker")
    c = app.test_client(); login(c, "sp@example.ru")
    c.post("/surgeries", data={"patient_id": pid, "procedure": "Витрэктомия", "urgency": "urgent",
                               "desired_date": (date.today() + timedelta(days=3)).isoformat(),
                               "indication": "Гемофтальм после травмы", "contact_phone": "+7 900 555-44-33", "comment": "<b>срочно</b>"})
    with app.app_context():
        req = SurgeryRequest.query.one(); rid = req.id
        assert req.comment == "срочно"                                # HTML очищен
        raw = db.session.execute(text("SELECT indication FROM surgery_requests")).scalar()
        assert raw.startswith("gAAAA")
    assert c.post(f"/surgeries/{rid}/status", data={"new_status": "confirmed"}).status_code == 403   # пациент не подтверждает
    c.post(f"/surgeries/{rid}/status", data={"new_status": "cancelled"})
    with app.app_context():
        assert db.session.get(SurgeryRequest, rid).status == "cancelled"


def test_admin_cannot_delete_owner_or_change_owner_password(app):
    owner = make_user(app, "own@example.ru", role="owner"); make_user(app, "adm9@example.ru", role="admin")
    c = app.test_client(); login(c, "adm9@example.ru")
    assert c.post(f"/admin/users/{owner}/delete").status_code == 403
    assert c.post(f"/admin/users/{owner}/password", data={"new_password": "Hacked123"}).status_code == 403
    with app.app_context():
        assert db.session.get(User, owner) is not None


def test_seed_generator_creates_more_than_5000_records(app):
    from seed_db import seed
    with app.app_context():
        counts = seed(11)
        total = sum(v for k, v in counts.items() if not k.startswith("_"))
        assert total > 5000
        assert all(e.verify_signature() for e in ExaminationRecord.query.limit(300))
        assert AuditLog.verify_chain() == []
