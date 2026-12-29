"""Общие фикстуры: каждый тест получает чистую БД SQLite во временной папке."""
import os
import sys
import tempfile

_TMP = tempfile.mkdtemp(prefix="opticare_tests_")
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(_TMP, "import.db").replace("\\", "/")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402

from app import create_app  # noqa: E402
from extensions import db  # noqa: E402
from models import DoctorProfile, PatientProfile, User  # noqa: E402


@pytest.fixture()
def app(tmp_path):
    uri = "sqlite:///" + str(tmp_path / "test.db").replace("\\", "/")
    application = create_app(
        {"TESTING": True, "WTF_CSRF_ENABLED": False, "SQLALCHEMY_DATABASE_URI": uri, "RATE_LIMIT_SECONDS": 0}
    )
    yield application
    with application.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture()
def client(app):
    return app.test_client()


def make_user(app, email, role="client", name="Тестов Тест Тестович", password="Passw0rd!x"):
    with app.app_context():
        u = User(email=email, role=role, full_name=name, phone="+7 900 111-22-33")
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        if role == "worker":
            db.session.add(DoctorProfile(user_id=u.id, specialty="Офтальмолог", cabinet="Каб. 1", experience_years=5))
            db.session.commit()
        return u.id


def make_patient(app, owner_id, name="Пациентов Пётр Петрович"):
    with app.app_context():
        p = PatientProfile(owner_id=owner_id, full_name=name, birth_date="1980-05-17",
                           oms_policy="1234567890123456", address="г. Курск, ул. Ленина, 1",
                           eye_history="Миопия с детства")
        db.session.add(p)
        db.session.commit()
        return p.id


def login(client, email, password="Passw0rd!x"):
    return client.post("/login", data={"email": email, "password": password}, follow_redirects=True)
