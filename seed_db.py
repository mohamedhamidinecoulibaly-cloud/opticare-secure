"""Синтетическая генерация тестовых данных за 2026 год (библиотека Faker).

Запуск:  python seed_db.py            — дозаполнить базу
         python seed_db.py --reset    — пересоздать таблицы и заполнить заново
         python seed_db.py --seed 7   — другое начальное значение генератора

Все данные вымышленные. Создаётся более 5000 записей; персональные и медицинские
поля сохраняются в зашифрованном виде через свойства моделей.
"""
import argparse
import random
import time
from collections import defaultdict
from datetime import date, datetime, timedelta

from faker import Faker
from werkzeug.security import generate_password_hash

from app import create_app, init_database
from extensions import db
from models import (
    GENESIS_HASH,
    AuditLog,
    DoctorProfile,
    DoctorReview,
    ExaminationRecord,
    PatientProfile,
    QueueTicket,
    SurgeryRequest,
    User,
    UserSession,
    utcnow,
)
from encryption import sha256_hex

SEED_PASSWORD = "Test#2026pass"
YEAR_START = date(2026, 1, 12)

SPECIALTIES = [
    ("Офтальмолог (приём)", 12, False, "Диагностика и лечение заболеваний переднего отрезка глаза."),
    ("Детский офтальмолог", 9, False, "Контроль зрения у детей, лечение косоглазия и амблиопии."),
    ("Хирург-офтальмолог (катаракта)", 18, True, "Факоэмульсификация катаракты с имплантацией ИОЛ."),
    ("Витреоретинальный хирург", 20, True, "Операции при отслойке сетчатки и диабетической ретинопатии."),
    ("Ретинолог", 14, False, "Лечение заболеваний сетчатки и макулы, интравитреальные инъекции."),
    ("Глаукомный специалист", 16, True, "Диагностика и хирургическое лечение глаукомы."),
    ("Оптометрист", 7, False, "Подбор очков и контактных линз, компьютерная рефрактометрия."),
    ("Специалист по контактной коррекции", 8, False, "Подбор мягких, жёстких и ортокератологических линз."),
    ("Офтальмолог-диагност (ОКТ)", 10, False, "Оптическая когерентная томография, периметрия, тонометрия."),
    ("Лазерный хирург (ЛАСИК)", 13, True, "Лазерная коррекция зрения методами ЛАСИК и ФРК."),
    ("Нейроофтальмолог", 15, False, "Нарушения зрительного нерва и глазодвигательные расстройства."),
    ("Офтальмоонколог", 17, True, "Диагностика и лечение опухолей органа зрения."),
    ("Врач по лечению синдрома сухого глаза", 6, False, "Лечение синдрома сухого глаза и блефаритов."),
    ("Эндокринный офтальмолог", 11, False, "Офтальмопатия Грейвса, диабетические осложнения."),
    ("Врач лазерных процедур", 9, True, "Лазерная коагуляция сетчатки, иридотомия, капсулотомия."),
    ("Окулопластический хирург", 12, True, "Операции на веках и слёзных путях."),
]

DIAGNOSES = [
    ("H52.1 Миопия", "Близорукость, стабильная. Рекомендована оптическая коррекция.", "Очки или контактные линзы; контроль через 12 месяцев."),
    ("H52.0 Гиперметропия", "Дальнозоркость слабой степени.", "Коррекция для работы вблизи; повторный осмотр через 12 месяцев."),
    ("H52.2 Астигматизм", "Роговичный астигматизм, требуется цилиндрическая коррекция.", "Подбор очков с цилиндрическими линзами."),
    ("H25.1 Старческая ядерная катаракта", "Помутнение хрусталика, снижение остроты зрения.", "Консультация хирурга, плановая факоэмульсификация."),
    ("H40.1 Первичная открытоугольная глаукома", "Повышенное ВГД, изменения диска зрительного нерва.", "Гипотензивные капли, периметрия и ОКТ каждые 3 месяца."),
    ("H35.3 Дегенерация макулы", "Возрастные изменения макулярной зоны.", "ОКТ-контроль, при необходимости интравитреальные инъекции."),
    ("H10.1 Острый атопический конъюнктивит", "Аллергическая реакция конъюнктивы.", "Антигистаминные капли, исключить контакт с аллергеном."),
    ("H04.1 Синдром сухого глаза", "Недостаточность слёзной плёнки.", "Увлажняющие капли, гигиена век, режим работы за экраном."),
    ("E11.3 Диабетическая ретинопатия", "Изменения сосудов сетчатки при сахарном диабете.", "Наблюдение эндокринолога, лазерная коагуляция по показаниям."),
    ("H33.0 Отслойка сетчатки с разрывом", "Требуется срочное хирургическое лечение.", "Направление на витрэктомию в течение 24 часов."),
    ("Z01.0 Профилактический осмотр", "Патологии не выявлено.", "Повторный осмотр через 12 месяцев."),
]

COMPLAINTS = [
    "Снижение остроты зрения вдаль", "Быстрая утомляемость глаз при работе за компьютером",
    "Покраснение и зуд глаз", "Мелькание мушек перед глазами", "Головные боли после зрительной нагрузки",
    "Затуманивание зрения, ореолы вокруг источников света", "Жалоб не предъявляет, плановый осмотр",
    "Ощущение песка в глазах", "Двоение при взгляде вдаль",
]
REVIEWS_POS = [
    "Очень внимательный врач, всё подробно объяснил и подобрал очки с первого раза.",
    "Операция прошла хорошо, зрение восстановилось уже на следующий день. Благодарю команду!",
    "Современное оборудование, обследование заняло около часа. Рекомендую.",
    "Приятный персонал, без очередей благодаря электронному табло.",
    "Профессионал своего дела, терпеливо отвечал на все вопросы.",
]
REVIEWS_MID = [
    "Врач хороший, но пришлось подождать приёма дольше назначенного времени.",
    "Обследование полное, хотелось бы больше времени на консультацию.",
    "В целом доволен, однако запись на повторный приём была только через месяц.",
]
INDICATIONS = {
    "Факоэмульсификация катаракты": "Катаракта OD, острота зрения 0.2, нарушена бытовая активность.",
    "Лазерная коррекция зрения (ЛАСИК)": "Миопия средней степени, стабильная в течение 2 лет, противопоказаний нет.",
    "Лазерная коагуляция сетчатки": "Диабетическая ретинопатия, неоваскуляризация, профилактика отслойки.",
    "Интравитреальная инъекция": "Влажная форма макулодистрофии, курс анти-VEGF терапии.",
    "Витрэктомия": "Гемофтальм после пролиферативной ретинопатии.",
    "Хирургическое лечение глаукомы": "Декомпенсация ВГД на максимальной медикаментозной терапии.",
}


def seed(rng_seed: int = 2026) -> dict:
    t0 = time.time()
    rng = random.Random(rng_seed)
    fake = Faker("ru_RU")
    Faker.seed(rng_seed)
    today = date.today()
    span = max((today - YEAR_START).days, 1)
    pwd_hash = generate_password_hash(SEED_PASSWORD, method="pbkdf2:sha256")  # один раз

    def rand_date():
        return YEAR_START + timedelta(days=rng.randint(0, span))

    def full_name():
        return fake.last_name_male() + " " + fake.first_name_male() + " " + fake.middle_name_male() \
            if rng.random() < 0.5 else \
            fake.last_name_female() + " " + fake.first_name_female() + " " + fake.middle_name_female()

    # 1. Врачи (doctor1 уже создан инициализацией)
    doctors = [User.query.filter_by(email="doctor1@opticare.ru").first()]
    for i, (spec, exp, surg, bio) in enumerate(SPECIALTIES[1:], start=2):
        u = User(email=f"doctor{i}@opticare.ru", role="worker", full_name=full_name(), phone=fake.phone_number(),
                 password_hash=pwd_hash)
        db.session.add(u)
        db.session.flush()
        db.session.add(DoctorProfile(user_id=u.id, specialty=spec, cabinet=f"Каб. {100 + i}",
                                     experience_years=exp, performs_surgery=surg, bio=bio))
        doctors.append(u)

    # 2. Пациенты (учётные записи законных пользователей) и их карты
    parents = [User.query.filter_by(email="patient1@opticare.ru").first()]
    for i in range(2, 102):
        u = User(email=f"patient{i}@example.ru", role="client", full_name=full_name(), phone=fake.phone_number(),
                 passport_data=f"{rng.randint(1000, 9999)} {rng.randint(100000, 999999)}", password_hash=pwd_hash)
        parents.append(u)
    db.session.add_all(parents[1:])
    db.session.flush()

    patients = []
    for _ in range(450):
        owner = rng.choice(parents)
        born = date(rng.randint(1940, 2018), rng.randint(1, 12), rng.randint(1, 28))
        patients.append(PatientProfile(
            owner_id=owner.id, full_name=full_name(), birth_date=born,
            oms_policy=str(rng.randint(10**15, 10**16 - 1)), address=fake.address().replace("\n", ", "),
            eye_history=rng.choice(["Ранее зрение корригировалось очками", "Травм глаз и операций не было",
                                    "Катаракта у близких родственников", "Контактные линзы с 2018 года",
                                    "Сахарный диабет 2 типа, наблюдение у эндокринолога", "Без особенностей"])))
    db.session.add_all(patients)
    db.session.flush()

    # 3. Талоны очереди: нумерация по дате и типу без повторов
    counters = defaultdict(int)
    tickets = []
    for _ in range(3000):
        d = rand_date()
        cat = rng.choices(["К", "Д", "Л"], weights=[6, 3, 1])[0]
        counters[(d, cat)] += 1
        status = "done" if d < today else rng.choice(["waiting", "called", "in_progress"])
        if d < today and rng.random() < 0.08:
            status = "cancelled"
        tickets.append(QueueTicket(code=f"{cat}-{counters[(d, cat)]:04d}", category=cat, ticket_date=d,
                                   doctor_id=rng.choice(doctors).id, patient_id=rng.choice(patients).id, status=status))
    for k in range(14):  # живое табло на сегодня
        cat = rng.choice(["К", "К", "Д"])
        counters[(today, cat)] += 1
        tickets.append(QueueTicket(code=f"{cat}-{counters[(today, cat)]:04d}", category=cat, ticket_date=today,
                                   doctor_id=rng.choice(doctors).id, patient_id=rng.choice(patients).id,
                                   status=["waiting", "waiting", "called", "in_progress"][k % 4]))
    db.session.add_all(tickets)

    # 4. Протоколы осмотров с ЭЦП
    exams = []
    for _ in range(1500):
        diag, concl, plan = rng.choice(DIAGNOSES)
        visus_od, visus_os = (round(rng.choice([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0, 1.0, 1.2]), 2) for _ in range(2))
        exam = ExaminationRecord(
            patient_id=rng.choice(patients).id, doctor_id=rng.choice(doctors).id, exam_date=rand_date(),
            visus_od=visus_od, visus_os=visus_os,
            iop_od=rng.randint(11, 34 if diag.startswith("H40") else 22), iop_os=rng.randint(11, 34 if diag.startswith("H40") else 22),
            complaints=rng.choice(COMPLAINTS), diagnosis=diag, conclusion=concl, treatment_plan=plan, signature="")
        exam.sign_record()
        exams.append(exam)
    db.session.add_all(exams)

    # 5. Заявки на операции
    surgeries = []
    for _ in range(400):
        p = rng.choice(patients)
        proc = rng.choice(SurgeryRequest.PROCEDURES)
        surgeries.append(SurgeryRequest(
            patient_id=p.id, requested_by=p.owner_id, procedure=proc, urgency=rng.choices(["planned", "urgent"], [8, 2])[0],
            desired_date=rand_date() + timedelta(days=rng.randint(0, 40)), indication=INDICATIONS[proc],
            contact_phone=fake.phone_number(), comment=rng.choice(["", "Просьба позвонить после 15:00", "Сопровождающий — дочь"]),
            status=rng.choice(["new", "confirmed", "scheduled", "completed", "completed", "cancelled"])))
    db.session.add_all(surgeries)

    # 6. Отзывы
    reviews = []
    for _ in range(300):
        rating = rng.choices([5, 4, 3], [6, 3, 1])[0]
        reviews.append(DoctorReview(doctor_id=rng.choice(doctors).id, author_id=rng.choice(parents).id, rating=rating,
                                    text=rng.choice(REVIEWS_POS if rating >= 4 else REVIEWS_MID)))
    db.session.add_all(reviews)

    # 7. Завершённые сессии
    now = utcnow()
    sessions = []
    for i in range(200):
        u = rng.choice(parents + doctors)
        start = datetime.combine(rand_date(), datetime.min.time()) + timedelta(seconds=rng.randint(28800, 64800))
        sessions.append(UserSession(user_id=u.id, token_hash=sha256_hex(f"seed-{rng_seed}-{i}"), created_at=start,
                                    expires_at=start + timedelta(minutes=5), is_active=False,
                                    ip_address=fake.ipv4_private(), user_agent="Mozilla/5.0 (seed)"))
    db.session.add_all(sessions)
    db.session.commit()

    # 8. Журнал аудита: цепочка ключевых хешей продолжает существующую
    last = AuditLog.query.order_by(AuditLog.id.desc()).first()
    prev = last.curr_hash if last else GENESIS_HASH
    actions = ["LOGIN_OK", "TICKET_TAKEN", "EXAM_SIGNED", "SURGERY_REQUESTED", "REVIEW_CREATED", "LOGOUT", "TICKET_STATUS"]
    base = datetime.combine(YEAR_START, datetime.min.time())
    entries = []
    for i in range(600):
        when = base + timedelta(minutes=i * 770)
        uid = rng.choice(parents + doctors).id
        action = rng.choice(actions)
        details, ip = f"Событие {action} (seed #{i})", fake.ipv4_private()
        cur = AuditLog.compute_hash(prev, uid, action, details, ip, when)
        entries.append(AuditLog(user_id=uid, action=action, details=details, ip_address=ip, created_at=when,
                                prev_hash=prev, curr_hash=cur))
        prev = cur
    db.session.add_all(entries)
    db.session.commit()

    counts = {
        "users": User.query.count(), "doctor_profiles": DoctorProfile.query.count(),
        "patient_profiles": PatientProfile.query.count(), "queue_tickets": QueueTicket.query.count(),
        "examination_records": ExaminationRecord.query.count(), "surgery_requests": SurgeryRequest.query.count(),
        "doctor_reviews": DoctorReview.query.count(), "user_sessions": UserSession.query.count(),
        "audit_logs": AuditLog.query.count(),
    }
    counts["_seconds"] = round(time.time() - t0, 1)
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reset", action="store_true", help="пересоздать таблицы")
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()
    app = create_app()
    with app.app_context():
        if args.reset:
            db.drop_all()
            init_database()
        if User.query.filter(User.email.like("patient2@%")).first():
            print("База уже заполнена. Используйте --reset для повторной генерации.")
            return 1
        counts = seed(args.seed)
        secs = counts.pop("_seconds")
        total = sum(counts.values())
        print("Генерация тестовых данных за 2026 год завершена:")
        for table, n in counts.items():
            print(f"  {table:<22}{n:>6}")
        print(f"  {'ИТОГО':<22}{total:>6}  (за {secs} с)")
        bad_sig = [e.id for e in ExaminationRecord.query.all() if not e.verify_signature()]
        print(f"Проверка ЭЦП протоколов: нарушений {len(bad_sig)}; цепочка аудита: нарушений {len(AuditLog.verify_chain())}")
        print(f"Пароль всех сгенерированных учётных записей: {SEED_PASSWORD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
