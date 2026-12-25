"""Маршруты веб-приложения «Офтальмологический центр» (OptiCare Center)."""
import secrets
import threading
from datetime import date, timedelta
from urllib.parse import urlparse

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from encryption import mask_full_name, sha256_hex
from extensions import db
from forms import (
    ActionForm,
    AdminPasswordForm,
    DoctorSearchForm,
    ExaminationForm,
    LoginForm,
    PasswordChangeForm,
    PatientForm,
    ProfileForm,
    QueueTicketForm,
    RegisterForm,
    ReviewForm,
    SurgeryRequestForm,
)
from models import (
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
from security import (
    check_rate_limit,
    clean_text,
    client_ip,
    client_ua,
    flash_form_errors,
    permission_required,
    role_has,
    verify_patient_access,
)

bp = Blueprint("main", __name__)
_DUMMY = []


def _dummy_hash() -> str:
    """Фиктивный хеш: вход с несуществующим email занимает столько же времени."""
    if not _DUMMY:
        _DUMMY.append(generate_password_hash("dummy-password", method="pbkdf2:sha256"))
    return _DUMMY[0]


_ticket_lock = threading.Lock()  # дополнительная защита номера талона (Race Condition)


# ───────────────────────────────────────────────────────── вспомогательное
def _safe_next(target: str | None) -> str | None:
    """Разрешает только относительные внутренние адреса (защита от Open Redirect)."""
    if not target:
        return None
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/") or target.startswith("//"):
        return None
    return target


def _doctor_choices():
    rows = (
        db.session.query(User, DoctorProfile)
        .join(DoctorProfile, DoctorProfile.user_id == User.id)
        .filter(User.role == "worker", User.is_blocked.is_(False))
        .order_by(DoctorProfile.specialty, User.id)
        .all()
    )
    return [(u.id, f"{u.full_name} — {p.specialty}, {p.cabinet}") for u, p in rows]


def _patient_choices():
    if current_user.role == "client":
        patients = current_user.patients.order_by(PatientProfile.id).all()
    else:
        patients = PatientProfile.query.order_by(PatientProfile.id.desc()).limit(100).all()
    return [(p.id, f"№{p.id} — {p.full_name}") for p in patients]


def _start_session(user: User) -> None:
    """Создаёт серверный токен сессии и связывает его с cookie."""
    token = secrets.token_urlsafe(32)
    ttl = (
        timedelta(hours=8)
        if user.role == "owner"
        else timedelta(seconds=current_app.config["SESSION_TOKEN_TTL_SECONDS"])
    )
    now = utcnow()
    db.session.add(
        UserSession(
            user_id=user.id,
            token_hash=sha256_hex(token),
            created_at=now,
            expires_at=now + ttl,
            is_active=True,
            ip_address=client_ip(),
            user_agent=client_ua(),
        )
    )
    db.session.commit()
    session["sid"] = token


# ──────────────────────────────────────────────────────── главная и очередь
@bp.route("/")
def index():
    today = date.today()
    stats = {
        "doctors": DoctorProfile.query.count(),
        "waiting": QueueTicket.query.filter_by(ticket_date=today, status="waiting").count(),
        "surgeons": DoctorProfile.query.filter_by(performs_surgery=True).count(),
    }
    return render_template("index.html", stats=stats)


@bp.route("/queue")
@permission_required("view_queue_board")
def queue_board():
    """Публичное табло: только код талона, кабинет и статус (без ПДн)."""
    today = date.today()
    tickets = (
        QueueTicket.query.filter(
            QueueTicket.ticket_date == today,
            QueueTicket.status.in_(("waiting", "called", "in_progress")),
        )
        .order_by(QueueTicket.id)
        .limit(30)
        .all()
    )
    cabinets = {
        p.user_id: p.cabinet
        for p in DoctorProfile.query.filter(
            DoctorProfile.user_id.in_({t.doctor_id for t in tickets} or {0})
        )
    }
    form = None
    my_tickets = []
    if current_user.is_authenticated and role_has(current_user.role, "take_ticket"):
        form = QueueTicketForm()
        form.patient_id.choices = _patient_choices()
        form.doctor_id.choices = _doctor_choices()
        my_tickets = (
            QueueTicket.query.join(PatientProfile)
            .filter(PatientProfile.owner_id == current_user.id, QueueTicket.ticket_date == today)
            .order_by(QueueTicket.id.desc())
            .all()
        )
    return render_template(
        "queue.html", tickets=tickets, cabinets=cabinets, form=form, my_tickets=my_tickets,
        action_form=ActionForm(),
    )


@bp.route("/queue/take", methods=["POST"])
@login_required
@permission_required("take_ticket")
def take_ticket():
    form = QueueTicketForm()
    form.patient_id.choices = _patient_choices()
    form.doctor_id.choices = _doctor_choices()
    if not form.validate_on_submit():
        flash_form_errors(form)
        return redirect(url_for("main.queue_board"))
    if not check_rate_limit("take_ticket"):
        flash("Слишком частые запросы. Подождите несколько секунд.", "warning")
        AuditLog.log_event(current_user.id, "RATE_LIMIT", "Флуд талонами", client_ip())
        return redirect(url_for("main.queue_board"))

    patient = db.session.get(PatientProfile, form.patient_id.data) or abort(404)
    verify_patient_access(patient)  # IDOR: только собственная карта
    doctor = db.session.get(User, form.doctor_id.data)
    if not doctor or doctor.role != "worker":
        abort(404)

    today = date.today()
    active = QueueTicket.query.filter(
        QueueTicket.patient_id == patient.id,
        QueueTicket.ticket_date == today,
        QueueTicket.status.in_(("waiting", "called", "in_progress")),
    ).first()
    if active:
        flash(f"У пациента уже есть действующий талон {active.code}.", "warning")
        return redirect(url_for("main.queue_board"))

    category = form.category.data
    for _attempt in range(3):
        with _ticket_lock:
            last = (
                QueueTicket.query.filter_by(ticket_date=today, category=category)
                .with_for_update()  # пессимистическая блокировка в PostgreSQL
                .order_by(QueueTicket.id.desc())
                .first()
            )
            number = int(last.code.split("-")[1]) + 1 if last else 1
            ticket = QueueTicket(
                code=f"{category}-{number:04d}",
                category=category,
                ticket_date=today,
                doctor_id=doctor.id,
                patient_id=patient.id,
                status="waiting",
            )
            db.session.add(ticket)
            try:
                db.session.commit()
                break
            except IntegrityError:  # UNIQUE(ticket_date, code) — гонка проиграна, повтор
                db.session.rollback()
    else:
        flash("Не удалось оформить талон. Повторите попытку.", "danger")
        return redirect(url_for("main.queue_board"))

    AuditLog.log_event(current_user.id, "TICKET_TAKEN", f"Талон {ticket.code}", client_ip())
    flash(f"Ваш талон: {ticket.code}", "success")
    return redirect(url_for("main.queue_board"))


@bp.route("/queue/<int:ticket_id>/cancel", methods=["POST"])
@login_required
@permission_required("cancel_ticket")
def cancel_ticket(ticket_id):
    form = ActionForm()
    if not form.validate_on_submit():
        abort(400)
    ticket = db.session.get(QueueTicket, ticket_id) or abort(404)
    allowed = (
        current_user.role in ("admin", "owner")
        or (current_user.role == "client" and ticket.patient.owner_id == current_user.id)
        or (current_user.role == "worker" and ticket.doctor_id == current_user.id)
    )
    if not allowed:
        AuditLog.log_event(
            current_user.id, "IDOR_ATTEMPT", f"Отмена чужого талона #{ticket.id}", client_ip()
        )
        abort(403)
    if "cancelled" not in QueueTicket.TRANSITIONS[ticket.status]:
        flash("Этот талон уже нельзя отменить.", "warning")
    else:
        ticket.status = "cancelled"
        db.session.commit()
        AuditLog.log_event(current_user.id, "TICKET_CANCELLED", f"Талон {ticket.code}", client_ip())
        flash(f"Талон {ticket.code} отменён.", "info")
    return redirect(request.referrer and _safe_next(urlparse(request.referrer).path) or url_for("main.queue_board"))


# ───────────────────────────────────────────────────────────── врачи
@bp.route("/doctors")
@permission_required("view_catalog")
def doctors():
    form = DoctorSearchForm(request.args)
    query = (
        db.session.query(User, DoctorProfile)
        .join(DoctorProfile, DoctorProfile.user_id == User.id)
        .filter(User.role == "worker", User.is_blocked.is_(False))
    )
    if form.surgeons_only.data:
        query = query.filter(DoctorProfile.performs_surgery.is_(True))
    rows = query.order_by(DoctorProfile.specialty, User.id).all()
    term = (form.q.data or "").strip()
    if term and form.validate():
        # специальность ищем ORM-параметром, ФИО (зашифровано) — после расшифровки
        like = f"%{term}%"
        by_spec = {
            r[0].id
            for r in query.filter(DoctorProfile.specialty.ilike(like)).all()
        }
        rows = [
            r for r in rows if r[0].id in by_spec or term.lower() in r[0].full_name.lower()
        ]
    ratings = dict(
        db.session.query(DoctorReview.doctor_id, func.avg(DoctorReview.rating))
        .filter(DoctorReview.is_visible.is_(True))
        .group_by(DoctorReview.doctor_id)
        .all()
    )
    return render_template("doctors.html", rows=rows, form=form, ratings=ratings, term=term)


@bp.route("/doctors/<int:doctor_id>", methods=["GET", "POST"])
@permission_required("view_catalog")
def doctor_reviews(doctor_id):
    doctor = db.session.get(User, doctor_id)
    if not doctor or doctor.role != "worker":
        abort(404)
    form = ReviewForm()
    if request.method == "POST":
        if not current_user.is_authenticated or not role_has(current_user.role, "write_review"):
            abort(403)
        if form.validate_on_submit():
            if not check_rate_limit("review", 10):
                flash("Слишком частая отправка отзывов.", "warning")
            else:
                text = clean_text(form.text.data, 600)
                if len(text) < 5:
                    flash("После очистки от HTML-разметки текст отзыва пуст или слишком короткий.", "danger")
                else:
                    db.session.add(
                        DoctorReview(
                            doctor_id=doctor.id,
                            author_id=current_user.id,
                            rating=form.rating.data,
                            text=text,
                        )
                    )
                    db.session.commit()
                    AuditLog.log_event(
                        current_user.id, "REVIEW_CREATED", f"Отзыв о враче #{doctor.id}", client_ip()
                    )
                    flash("Спасибо! Отзыв опубликован.", "success")
                    return redirect(url_for("main.doctor_reviews", doctor_id=doctor.id))
        else:
            flash_form_errors(form)
    reviews = (
        DoctorReview.query.filter_by(doctor_id=doctor.id, is_visible=True)
        .order_by(DoctorReview.id.desc())
        .limit(30)
        .all()
    )
    return render_template("doctor_reviews.html", doctor=doctor, reviews=reviews, form=form)


# ─────────────────────────────────────────────────────── аутентификация
@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        if User.query.filter_by(email=email).first():
            flash("Пользователь с таким email уже зарегистрирован.", "danger")
        else:
            user = User(
                email=email,
                role="client",  # роль задаёт сервер, а не форма (Mass Assignment)
                full_name=clean_text(form.full_name.data, 120),
                phone=clean_text(form.phone.data, 20),
            )
            user.set_password(form.password.data)
            db.session.add(user)
            db.session.commit()
            AuditLog.log_event(user.id, "USER_REGISTERED", f"Регистрация {email}", client_ip())
            flash("Регистрация выполнена. Войдите в систему.", "success")
            return redirect(url_for("main.login"))
    elif request.method == "POST":
        flash_form_errors(form)
    return render_template("register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    form = LoginForm()
    if form.validate_on_submit():
        cfg = current_app.config
        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).first()  # параметризованный ORM-запрос
        now = utcnow()
        if user and user.is_locked(now):
            AuditLog.log_event(user.id, "LOGIN_LOCKED", f"Вход в заблокированную запись {email}", client_ip())
            flash("Учётная запись временно заблокирована из-за неудачных попыток входа.", "danger")
        elif user and not user.is_blocked and user.check_password(form.password.data):
            user.failed_logins = 0
            user.locked_until = None
            db.session.commit()
            session.clear()  # защита от фиксации сессии
            login_user(user)
            _start_session(user)
            AuditLog.log_event(user.id, "LOGIN_OK", f"Вход {email}", client_ip())
            return redirect(_safe_next(request.args.get("next")) or url_for("main.index"))
        else:
            if user:
                user.failed_logins += 1
                if user.failed_logins >= cfg["MAX_FAILED_LOGINS"]:
                    user.locked_until = now + timedelta(seconds=cfg["LOCKOUT_SECONDS"])
                    user.failed_logins = 0
                db.session.commit()
            else:
                check_password_hash(_dummy_hash(), form.password.data)  # выравнивание времени ответа
            AuditLog.log_event(user.id if user else None, "LOGIN_FAILED", f"Неверный вход {email[:60]}", client_ip())
            flash("Неверный email или пароль.", "danger")
    elif request.method == "POST":
        flash_form_errors(form)
    return render_template("login.html", form=form)


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    token = session.get("sid")
    if token:
        sess = UserSession.query.filter_by(token_hash=sha256_hex(token)).first()
        if sess:
            sess.is_active = False
            db.session.commit()
    AuditLog.log_event(current_user.id, "LOGOUT", "Выход из системы", client_ip())
    logout_user()
    session.clear()
    flash("Вы вышли из системы.", "info")
    return redirect(url_for("main.index"))


@bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    pform = ProfileForm(obj=current_user) if request.method == "GET" else ProfileForm()
    wform = PasswordChangeForm()
    if request.method == "POST":
        if "old_password" in request.form:
            if wform.validate_on_submit():
                if current_user.check_password(wform.old_password.data):
                    current_user.set_password(wform.new_password.data)
                    db.session.commit()
                    AuditLog.log_event(current_user.id, "PASSWORD_CHANGED", "Смена пароля", client_ip())
                    flash("Пароль изменён.", "success")
                else:
                    flash("Текущий пароль указан неверно.", "danger")
            else:
                flash_form_errors(wform)
        else:
            if pform.validate_on_submit():
                current_user.full_name = clean_text(pform.full_name.data, 120)
                current_user.phone = clean_text(pform.phone.data, 20)
                current_user.passport_data = clean_text(pform.passport_data.data, 40)
                db.session.commit()
                AuditLog.log_event(current_user.id, "PROFILE_UPDATED", "Профиль обновлён", client_ip())
                flash("Профиль сохранён.", "success")
            else:
                flash_form_errors(pform)
        return redirect(url_for("main.profile"))
    return render_template("profile.html", pform=pform, wform=wform)


# ─────────────────────────────────────────────────── карты пациентов
@bp.route("/patients", methods=["GET", "POST"])
@login_required
def patients():
    form = PatientForm()
    is_client = current_user.role == "client"
    if request.method == "POST":
        if not role_has(current_user.role, "manage_own_patients"):
            abort(403)
        if form.validate_on_submit():
            if not check_rate_limit("patient_create"):
                flash("Слишком частые запросы.", "warning")
            else:
                p = PatientProfile(
                    owner_id=current_user.id,
                    full_name=clean_text(form.full_name.data, 120),
                    birth_date=form.birth_date.data,
                    oms_policy=clean_text(form.oms_policy.data, 20),
                    address=clean_text(form.address.data, 200),
                    eye_history=clean_text(form.eye_history.data, 600),
                )
                db.session.add(p)
                db.session.commit()
                AuditLog.log_event(current_user.id, "PATIENT_CREATED", f"Карта пациента #{p.id}", client_ip())
                flash("Карта пациента создана (данные хранятся в зашифрованном виде).", "success")
                return redirect(url_for("main.patient_detail", patient_id=p.id))
        else:
            flash_form_errors(form)
    if is_client:
        rows = current_user.patients.order_by(PatientProfile.id.desc()).all()
        term = ""
    elif role_has(current_user.role, "view_any_patient"):
        term = (request.args.get("q") or "").strip().lower()
        rows = PatientProfile.query.order_by(PatientProfile.id.desc()).limit(400).all()
        if term:  # поле зашифровано: фильтрация выполняется после расшифровки
            rows = [r for r in rows if term in r.full_name.lower() or term == str(r.id)]
        rows = rows[:40]
    else:
        AuditLog.log_event(current_user.id, "ACCESS_DENIED", "Список пациентов", client_ip())
        abort(403)
    return render_template("patients.html", rows=rows, form=form, term=term, is_client=is_client)


@bp.route("/patients/<int:patient_id>")
@login_required
def patient_detail(patient_id):
    patient = db.session.get(PatientProfile, patient_id) or abort(404)
    verify_patient_access(patient)
    exams = patient.exams.order_by(ExaminationRecord.exam_date.desc(), ExaminationRecord.id.desc()).limit(20).all()
    surgeries = (
        SurgeryRequest.query.filter_by(patient_id=patient.id).order_by(SurgeryRequest.id.desc()).limit(10).all()
    )
    exam_form = None
    if role_has(current_user.role, "create_exam"):
        exam_form = ExaminationForm(exam_date=date.today())
    return render_template(
        "patient_detail.html", patient=patient, exams=exams, surgeries=surgeries, exam_form=exam_form
    )


@bp.route("/patients/<int:patient_id>/exams", methods=["POST"])
@login_required
@permission_required("create_exam")
def create_exam(patient_id):
    patient = db.session.get(PatientProfile, patient_id) or abort(404)
    verify_patient_access(patient)
    form = ExaminationForm()
    if not form.validate_on_submit():
        flash_form_errors(form)
        return redirect(url_for("main.patient_detail", patient_id=patient.id))
    if not check_rate_limit("exam"):
        flash("Слишком частые запросы.", "warning")
        return redirect(url_for("main.patient_detail", patient_id=patient.id))
    exam = ExaminationRecord(
        patient_id=patient.id,
        doctor_id=current_user.id,
        exam_date=form.exam_date.data,
        visus_od=float(form.visus_od.data),
        visus_os=float(form.visus_os.data),
        iop_od=form.iop_od.data,
        iop_os=form.iop_os.data,
        complaints=clean_text(form.complaints.data, 500),
        diagnosis=clean_text(form.diagnosis.data, 200),
        conclusion=clean_text(form.conclusion.data, 800),
        treatment_plan=clean_text(form.treatment_plan.data, 800),
        signature="",
    )
    exam.sign_record()
    db.session.add(exam)
    db.session.commit()
    AuditLog.log_event(current_user.id, "EXAM_SIGNED", f"Протокол #{exam.id}, пациент #{patient.id}", client_ip())
    flash("Протокол осмотра подписан (HMAC-SHA256) и сохранён.", "success")
    return redirect(url_for("main.patient_detail", patient_id=patient.id))


# ─────────────────────────────────────────────────────── кабинет врача
@bp.route("/doctor/workspace")
@login_required
def doctor_workspace():
    if current_user.role not in ("worker", "owner"):
        AuditLog.log_event(current_user.id, "ACCESS_DENIED", "Кабинет врача", client_ip())
        abort(403)
    query = QueueTicket.query.filter(QueueTicket.ticket_date == date.today())
    if current_user.role == "worker":
        query = query.filter(QueueTicket.doctor_id == current_user.id)
    tickets = query.order_by(QueueTicket.id).limit(60).all()
    return render_template(
        "doctor_workspace.html", tickets=tickets, action_form=ActionForm(), transitions=QueueTicket.TRANSITIONS
    )


@bp.route("/doctor/tickets/<int:ticket_id>/status", methods=["POST"])
@login_required
def ticket_status(ticket_id):
    if current_user.role not in ("worker", "owner"):
        abort(403)
    form = ActionForm()
    if not form.validate_on_submit():
        abort(400)
    ticket = db.session.get(QueueTicket, ticket_id) or abort(404)
    if current_user.role == "worker" and ticket.doctor_id != current_user.id:
        AuditLog.log_event(current_user.id, "IDOR_ATTEMPT", f"Чужой талон #{ticket.id}", client_ip())
        abort(403)
    new_status = form.new_status.data
    if new_status not in QueueTicket.TRANSITIONS[ticket.status]:
        flash("Недопустимый переход статуса талона.", "danger")
    else:
        ticket.status = new_status
        db.session.commit()
        AuditLog.log_event(current_user.id, "TICKET_STATUS", f"{ticket.code} → {new_status}", client_ip())
        flash(f"Талон {ticket.code}: {ticket.status_label}.", "success")
    return redirect(url_for("main.doctor_workspace"))


# ───────────────────────────────────────────────── заявки на операции
@bp.route("/surgeries", methods=["GET", "POST"])
@login_required
def surgeries():
    if not role_has(current_user.role, "create_surgery_request") and current_user.role != "admin":
        abort(403)
    form = SurgeryRequestForm()
    form.patient_id.choices = _patient_choices()
    if request.method == "GET" and request.args.get("patient", type=int):
        form.patient_id.data = request.args.get("patient", type=int)
    if request.method == "POST" and current_user.role != "admin":
        if form.validate_on_submit():
            patient = db.session.get(PatientProfile, form.patient_id.data) or abort(404)
            verify_patient_access(patient)
            if not check_rate_limit("surgery"):
                flash("Слишком частые запросы.", "warning")
            else:
                req = SurgeryRequest(
                    patient_id=patient.id,
                    requested_by=current_user.id,
                    procedure=form.procedure.data,
                    urgency=form.urgency.data,
                    desired_date=form.desired_date.data,
                    indication=clean_text(form.indication.data, 500),
                    contact_phone=clean_text(form.contact_phone.data, 20),
                    comment=clean_text(form.comment.data, 500),
                )
                db.session.add(req)
                db.session.commit()
                AuditLog.log_event(current_user.id, "SURGERY_REQUESTED", f"Заявка #{req.id}", client_ip())
                flash("Заявка отправлена в хирургическое отделение.", "success")
                return redirect(url_for("main.surgeries"))
        else:
            flash_form_errors(form)
    query = SurgeryRequest.query
    if current_user.role == "client":
        query = query.join(PatientProfile).filter(PatientProfile.owner_id == current_user.id)
    rows = query.order_by(SurgeryRequest.id.desc()).limit(50).all()
    can_view_medical = current_user.role != "admin"
    return render_template(
        "surgeries.html",
        rows=rows,
        form=form,
        can_view_medical=can_view_medical,
        action_form=ActionForm(),
        transitions=SurgeryRequest.TRANSITIONS,
    )


@bp.route("/surgeries/<int:req_id>/status", methods=["POST"])
@login_required
def surgery_status(req_id):
    form = ActionForm()
    if not form.validate_on_submit():
        abort(400)
    req = db.session.get(SurgeryRequest, req_id) or abort(404)
    new_status = form.new_status.data
    role = current_user.role
    if role == "client":
        allowed = req.patient.owner_id == current_user.id and new_status == "cancelled" and req.status == "new"
    elif role == "admin":
        allowed = new_status in ("confirmed", "scheduled", "cancelled")
    else:
        allowed = role in ("worker", "owner")
    if not allowed:
        AuditLog.log_event(current_user.id, "IDOR_ATTEMPT", f"Изменение заявки #{req.id} → {new_status}", client_ip())
        abort(403)
    if new_status not in SurgeryRequest.TRANSITIONS[req.status]:
        flash("Недопустимый переход статуса заявки.", "danger")
    else:
        req.status = new_status
        db.session.commit()
        AuditLog.log_event(current_user.id, "SURGERY_STATUS", f"Заявка #{req.id} → {new_status}", client_ip())
        flash(f"Заявка №{req.id}: {req.status_label}.", "success")
    return redirect(url_for("main.surgeries"))


# ─────────────────────────────────────────────────────── администратор
@bp.route("/admin")
@login_required
@permission_required("view_admin_panel")
def admin_panel():
    users = User.query.order_by(User.id).all()
    order = {"owner": 0, "admin": 1, "worker": 2, "client": 3}
    users.sort(key=lambda u: (order.get(u.role, 9), u.id))
    now = utcnow()
    active_sessions = (
        UserSession.query.filter(UserSession.is_active.is_(True), UserSession.expires_at > now)
        .order_by(UserSession.id.desc())
        .limit(15)
        .all()
    )
    stats = {
        "users": len(users),
        "patients": PatientProfile.query.count(),
        "exams": ExaminationRecord.query.count(),
        "audit": AuditLog.query.count(),
        "idor": AuditLog.query.filter_by(action="IDOR_ATTEMPT").count(),
    }
    return render_template(
        "admin.html",
        users=users[:40],
        sessions=active_sessions,
        audit=AuditLog.query.order_by(AuditLog.id.desc()).limit(12).all(),
        reviews=DoctorReview.query.order_by(DoctorReview.id.desc()).limit(8).all(),
        stats=stats,
        action_form=ActionForm(),
        pwd_form=AdminPasswordForm(),
    )


@bp.route("/admin/verify-signatures", methods=["POST"])
@login_required
@permission_required("verify_signatures")
def verify_signatures():
    if not ActionForm().validate_on_submit():
        abort(400)
    bad = [e.id for e in ExaminationRecord.query.yield_per(500) if not e.verify_signature()]
    total = ExaminationRecord.query.count()
    if bad:
        AuditLog.log_event(current_user.id, "SIGNATURE_INVALID", f"Нарушена ЭЦП: {bad[:10]}", client_ip())
        flash(f"ВНИМАНИЕ! Обнаружено записей с нарушенной ЭЦП: {len(bad)} из {total} (ID: {bad[:5]}).", "danger")
    else:
        AuditLog.log_event(current_user.id, "SIGNATURE_CHECK", f"Проверено {total}, нарушений нет", client_ip())
        flash(f"Проверка ЭЦП завершена: {total} протоколов, нарушений нет.", "success")
    return redirect(url_for("main.admin_panel"))


@bp.route("/admin/verify-audit", methods=["POST"])
@login_required
@permission_required("verify_audit")
def verify_audit():
    if not ActionForm().validate_on_submit():
        abort(400)
    bad = AuditLog.verify_chain()
    total = AuditLog.query.count()
    if bad:
        flash(f"ВНИМАНИЕ! Цепочка журнала аудита нарушена: записей {len(bad)} из {total} (ID: {bad[:5]}).", "danger")
    else:
        flash(f"Цепочка журнала аудита цела: проверено {total} записей.", "success")
    return redirect(url_for("main.admin_panel"))


@bp.route("/admin/sessions/<int:session_id>/revoke", methods=["POST"])
@login_required
@permission_required("revoke_sessions")
def revoke_session(session_id):
    if not ActionForm().validate_on_submit():
        abort(400)
    sess = db.session.get(UserSession, session_id) or abort(404)
    if sess.user.role == "owner" and current_user.role != "owner":
        abort(403)
    sess.is_active = False
    db.session.commit()
    AuditLog.log_event(current_user.id, "SESSION_REVOKED", f"Сессия #{sess.id} пользователя #{sess.user_id}", client_ip())
    flash("Сессия завершена принудительно.", "info")
    return redirect(url_for("main.admin_panel"))


@bp.route("/admin/users/<int:user_id>/password", methods=["POST"])
@login_required
@permission_required("manage_users")
def admin_set_password(user_id):
    form = AdminPasswordForm()
    target = db.session.get(User, user_id) or abort(404)
    if not current_user.can_manage_user(target):
        AuditLog.log_event(current_user.id, "ACCESS_DENIED", f"Смена пароля #{target.id}", client_ip())
        abort(403)
    if form.validate_on_submit():
        target.set_password(form.new_password.data)
        db.session.commit()
        AuditLog.log_event(current_user.id, "PASSWORD_RESET", f"Пароль пользователя #{target.id}", client_ip())
        flash(f"Пароль для {target.email} изменён.", "success")
    else:
        flash_form_errors(form)
    return redirect(url_for("main.admin_panel"))


@bp.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@login_required
@permission_required("delete_users")
def admin_delete_user(user_id):
    if not ActionForm().validate_on_submit():
        abort(400)
    target = db.session.get(User, user_id) or abort(404)
    if not current_user.can_delete_user(target):
        AuditLog.log_event(current_user.id, "ACCESS_DENIED", f"Удаление #{target.id}", client_ip())
        abort(403)
    email = target.email
    db.session.delete(target)
    db.session.commit()
    AuditLog.log_event(current_user.id, "USER_DELETED", f"Удалён {email}", client_ip())
    flash(f"Учётная запись {email} удалена.", "info")
    return redirect(url_for("main.admin_panel"))


@bp.route("/admin/reviews/<int:review_id>/toggle", methods=["POST"])
@login_required
@permission_required("moderate_reviews")
def toggle_review(review_id):
    if not ActionForm().validate_on_submit():
        abort(400)
    review = db.session.get(DoctorReview, review_id) or abort(404)
    review.is_visible = not review.is_visible
    db.session.commit()
    AuditLog.log_event(current_user.id, "REVIEW_MODERATED", f"Отзыв #{review.id}: видимость {review.is_visible}", client_ip())
    return redirect(url_for("main.admin_panel"))
