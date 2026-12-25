"""Формы WTForms с серверной валидацией и CSRF-токенами (Flask-WTF)."""
from datetime import date

from flask_wtf import FlaskForm
from wtforms import (
    BooleanField,
    DateField,
    DecimalField,
    IntegerField,
    PasswordField,
    SelectField,
    StringField,
    SubmitField,
    TextAreaField,
)
from wtforms.validators import (
    DataRequired,
    Email,
    EqualTo,
    Length,
    NumberRange,
    Optional,
    Regexp,
    ValidationError,
)

from models import QueueTicket, SurgeryRequest

PHONE_RE = r"^\+?[0-9\s\-()]{7,20}$"
PASSWORD_HINT = "Пароль: не менее 8 символов, буквы и цифры."


def _strong_password(form, field):
    value = field.data or ""
    if len(value) < 8 or not any(c.isdigit() for c in value) or not any(c.isalpha() for c in value):
        raise ValidationError(PASSWORD_HINT)


def _not_future(form, field):
    if field.data and field.data > date.today():
        raise ValidationError("Дата не может быть в будущем.")


def _not_past(form, field):
    if field.data and field.data < date.today():
        raise ValidationError("Дата не может быть в прошлом.")


class LoginForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField("Пароль", validators=[DataRequired(), Length(max=128)])
    submit = SubmitField("Войти")


class RegisterForm(FlaskForm):
    full_name = StringField("ФИО", validators=[DataRequired(), Length(min=5, max=120)])
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=120)])
    phone = StringField("Телефон", validators=[DataRequired(), Regexp(PHONE_RE, message="Неверный формат телефона.")])
    password = PasswordField("Пароль", validators=[DataRequired(), _strong_password])
    password2 = PasswordField(
        "Повтор пароля", validators=[DataRequired(), EqualTo("password", "Пароли не совпадают.")]
    )
    submit = SubmitField("Зарегистрироваться")


class ProfileForm(FlaskForm):
    full_name = StringField("ФИО", validators=[DataRequired(), Length(min=5, max=120)])
    phone = StringField("Телефон", validators=[DataRequired(), Regexp(PHONE_RE, message="Неверный формат телефона.")])
    passport_data = StringField("Паспорт (серия и номер)", validators=[Optional(), Length(max=40)])
    submit = SubmitField("Сохранить профиль")


class PasswordChangeForm(FlaskForm):
    old_password = PasswordField("Текущий пароль", validators=[DataRequired()])
    new_password = PasswordField("Новый пароль", validators=[DataRequired(), _strong_password])
    submit = SubmitField("Сменить пароль")


class PatientForm(FlaskForm):
    full_name = StringField("ФИО пациента", validators=[DataRequired(), Length(min=5, max=120)])
    birth_date = DateField("Дата рождения", validators=[DataRequired(), _not_future])
    oms_policy = StringField("Полис ОМС", validators=[Optional(), Regexp(r"^[0-9\s]{10,20}$", message="Полис: 10–20 цифр.")])
    address = StringField("Адрес проживания", validators=[Optional(), Length(max=200)])
    eye_history = TextAreaField("Глазной анамнез", validators=[Optional(), Length(max=600)])
    submit = SubmitField("Сохранить карту пациента")


class QueueTicketForm(FlaskForm):
    patient_id = SelectField("Пациент", coerce=int, validators=[DataRequired()])
    doctor_id = SelectField("Врач", coerce=int, validators=[DataRequired()])
    category = SelectField("Тип приёма", choices=list(QueueTicket.CATEGORIES.items()))
    submit = SubmitField("Получить талон")


class ExaminationForm(FlaskForm):
    exam_date = DateField("Дата осмотра", validators=[DataRequired(), _not_future])
    visus_od = DecimalField("Острота зрения, правый глаз (OD)", places=2, validators=[DataRequired(), NumberRange(0, 2)])
    visus_os = DecimalField("Острота зрения, левый глаз (OS)", places=2, validators=[DataRequired(), NumberRange(0, 2)])
    iop_od = IntegerField("ВГД OD, мм рт. ст.", validators=[DataRequired(), NumberRange(5, 80)])
    iop_os = IntegerField("ВГД OS, мм рт. ст.", validators=[DataRequired(), NumberRange(5, 80)])
    complaints = TextAreaField("Жалобы", validators=[Optional(), Length(max=500)])
    diagnosis = StringField("Диагноз (МКБ-10)", validators=[DataRequired(), Length(max=200)])
    conclusion = TextAreaField("Заключение врача", validators=[Optional(), Length(max=800)])
    treatment_plan = TextAreaField("План лечения", validators=[Optional(), Length(max=800)])
    submit = SubmitField("Подписать и сохранить протокол")


class SurgeryRequestForm(FlaskForm):
    patient_id = SelectField("Пациент", coerce=int, validators=[DataRequired()])
    procedure = SelectField("Процедура", choices=[(p, p) for p in SurgeryRequest.PROCEDURES])
    urgency = SelectField("Срочность", choices=list(SurgeryRequest.URGENCY.items()))
    desired_date = DateField("Желаемая дата", validators=[DataRequired(), _not_past])
    indication = TextAreaField("Показание / диагноз", validators=[DataRequired(), Length(min=5, max=500)])
    contact_phone = StringField("Контактный телефон", validators=[DataRequired(), Regexp(PHONE_RE, message="Неверный формат телефона.")])
    comment = TextAreaField("Комментарий", validators=[Optional(), Length(max=500)])
    submit = SubmitField("Отправить заявку")


class ReviewForm(FlaskForm):
    rating = IntegerField("Оценка (1–5)", validators=[DataRequired(), NumberRange(1, 5)])
    text = TextAreaField("Текст отзыва", validators=[DataRequired(), Length(min=5, max=600)])
    submit = SubmitField("Опубликовать отзыв")


class DoctorSearchForm(FlaskForm):
    """Форма поиска врачей (метод GET, CSRF не требуется)."""

    class Meta:
        csrf = False

    q = StringField("Специальность или ФИО", validators=[Optional(), Length(max=60)])
    surgeons_only = BooleanField("Только хирурги")
    submit = SubmitField("Найти")


class AdminPasswordForm(FlaskForm):
    new_password = PasswordField("Новый пароль", validators=[DataRequired(), _strong_password])
    submit = SubmitField("Изменить пароль")


class ActionForm(FlaskForm):
    """Пустая форма: служит только для проверки CSRF-токена кнопок действий."""

    new_status = StringField("Статус", validators=[Optional(), Length(max=20)])
