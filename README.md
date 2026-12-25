# OptiCare Center — защищённая ИС «Офтальмологический центр» (курсовой проект, вариант 12)

Python 3.10+ · Flask 3.1 · SQLAlchemy · SQLite (по умолчанию) или PostgreSQL.

## Запуск

```
pip install -r requirements.txt
python app.py                  # сайт: http://127.0.0.1:5000
python seed_db.py --reset      # (необязательно) заполнить БД > 6500 тестовых записей
python -m pytest               # 40 автоматических тестов безопасности
```

PyCharm: откройте папку как проект, установите зависимости (`requirements.txt`), запустите `app.py`
(зелёный треугольник) и откройте адрес из консоли. Тесты: правый щелчок по папке `tests` → *Run pytest*.

PostgreSQL: задайте переменную `DATABASE_URL=postgresql://user:password@localhost/opticare`
(и установите `psycopg2-binary`). Без неё используется файл `instance/opticare.db`.

## Учётные записи (создаются при первом запуске)

| Роль | Email | Пароль |
|---|---|---|
| Главный врач (owner) | owner@opticare.ru | Owner#2026pass |
| Администратор | admin@opticare.ru | Admin#2026pass |
| Врач-офтальмолог | doctor1@opticare.ru | Doctor#2026pass |
| Пациент | patient1@opticare.ru | Patient#2026pass |

Пароль учётных записей, созданных `seed_db.py`: `Test#2026pass`. Сессия длится 5 минут (кроме owner) — это требование проекта.

## Структура

`app.py` (фабрика приложения, сессии, заголовки) · `routes.py` (24 маршрута) · `models.py` (9 таблиц, ЭЦП, аудит) ·
`security.py` (RBAC, IDOR, XSS, rate limit) · `encryption.py` (Fernet, HMAC) · `forms.py` · `config.py` ·
`seed_db.py` · `templates/` · `static/` · `tests/`.

## Безопасность

Ключи в `config.py` — учебные значения по умолчанию. Для реального использования задайте свои
`SECRET_KEY`, `ENCRYPTION_KEY`, `HMAC_INTEGRITY_KEY` через переменные окружения или файл `.env`
(ключ Fernet: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`).
Смена `ENCRYPTION_KEY` делает уже сохранённые данные нечитаемыми.
