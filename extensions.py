"""Глобальные расширения Flask (создаются без привязки к приложению)."""
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect

db = SQLAlchemy()
csrf = CSRFProtect()
login_manager = LoginManager()
login_manager.login_view = "main.login"
login_manager.login_message = "Для доступа к странице необходимо войти в систему."
login_manager.login_message_category = "warning"
