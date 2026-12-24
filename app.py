import os
import hashlib
from datetime import datetime, timezone

import psycopg
from psycopg.rows import dict_row
from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-key-change-me")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

APP_USERNAME = os.getenv("APP_USERNAME", "admin")
# Для учебного запуска пароль задаётся в .env. В production хранить только хеш.
APP_PASSWORD = os.getenv("APP_PASSWORD", "change-me")


def db_config(prefix="DB_"):
    return {
        "host": os.getenv(prefix + "HOST", "localhost"),
        "port": os.getenv(prefix + "PORT", "5432"),
        "dbname": os.getenv(prefix + "NAME", "coursework_db"),
        "user": os.getenv(prefix + "USER", "coursework_app"),
        "password": os.getenv(prefix + "PASSWORD", ""),
        "application_name": "coursework_web_service",
    }


def connect(prefix="DB_"):
    return psycopg.connect(**db_config(prefix), row_factory=dict_row)


def write_error_after_rollback(error, operation):
    """Сохраняет событие отдельным соединением после отката основной операции."""
    state = getattr(error, "sqlstate", None) or "XXXXX"
    diag = getattr(error, "diag", None)
    message = str(getattr(diag, "message_primary", None) or "Database operation failed")
    detail = getattr(diag, "message_detail", None)
    hint = getattr(diag, "message_hint", None)
    constraint = getattr(diag, "constraint_name", None)
    table = getattr(diag, "table_name", None) or "customers"
    # Не сохраняем исходный SQL и значения параметров.
    query_hash = hashlib.sha256((operation + ":" + state + ":" + table).encode()).hexdigest()
    safe_context = {
        "operation": operation,
        "web_user": session.get("username", "unknown"),
        "values_saved": False,
        "source": "python_after_rollback",
    }
    with connect("DB_LOG_") as conn:
        conn.execute(
            """INSERT INTO app_log.constraint_violation_log
            (database_name, db_user, db_role, session_id, backend_pid,
             client_address, application_name, schema_name, table_name,
             operation, error_type, constraint_name, sqlstate, message_text,
             detail_text, hint_text, query_hash, safe_context)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s)
            """,
            (
                os.getenv("DB_LOG_USER", "coursework_logger"),
                os.getenv("DB_LOG_USER", "coursework_logger"),
                os.getenv("DB_LOG_USER", "coursework_logger"),
                session.get("session_id", "web-session"), None, None,
                "coursework_web_service", "app_data", table, operation,
                classify_error(state), constraint, state, message[:1000],
                (detail or "")[:1000], (hint or "")[:1000], query_hash,
                psycopg.types.json.Jsonb(safe_context),
            ),
        )


def classify_error(state):
    return {
        "23514": "CHECK", "23502": "NOT NULL", "23505": "UNIQUE",
        "23503": "FOREIGN KEY", "23P01": "EXCLUDE", "42501": "RLS / ACCESS",
    }.get(state, "PL/pgSQL" if state.startswith("P") else "UNKNOWN")


def login_required():
    return session.get("logged_in") is True


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # Сравнение пароля; учётная запись учебного веб-интерфейса задаётся в .env.
        if username == APP_USERNAME and password == APP_PASSWORD:
            session.clear()
            session["logged_in"] = True
            session["username"] = username
            session["session_id"] = hashlib.sha256(os.urandom(32)).hexdigest()[:20]
            return redirect(url_for("customers"))
        flash("Неверный логин или пароль", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def index():
    if not login_required():
        return redirect(url_for("login"))
    return redirect(url_for("customers"))


@app.route("/customers")
def customers():
    if not login_required():
        return redirect(url_for("login"))
    with connect() as conn:
        rows = conn.execute("SELECT id, full_name, email, phone, created_at FROM app_data.customers ORDER BY id").fetchall()
    return render_template("customers.html", customers=rows)


def validate_customer(form):
    name = form.get("full_name", "").strip()
    email = form.get("email", "").strip()
    phone = form.get("phone", "").strip()
    if len(name) < 2:
        return None, "Имя должно содержать минимум 2 символа"
    if "@" not in email or "." not in email.split("@")[-1]:
        return None, "Введите корректный адрес электронной почты"
    return (name, email, phone or None), None


@app.route("/customers/add", methods=["GET", "POST"])
def add_customer():
    if not login_required():
        return redirect(url_for("login"))
    if request.method == "POST":
        values, error = validate_customer(request.form)
        if error:
            flash(error, "error")
            return render_template("customer_form.html", customer=None, page_title="Добавление клиента")
        try:
            with connect() as conn:
                conn.execute("SELECT app_data.add_customer(%s, %s, %s)", values)
            flash("Клиент добавлен", "success")
            return redirect(url_for("customers"))
        except psycopg.Error as exc:
            # Контекстный менеджер соединения откатывает транзакцию при исключении.
            try:
                write_error_after_rollback(exc, "INSERT")
            except Exception:
                app.logger.exception("Не удалось записать ошибку в отдельный журнал")
            flash("Не удалось добавить клиента. Событие ошибки обработано.", "error")
    return render_template("customer_form.html", customer=None, page_title="Добавление клиента")


@app.route("/customers/<int:customer_id>/edit", methods=["GET", "POST"])
def edit_customer(customer_id):
    if not login_required():
        return redirect(url_for("login"))
    with connect() as conn:
        customer = conn.execute("SELECT * FROM app_data.customers WHERE id = %s", (customer_id,)).fetchone()
    if customer is None:
        flash("Клиент не найден", "error")
        return redirect(url_for("customers"))
    if request.method == "POST":
        values, error = validate_customer(request.form)
        if error:
            flash(error, "error")
            return render_template("customer_form.html", customer=customer, page_title="Изменение клиента")
        try:
            with connect() as conn:
                conn.execute("SELECT app_data.update_customer(%s, %s, %s, %s)", (customer_id, *values))
            flash("Данные клиента изменены", "success")
            return redirect(url_for("customers"))
        except psycopg.Error as exc:
            try:
                write_error_after_rollback(exc, "UPDATE")
            except Exception:
                app.logger.exception("Не удалось записать ошибку в отдельный журнал")
            flash("Не удалось изменить клиента. Событие ошибки обработано.", "error")
    return render_template("customer_form.html", customer=customer, page_title="Изменение клиента")


@app.route("/logs")
def logs():
    if not login_required():
        return redirect(url_for("login"))
    with connect() as conn:
        events = conn.execute("""SELECT occurred_at, db_user, table_name, operation,
            error_type, constraint_name, sqlstate, message_text
            FROM app_log.constraint_violation_log ORDER BY occurred_at DESC LIMIT 200""").fetchall()
        by_type = conn.execute("SELECT * FROM app_log.errors_by_type ORDER BY error_count DESC").fetchall()
        by_user = conn.execute("SELECT * FROM app_log.errors_by_user ORDER BY error_count DESC").fetchall()
    return render_template("logs.html", events=events, by_type=by_type, by_user=by_user)


if __name__ == "__main__":
    app.run(debug=False)
